package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckapi/v-node/internal/config"
	"github.com/google/uuid"
	bolt "github.com/sagernet/bbolt"
	"golang.org/x/net/proxy"
)

// Use real encoded records, not a synthetic size marker. Leave less than one
// live sample free so the running listener (not the bootstrap guard) pauses.
func seedPressureWindows(t *testing.T, cfg *config.Config) map[int][2]int64 {
	t.Helper()
	q, err := openTrafficQueue(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	want := make(map[int][2]int64)
	w := trafficWindow{At: time.Now().Unix()/5*5 - 7200, Traffic: make(map[int][2]int64)}
	for i := 0; i < 1895; i++ {
		w.Traffic[1000000000+i] = [2]int64{123456789, 234567890}
	}
	size := func() int {
		b, e := json.Marshal(w)
		if e != nil {
			t.Fatal(e)
		}
		return len(b)
	}
	remaining := queueBytes
	write := func(n int) {
		if e := q.append(w); e != nil {
			t.Fatal(e)
		}
		for id, v := range w.Traffic {
			p := want[id]
			want[id] = [2]int64{p[0] + v[0], p[1] + v[1]}
		}
		w.At += 5
		remaining -= n
	}
	full := size()
	for remaining > full+128 {
		write(full)
	}
	// Each additional ten-digit ID with two nine-digit counters costs 35 bytes.
	for id := range w.Traffic {
		if size() <= remaining-100 {
			break
		}
		delete(w.Traffic, id)
	}
	if len(w.Traffic) > 0 {
		write(size())
	}
	w.Traffic = map[int][2]int64{42: {1, 1}}
	for remaining > size() {
		write(size())
	}
	if e := q.db.View(func(tx *bolt.Tx) error {
		actual := queueSize(tx.Bucket(metadataKey))
		if actual != uint64(queueBytes-remaining) || remaining <= 0 || remaining >= len(`{"At":1234567890,"Traffic":{"75":[4096,4096]}}`) {
			t.Fatalf("bad seed: %d, free %d", actual, remaining)
		}
		t.Logf("seeded %d encoded bytes, %d free", actual, remaining)
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	return want
}

func TestManagedPressureRecovery(t *testing.T) {
	if testing.Short() {
		t.Skip("real 16 MiB backlog and five-second panel cycles")
	}
	listen := func() net.Listener {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	echo, slot := listen(), listen()
	addr, port := slot.Addr().String(), slot.Addr().(*net.TCPAddr).Port
	slot.Close()
	go func() {
		for {
			c, e := echo.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	user := uuid.NewString()
	var available atomic.Bool
	var rejected atomic.Int32
	var mu sync.Mutex
	received := make(map[int][2]int64)
	seen := make(map[string]bool)
	first := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			fmt.Fprint(w, `{"traffic_batch_dedup":true,"panel_events":{"Enabled":false,"Pull":5,"Push":5,"Fallback":5,"Heartbeat":5}}`)
		case "/api/v1/server/UniProxy/config":
			tag := fmt.Sprintf("\"%064x\"", 1)
			if r.Header.Get("If-None-Match") == tag {
				w.WriteHeader(304)
				return
			}
			w.Header().Set("ETag", tag)
			w.Header().Set("X-Panel-Receipt", "1")
			fmt.Fprintf(w, `{"protocol":"socks","listen_ip":"127.0.0.1","server_port":%d}`, port)
		case "/api/v1/server/UniProxy/user":
			fmt.Fprintf(w, `{"users":[{"id":75,"uuid":%q}]}`, user)
		case "/api/v2/server/report":
			var v struct {
				ID      string           `json:"traffic_batch_id"`
				Traffic map[int][2]int64 `json:"traffic"`
				Metrics struct {
					Windows []trafficWindow `json:"traffic_windows"`
				} `json:"metrics"`
			}
			if e := json.NewDecoder(r.Body).Decode(&v); e != nil {
				t.Error(e)
				w.WriteHeader(400)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if !available.Load() {
				if first == "" {
					first = v.ID
				}
				if first == "" || first != v.ID {
					t.Error("pending batch changed on failure")
				}
				rejected.Add(1)
				w.WriteHeader(503)
				return
			}
			if len(v.Traffic) > 0 {
				if len(seen) == 0 && v.ID != first {
					t.Error("recovery skipped pending batch")
				}
				if v.ID == "" || seen[v.ID] {
					t.Error("duplicate or missing batch ID")
				}
				seen[v.ID] = true
				sum := make(map[int][2]int64)
				for _, win := range v.Metrics.Windows {
					for id, d := range win.Traffic {
						p := sum[id]
						sum[id] = [2]int64{p[0] + d[0], p[1] + d[1]}
					}
				}
				if !maps.Equal(sum, v.Traffic) {
					t.Error("batch/window mismatch")
				}
				for id, d := range sum {
					p := received[id]
					received[id] = [2]int64{p[0] + d[0], p[1] + d[1]}
				}
			}
			fmt.Fprint(w, `{"ok":true}`)
		default:
			t.Error("unexpected panel endpoint")
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	cfg := &config.Config{}
	cfg.Panel = config.PanelConfig{URL: srv.URL, NodeID: 1, VxxPN: true, BearerToken: true, Token: "local"}
	cfg.Kernel = config.KernelConfig{ConfigDir: t.TempDir(), Type: "singbox", LogLevel: "error", CustomRoute: []map[string]any{
		{"ip_cidr": []string{"127.0.0.1/32"}, "port": []int{echo.Addr().(*net.TCPAddr).Port}, "action": "route", "outbound": "direct"},
		{"ip_cidr": []string{"0.0.0.0/0", "::/0"}, "action": "reject"},
	}}
	cfg.WS.DiscoveryInterval, cfg.Node.DeviceReportInterval = 60, 30
	want := seedPressureWindows(t, cfg)
	s := New(cfg)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var runErr error
	go func() { defer close(done); runErr = s.Run(ctx) }()
	defer func() {
		cancel()
		<-done
		if runErr != nil {
			t.Error(runErr)
		}
	}()
	wait := func(limit time.Duration, desc string, ok func() bool) {
		t.Helper()
		until := time.Now().Add(limit)
		for time.Now().Before(until) {
			if ok() {
				return
			}
			select {
			case <-done:
				t.Fatalf("early exit during %s: %v", desc, runErr)
			case <-time.After(100 * time.Millisecond):
			}
		}
		t.Fatalf("timeout waiting for %s", desc)
	}
	open := func() bool {
		c, e := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if e != nil {
			return false
		}
		c.Close()
		return true
	}
	exchange := func(n int) {
		t.Helper()
		d, e := proxy.SOCKS5("tcp", addr, &proxy.Auth{User: user, Password: user}, &net.Dialer{Timeout: 2 * time.Second})
		if e != nil {
			t.Fatal(e)
		}
		c, e := d.Dial("tcp", echo.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		data := bytes.Repeat([]byte{42}, n)
		if _, e = c.Write(data); e != nil {
			t.Fatal(e)
		}
		got := make([]byte, n)
		if _, e = io.ReadFull(c, got); e != nil || !bytes.Equal(got, data) {
			t.Fatalf("echo %d: %v", n, e)
		}
	}
	wait(8*time.Second, "initial listener", open)
	exchange(4096)
	wait(12*time.Second, "pause at watermark", func() bool { return rejected.Load() > 0 && !open() })
	wait(18*time.Second, "retry while paused", func() bool { return rejected.Load() >= 2 })
	if open() {
		t.Fatal("listener reopened before any acknowledgement")
	}
	t.Logf("listener paused with %d failed reports", rejected.Load())
	available.Store(true)
	start := time.Now()
	wait(25*time.Second, "automatic recovery", open)
	t.Logf("automatic recovery after %s", time.Since(start))
	exchange(8192)
	want[75] = [2]int64{12288, 12288}
	wait(180*time.Second, "automatic replay including resumed traffic", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return received[75][0] >= 12288
	})
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if !maps.Equal(want, received) {
		t.Fatalf("wrong totals: users=%d, live=%v", len(received), received[75])
	}
	q, e := openTrafficQueue(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer q.db.Close()
	if q.hasData() || q.pressured() {
		t.Fatal("backlog not drained")
	}
	t.Logf("verified %d users, %d unique batches, live=%v", len(received), len(seen), received[75])
}
