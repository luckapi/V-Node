//go:build !windows

package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/luckapi/v-node/internal/config"
	"github.com/google/uuid"
	"golang.org/x/net/proxy"
)

func TestManagedSIGTERMTail(t *testing.T) {
	const env = "VNODE_TEST_DRAIN_DIR"
	cfg := func(dir, url string) *config.Config {
		c := &config.Config{}
		c.Panel = config.PanelConfig{URL: url, NodeID: 1, VxxPN: true, BearerToken: true, Token: "local"}
		c.Kernel = config.KernelConfig{ConfigDir: dir, Type: "singbox", LogLevel: "error", CustomRoute: []map[string]any{
			{"ip_cidr": []string{"127.0.0.1/32"}, "action": "route", "outbound": "direct"},
			{"ip_cidr": []string{"0.0.0.0/0", "::/0"}, "action": "reject"},
		}}
		c.WS.DiscoveryInterval, c.Node.DeviceReportInterval = 60, 30
		return c
	}
	if dir := os.Getenv(env); dir != "" {
		ctx, stop := signal.NotifyContext(t.Context(), syscall.SIGTERM)
		defer stop()
		if err := New(cfg(dir, os.Getenv("VNODE_TEST_DRAIN_PANEL"))).Run(ctx); err != nil {
			t.Fatal(err)
		}
		return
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
	go func() {
		for {
			c, e := echo.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	addr, port := slot.Addr().String(), slot.Addr().(*net.TCPAddr).Port
	slot.Close()
	dir, user := t.TempDir(), uuid.NewString()
	type report struct {
		ID      string           `json:"traffic_batch_id"`
		Traffic map[int][2]int64 `json:"traffic"`
		Metrics struct {
			Windows []trafficWindow `json:"traffic_windows"`
		} `json:"metrics"`
	}
	var mu sync.Mutex
	var reports []report
	retry := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			fmt.Fprint(w, `{"traffic_batch_dedup":true,"panel_events":{"Enabled":false,"Pull":60,"Push":60,"Fallback":5,"Heartbeat":5}}`)
		case "/api/v1/server/UniProxy/config":
			fmt.Fprintf(w, `{"protocol":"socks","listen_ip":"127.0.0.1","server_port":%d}`, port)
		case "/api/v1/server/UniProxy/user":
			fmt.Fprintf(w, `{"users":[{"id":75,"uuid":%q}]}`, user)
		case "/api/v2/server/report":
			var v report
			if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
				t.Error(err)
				return
			}
			if len(v.Traffic) > 0 {
				mu.Lock()
				reports = append(reports, v)
				n := len(reports)
				mu.Unlock()
				if n == 1 {
					panic(http.ErrAbortHandler)
				}
				if n == 2 {
					retry <- struct{}{}
				}
			}
			fmt.Fprint(w, `{"ok":true}`)
		default:
			t.Error("unexpected endpoint")
		}
	}))
	defer srv.Close()
	start := func() *exec.Cmd {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestManagedSIGTERMTail$")
		cmd.Env = append(os.Environ(), env+"="+dir, "VNODE_TEST_DRAIN_PANEL="+srv.URL)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Start(); err != nil {
			cancel()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cancel()
			if cmd.ProcessState == nil {
				cmd.Wait()
			}
		})
		return cmd
	}
	waitPort := func(open bool) {
		t.Helper()
		until := time.Now().Add(6 * time.Second)
		for time.Now().Before(until) {
			c, e := net.DialTimeout("tcp", addr, 100*time.Millisecond)
			if e == nil {
				c.Close()
			}
			if (e == nil) == open {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("listener did not reach open=%t", open)
	}
	term := func(cmd *exec.Cmd) {
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
	}
	cmd := start()
	waitPort(true)
	d, e := proxy.SOCKS5("tcp", addr, &proxy.Auth{User: user, Password: user}, &net.Dialer{Timeout: 2 * time.Second})
	if e != nil {
		t.Fatal(e)
	}
	c, e := d.Dial("tcp", echo.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	exchange := func(n int) {
		t.Helper()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		data := bytes.Repeat([]byte{42}, n)
		if _, e := c.Write(data); e != nil {
			t.Fatal(e)
		}
		got := make([]byte, n)
		if _, e := io.ReadFull(c, got); e != nil || !bytes.Equal(got, data) {
			t.Fatalf("echo %d: %v", n, e)
		}
	}
	exchange(4096)
	// Allow the first five-second sampling tick to advance the baseline.
	time.Sleep(5200 * time.Millisecond)
	term(cmd)
	waitPort(false)
	exchange(8192)
	c.Close()
	if e := cmd.Wait(); e != nil {
		t.Fatal(e)
	}
	cmd = start()
	select {
	case <-retry:
	case <-time.After(8 * time.Second):
		t.Fatal("no startup replay")
	}
	term(cmd)
	if e := cmd.Wait(); e != nil {
		t.Fatal(e)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reports) != 2 || reports[0].ID == "" || !reflect.DeepEqual(reports[0], reports[1]) {
		t.Fatal("expected exactly one stable replay")
	}
	v := reports[0]
	if v.Traffic[75] != [2]int64{12288, 12288} || len(v.Metrics.Windows) != 2 || v.Metrics.Windows[0].Traffic[75] != [2]int64{4096, 4096} || v.Metrics.Windows[1].Traffic[75] != [2]int64{8192, 8192} {
		t.Fatalf("unexpected accounting: %+v", v)
	}
	q, e := openTrafficQueue(cfg(dir, srv.URL))
	if e != nil {
		t.Fatal(e)
	}
	defer q.db.Close()
	if q.hasData() {
		t.Fatal("confirmed traffic still pending")
	}
}
