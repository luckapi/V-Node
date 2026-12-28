// Local, synthetic Sudoku and NW3 load tests. Run only in a dedicated network namespace.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckapi/v-node/internal/kernel/singbox/sudoku"
)

const users, rotated = 1895, 95

func userUUID(id int) string { return fmt.Sprintf("b5000000-0000-4000-8000-%012x", id) }

func userList(rev int) []byte {
	type user struct {
		ID   int    `json:"id"`
		UUID string `json:"uuid"`
	}
	list := make([]user, users)
	for i := range list {
		id := i + 1
		if rev == 1 && i >= users-rotated {
			id += rotated
		}
		list[i] = user{id, userUUID(id)}
	}
	body, _ := json.Marshal(map[string][]user{"users": list})
	return body
}

func run() error {
	nodeBinary := flag.String("binary", "/usr/local/bin/vnode", "node binary to test")
	protocol := flag.String("protocol", "sudoku", "protocol to test: sudoku or nw3")
	settingsFile := flag.String("settings", "settings.json", "Sudoku params only")
	nw3Cert := flag.String("nw3-cert", "", "isolated NW3 test certificate file")
	nw3Key := flag.String("nw3-key", "", "isolated NW3 test certificate key file")
	softLimit := flag.String("gomemlimit", "", "optional Go soft limit")
	gc := flag.Int("gogc", 0, "optional GOGC")
	echoDeadline := flag.Duration("echo-timeout", 12*time.Second, "round-trip deadline")
	soak := flag.Duration("soak", 0, "optional duration for a 64-connection soak")
	soakConcurrency := flag.Int("soak-concurrency", 64, "persistent connections during a soak")
	soakRotation := flag.Duration("soak-rotation", 30*time.Minute, "time between whitelist rotations during a soak")
	lostACK := flag.Bool("lost-ack", false, "simulate the fixture committing traffic then dropping its response")
	dedup := flag.Bool("dedup", false, "require immutable traffic batch IDs and deduplicate committed reports")
	flag.Parse()
	if *soakConcurrency < 1 || *soakConcurrency > 64 {
		return errors.New("soak-concurrency must be between 1 and 64")
	}
	if *soakRotation < 30*time.Second {
		return errors.New("soak-rotation must be at least 30s")
	}
	if *protocol != "sudoku" && *protocol != "nw3" {
		return errors.New("protocol must be sudoku or nw3")
	}
	selfNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return err
	}
	hostNS, err := os.Readlink("/proc/1/ns/net")
	if err != nil || hostNS == selfNS {
		return errors.New("refusing to run in the host network namespace")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
		return errors.New("expected only loopback in the test namespace")
	}
	var opts sudoku.Options
	var raw json.RawMessage
	if *protocol == "sudoku" {
		raw, err = os.ReadFile(*settingsFile)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &opts); err != nil {
			return err
		}
	} else if *nw3Cert == "" || *nw3Key == "" || !filepath.IsAbs(*nw3Cert) || !filepath.IsAbs(*nw3Key) {
		return errors.New("NW3 requires absolute -nw3-cert and -nw3-key paths")
	}
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer echo.Close()
	targetBytes := newBillingLedger(false)
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if *soak == 0 {
					_, _ = io.Copy(c, c)
					return
				}
				var prefix [4]byte
				if _, err := io.ReadFull(c, prefix[:]); err != nil {
					return
				}
				id := int(binary.BigEndian.Uint32(prefix[:]))
				n, err := c.Write(prefix[:])
				targetBytes.expect(id, len(prefix), n)
				if err != nil {
					return
				}
				var buf [4096]byte
				for {
					in, readErr := c.Read(buf[:])
					var out int
					if in > 0 {
						out, err = c.Write(buf[:in])
						targetBytes.expect(id, in, out)
					}
					if readErr != nil || err != nil {
						return
					}
				}
			}()
		}
	}()
	reserved, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	port := reserved.Addr().(*net.TCPAddr).Port
	addr := reserved.Addr().String()
	_ = reserved.Close()
	var nw3Dial func(int, bool) (net.Conn, error)
	if *protocol == "nw3" {
		nw3Dial, err = nw3TCPDialer(addr, echo.Addr().String(), *nw3Cert)
		if err != nil {
			return err
		}
		raw = json.RawMessage(`{"morph":true}`)
	}
	var rev, trafficReports atomic.Int64
	billing := newBillingLedger(*lostACK)
	if *dedup {
		billing.receipts = make(map[string][32]byte)
	}
	lists := [2][]byte{userList(0), userList(1)}
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			_, _ = fmt.Fprintf(w, `{"websocket":{"enabled":false},"settings":{"push_interval":5,"pull_interval":5},"traffic_batch_dedup":%t}`, *dedup)
		case "/api/v1/server/UniProxy/config":
			node := map[string]any{
				"protocol": *protocol, "server_port": port, "network": "tcp",
				"networkSettings": raw,
				"custom_route_rules": []any{map[string]any{
					"match":  map[string]any{"ip_cidrs": []string{"127.0.0.1/32"}},
					"action": map[string]any{"type": "direct"},
				}},
			}
			if *protocol == "nw3" {
				node["tls"] = 1
				node["server_name"] = "localhost"
			}
			_ = json.NewEncoder(w).Encode(node)
		case "/api/v1/server/UniProxy/user":
			n := rev.Load()
			tag := fmt.Sprintf("\"%d\"", n)
			w.Header().Set("ETag", tag)
			if r.Header.Get("If-None-Match") == tag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			_, _ = w.Write(lists[n])
		case "/api/v2/server/report":
			var report struct {
				Traffic map[string][2]int64
				BatchID string `json:"traffic_batch_id"`
			}
			if json.NewDecoder(r.Body).Decode(&report) == nil && len(report.Traffic) > 0 {
				if *soak > 0 {
					switch billing.record(report.BatchID, report.Traffic) {
					case invalidBatch:
						http.Error(w, "missing or changed traffic batch", http.StatusConflict)
						return
					case faultBeforeCommit:
						http.Error(w, "synthetic pre-commit rejection", http.StatusServiceUnavailable)
						return
					case faultAfterCommit:
						c, _, err := w.(http.Hijacker).Hijack()
						if err == nil {
							_ = c.Close()
						}
						return
					}
				}
				trafficReports.Add(1)
			}
			_, _ = io.WriteString(w, "{}")
		default:
			http.NotFound(w, r)
		}
	}))
	defer panel.Close()

	dir, err := os.MkdirTemp(".", "sudoku-run-")
	if err != nil {
		return err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return err
	}
	cfgMap := map[string]any{
		"panel":   map[string]any{"url": panel.URL, "token": "synthetic", "node_id": 1, "node_type": *protocol},
		"kernel":  map[string]any{"type": "singbox", "config_dir": dir},
		"runtime": map[string]any{"gomemlimit": *softLimit, "gogc": *gc},
	}
	if *protocol == "nw3" {
		cfgMap["cert"] = map[string]string{"cert_mode": "file", "domain": "localhost", "cert_file": *nw3Cert, "key_file": *nw3Key}
	}
	cfg, err := json.Marshal(cfgMap)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(path, cfg, 0600); err != nil {
		return err
	}
	unit := fmt.Sprintf("xboard-%s-loadtest-%d.service", *protocol, os.Getpid())
	system := func(name string, args ...string) ([]byte, error) {
		return exec.Command(name, args...).CombinedOutput()
	}
	start := time.Now()
	maxRuntime := 150
	if *soak > 0 {
		maxRuntime = int((*soak + 4*time.Minute).Seconds())
	}
	out, err := system("systemd-run", "--quiet", "--collect", "--unit", unit,
		"-p", "MemoryMax=268435456", "-p", "MemorySwapMax=0", "-p", fmt.Sprintf("RuntimeMaxSec=%d", maxRuntime),
		"-p", "CPUQuota=75%", "-p", "Nice=10", "-p", "TasksMax=64",
		"-p", "NetworkNamespacePath=/proc/"+strconv.Itoa(os.Getpid())+"/ns/net",
		"-p", "WorkingDirectory="+dir, *nodeBinary, "-c", path)
	if err != nil {
		return fmt.Errorf("systemd-run: %w: %s", err, out)
	}
	defer system("systemctl", "stop", unit)
	cgroup := filepath.Join("/sys/fs/cgroup/system.slice", unit)
	read := func(file string) string {
		b, _ := os.ReadFile(filepath.Join(cgroup, file))
		return strings.TrimSpace(string(b))
	}
	mem := func(file string) float64 {
		b, _ := strconv.ParseFloat(read(file), 64)
		return b / (1 << 20)
	}
	if limit := read("memory.max"); limit != "268435456" || read("memory.swap.max") != "0" {
		return fmt.Errorf("incorrect cgroup limit %q", limit)
	}
	wait := func(timeout time.Duration, check func() bool) bool {
		for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if check() {
				return true
			}
		}
		return false
	}
	if !wait(35*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	}) {
		logs, _ := system("journalctl", "-u", unit, "-n", "12", "--no-pager", "-o", "cat")
		return fmt.Errorf("startup failed; events=%s; logs=%s", read("memory.events"), logs)
	}
	metrics := func(name string) {
		fmt.Printf("%s current=%.1f MiB peak=%.1f MiB cpu_stat=%q\n", name, mem("memory.current"), mem("memory.peak"), read("cpu.stat"))
	}
	fmt.Printf("profile gomemlimit=%s gogc=%d startup=%s users=%d\n", *softLimit, *gc, time.Since(start).Round(time.Millisecond), users)
	metrics("startup")

	dial := func(id int, split bool) (net.Conn, error) {
		if nw3Dial != nil {
			return nw3Dial(id, split)
		}
		cred, key, err := sudoku.ClientCredential(userUUID(id), opts)
		if err != nil {
			return nil, err
		}
		if split {
			key = append(key, make([]byte, 32)...)
		}
		return cred.Dialer(addr, key).Dial(echo.Addr().String())
	}
	exchange := func(c net.Conn, data []byte) (int, int, error) {
		_ = c.SetDeadline(time.Now().Add(*echoDeadline))
		sent, err := c.Write(data)
		if err != nil {
			return sent, 0, err
		}
		buf := make([]byte, len(data))
		received, err := io.ReadFull(c, buf)
		if err != nil {
			return sent, received, err
		}
		if !bytes.Equal(buf, data) {
			return sent, received, errors.New("echo mismatch")
		}
		return sent, received, nil
	}
	roundTrip := func(c net.Conn, data []byte) error {
		_, _, err := exchange(c, data)
		return err
	}
	probe := func(id int) error {
		c, err := dial(id, true)
		if err != nil {
			return err
		}
		defer c.Close()
		data := []byte("sync-check")
		if *soak > 0 {
			data = binary.BigEndian.AppendUint32(data[:0], uint32(id))
		}
		sent, recv, err := exchange(c, data)
		if *soak > 0 {
			billing.expect(id, sent, recv)
		}
		return err
	}
	if err := probe(users); err != nil {
		return fmt.Errorf("last original user: %w", err)
	}
	start = time.Now()
	rev.Store(1)
	if !wait(20*time.Second, func() bool {
		out, _ := system("journalctl", "-u", unit, "-n", "20", "--no-pager", "-o", "cat")
		return bytes.Contains(out, []byte("users updated: +95 -95"))
	}) {
		return errors.New("95-user rotation not observed")
	}
	if err := probe(users + rotated); err != nil {
		return fmt.Errorf("new user: %w", err)
	}
	if err := probe(users); err == nil {
		return errors.New("removed user still connects")
	}
	fmt.Printf("user rotation=%s added=%d removed=%d total=%d\n", time.Since(start).Round(time.Millisecond), rotated, rotated, users)
	metrics("after-sync")
	if *soak > 0 {
		return runSoak(*soak, *soakRotation, *soakConcurrency, dial, exchange, probe, &rev, billing, targetBytes, metrics, read)
	}
	for _, count := range []int{16, 64, 128} {
		conns := make([]net.Conn, count)
		var wg sync.WaitGroup
		var rejected, verified atomic.Int64
		sem := make(chan struct{}, 16)
		for i := range conns {
			sem <- struct{}{}
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				defer func() { <-sem }()
				c, err := dial(1+i*13, i%2 == 0)
				if err != nil {
					rejected.Add(1)
					return
				}
				conns[i] = c
			}(i)
		}
		wg.Wait()
		payload := bytes.Repeat([]byte("sudoku-load"), 1024)
		latencies := make([]time.Duration, count)
		errs := make([]error, count)
		for i, c := range conns {
			if c == nil {
				continue
			}
			wg.Add(1)
			go func(i int, c net.Conn) {
				defer wg.Done()
				start := time.Now()
				errs[i] = roundTrip(c, payload)
				if errs[i] == nil {
					latencies[i] = time.Since(start)
					verified.Add(1)
				}
			}(i, c)
		}
		wg.Wait()
		slices.Sort(latencies)
		metrics(fmt.Sprintf("concurrent=%d connected=%d echo_ok=%d echo_p95=%s echo_max=%s",
			count, count-int(rejected.Load()), verified.Load(), latencies[(count*95-1)/100].Round(time.Millisecond), latencies[count-1].Round(time.Millisecond)))
		for _, c := range conns {
			if c != nil {
				_ = c.Close()
			}
		}
		if verified.Load() != int64(count) {
			for _, err := range errs {
				if err != nil {
					fmt.Printf("echo error: %v\n", err)
					break
				}
			}
			return fmt.Errorf("load stage did not complete; memory_events=%q", read("memory.events"))
		}
	}
	if !wait(15*time.Second, func() bool { return trafficReports.Load() > 0 }) {
		return errors.New("fixture received no traffic report")
	}
	metrics("after-report")
	fmt.Printf("traffic_reports=%d memory_events=%q\n", trafficReports.Load(), read("memory.events"))
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
