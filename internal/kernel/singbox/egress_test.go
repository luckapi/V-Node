package singbox

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/kernel"
	"github.com/luckapi/v-node/internal/model"
	"golang.org/x/net/proxy"
)

func TestEgressSOCKS(t *testing.T) {
	for _, viaNode := range []bool{false, true} {
		t.Run(map[bool]string{false: "third_party", true: "node_reuse"}[viaNode], func(t *testing.T) { testEgressChain(t, viaNode) })
	}
}

func testEgressChain(t *testing.T, viaNode bool) {
	upstream, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer upstream.Close()
	done := make(chan string, 1)
	go func() {
		c, e := upstream.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		read := func(n int) string {
			b := make([]byte, n)
			if _, e := io.ReadFull(c, b); e != nil {
				return ""
			}
			return string(b)
		}
		length := func() int {
			if s := read(1); s != "" {
				return int(s[0])
			}
			return 0
		}
		if length() != 5 {
			return
		}
		read(length())
		c.Write([]byte{5, 2})
		if length() != 1 || read(length()) != "alice" || read(length()) != "pass" {
			return
		}
		c.Write([]byte{1, 0})
		if read(4) != "\x05\x01\x00\x03" {
			return
		}
		host := read(length())
		read(2)
		c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
		c.Write([]byte(read(4)))
		done <- host
		// Keep a live stream across the change to exercise listener handoff.
		read(1)
	}()
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	user := model.UserSpec{ID: 1, UUID: "aaaaaaaa-1111-2222-3333-444444444444"}
	s := New(config.KernelConfig{LogLevel: "error", ConfigDir: t.TempDir()})
	node := model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: port,
		CustomOutbounds: []model.OutboundConfig{{Tag: "exit-demo", Protocol: "socks", Settings: M{"server": "127.0.0.1", "server_port": upstream.Addr().(*net.TCPAddr).Port, "version": "5", "username": "alice", "password": "pass"}}},
		CustomRoutes:    []map[string]any{{"xb_egress": true, "domain_suffix": []string{"example.test"}, "outbound": "exit-demo", "action": "route"}}}
	if viaNode {
		// The exit uses the fake upstream as a local-only test destination.
		exit := New(config.KernelConfig{LogLevel: "error", ConfigDir: t.TempDir()})
		transit := model.UserSpec{ID: 2147483647, UUID: "bbbbbbbb-1111-2222-3333-444444444444"}
		peer := node
		if err := exit.Start(&peer, []model.UserSpec{transit}, kernel.TLSCert{}); err != nil {
			t.Fatal(err)
		}
		defer exit.Stop()
		entry, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = entry.Addr().String()
		node.ServerPort = entry.Addr().(*net.TCPAddr).Port
		entry.Close()
		node.CustomOutbounds = []model.OutboundConfig{{Tag: "exit-node", Protocol: "socks", Settings: M{"server": "127.0.0.1", "server_port": port, "version": "5", "username": transit.UUID, "password": transit.UUID}}}
		node.CustomRoutes = []map[string]any{{"xb_egress": true, "network": []string{"tcp", "udp"}, "outbound": "exit-node", "action": "route"}}
	}
	if e = s.Start(&node, []model.UserSpec{user}, kernel.TLSCert{}); e != nil {
		t.Fatal(e)
	}
	defer s.Stop()
	dial, e := proxy.SOCKS5("tcp", addr, &proxy.Auth{User: user.UUID, Password: user.UUID}, &net.Dialer{Timeout: 4 * time.Second})
	if e != nil {
		t.Fatal(e)
	}
	conn, e := dial.Dial("tcp", "a.example.test:80")
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte("ping"))
	b := make([]byte, 4)
	if _, e = io.ReadFull(conn, b); e != nil || string(b) != "ping" {
		t.Fatal("echo", e)
	}
	if <-done != "a.example.test" {
		t.Fatal("expected remote resolution")
	}
	if s.connTracker.ActiveCount() == 0 {
		t.Fatal("expected an established connection")
	}
	next := node
	next.CustomRoutes = nil
	next.CustomOutbounds = nil
	start := time.Now()
	if e = s.Reload(&next, []model.UserSpec{user}, kernel.TLSCert{}); e != nil {
		t.Fatal(e)
	}
	probe, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	probe.Close()
	elapsed := time.Since(start)
	t.Log("proxy to direct with live stream, including new TCP connect:", elapsed)
	if elapsed >= time.Second {
		t.Fatal("listener handoff blocked by old stream")
	}
}
