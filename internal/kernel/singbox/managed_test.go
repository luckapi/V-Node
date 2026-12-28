package singbox

import (
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/kernel"
	"github.com/luckapi/v-node/internal/model"
	"golang.org/x/net/proxy"
)

func TestManagedListenerPolicyTransaction(t *testing.T) {
	listen := func() net.Listener {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	echo := listen()
	go func() {
		for {
			c, e := echo.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	old, busy := listen(), listen()
	n := model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: old.Addr().(*net.TCPAddr).Port}
	users := []model.UserSpec{{ID: 1, UUID: "allowed"}, {ID: 2, UUID: "revoked"}}
	s := New(config.KernelConfig{Type: "singbox", LogLevel: "error", ConfigDir: t.TempDir(), ManagedPanel: true, PanelBlocks: true, CustomRoute: []M{{"ip_cidr": []string{"127.0.0.1/32"}, "action": "route", "outbound": "direct"}}})
	old.Close()
	if err := s.Start(&n, users, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	dial := func(name string, port int) net.Conn {
		d, e := proxy.SOCKS5("tcp", "127.0.0.1:"+strconv.Itoa(port), &proxy.Auth{User: name, Password: name}, &net.Dialer{Timeout: time.Second})
		if e != nil {
			t.Fatal(e)
		}
		c, e := d.Dial("tcp", echo.Addr().String())
		if e != nil {
			return nil
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	ok := func(c net.Conn) bool {
		if c == nil {
			return false
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, e := c.Write([]byte("hello world")); e != nil {
			return false
		}
		b := make([]byte, 11)
		_, e := io.ReadFull(c, b)
		return e == nil && string(b) == "hello world"
	}
	a, b := dial("allowed", n.ServerPort), dial("revoked", n.ServerPort)
	if !ok(a) || !ok(b) {
		t.Fatal("baseline")
	}
	users = users[:1]
	if _, _, err := s.UpdateUsers(users); err != nil {
		t.Fatal(err)
	}
	s.CloseUserConnections(t.Context(), "revoked")
	next := n
	next.ServerPort = busy.Addr().(*net.TCPAddr).Port
	reload := func(candidate *model.NodeSpec) error { return s.Reload(candidate, users, kernel.TLSCert{}) }
	if reload(&next) == nil {
		t.Fatal("occupied port accepted")
	}
	if !ok(a) || ok(b) {
		t.Fatal("existing connection rollback or revocation")
	}
	if !ok(dial("allowed", n.ServerPort)) || ok(dial("revoked", n.ServerPort)) {
		t.Fatal("restored listener has wrong roster")
	}
	guard := n
	guard.CustomRoutes = []M{{"xb_block": "global", "local_guard": true}}
	if e := reload(&guard); e != nil {
		t.Fatal(e)
	}
	if ok(dial("allowed", n.ServerPort)) {
		t.Fatal("guard bypassed")
	}
	if g, x := s.BlockHits(); g != 1 || x != 0 {
		t.Fatalf("guard counts %d %d", g, x)
	}
	bad := n
	bad.CustomRoutes = []M{{"xb_block": "node", "domain_regex": []string{"["}}}
	if reload(&bad) == nil || ok(dial("allowed", n.ServerPort)) {
		t.Fatal("bad rules removed guard")
	}
	bad = n
	bad.Protocol = "shadowsocks"
	bad.Cipher = "bad"
	if reload(&bad) == nil || ok(dial("allowed", n.ServerPort)) {
		t.Fatal("failed inbound removed guard")
	}
	if e := reload(&n); e != nil {
		t.Fatal(e)
	}
	if !ok(dial("allowed", n.ServerPort)) || ok(dial("revoked", n.ServerPort)) {
		t.Fatal("guard removal")
	}
	if g, x := s.BlockHits(); g != 3 || x != 0 {
		t.Fatalf("rollback counts %d %d", g, x)
	}
	draining := dial("allowed", n.ServerPort)
	if !ok(draining) {
		t.Fatal("before drain")
	}
	before, _, _, _ := s.GetUserTraffic(t.Context())
	busy.Close()
	if e := reload(&next); e != nil {
		t.Fatal(e)
	}
	if !ok(dial("allowed", next.ServerPort)) {
		t.Fatal("retry")
	}
	if !ok(draining) {
		t.Fatal("old session did not drain")
	}
	after, _, _, _ := s.GetUserTraffic(t.Context())
	for i, got := range after[1] {
		if got != before[1][i]+22 {
			t.Errorf("drain traffic before=%v after=%v", before, after)
		}
	}
	if _, _, err := s.UpdateUsers(nil); err != nil {
		t.Fatal(err)
	}
	s.CloseUserConnections(t.Context(), "allowed")
	if ok(draining) {
		t.Fatal("revoked session still forwarding while draining")
	}
}
