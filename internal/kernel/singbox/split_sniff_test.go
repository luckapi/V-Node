//go:build with_quic && with_utls

package singbox

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/kernel"
	"github.com/luckapi/v-node/internal/model"
	"github.com/luckapi/v-node/internal/panel"
	quic "github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	sm "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func testSplitRouter(t *testing.T) *splitRouter {
	t.Helper()
	opts := panel.DNSPolicy{HTTP: true, TLS: true, QUIC: true}
	wire := &panel.NodeConfig{Protocol: "socks", DNSPolicy: opts, SplitDNS: []panel.DNSRule{{Set: "demo", Suffixes: []string{"service.example"}, Server: "127.0.0.1"}}}
	spec, e := model.NodeSpecFromPanelValidated(wire, config.KernelConfig{Type: "singbox"})
	if e != nil || spec.ToPanel().DNSPolicy != opts {
		t.Fatal("policy roundtrip", e)
	}
	s := New(config.KernelConfig{LogLevel: "error", ConfigDir: t.TempDir()})
	if err := s.Start(spec, nil, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Stop() })
	reg := service.FromContext[adapter.InboundRegistry](s.ctx).(*splitRegistry)
	return &splitRouter{service.FromContext[adapter.Router](s.ctx), reg}
}

func TestSplitDNSStream(t *testing.T) {
	r := testSplitRouter(t)
	ctx := context.Background()
	if withSplitDNSRouter(ctx, nil, panel.DNSPolicy{TLS: true}) != ctx {
		t.Fatal("default must not wrap")
	}
	for _, tc := range []struct {
		host  string
		port  uint16
		match bool
	}{
		{"api.service.example", 80, true}, {"service.example", 443, true}, {"notservice.example", 443, false}, {"other.example", 80, false},
	} {
		t.Run(tc.host, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			b.SetDeadline(time.Now().Add(3 * time.Second))
			go func() {
				if tc.port == 80 {
					io.WriteString(b, "GET / HTTP/1.1\r\nHost: "+tc.host+"\r\n\r\n")
					return
				}
				tls.Client(b, &tls.Config{ServerName: tc.host}).Handshake()
			}()
			dst := sm.ParseSocksaddrHostPort("192.0.2.1", tc.port)
			c, m := r.inspect(ctx, a, adapter.InboundContext{Destination: dst})
			defer c.Close()
			if tc.match && (m.Destination.Fqdn != tc.host || m.Destination.Port != tc.port) || !tc.match && m.Destination != dst {
				t.Fatalf("destination %v", m.Destination)
			}
			c.SetReadDeadline(time.Now().Add(time.Second))
			first := make([]byte, 1)
			if _, e := io.ReadFull(c, first); e != nil || tc.port == 443 && first[0] != 22 || tc.port == 80 && first[0] != 'G' {
				t.Fatal("lost payload", e)
			}
		})
	}
	r.policy.options.Store(&panel.DNSPolicy{Diagnostic: true})
	dst := sm.ParseSocksaddr("192.0.2.5:443")
	if _, got := r.inspect(ctx, nil, adapter.InboundContext{Destination: dst}); got.Destination != dst {
		t.Fatal("diagnostic changed destination")
	}
}

func TestOutboundNetworkReload(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	s := New(config.KernelConfig{LogLevel: "error", ConfigDir: t.TempDir()})
	node := model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: port}
	users := []model.UserSpec{{ID: 1, UUID: "aaaaaaaa-1111-2222-3333-444444444444"}}
	if err := s.Start(&node, users, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	for _, network := range []*config.OutboundNetwork{{IP: "v4", DNS: []string{"127.0.0.1"}}, {IP: "only6"}, nil} {
		next := node
		next.OutboundNetwork = network
		before := s.box
		if err := s.Reload(&next, users, kernel.TLSCert{}); err != nil {
			t.Fatal(err)
		}
		if s.box == before {
			t.Fatal("stale DNS router")
		}
		conn, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	broken := node
	broken.ServerPort = occupied.Addr().(*net.TCPAddr).Port
	broken.OutboundNetwork = &config.OutboundNetwork{IP: "only4"}
	tracker := s.connTracker
	if err := s.Reload(&broken, users, kernel.TLSCert{}); err == nil {
		t.Fatal("expected occupied listener to fail")
	}
	if !s.IsRunning() || s.connTracker != tracker || s.nodeConfig.ServerPort != port {
		t.Fatal("lost listener or accounting on rollback")
	}
	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestSplitDNSPolicyReload(t *testing.T) {
	s := New(config.KernelConfig{LogLevel: "error", ConfigDir: t.TempDir()})
	node := model.NodeSpec{Protocol: "socks", SplitDNS: []panel.DNSRule{{Set: "demo", Suffixes: []string{"service.example"}, Server: "127.0.0.1"}}}
	if err := s.Start(&node, nil, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	reg := service.FromContext[adapter.InboundRegistry](s.ctx).(*splitRegistry)
	router := service.FromContext[adapter.Router](s.ctx)
	before, ok := router.RuleSet("panel-set-demo")
	if !ok {
		t.Fatal("missing set")
	}
	for _, options := range []panel.DNSPolicy{{Diagnostic: true}, {Diagnostic: true, TLS: true}, {}} {
		next := node
		next.DNSPolicy = options
		if err := s.Reload(&next, nil, kernel.TLSCert{}); err != nil {
			t.Fatal(err)
		}
		if after, _ := router.RuleSet("panel-set-demo"); after != before || *reg.options.Load() != options {
			t.Fatal("lost DNS rule reference or policy", options)
		}
	}
}

type initialPackets struct {
	N.PacketConn
	socket net.PacketConn
	seen   [][]byte
}

func (p *initialPackets) SetReadDeadline(t time.Time) error { return p.socket.SetReadDeadline(t) }
func (p *initialPackets) ReadPacket(b *buf.Buffer) (sm.Socksaddr, error) {
	raw := make([]byte, 2048)
	n, _, err := p.socket.ReadFrom(raw)
	if err == nil {
		p.seen = append(p.seen, raw[:n])
		_, err = b.Write(raw[:n])
	}
	return sm.ParseSocksaddr("192.0.2.1:443"), err
}
func TestSplitDNSQUIC(t *testing.T) {
	r := testSplitRouter(t)
	sock, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer sock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		quic.DialAddr(ctx, sock.LocalAddr().String(), &tls.Config{ServerName: "api.service.example", NextProtos: []string{"h3"}}, nil)
	}()
	p := &initialPackets{socket: sock}
	dst := sm.ParseSocksaddr("192.0.2.1:443")
	c, m := r.inspectQUIC(ctx, p, adapter.InboundContext{Destination: dst})
	if m.Destination.Fqdn != "api.service.example" || m.RouteOriginalDestination != dst {
		t.Fatalf("QUIC destination %v", m.Destination)
	}
	sock.SetReadDeadline(time.Now().Add(time.Second))
	for _, raw := range p.seen {
		b := buf.NewPacket()
		addr, err := c.ReadPacket(b)
		if err != nil || addr != dst || !bytes.Equal(raw, b.Bytes()) {
			t.Fatal("packet replay", addr, err)
		}
		b.Release()
	}
}
