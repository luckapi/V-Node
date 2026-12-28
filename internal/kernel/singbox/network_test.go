package singbox

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/model"
	"github.com/luckapi/v-node/internal/panel"
	"github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
	metadata "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func TestSplitDNSIsolation(t *testing.T) {
	var wrong atomic.Int32
	resolver := func(special bool) int {
		packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			q := req.Question[0]
			matched := q.Name == "exact.example." || q.Name == "service.example." || q.Name == "api.service.example." || q.Name == "fail.service.example." || q.Name == "dial.service.example."
			if matched != special {
				wrong.Add(1)
			}
			reply := new(dns.Msg).SetReply(req)
			ip := "192.0.2.10"
			if special {
				ip = "192.0.2.20"
			}
			if q.Name == "dial.service.example." {
				ip = "127.0.0.1"
			}
			if special && q.Name == "fail.service.example." {
				reply.Rcode = dns.RcodeServerFailure
			} else if q.Qtype == dns.TypeA {
				reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 10}, A: net.ParseIP(ip)}}
			}
			_ = w.WriteMsg(reply)
		})}
		go server.ActivateAndServe()
		t.Cleanup(func() { server.Shutdown() })
		return packet.LocalAddr().(*net.UDPAddr).Port
	}
	var wire panel.NodeConfig
	if err := json.Unmarshal([]byte(`{"protocol":"socks","split_dns":[{"rule_set":"demo","server":"127.0.0.1","domains":["exact.example"],"suffixes":["service.example"]}]}`), &wire); err != nil {
		t.Fatal(err)
	}
	k := config.KernelConfig{Type: "singbox"}
	spec, err := model.NodeSpecFromPanelValidated(&wire, k)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.ToPanel().SplitDNS) != 1 {
		t.Fatal("lost policy")
	}
	k.CustomConfig = "local.json"
	if _, err = model.NodeSpecFromPanelValidated(&wire, k); err == nil {
		t.Fatal("custom config conflict")
	}
	cfg := M{"log": M{"level": "error"}, "outbounds": []M{{"type": "direct", "tag": "direct"}}}
	applyOutboundNetwork(cfg, config.OutboundNetwork{DNS: []string{"127.0.0.1", "127.0.0.2"}})
	applySplitDNS(cfg, spec)
	servers := cfg["dns"].(M)["servers"].([]M)
	for i, s := range servers {
		s["server"] = "127.0.0.1"
		s["server_port"] = resolver(i == 2)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := include.Context(context.Background())
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	router := service.FromContext[adapter.DNSRouter](ctx)
	lookup, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for host, want := range map[string]string{"exact.example": "192.0.2.20", "service.example": "192.0.2.20", "api.service.example": "192.0.2.20", "notservice.example": "192.0.2.10", "sub.exact.example": "192.0.2.10", "fail.service.example": ""} {
		addrs, e := router.Lookup(lookup, host, adapter.DNSQueryOptions{})
		if want == "" {
			if len(addrs) != 0 {
				t.Fatal("unexpected fallback", addrs)
			}
			continue
		}
		if e != nil || len(addrs) != 1 || addrs[0].String() != want {
			t.Fatalf("%s: %v %v", host, addrs, e)
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	out, ok := instance.Outbound().Outbound("direct")
	if !ok {
		t.Fatal("missing direct outbound")
	}
	target := metadata.Socksaddr{Fqdn: "dial.service.example", Port: uint16(listener.Addr().(*net.TCPAddr).Port)}
	conn, err := out.DialContext(lookup, "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if wrong.Load() != 0 {
		t.Fatalf("%d queries leaked to incorrect resolver", wrong.Load())
	}
}

func TestOutboundNetworkResolverFallbackAndOrdering(t *testing.T) {
	dead, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()

	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	var requests atomic.Int32
	server := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		requests.Add(1)
		q := req.Question[0]
		reply := new(dns.Msg).SetReply(req)
		hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 10}
		switch q.Qtype {
		case dns.TypeA:
			if q.Name != "ipv6-only.example." {
				reply.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.ParseIP("192.0.2.81")}}
			}
		case dns.TypeAAAA:
			reply.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.ParseIP("2001:db8::81")}}
		}
		_ = w.WriteMsg(reply)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()

	for _, tc := range []struct {
		policy string
		want   netip.Addr
	}{
		{"v4", netip.MustParseAddr("192.0.2.81")},
		{"v6", netip.MustParseAddr("2001:db8::81")},
		{"only4", netip.MustParseAddr("192.0.2.81")},
		{"only6", netip.MustParseAddr("2001:db8::81")},
	} {
		t.Run(tc.policy, func(t *testing.T) {
			cfg := M{"log": M{"level": "error"}}
			applyOutboundNetwork(cfg, config.OutboundNetwork{IP: tc.policy, DNS: []string{"127.0.0.1", "127.0.0.1"}})
			servers := cfg["dns"].(M)["servers"].([]M)
			servers[0]["server_port"] = dead.LocalAddr().(*net.UDPAddr).Port
			servers[1]["server_port"] = packet.LocalAddr().(*net.UDPAddr).Port
			data, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			ctx := include.Context(context.Background())
			opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
			if err != nil {
				t.Fatal(err)
			}
			instance, err := box.New(box.Options{Context: ctx, Options: opts})
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			router := service.FromContext[adapter.DNSRouter](ctx)
			lookup, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			addresses, err := router.Lookup(lookup, "dual-stack.example", adapter.DNSQueryOptions{})
			wantCount := 2
			if tc.policy == "only4" || tc.policy == "only6" {
				wantCount = 1
			}
			if err != nil || len(addresses) != wantCount || addresses[0] != tc.want {
				t.Fatalf("dual-stack lookup = %v, %v", addresses, err)
			}
			addresses, err = router.Lookup(lookup, "ipv6-only.example", adapter.DNSQueryOptions{})
			if tc.policy == "only4" {
				if len(addresses) != 0 {
					t.Fatal("IPv4-only leaked AAAA", addresses)
				}
				return
			}
			if err != nil || len(addresses) != 1 || addresses[0] != netip.MustParseAddr("2001:db8::81") {
				t.Fatalf("IPv6-only lookup = %v, %v", addresses, err)
			}
		})
	}
	if requests.Load() < 2 {
		t.Fatal("working DNS resolver was not queried")
	}
}
