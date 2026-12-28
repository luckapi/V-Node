package singbox

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/kernel"
	"github.com/luckapi/v-node/internal/model"
	"github.com/sagernet/sing-box/adapter"
	Mx "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func TestPanelBlockMatches(t *testing.T) {
	cfg := config.KernelConfig{PanelBlocks: true, Type: "singbox", LogLevel: "error", ConfigDir: t.TempDir()}
	s := New(cfg)
	node := model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", CustomRoutes: []M{
		{"xb_block": "global", "local_guard": true},
		{"xb_block": "node", "network": []string{"tcp"}},
		{"xb_block": "global", "domain": []string{"exact.example"}},
		{"xb_block": "global", "domain_suffix": []string{".wild.example"}},
		{"xb_block": "global", "domain_keyword": []string{"filtered"}},
		{"xb_block": "global", "domain_regex": []string{"^re[0-9]+[.]example$"}},
		{"xb_block": "global", "ip_cidr": []string{"192.0.2.0/24", "2001:db8::1/128"}},
		{"xb_block": "global", "port_range": []string{"25:25", "100:102"}},
		{"xb_block": "global", "protocol": []string{"bittorrent"}},
	}}
	if err := model.ValidateNodeSpec(&node, cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(&node, nil, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	router := service.FromContext[adapter.Router](s.ctx)
	for _, tc := range []struct {
		host   string
		global bool
	}{
		{"exact.example:80", true}, {"sub.exact.example:80", false},
		{"one.wild.example:80", true}, {"wild.example:80", false},
		{"filtered.example:443", true}, {"re12.example:443", true},
		{"192.0.2.45:443", true}, {"[2001:db8::1]:443", true}, {"[2001:db8::2]:443", false},
		{"port.example:25", true}, {"port.example:100", true}, {"port.example:102", true}, {"port.example:103", false},
		{"bt.example:8080", true},
		{"localhost:8080", true}, {"service.localhost:443", true},
		{"0.0.0.0:80", true}, {"127.0.0.5:80", true}, {"10.0.0.1:80", true},
		{"100.100.100.200:80", true}, {"169.254.169.254:80", true}, {"172.31.255.1:80", true},
		{"192.168.0.1:80", true}, {"[::1]:80", true}, {"[fd00::1]:80", true}, {"[fe80::1]:80", true},
		{"[::ffff:127.0.0.1]:80", true}, {"172.32.0.1:80", false},
		{"[64:ff9b::a9fe:a9fe]:80", true}, {"[::ffff:203.0.113.1]:80", false},
	} {
		t.Run(tc.host, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			deadline := time.Now().Add(2 * time.Second)
			a.SetDeadline(deadline)
			b.SetDeadline(deadline)
			data := []byte("hello world")
			if tc.host == "bt.example:8080" {
				data = append([]byte{19}, "BitTorrent protocol"...)
				data = append(data, make([]byte, 48)...)
			}
			go b.Write(data)
			g, n := s.BlockHits()
			router.RouteConnectionEx(s.ctx, a, adapter.InboundContext{Network: "tcp", Source: Mx.Socksaddr{Addr: netip.MustParseAddr("127.0.0.1"), Port: 12345}, Destination: Mx.ParseSocksaddr(tc.host)}, nil)
			if tc.global {
				g++
			} else {
				n++
			}
			if x, y := s.BlockHits(); x != g || y != n {
				t.Fatalf("hits %d/%d, expected %d/%d", x, y, g, n)
			}
		})
	}
	for _, r := range []M{{"xb_block": "node", "local_guard": false}, {"xb_block": "global", "local_guard": "true"}, {"xb_block": "global", "network": []string{}}, {"xb_block": "global", "action": "route"}, {"xb_block": "bad", "domain": []string{"x.test"}}} {
		node.CustomRoutes = []M{r}
		if model.ValidateNodeSpec(&node, cfg) == nil {
			t.Fatal("invalid block accepted")
		}
	}
}
