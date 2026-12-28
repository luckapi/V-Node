package singbox

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"

	"github.com/luckapi/v-node/internal/nlog"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/block"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// Instance-lifetime snapshots survive rule reloads and need no retry deduplication.
type blockCounters struct{ global, node atomic.Int64 }

func (s *SingBox) BlockHits() (int64, int64) {
	return s.blockHits.global.Load(), s.blockHits.node.Load()
}

// Terminate before the connection manager dials, resolves or accounts the flow.
// No destination or user metadata is kept in the counter.
type blockSink struct {
	adapter.Outbound
	hits *atomic.Int64
}

func (b *blockSink) NewConnection(_ context.Context, c net.Conn, _ adapter.InboundContext, done N.CloseHandlerFunc) {
	b.hits.Add(1)
	N.CloseOnHandshakeFailure(c, done, syscall.EPERM)
}
func (b *blockSink) NewPacketConnection(_ context.Context, c N.PacketConn, _ adapter.InboundContext, done N.CloseHandlerFunc) {
	b.hits.Add(1)
	N.CloseOnHandshakeFailure(c, done, syscall.EPERM)
}

const blockType = "xb-block"

func (c *blockCounters) register(ctx context.Context) {
	registry := service.FromContext[adapter.OutboundRegistry](ctx).(*outbound.Registry)
	outbound.Register(registry, blockType, func(ctx context.Context, r adapter.Router, l log.ContextLogger, tag string, o option.StubOptions) (adapter.Outbound, error) {
		var hits *atomic.Int64
		switch tag {
		case "xb-block-global":
			hits = &c.global
		case "xb-block-node":
			hits = &c.node
		default:
			return nil, fmt.Errorf("invalid block scope")
		}
		base, err := block.New(ctx, r, l, tag, o)
		if err != nil {
			return nil, err
		}
		return &blockSink{base, hits}, nil
	})
}

func applyPanelBlocks(cfg M, routes []map[string]any) {
	var denies []M
	var guard M
	for _, scope := range []string{"global", "node"} {
		tag := blockType + "-" + scope
		for _, rule := range routes {
			if rule["xb_block"] != scope {
				continue
			}
			if rule["local_guard"] == true {
				guard = M{"action": "route", "outbound": tag, "ip_cidr": localGuardCIDRs()}
				denies = append(denies, guard, M{"action": "route", "outbound": tag, "domain_suffix": []string{"localhost", "localhost."}})
				continue
			}
			compiled := M{"action": "route", "outbound": tag}
			for key, values := range rule {
				if key != "xb_block" {
					compiled[key] = values
				}
			}
			denies = append(denies, compiled)
		}
		// Both sinks must exist before a live rule addition.
		cfg["outbounds"] = append(cfg["outbounds"].([]M), M{"type": blockType, "tag": tag})
	}
	if len(denies) == 0 {
		return
	}
	route := cfg["route"].(M)
	rules := route["rules"].([]M)
	// Keep the existing sniff action first (including BitTorrent detection).
	protected := append(rules[:1:1], denies...)
	if guard == nil {
		route["rules"] = append(protected, rules[1:]...)
		return
	}
	// Resolve only on a direct path. The connection manager uses the checked
	// addresses for the dial, while proxy routes keep remote DNS resolution.
	for _, rule := range rules[1:] {
		if rule["outbound"] == "direct" {
			resolve := maps.Clone(rule)
			delete(resolve, "outbound")
			resolve["action"] = "resolve"
			protected = append(protected, resolve, guard)
		}
		protected = append(protected, rule)
	}
	route["rules"] = append(protected, M{"action": "resolve"}, guard)
}

func localGuardCIDRs() []string {
	ranges := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4", "168.63.129.16/32",
		"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
	}
	// Only the assigned IPs, not the VPS provider's entire public subnet.
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		nlog.Core().Warn("cannot enumerate local addresses for panel guard", "error", err)
	}
	for _, addr := range addrs {
		if p, err := netip.ParsePrefix(addr.String()); err == nil {
			ip := p.Addr().Unmap()
			ranges = append(ranges, netip.PrefixFrom(ip, ip.BitLen()).String())
		}
	}
	// sing-box matches the wire address before the socket layer unmaps it.
	for _, raw := range ranges {
		p := netip.MustParsePrefix(raw)
		if p.Addr().Is4() {
			v4 := p.Addr().As4()
			mapped := p.Addr().As16()
			nat64 := [16]byte{0, 0x64, 0xff, 0x9b}
			copy(nat64[12:], v4[:])
			for _, addr := range [][16]byte{mapped, nat64} {
				ranges = append(ranges, netip.PrefixFrom(netip.AddrFrom16(addr), 96+p.Bits()).String())
			}
		}
	}
	return ranges
}
