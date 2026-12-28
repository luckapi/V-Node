package singbox

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/luckapi/v-node/internal/nlog"
	"github.com/luckapi/v-node/internal/panel"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	sm "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"golang.org/x/time/rate"
)

// Use the same compiled rule sets and order as the DNS router. The registry
// belongs to one box snapshot, including during a rolling replacement.
type splitRegistry struct {
	adapter.InboundRegistry
	sets    []string
	options atomic.Pointer[panel.DNSPolicy]
	diag    *rate.Limiter
}

func withSplitDNSRouter(ctx context.Context, rules []panel.DNSRule, options panel.DNSPolicy) context.Context {
	var sets []string
	for _, rule := range rules {
		if rule.Set == "" {
			return ctx
		}
		sets = append(sets, rule.Set)
	}
	if len(sets) == 0 {
		return ctx
	}
	r := &splitRegistry{InboundRegistry: service.FromContext[adapter.InboundRegistry](ctx), sets: sets, diag: rate.NewLimiter(5, 10)}
	r.options.Store(&options)
	return service.ContextWith[adapter.InboundRegistry](ctx, r)
}

func (r *splitRegistry) Create(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag, kind string, options any) (adapter.Inbound, error) {
	return r.InboundRegistry.Create(ctx, &splitRouter{router, r}, logger, tag, kind, options)
}

type splitRouter struct {
	adapter.Router
	policy *splitRegistry
}

func (r *splitRouter) RouteConnectionEx(ctx context.Context, c net.Conn, m adapter.InboundContext, closeFn N.CloseHandlerFunc) {
	c, m = r.inspect(ctx, c, m)
	r.Router.RouteConnectionEx(ctx, c, m, closeFn)
}

func (r *splitRouter) RouteConnection(ctx context.Context, c net.Conn, m adapter.InboundContext) error {
	c, m = r.inspect(ctx, c, m)
	return r.Router.RouteConnection(ctx, c, m)
}

func (r *splitRouter) inspect(ctx context.Context, c net.Conn, m adapter.InboundContext) (net.Conn, adapter.InboundContext) {
	dst := m.Destination
	opts := *r.policy.options.Load()
	if opts == (panel.DNSPolicy{}) || dst.Port != 80 && dst.Port != 443 {
		return c, m
	}
	domain, source := dst.Fqdn, "domain"
	if domain == "" {
		if dst.Port == 80 && !opts.HTTP || dst.Port == 443 && !opts.TLS {
			r.record("ip", "disabled", "")
			return c, m
		}
		ip := dst.Addr.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return c, m
		}
		// NW3 waits for SetupReady before sending any application bytes.
		if m.InboundType == "nw3" {
			if h, ok := c.(interface{ HandshakeSuccess() error }); ok {
				if err := h.HandshakeSuccess(); err != nil {
					return c, m
				}
			}
		}
		var found adapter.InboundContext
		b := buf.NewPacket()
		probe := sniff.TLSClientHello
		if dst.Port == 80 {
			probe = sniff.HTTPHost
		}
		err := sniff.PeekStream(ctx, &found, c, nil, b, 800*time.Millisecond, probe)
		if b.IsEmpty() {
			b.Release()
		} else {
			c = bufio.NewCachedConn(c, b)
		}
		if err != nil || !sm.IsDomainName(found.Domain) {
			r.record("ip", "unidentified", "")
			return c, m
		}
		domain, source = found.Domain, found.Protocol
	}
	return c, r.match(m, domain, source)
}

func (r *splitRouter) match(m adapter.InboundContext, domain, source string) adapter.InboundContext {
	dst := m.Destination
	candidate := sm.Socksaddr{Fqdn: strings.ToLower(strings.TrimSuffix(domain, ".")), Port: dst.Port}
	for _, id := range r.policy.sets {
		set, ok := r.Router.RuleSet("panel-set-" + id)
		if !ok || !set.Match(&adapter.InboundContext{Destination: candidate}) {
			continue
		}
		if dst.Fqdn == "" {
			m.RouteOriginalDestination = dst
			m.Destination = candidate
			m.DestinationAddresses = nil
		}
		r.record(source, "matched", id)
		return m
	}
	r.record(source, "unmatched", "")
	return m
}

func (r *splitRouter) RoutePacketConnectionEx(ctx context.Context, c N.PacketConn, m adapter.InboundContext, closeFn N.CloseHandlerFunc) {
	c, m = r.inspectQUIC(ctx, c, m)
	r.Router.RoutePacketConnectionEx(ctx, c, m, closeFn)
}

func (r *splitRouter) RoutePacketConnection(ctx context.Context, c N.PacketConn, m adapter.InboundContext) error {
	c, m = r.inspectQUIC(ctx, c, m)
	return r.Router.RoutePacketConnection(ctx, c, m)
}

func (r *splitRouter) inspectQUIC(ctx context.Context, c N.PacketConn, m adapter.InboundContext) (N.PacketConn, adapter.InboundContext) {
	dst := m.Destination
	opts := *r.policy.options.Load()
	if opts == (panel.DNSPolicy{}) || dst.Port != 443 {
		return c, m
	}
	if dst.Fqdn != "" {
		return c, r.match(m, dst.Fqdn, "domain")
	}
	if !opts.QUIC {
		r.record("ip", "disabled", "")
		return c, m
	}
	ip := dst.Addr.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return c, m
	}
	if m.InboundType == "nw3" {
		if h, ok := c.(interface{ HandshakeSuccess() error }); ok {
			if err := h.HandshakeSuccess(); err != nil {
				return c, m
			}
		}
	}
	if c.SetReadDeadline(time.Now().Add(800*time.Millisecond)) != nil {
		return c, m
	}
	defer c.SetReadDeadline(time.Time{})
	var found adapter.InboundContext
	// Replay each packet once, preserving order and original destination for NAT.
	var packets []*buf.Buffer
	var addresses []sm.Socksaddr
	for i := 0; i < 3; i++ {
		b := buf.NewPacket()
		addr, err := c.ReadPacket(b)
		if err != nil {
			b.Release()
			break
		}
		packets = append(packets, b)
		addresses = append(addresses, addr)
		if addr != dst {
			break
		}
		err = sniff.PeekPacket(ctx, &found, append([]byte(nil), b.Bytes()...), sniff.QUICClientHello)
		if errors.Is(err, sniff.ErrNeedMoreData) {
			continue
		}
		if err == nil && sm.IsDomainName(found.Domain) {
			m = r.match(m, found.Domain, "quic")
		} else {
			found.Domain = ""
		}
		break
	}
	if found.Domain == "" {
		r.record("ip", "unidentified", "")
	}
	for i := len(packets) - 1; i >= 0; i-- {
		c = bufio.NewCachedPacketConn(c, packets[i], addresses[i])
	}
	return c, m
}

func (r *splitRouter) record(source, result, id string) {
	if r.policy.options.Load().Diagnostic && r.policy.diag.Allow() {
		nlog.Core().Info("split_dns", "source", source, "result", result, "rule_set", id)
	}
}
