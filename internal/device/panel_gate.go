// Package device coordinates connection ownership with the authenticated panel.
package device

import (
	"context"
	"crypto/rand"
	"errors"
	"github.com/luckapi/v-node/internal/nlog"
	"net/netip"
	"sync"
	"time"
)

type Entry struct {
	ID        int
	IP, Token string
}
type Exchange func(context.Context, string, []Entry) ([]bool, error)
type panelLease struct {
	id int
	ip string
}
type holder struct {
	token  string
	until  time.Time
	rejoin bool
	refs   map[*connection]struct{}
}
type connection struct{ close func() }
type PanelGate struct {
	exchange          Exchange
	mu                sync.Mutex
	active            map[panelLease]*holder
	joining           map[panelLease]chan struct{}
	recent            map[panelLease]time.Time
	now               func() time.Time
	saveMu            sync.Mutex
	save              func([]Approval) error
	generation, saved uint64
}

// Only a successful panel decision can extend this deadline.
const offlineGrace = 15 * time.Minute
const maxRecent = 8192

var ErrLeaseUnavailable = errors.New("device lease API unavailable")
var ErrLeaseAuth = errors.New("device lease authentication rejected")

const heartbeat = 5 * time.Second

func NewPanel(exchange Exchange) *PanelGate {
	return &PanelGate{exchange: exchange, active: make(map[panelLease]*holder), joining: make(map[panelLease]chan struct{}), recent: make(map[panelLease]time.Time), now: time.Now}
}

// Called with mu held. Multiple connections with one address share a slot.
func (g *PanelGate) hasSlot(id, limit int) bool {
	if limit == 0 {
		return true
	}
	for k := range g.active {
		if k.id == id {
			limit--
			if limit == 0 {
				return false
			}
		}
	}
	return true
}
func entry(l panelLease, h *holder) Entry { return Entry{l.id, l.ip, h.token} }
func (g *PanelGate) Acquire(ctx context.Context, id int, source string, limit int, disconnect ...func()) (func(), bool) {
	ip, err := netip.ParseAddr(source)
	if err != nil || id <= 0 || ip.Unmap().IsUnspecified() || limit < 0 {
		return nil, false
	}
	l := panelLease{id, ip.Unmap().WithZone("").String()}
	c := &connection{}
	if len(disconnect) > 0 {
		c.close = disconnect[0]
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	for {
		g.mu.Lock()
		if h := g.active[l]; h != nil {
			if !g.now().Before(h.until) {
				g.mu.Unlock()
				return nil, false
			}
			h.refs[c] = struct{}{}
			g.mu.Unlock()
			return g.release(l, h, c), true
		}
		if ch := g.joining[l]; ch != nil {
			g.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return nil, false
			}
		}
		ch := make(chan struct{})
		g.joining[l] = ch
		g.mu.Unlock()
		h := &holder{token: rand.Text(), until: g.now().Add(offlineGrace), refs: map[*connection]struct{}{c: {}}}
		result, err := g.exchange(ctx, "join", []Entry{entry(l, h)})
		ok := err == nil && len(result) == 1 && result[0]
		g.mu.Lock()
		delete(g.joining, l)
		close(ch)
		if errors.Is(err, ErrLeaseAuth) {
			clear(g.recent)
		}
		if errors.Is(err, ErrLeaseUnavailable) && parent.Err() == nil {
			h.until = g.recent[l]
			h.rejoin = true
			ok = g.now().Before(h.until) && g.hasSlot(id, limit)
		}
		if !errors.Is(err, ErrLeaseUnavailable) || ok {
			delete(g.recent, l)
		}
		if ok {
			g.active[l] = h
		}
		if !errors.Is(err, ErrLeaseUnavailable) {
			g.generation++
		}
		g.mu.Unlock()
		g.persist()
		if !ok {
			return nil, false
		}
		return g.release(l, h, c), true
	}
}

func (g *PanelGate) release(l panelLease, h *holder, c *connection) func() {
	return sync.OnceFunc(func() {
		g.mu.Lock()
		delete(h.refs, c)
		last := len(h.refs) == 0 && g.active[l] == h
		if last {
			delete(g.active, l)
			if len(g.recent) < maxRecent && g.now().Before(h.until) {
				g.recent[l] = h.until
			}
		}
		local := h.rejoin
		g.mu.Unlock()
		if last && !local {
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			// A late drop only removes this holder, never a subsequent login.
			_, _ = g.exchange(ctx, "drop", []Entry{entry(l, h)})
		}
	})
}

func (g *PanelGate) Run(ctx context.Context) {
	tick := time.NewTicker(heartbeat)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := g.renew(ctx); err != nil {
				nlog.Core().Warn("device lease refresh failed")
			}
		}
	}
}

func (g *PanelGate) renew(ctx context.Context) error {
	defer g.persist()
	g.mu.Lock()
	now := g.now()
	for k, until := range g.recent {
		if !now.Before(until) {
			delete(g.recent, k)
		}
	}
	pending := make([]Entry, 0, len(g.active))
	var retry []Entry
	for l, h := range g.active {
		if h.rejoin {
			retry = append(retry, entry(l, h))
			continue
		}
		pending = append(pending, entry(l, h))
	}
	g.mu.Unlock()
	var first error
	// The API accepts batch renewals but requires individual joins. Bound
	// recovery work per heartbeat even with thousands of expired leases.
	call, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for len(pending)+len(retry) > 0 {
		var batch []Entry
		op := "renew"
		if len(pending) > 0 {
			n := min(128, len(pending))
			batch, pending = pending[:n], pending[n:]
		} else {
			op = "join"
			batch, retry = retry[:1], retry[1:]
		}
		n := len(batch)
		start := g.now()
		var result []bool
		var err error
		if errors.Is(first, ErrLeaseUnavailable) || errors.Is(first, ErrLeaseAuth) {
			err = first
		} else if call.Err() != nil {
			err = ErrLeaseUnavailable
		} else {
			result, err = g.exchange(call, op, batch)
		}
		if err == nil && len(result) != n {
			err = errors.New("invalid device reply")
		}
		if first == nil || errors.Is(err, ErrLeaseAuth) || errors.Is(err, ErrLeaseUnavailable) {
			first = err
		}
		var closing []func()
		g.mu.Lock()
		if !errors.Is(err, ErrLeaseUnavailable) {
			g.generation++
		}
		if errors.Is(err, ErrLeaseAuth) {
			clear(g.recent)
		}
		for i, v := range batch {
			l := panelLease{v.ID, v.IP}
			h := g.active[l]
			if h == nil || h.token != v.Token {
				continue
			}
			if errors.Is(err, ErrLeaseUnavailable) && g.now().Before(h.until) {
				h.rejoin = true
				continue
			}
			if err == nil && result[i] {
				h.until = start.Add(offlineGrace)
				h.rejoin = false
				continue
			}
			delete(g.active, l)
			for c := range h.refs {
				if c.close != nil {
					closing = append(closing, c.close)
				}
			}
		}
		g.mu.Unlock()
		for _, close := range closing {
			close()
		}
	}
	return first
}
