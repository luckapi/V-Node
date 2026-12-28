package device

import (
	"github.com/luckapi/v-node/internal/nlog"
	"time"
)

// Approval stores the panel deadline, never a fresh TTL or Redis holder token.
type Approval struct {
	ID    int
	IP    string
	Until time.Time
}

// Restore is called before starting the gate. Ignore expired entries and
// timestamps from the future (including a local clock rollback).
func (g *PanelGate) Restore(entries []Approval, save func([]Approval) error) int {
	g.save = save
	now := g.now()
	for _, e := range entries {
		if len(g.recent) >= maxRecent {
			break
		}
		if e.Until.After(now) && !e.Until.After(now.Add(offlineGrace)) {
			g.recent[panelLease{e.ID, e.IP}] = e.Until
		}
	}
	return len(g.recent)
}

// Serialize snapshots outside the admission lock. Concurrent joins can share
// one commit, but a response cannot return before its generation is saved.
func (g *PanelGate) persist() {
	if g.save == nil {
		return
	}
	g.saveMu.Lock()
	defer g.saveMu.Unlock()
	g.mu.Lock()
	gen := g.generation
	if gen == g.saved {
		g.mu.Unlock()
		return
	}
	list := make([]Approval, 0, min(maxRecent, len(g.active)+len(g.recent)))
	now := g.now()
	add := func(k panelLease, until time.Time) {
		if now.Before(until) && len(list) < maxRecent {
			list = append(list, Approval{k.id, k.ip, until})
		}
	}
	for k, h := range g.active {
		add(k, h.until)
	}
	for k, until := range g.recent {
		add(k, until)
	}
	g.mu.Unlock()
	if err := g.save(list); err != nil {
		nlog.Core().Error("cannot persist VxxPN device approvals")
		return
	}
	g.saved = gen
}
