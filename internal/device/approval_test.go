package device

import (
	"context"
	"testing"
	"time"
)

func TestRestartKeepsOriginalDeviceDeadline(t *testing.T) {
	now := time.Now()
	origin := now
	var saved []Approval
	offline := false
	restart := func() *PanelGate {
		g := NewPanel(func(context.Context, string, []Entry) ([]bool, error) {
			if offline {
				return nil, ErrLeaseUnavailable
			}
			return []bool{true}, nil
		})
		g.now = func() time.Time { return now }
		g.Restore(saved, func(v []Approval) error { saved = v; return nil })
		return g
	}
	g := restart()
	if _, ok := g.Acquire(t.Context(), 4, "192.0.2.8", 1); !ok {
		t.Fatal("initial")
	}
	if len(saved) != 1 || !saved[0].Until.Equal(origin.Add(15*time.Minute)) {
		t.Fatal("missing original grant")
	}
	offline = true
	for _, elapsed := range []time.Duration{time.Minute, 14 * time.Minute, 15*time.Minute - time.Nanosecond, 15 * time.Minute, 16 * time.Minute, -time.Minute} {
		now = origin.Add(elapsed)
		g = restart()
		if _, ok := g.Acquire(t.Context(), 4, "192.0.2.9", 1); ok {
			t.Fatal("unseen IP")
		}
		if _, ok := g.Acquire(t.Context(), 5, "192.0.2.8", 1); ok {
			t.Fatal("other account")
		}
		drop, ok := g.Acquire(t.Context(), 4, "192.0.2.8", 1)
		if ok != (elapsed >= 0 && elapsed < 15*time.Minute) {
			t.Fatal("deadline at", elapsed)
		}
		if ok {
			drop()
		}
		if len(saved) != 1 || !saved[0].Until.Equal(origin.Add(15*time.Minute)) {
			t.Fatal("restart changed deadline")
		}
	}
}
