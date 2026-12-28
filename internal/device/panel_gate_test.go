package device

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPanelSharedLeases(t *testing.T) {
	var joins, drops atomic.Int32
	g := NewPanel(func(_ context.Context, op string, b []Entry) ([]bool, error) {
		if len(b) != 1 || b[0].ID != 1 || b[0].IP != "192.0.2.1" || b[0].Token == "" {
			t.Error("bad entry")
		}
		switch op {
		case "join":
			joins.Add(1)
		case "drop":
			drops.Add(1)
		default:
			t.Error(op)
		}
		return []bool{true}, nil
	})
	var wg sync.WaitGroup
	releases := make([]func(), 40)
	for i := range releases {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, ok := g.Acquire(context.Background(), 1, "::ffff:192.0.2.1", 0)
			if !ok {
				t.Error("join failed")
				return
			}
			releases[i] = release
		}()
	}
	wg.Wait()
	for i, f := range releases {
		if drops.Load() != 0 || joins.Load() != 1 || f == nil {
			t.Fatalf("unexpected reference count at %d", i)
		}
		f()
		f()
	}
	if drops.Load() != 1 {
		t.Fatal("missing drop")
	}
}

func TestOfflineGrace(t *testing.T) {
	now := time.Now()
	var failure error
	allowed := true
	var last string
	g := NewPanel(func(_ context.Context, op string, b []Entry) ([]bool, error) {
		last = op
		return []bool{allowed}, failure
	})
	g.now = func() time.Time { return now }
	ctx := t.Context()
	const ip = "192.0.2.1"
	acquire := func(addr string, want bool, close func()) func() {
		t.Helper()
		drop, ok := g.Acquire(ctx, 1, addr, 1, close)
		if ok != want {
			t.Fatalf("got %t want %t for %s", ok, want, addr)
		}
		return drop
	}
	acquire(ip, true, nil)()
	acquire("192.0.2.2", true, nil)()
	failure = ErrLeaseUnavailable
	now = now.Add(5 * time.Minute)
	closed := 0
	drop := acquire(ip, true, func() { closed++ })
	acquire("192.0.2.2", false, nil)
	acquire("192.0.2.3", false, nil)
	acquire("::ffff:192.0.2.1", true, nil)()
	failure = nil
	if err := g.renew(ctx); err != nil || last != "join" || closed != 0 {
		t.Fatal("did not reconcile")
	}
	failure = ErrLeaseUnavailable
	now = now.Add(14 * time.Minute)
	g.renew(ctx)
	if closed != 0 {
		t.Fatal("early eviction")
	}
	now = now.Add(time.Minute)
	g.renew(ctx)
	if closed != 1 {
		t.Fatal("grace extended by local activity")
	}
	drop()
	acquire(ip, false, nil)
	failure = nil
	acquire(ip, true, nil)()
	allowed = false
	acquire(ip, false, nil)
	failure = ErrLeaseUnavailable
	acquire(ip, false, nil)
}

func TestOfflineRejoinDenied(t *testing.T) {
	var failure error
	allow := true
	g := NewPanel(func(_ context.Context, op string, b []Entry) ([]bool, error) { return []bool{allow}, failure })
	closed := 0
	drop, ok := g.Acquire(t.Context(), 1, "192.0.2.1", 1, func() { closed++ })
	if !ok {
		t.Fatal("initial join")
	}
	failure = ErrLeaseUnavailable
	g.renew(t.Context())
	failure = nil
	allow = false
	g.renew(t.Context())
	drop()
	if closed != 1 || len(g.active) != 0 || len(g.recent) != 0 {
		t.Fatal("rejected device retained")
	}
}

func TestStaleRenewal(t *testing.T) {
	ctx := context.Background()
	var release func()
	g := NewPanel(nil)
	g.exchange = func(_ context.Context, op string, b []Entry) ([]bool, error) {
		if op == "renew" {
			release()
			var ok bool
			release, ok = g.Acquire(ctx, 1, "::1", 1)
			if !ok {
				t.Fatal("rejoin")
			}
			return []bool{false}, nil
		}
		return []bool{true}, nil
	}
	release, _ = g.Acquire(ctx, 1, "::1", 1)
	if err := g.renew(ctx); err != nil || len(g.active) != 1 {
		t.Fatal("old response invalidated new holder")
	}
	release()
}
