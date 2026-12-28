package singbox

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func TestNaiveIdentity(t *testing.T) {
	tr := NewConnTracker(1)
	ctx := adapter.InboundContext{InboundType: "naive", User: "21"}
	for _, key := range []string{"first", "rotated"} {
		tr.SetUserMap(map[string]int{key: 21, "21": 27})
		if k, id, stats := tr.identity(ctx); k != key || id != 21 || stats == nil {
			t.Fatal("wrong Naive meter")
		}
		if _, id, _ := tr.identity(adapter.InboundContext{InboundType: "trojan", User: "21"}); id != 27 {
			t.Fatal("other protocol changed")
		}
	}
	tr.SetUserMap(nil)
	if _, _, stats := tr.identity(ctx); stats != nil {
		t.Fatal("stale meter")
	}
}
