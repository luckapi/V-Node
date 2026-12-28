package panel

import (
	"github.com/luckapi/v-node/internal/config"
	"github.com/gorilla/websocket"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEventFallback(t *testing.T) {
	ctx := t.Context()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer vxa_test" || r.URL.RawQuery != "" {
			t.Error("credential placement")
			return
		}
		if r.URL.Path == "/api/v2/server/handshake" {
			io.WriteString(w, `{"panel_events":{"Enabled":true,"Pull":90,"Push":15,"Fallback":5,"Heartbeat":5}}`)
			return
		}
		if r.URL.Path != "/api/v2/server/events" {
			t.Error("wrong notification endpoint")
			return
		}
		up := websocket.Upgrader{}
		c, e := up.Upgrade(w, r, nil)
		if e != nil {
			return
		}
		defer c.Close()
		c.WriteMessage(websocket.TextMessage, []byte("sync"))
	}))
	defer server.Close()
	c := NewClient(config.PanelConfig{URL: server.URL, NodeID: 1, Token: "vxa_test", BearerToken: true})
	ch := make(chan Update, 1)
	go c.Events(ctx, EventPolicy{true, 60, 30, 5, 5}, ch)
	for i, want := range []bool{true, true, false, true} {
		select {
		case got := <-ch:
			if got.Online != want || i == 3 && (got.Pull != 90 || got.Push != 15) {
				t.Fatalf("event %d: %+v", i, got)
			}
		case <-time.After(9 * time.Second):
			t.Fatal("event timeout", i)
		}
	}
}
