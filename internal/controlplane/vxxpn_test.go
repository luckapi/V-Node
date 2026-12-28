package controlplane

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/luckapi/v-node/internal/config"
)

func TestVxxPNHTTPContract(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := ""
		if r.Method == http.MethodGet {
			query = "node_id=2"
		}
		if r.Header.Get("Authorization") != "Bearer vxa_test" || r.URL.RawQuery != query {
			t.Error("incorrect authorization")
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			fmt.Fprint(w, `{"device_leases":1,"traffic_batch_dedup":true,"panel_events":{"Enabled":true,"Pull":60,"Push":30,"Fallback":5,"Heartbeat":5},"websocket":{"enabled":true,"ws_url":"ws://invalid"}}`)
		case "/api/v1/server/UniProxy/config":
			for _, key := range []string{"Egress", "Outbound-Network", "Block", "Local-Guard", "Probe"} {
				if r.Header.Get("X-XBNode-"+key) != "1" {
					t.Errorf("missing %s", key)
				}
			}
			if r.Header.Get("If-None-Match") == "cfg" {
				w.WriteHeader(304)
				return
			}
			w.Header().Set("ETag", "cfg")
			fmt.Fprint(w, `{"protocol":"vless","server_port":34201}`)
		case "/api/v1/server/UniProxy/user":
			if r.Header.Get("If-None-Match") == "empty" {
				fmt.Fprint(w, `{"users":[{"id":75,"uuid":"test"}]}`)
				return
			}
			w.Header().Set("ETag", "empty")
			fmt.Fprint(w, `{"users":[]}`)
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	cfg := &config.Config{Panel: config.PanelConfig{URL: server.URL, BearerToken: true, VxxPN: true, NodeID: 2, Token: "vxa_test"}}
	cfg.Kernel.Type = "singbox"
	cp := NewVxxPN(cfg)
	b, err := cp.Initial(t.Context(), nil, nil, nil)
	if err != nil || b.Config == nil || b.Push != nil || len(b.Users) != 0 || cp.Policy.Push != 30 || cp.Gate == nil || !cp.SupportsTrafficBatchDedup() {
		t.Fatalf("bootstrap: %v", err)
	}
	drop, ok := cp.Gate.Acquire(t.Context(), 2147483647, "127.0.0.1", 0)
	if !ok {
		t.Fatal("transit principal attempted lease")
	}
	drop()
	next, err := cp.Poll(t.Context())
	if err != nil || next.Config != nil || len(next.Users) != 1 || next.Users[0].ID != 75 {
		t.Fatalf("first user: %v", err)
	}
}
