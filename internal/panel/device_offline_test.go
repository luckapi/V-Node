package panel

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/luckapi/v-node/internal/config"
)

func TestLeaseOfflineHTTP(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 429, 500, 502, 503, 504} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var approved atomic.Bool
			approved.Store(true)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if approved.Load() {
					fmt.Fprint(w, "[true]")
					return
				}
				w.WriteHeader(status)
				fmt.Fprint(w, "[false]")
			}))
			defer server.Close()
			c := NewClient(config.PanelConfig{URL: server.URL, BearerToken: true, Token: "test", NodeID: 1, VxxPN: true})
			g := c.DeviceGate(&HandshakeResponse{DeviceLeases: 1})
			join := func(want bool) {
				t.Helper()
				drop, ok := g.Acquire(t.Context(), 1, "192.0.2.7", 1)
				if ok != want {
					t.Fatalf("allowed=%v want=%v", ok, want)
				}
				if ok {
					drop()
				}
			}
			join(true)
			approved.Store(false)
			grace := status == 502 || status == 503 || status == 504
			join(grace)
			server.Close()
			join(grace)
		})
	}
}
