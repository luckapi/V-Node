package controlplane

import (
	"bytes"
	"fmt"
	"github.com/luckapi/v-node/internal/config"
	bolt "github.com/sagernet/bbolt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestOfflineRestart(t *testing.T) {
	var code atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c := code.Load(); c != 0 {
			w.WriteHeader(int(c))
			return
		}
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			fmt.Fprint(w, `{"traffic_batch_dedup":true,"device_leases":1,"panel_events":{"Enabled":true,"Pull":60,"Push":30,"Fallback":5,"Heartbeat":5}}`)
		case "/api/v1/server/UniProxy/config":
			fmt.Fprint(w, `{"protocol":"vless","server_port":34201}`)
		case "/api/v1/server/UniProxy/user":
			fmt.Fprint(w, `{"users":[{"id":75,"uuid":"protected-user-key"}]}`)
		case "/api/v2/server/device-leases":
			fmt.Fprint(w, "[true]")
		default:
			t.Error("unexpected endpoint")
		}
	}))
	defer srv.Close()
	path := t.TempDir() + "/test.db"
	restart := func(token string, want bool) {
		t.Helper()
		db, err := bolt.Open(path, 0600, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		cfg := &config.Config{Panel: config.PanelConfig{URL: srv.URL, BearerToken: true, VxxPN: true, NodeID: 2, Token: token}}
		cfg.Kernel.Type = "singbox"
		p := NewVxxPN(cfg)
		if err = p.EnableOffline(db, cfg.Panel); err != nil {
			t.Fatal(err)
		}
		b, err := p.Initial(t.Context(), nil, nil, nil)
		if !want {
			if err == nil {
				t.Fatal("unexpected offline access")
			}
			return
		}
		if err != nil || len(b.Users) != 1 || b.Users[0].ID != 75 || b.Config.ServerPort != 34201 {
			t.Fatal("bootstrap", err)
		}
		if code.Load() == 0 {
			// Simulate the kernel accepting the online bootstrap.
			p.CommitSnapshot(Snapshot{Config: b.Config, Users: b.Users})
		}
		drop, ok := p.Gate.Acquire(t.Context(), 75, "192.0.2.9", 1)
		if !ok {
			t.Fatal("lost known grant")
		}
		drop()
		if err = db.View(func(tx *bolt.Tx) error {
			return tx.Bucket(offlineBucket).ForEach(func(k, v []byte) error {
				if bytes.Contains(v, []byte("protected-user-key")) || bytes.Contains(v, []byte("192.0.2.9")) {
					t.Fatal("plaintext cache")
				}
				return nil
			})
		}); err != nil {
			t.Fatal(err)
		}
	}
	code.Store(503)
	restart("one", false)
	code.Store(0)
	restart("one", true)
	code.Store(503)
	restart("two", false)
	restart("one", true)
	restart("one", true)
	code.Store(401)
	restart("one", false)
	code.Store(503)
	restart("one", false)
	code.Store(0)
	restart("one", true)
	db, err := bolt.Open(path, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Update(func(tx *bolt.Tx) error { return tx.Bucket(offlineBucket).Put([]byte("leases"), []byte("broken")) }); err != nil {
		t.Fatal(err)
	}
	db.Close()
	code.Store(503)
	restart("one", false)
}
