package service

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/controlplane"
	"github.com/luckapi/v-node/internal/panel"
	bolt "github.com/sagernet/bbolt"
)

func TestManagedTLSColdRollback(t *testing.T) {
	dir := t.TempDir()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	a, b := testPanelLeaf(t), testPanelLeaf(t)
	invalid := b
	invalid.KeyContent = a.KeyContent
	var phase atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := phase.Load()
		if i == 3 {
			w.WriteHeader(503)
			return
		}
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			fmt.Fprint(w, `{"traffic_batch_dedup":true,"device_leases":1,"panel_events":{"Enabled":true,"Pull":60,"Push":30,"Fallback":5,"Heartbeat":5}}`)
		case "/api/v1/server/UniProxy/config":
			w.Header().Set("X-Panel-Receipt", "1")
			w.Header().Set("ETag", fmt.Sprintf("\"%064x\"", i+1))
			json.NewEncoder(w).Encode(map[string]any{"protocol": "http", "listen_ip": "127.0.0.1", "tls": 1, "server_port": port, "cert_config": []panel.CertConfig{a, b, invalid}[i]})
		case "/api/v1/server/UniProxy/user":
			if i == 2 {
				fmt.Fprint(w, `{"users":[{"id":75,"uuid":"keep"}]}`)
				return
			}
			fmt.Fprint(w, `{"users":[{"id":75,"uuid":"keep"},{"id":76,"uuid":"drop"}]}`)
		case "/api/v2/server/device-leases":
			fmt.Fprint(w, "[true]")
		default:
			t.Error("unexpected endpoint")
		}
	}))
	defer srv.Close()
	var s *Service
	var cp *controlplane.VxxPN
	var db *bolt.DB
	stop := func() {
		if s != nil {
			s.kernel.Stop()
			s = nil
		}
		if db != nil {
			if err := db.Close(); err != nil {
				t.Error(err)
			}
			db = nil
		}
	}
	defer stop()
	boot := func(i int32) {
		t.Helper()
		stop()
		phase.Store(i)
		cfg := &config.Config{Panel: config.PanelConfig{URL: srv.URL, NodeID: 2, BearerToken: true, VxxPN: true, Token: "test"}, Kernel: config.KernelConfig{Type: "singbox", LogLevel: "error", ConfigDir: dir}, Cert: config.CertConfig{CertDir: dir}}
		db, err = bolt.Open(dir+"/offline.db", 0600, nil)
		if err != nil {
			t.Fatal(err)
		}
		cp = controlplane.NewVxxPN(cfg)
		if err = cp.EnableOffline(db, cfg.Panel); err != nil {
			t.Fatal(err)
		}
		s = newService(cfg, cp)
		s.managed = true
		if err = s.initialSetup(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	check := func(cert panel.CertConfig) {
		t.Helper()
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM([]byte(cert.CertContent))
		c, e := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, &tls.Config{RootCAs: roots, ServerName: "localhost"})
		if e != nil {
			t.Fatal(e)
		}
		c.Close()
	}
	apply := func(i int32, want string) {
		t.Helper()
		phase.Store(i)
		snap, e := cp.Poll(t.Context())
		if e != nil {
			t.Fatal(e)
		}
		tag, _ := cp.Delivery()
		s.applyPullResult(t.Context(), pullResult{config: snap.Config, users: snap.Users, configHash: computeConfigHash(snap.Config), userHash: computeUserHash(snap.Users), tag: tag})
		if got := s.receipt.Load(); got == nil || got.State != want || got.Tag != tag {
			t.Fatal(got)
		}
	}
	boot(0)
	check(a)
	drop, ok := cp.Gate.Acquire(t.Context(), 75, "192.0.2.9", 1)
	if !ok {
		t.Fatal("lease")
	}
	drop()
	apply(1, "applied")
	check(b)
	apply(2, "certificate")
	check(b)
	for _, i := range []int32{3, 2, 3} {
		boot(i)
		if i == 2 {
			if r := s.receipt.Load(); r == nil || r.State != "certificate" {
				t.Fatal(r)
			}
			continue
		}
		check(b)
		if len(s.lastUsers) != 1 || s.lastUsers[0].ID != 75 {
			t.Fatal("revocation lost")
		}
		drop, ok = cp.Gate.Acquire(t.Context(), 75, "192.0.2.9", 1)
		if !ok {
			t.Fatal("lease not recovered")
		}
		drop()
	}
}

func testPanelLeaf(t *testing.T) panel.CertConfig {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	crt := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leaf, e := x509.CreateCertificate(rand.Reader, crt, crt, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return panel.CertConfig{CertMode: "content", CertContent: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})), KeyContent: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}
}
