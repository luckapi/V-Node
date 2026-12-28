package service

import (
	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/controlplane"
	"github.com/luckapi/v-node/internal/model"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestConfigReceipt(t *testing.T) {
	tag := strings.Repeat("ab", 32)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/user") {
			w.Write([]byte(`{"users":[]}`))
			return
		}
		if r.Header.Get("X-XBNode-Block") != "1" || r.Header.Get("X-XBNode-Local-Guard") != "1" {
			t.Error("missing policy headers")
		}
		if r.Header.Get("If-None-Match") != "" {
			t.Error("retry sent ETag")
		}
		w.Header().Set("ETag", "\""+tag+"\"")
		w.Header().Set("X-Panel-Receipt", "1")
		if calls.Add(1) == 1 {
			w.Write([]byte("{}"))
			return
		}
		w.Write([]byte(`{"protocol":"vless","server_port":18443}`))
	}))
	defer srv.Close()
	cfg := &config.Config{Panel: config.PanelConfig{URL: srv.URL, NodeID: 1, VxxPN: true, BearerToken: true, Token: "test"}}
	cfg.Kernel.Type = "singbox"
	cp := controlplane.NewVxxPN(cfg)
	if _, err := cp.Poll(t.Context()); err == nil {
		t.Fatal("accepted invalid config")
	}
	got, bad := cp.Delivery()
	if got != tag || !bad {
		t.Fatal("wrong invalid delivery")
	}
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.source = cp
	s.ackConfig(got, "invalid")
	if !s.retryConfig.Load() {
		t.Fatal("missing retry")
	}
	cp.RetryDelivery()
	snap, e := cp.Poll(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	got, bad = cp.Delivery()
	if got != tag || bad {
		t.Fatal("retry delivery")
	}
	s.lastUsers = []model.UserSpec{{ID: 1}}
	s.lastConfig = snap.Config
	s.finishConfig(got)
	if s.receipt.Load().State != "kernel" {
		t.Fatal("false success")
	}
	s.appliedState.Config = snap.Config
	s.certFailed = true
	s.finishConfig(got)
	if s.receipt.Load().State != "certificate" {
		t.Fatal("certificate")
	}
	s.certFailed = false
	s.finishConfig(got)
	metrics := map[string]any{}
	s.reportConfig(metrics)
	r := metrics["config_receipt"].(configReceipt)
	if s.retryConfig.Load() || r.State != "applied" || r.Version != BuildVersion || r.Tag != tag || r.At <= 0 || strings.Join(r.Capabilities, ",") != "receipt,block,local_guard,egress,probe,split_dns,dns_policy,outbound_network" {
		t.Fatal(r)
	}
	s.pollFailed.Store(true)
	s.reportConfig(metrics)
	if metrics["config_receipt"].(configReceipt).State != "pull" || s.receipt.Load().State != "applied" {
		t.Fatal("pull state")
	}
}
