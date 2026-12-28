package service

import (
	"time"

	"github.com/luckapi/v-node/internal/controlplane"
)

// Set by main before any service is constructed.
var BuildVersion = "dev"

type configReceipt struct {
	Version      string
	Capabilities []string
	Tag, State   string
	At           int64
}

func (s *Service) ackConfig(tag, state string) {
	cp, ok := s.source.(*controlplane.VxxPN)
	if !ok || tag == "" {
		return
	}
	s.retryConfig.Store(state != "applied" && state != "idle")
	if prev := s.receipt.Load(); prev != nil && prev.Tag == tag && prev.State == state {
		return
	}
	caps := []string{"receipt"}
	if cp.PanelBlocks() {
		caps = append(caps, "block", "local_guard", "egress", "probe", "split_dns", "dns_policy")
	}
	if cp.AcceptOutboundNetwork() {
		caps = append(caps, "outbound_network")
	}
	if cp.Gate != nil {
		caps = append(caps, "device_leases")
	}
	s.receipt.Store(&configReceipt{BuildVersion, caps, tag, state, time.Now().Unix()})
}

func (s *Service) finishConfig(tag string) {
	if tag == "" {
		return
	}
	state := "applied"
	switch {
	case len(s.lastUsers) == 0 && !s.kernel.IsRunning():
		state = "idle"
	case s.hopFailed:
		state = "hopping"
	case s.certFailed:
		state = "certificate"
	case !s.kernel.IsRunning() || s.lastConfig == nil || s.appliedState.Config != s.lastConfig:
		state = "kernel"
	}
	s.ackConfig(tag, state)
}

func (s *Service) reportConfig(metrics map[string]any) {
	if cp, ok := s.source.(*controlplane.VxxPN); ok && cp.PanelBlocks() {
		if c, ok := s.kernel.(interface{ BlockHits() (int64, int64) }); ok {
			metrics["block_global"], metrics["block_node"] = c.BlockHits()
		}
	}
	if prev := s.receipt.Load(); prev != nil {
		r := *prev
		if s.pollFailed.Load() {
			r.State = "pull"
		}
		metrics["config_receipt"] = r
	}
}
