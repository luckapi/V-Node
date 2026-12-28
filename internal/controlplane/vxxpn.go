package controlplane

import (
	"context"
	"fmt"
	"github.com/luckapi/v-node/internal/model"

	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/device"
	"github.com/luckapi/v-node/internal/panel"
)

// VxxPN shares authenticated HTTP snapshots, not XB's websocket protocol.
type VxxPN struct {
	*PanelControlPlane
	Policy panel.EventPolicy
	Gate   *device.Gate
	cache  *offlineCache
}

func NewVxxPN(cfg *config.Config) *VxxPN {
	cp := NewPanelControlPlane(cfg.Panel, cfg.WS, cfg.Kernel)
	cp.client.PanelBlocks = cfg.Panel.VxxPN && cfg.Kernel.Type == "singbox" && cfg.Kernel.CustomConfig == ""
	cp.client.AcceptEgress = cp.client.PanelBlocks
	cp.client.AcceptOutboundNetwork = cp.client.PanelBlocks && cfg.Kernel.OutboundNetwork.IsDefault()
	return &VxxPN{PanelControlPlane: cp}
}

// Reconnects cannot downgrade the billing contract of an active instance.
func (p *VxxPN) SupportsTrafficBatchDedup() bool { return true }

// Only the polling goroutine reads these values, immediately after a pull.
func (p *VxxPN) PanelBlocks() bool           { return p.client.PanelBlocks }
func (p *VxxPN) AcceptOutboundNetwork() bool { return p.client.AcceptOutboundNetwork }
func (p *VxxPN) Delivery() (string, bool)    { return p.client.ReceiptTag, p.client.ConfigInvalid }
func (p *VxxPN) RetryDelivery()              { p.client.ResetETags() }

func (p *VxxPN) SupportsDiscovery() bool     { return false }
func (p *VxxPN) SupportsDeviceReports() bool { return false }
func (p *VxxPN) Initial(ctx context.Context, metrics func() map[string]interface{}, events chan<- Event, status chan<- StatusChange) (Bootstrap, error) {
	hs, err := p.client.Handshake()
	if err != nil {
		return p.fallback(err)
	}
	if hs.Events == nil || !hs.Events.Valid() || !hs.TrafficBatchDedup {
		p.InvalidateOffline()
		return Bootstrap{}, fmt.Errorf("VxxPN requires valid panel_events and traffic batch deduplication")
	}
	p.Policy = *hs.Events
	if g := p.client.DeviceGate(hs); g != nil {
		p.Gate = &device.Gate{Panel: g}
	} else {
		p.InvalidateOffline()
	}
	b, err := p.bootstrap(ctx, metrics, events, status, hs)
	if err != nil {
		return p.fallback(err)
	}
	p.restoreGate()
	p.CommitUsers(b.Users)
	return b, nil
}
func (p *VxxPN) Watch(ctx context.Context, updates chan<- panel.Update) {
	if p.Gate != nil {
		go p.Gate.Panel.Run(ctx)
	}
	p.client.Events(ctx, p.Policy, updates)
}
func (p *VxxPN) Poll(ctx context.Context) (Snapshot, error) {
	snap, err := p.PanelControlPlane.Poll(ctx)
	if err != nil {
		p.client.ResetETags()
		if p.client.ConfigInvalid && snap.Users == nil {
			if users, e := p.client.GetUsers(); e == nil {
				snap.Users = model.UserSpecsFromPanel(users)
			}
			p.client.ResetETags()
		}
		if !panel.Unavailable(err) && ctx.Err() == nil {
			p.InvalidateOffline()
		}
	}
	return snap, err
}
