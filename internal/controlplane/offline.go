package controlplane

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/device"
	"github.com/luckapi/v-node/internal/model"
	"github.com/luckapi/v-node/internal/nlog"
	"github.com/luckapi/v-node/internal/panel"
	bolt "github.com/sagernet/bbolt"
)

var offlineBucket = []byte("offline-v1")

type offlineCache struct {
	db  *bolt.DB
	box cipher.AEAD
}
type coldSnapshot struct {
	Policy panel.EventPolicy
	Config *model.NodeSpec
	Users  []model.UserSpec
}

func (p *VxxPN) EnableOffline(db *bolt.DB, c config.PanelConfig) error {
	key := sha256.Sum256([]byte(fmt.Sprintf("vxxpn-offline-v1\x00%s\x00%d\x00%s", c.URL, c.NodeID, c.Token)))
	block, e := aes.NewCipher(key[:])
	if e != nil {
		return e
	}
	box, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil {
		return e
	}
	p.cache = &offlineCache{db, box}
	return nil
}
func (c *offlineCache) read(name string, out any) error {
	return c.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(offlineBucket)
		if b == nil {
			return fmt.Errorf("no offline data")
		}
		data := b.Get([]byte(name))
		plain, e := c.box.Open(nil, nil, data, []byte(name))
		if e != nil {
			return e
		}
		return json.Unmarshal(plain, out)
	})
}
func (c *offlineCache) write(name string, v any) error {
	data, e := json.Marshal(v)
	if e != nil {
		return e
	}
	sealed := c.box.Seal(nil, nil, data, []byte(name))
	return c.db.Update(func(tx *bolt.Tx) error {
		b, e := tx.CreateBucketIfNotExists(offlineBucket)
		if e != nil {
			return e
		}
		return b.Put([]byte(name), sealed)
	})
}
func (p *VxxPN) InvalidateOffline() {
	if p.cache == nil {
		return
	}
	if err := p.cache.db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket(offlineBucket) == nil {
			return nil
		}
		return tx.DeleteBucket(offlineBucket)
	}); err != nil {
		nlog.Core().Error("cannot invalidate VxxPN offline cache")
	}
}

// CommitSnapshot never persists a rejected runtime configuration.
func (p *VxxPN) CommitSnapshot(s Snapshot) {
	if p.cache == nil || p.Gate == nil || s.Config == nil {
		return
	}
	if err := p.cache.write("snapshot", coldSnapshot{Policy: p.Policy, Config: s.Config, Users: s.Users}); err != nil {
		p.InvalidateOffline()
		nlog.Core().Error("cannot persist applied config")
	}
}

// A new user snapshot must revoke old grants even if the incoming policy fails.
// Only reuse a policy which previously started successfully.
func (p *VxxPN) CommitUsers(users []model.UserSpec) {
	if p.cache == nil || p.Gate == nil {
		return
	}
	var previous coldSnapshot
	if err := p.cache.read("snapshot", &previous); err == nil && previous.Config != nil {
		p.CommitSnapshot(Snapshot{Config: previous.Config, Users: users})
	}
}
func (p *VxxPN) restoreGate() int {
	if p.cache == nil || p.Gate == nil {
		return 0
	}
	var entries []device.Approval
	if p.cache.read("leases", &entries) != nil {
		entries = nil
	}
	return p.Gate.Panel.Restore(entries, func(list []device.Approval) error {
		if err := p.cache.write("leases", list); err != nil {
			p.InvalidateOffline()
			return err
		}
		return nil
	})
}
func (p *VxxPN) fallback(cause error) (Bootstrap, error) {
	if p.cache == nil {
		return Bootstrap{}, cause
	}
	if !panel.Unavailable(cause) {
		p.InvalidateOffline()
		return Bootstrap{}, cause
	}
	var state coldSnapshot
	if p.cache.read("snapshot", &state) != nil || state.Config == nil || !state.Policy.Valid() || len(state.Users) == 0 {
		return Bootstrap{}, cause
	}
	p.Policy = state.Policy
	// A failed user fetch may have followed a new config response. That tag
	// does not identify the offline snapshot.
	p.client.ReceiptTag = ""
	p.Gate = &device.Gate{Panel: p.client.DeviceGate(&panel.HandshakeResponse{DeviceLeases: 1})}
	if p.Gate.Panel == nil || p.restoreGate() == 0 {
		return Bootstrap{}, cause
	}
	p.client.ResetETags()
	nlog.Core().Warn("VxxPN panel unavailable; using cached configuration with original device deadlines")
	return Bootstrap{Config: state.Config, Users: state.Users, PushInterval: p.Policy.Push, PullInterval: p.Policy.Pull}, nil
}
