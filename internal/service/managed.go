package service

import (
	"context"

	"github.com/luckapi/v-node/internal/controlplane"
	"github.com/luckapi/v-node/internal/kernel"
	"github.com/luckapi/v-node/internal/nlog"
)

// Authorization is independent of listener and routing transactions. A failed
// candidate must never re-enable an old UUID, even on a later offline reboot.
func (s *Service) applyManaged(ctx context.Context, cp *controlplane.VxxPN, r pullResult, tag string) {
	changed := r.users != nil && r.userHash != s.lastUserHash
	if changed {
		_, removed := kernel.UserDiff(s.lastUsers, r.users)
		s.prepareUserState(r.users, r.userHash)
		if s.kernel.IsRunning() {
			if len(r.users) > 0 {
				if _, _, err := s.kernel.UpdateUsers(r.users); err != nil {
					nlog.Core().Error("credential update failed, stopping stale listener")
					s.hopping.Close()
					s.kernel.Stop()
				}
			}
			for _, u := range removed {
				_ = s.kernel.CloseUserConnections(ctx, u.UUID)
			}
			if len(r.users) == 0 {
				s.hopping.Close()
				s.kernel.Stop()
			}
		}
		s.appliedState.Users = s.lastUsers
		cp.CommitUsers(s.lastUsers)
	}
	if r.authOnly {
		return
	}
	fail := func(reason string) {
		s.ackConfig(tag, reason)
		s.retryConfig.Store(true)
	}
	next := r.config
	if next == nil {
		if !r.certChanged && (s.kernel.IsRunning() || len(s.lastUsers) == 0 || s.lastConfig == nil) {
			s.finishConfig(tag)
			return
		}
		next = s.lastConfig
	}
	if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), next, s.cert.TLSCert()); err != nil {
		fail("invalid")
		return
	}
	if !r.certChanged && r.config != nil && s.updateHopOnly(next, r.configHash) {
		cp.CommitSnapshot(controlplane.Snapshot{Config: next, Users: s.lastUsers})
		s.finishConfig(tag)
		return
	}
	oldCert, oldLog := s.cfg.Cert, s.cfg.Kernel.LogLevel
	rollback := func(reason string) {
		s.cfg.Cert, s.cfg.Kernel.LogLevel = oldCert, oldLog
		if next.CertConfig != nil {
			if _, err := s.cert.Reconfigure(ctx, oldCert); err != nil {
				nlog.Core().Error("previous certificate configuration could not be restored")
			}
		}
		fail(reason)
	}
	if len(s.lastUsers) > 0 {
		s.certFailed = false
		s.applyRemoteOverrides(ctx, next)
		if s.certFailed {
			rollback("certificate")
			return
		}
		if s.kernel.IsRunning() {
			if err := s.kernel.Reload(next, s.lastUsers, s.cert.TLSCert()); err != nil {
				nlog.Core().Warn("configuration rejected; retaining last applied policy", "error", err)
				rollback("kernel")
				if !s.kernel.IsRunning() && s.lastConfig != nil {
					s.startKernel(s.lastConfig, s.lastUsers)
				}
				return
			}
			s.appliedState.Config, s.appliedState.Users = next, s.lastUsers
			s.syncHopping()
		} else if !s.startKernel(next, s.lastUsers) {
			rollback("kernel")
			return
		}
	}
	if r.config != nil {
		s.metricsMu.Lock()
		s.lastConfig = next
		s.metricsMu.Unlock()
		s.lastConfigHash = r.configHash
	}
	if s.kernel.IsRunning() {
		cp.CommitSnapshot(controlplane.Snapshot{Config: next, Users: s.lastUsers})
	}
	s.finishConfig(tag)
}
