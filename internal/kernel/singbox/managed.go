package singbox

import (
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/luckapi/v-node/internal/kernel"
	"github.com/luckapi/v-node/internal/model"
	"github.com/sagernet/sing-box/adapter"
	singLog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
)

// The service commits credentials independently, before attempting a policy
// change. Never restore the credentials from a previous configuration snapshot.
func (s *SingBox) reloadManaged(n *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert, opts option.Options, im adapter.InboundManager, router adapter.Router) error {
	if len(opts.Inbounds) != 1 || opts.Route == nil || s.activeRoute == nil {
		return fmt.Errorf("expected one managed inbound and route")
	}
	if !reflect.DeepEqual(n.CustomOutbounds, s.nodeConfig.CustomOutbounds) {
		return fmt.Errorf("changing outbound topology requires a new instance")
	}
	old := buildInbound(s.nodeConfig, users, s.tls)
	change := !reflect.DeepEqual(old, buildInbound(n, users, tls)) || !reflect.DeepEqual(s.users, users)
	var prior option.Inbound
	if change {
		data, err := json.Marshal(old)
		if err != nil {
			return err
		}
		prior, err = singJSON.UnmarshalExtendedContext[option.Inbound](s.ctx, data)
		if err != nil {
			return err
		}
	}
	if !change {
		if err := router.UpdateRules(opts.Route.Rules, opts.Route.RuleSet); err != nil {
			return fmt.Errorf("update routes: %w", err)
		}
	} else {
		// No new streams may use a relaxed policy before the listener commits.
		fence, err := singJSON.UnmarshalExtendedContext[option.Rule](s.ctx, []byte(`{"action":"reject"}`))
		if err != nil {
			return err
		}
		if err = router.UpdateRules([]option.Rule{fence}, nil); err != nil {
			return err
		}
		create := func(i option.Inbound) error {
			return im.Create(s.ctx, router, singLog.NewNOPFactory().NewLogger(i.Tag), i.Tag, i.Type, i.Options)
		}
		err = im.Remove(prior.Tag)
		if err == nil {
			err = create(opts.Inbounds[0])
		}
		if err == nil {
			err = router.UpdateRules(opts.Route.Rules, opts.Route.RuleSet)
			if err != nil {
				_ = im.Remove(opts.Inbounds[0].Tag)
			}
		}
		if err != nil {
			if rollback := router.UpdateRules(s.activeRoute.Rules, s.activeRoute.RuleSet); rollback != nil {
				s.stop()
				return fmt.Errorf("listener: %w; route rollback: %v", err, rollback)
			}
			if restore := create(prior); restore != nil {
				s.stop()
				return fmt.Errorf("listener: %w; listener rollback: %v", err, restore)
			}
			return fmt.Errorf("listener restored after failure: %w", err)
		}
	}
	s.connTracker.SetUserMap(buildUserMap(users))
	s.activeRoute, s.nodeConfig, s.users, s.tls = opts.Route, n, users, tls
	return nil
}
