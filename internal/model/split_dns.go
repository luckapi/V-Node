package model

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/luckapi/v-node/internal/config"
	"github.com/luckapi/v-node/internal/panel"
)

func cloneDNSRules(src []panel.DNSRule) []panel.DNSRule {
	out := append([]panel.DNSRule(nil), src...)
	for i, r := range src {
		out[i].Domains = cloneStringSlice(r.Domains)
		out[i].Suffixes = cloneStringSlice(r.Suffixes)
		out[i].Keywords = cloneStringSlice(r.Keywords)
		out[i].Regex = cloneStringSlice(r.Regex)
	}
	return out
}

var dnsLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var setID = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,79}$")

func validateDNSRules(rules []panel.DNSRule) error {
	if len(rules) > 64 {
		return fmt.Errorf("too many split_dns rules")
	}
	seen := map[string]bool{}
	for i, r := range rules {
		resolver := config.OutboundNetwork{DNS: []string{r.Server}}
		if err := resolver.Validate(); err != nil {
			return fmt.Errorf("split_dns[%d]: %w", i, err)
		}
		count := len(r.Domains) + len(r.Suffixes) + len(r.Keywords) + len(r.Regex)
		if count == 0 || count > 16384 {
			return fmt.Errorf("invalid split_dns size %d", i)
		}
		if r.Set != "" {
			if !setID.MatchString(r.Set) || seen[r.Set] {
				return fmt.Errorf("invalid split_dns rule set %d", i)
			}
			seen[r.Set] = true
		}
		for _, word := range r.Keywords {
			if word == "" || len(word) > 512 {
				return fmt.Errorf("invalid split_dns keyword %d", i)
			}
		}
		for _, expr := range r.Regex {
			if expr == "" || len(expr) > 512 {
				return fmt.Errorf("invalid split_dns expression %d", i)
			}
			if _, err := regexp.Compile(expr); err != nil {
				return err
			}
		}
		for _, list := range [][]string{r.Domains, r.Suffixes} {
			for _, d := range list {
				d = strings.TrimPrefix(d, ".")
				if _, err := netip.ParseAddr(d); err == nil || len(d) > 253 || !strings.Contains(d, ".") {
					return fmt.Errorf("invalid or repeated split_dns domain in rule %d", i)
				}
				for _, label := range strings.Split(d, ".") {
					if !dnsLabel.MatchString(label) {
						return fmt.Errorf("invalid split_dns label in rule %d", i)
					}
				}
			}
		}
	}
	return nil
}
