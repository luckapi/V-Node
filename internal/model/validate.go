package model

import (
	"fmt"
	"strings"

	"github.com/luckapi/v-node/internal/config"
)

func nonemptyBlockList(values any) bool {
	switch list := values.(type) {
	case []any:
		for _, v := range list {
			if s, ok := v.(string); !ok || s == "" {
				return false
			}
		}
		return len(list) > 0
	case []string:
		for _, s := range list {
			if s == "" {
				return false
			}
		}
		return len(list) > 0
	}
	return false
}

func ValidateNodeSpec(n *NodeSpec, kcfg config.KernelConfig) error {
	if n == nil {
		return nil
	}

	effectiveKernelType := strings.TrimSpace(kcfg.Type)
	if effectiveKernelType == "" {
		effectiveKernelType = strings.TrimSpace(n.KernelType)
	}
	kernelType, err := normalizeKernelType(effectiveKernelType)
	if err != nil {
		return fmt.Errorf("normalize kernel type: %w", err)
	}

	additionalOutboundSources, err := collectAdditionalOutboundTagSources(kcfg.CustomConfig, kcfg.CustomOutbound)
	if err != nil {
		return fmt.Errorf("collect additional outbound tags: %w", err)
	}
	if err := validateOutboundTagCollisions(n.CustomOutbounds, additionalOutboundSources); err != nil {
		return fmt.Errorf("validate outbound tags: %w", err)
	}
	additionalTags := additionalTagNames(additionalOutboundSources)
	availableTags := buildAvailableOutboundTags(n.CustomOutbounds, additionalTags)
	if err := ValidateCustomOutboundsForKernel(n.CustomOutbounds, kernelType, additionalTags); err != nil {
		return fmt.Errorf("validate custom outbounds: %w", err)
	}
	if err := ValidateCustomRouteRules(n.CustomRouteRules, kernelType, availableTags); err != nil {
		return fmt.Errorf("validate custom route rules: %w", err)
	}
	for _, route := range n.CustomRoutes {
		scope, marked := route["xb_block"]
		if !marked {
			continue
		}
		if kernelType != "singbox" || kcfg.CustomConfig != "" || len(route) != 2 || (scope != "global" && scope != "node") {
			return fmt.Errorf("invalid panel block rule or kernel")
		}
		for key, values := range route {
			switch key {
			case "xb_block":
				continue
			case "local_guard":
				if enabled, ok := values.(bool); !ok || !enabled {
					return fmt.Errorf("invalid local address guard")
				}
				continue
			case "domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "port_range", "network", "protocol":
			default:
				return fmt.Errorf("unsupported block condition %q", key)
			}
			if !nonemptyBlockList(values) {
				return fmt.Errorf("empty or invalid block list %q", key)
			}
		}
	}
	if network := n.OutboundNetwork; network != nil {
		if kernelType != "singbox" || kcfg.CustomConfig != "" || !kcfg.OutboundNetwork.IsDefault() {
			return fmt.Errorf("outbound_network requires singbox without local network or custom kernel overrides")
		}
		if network.IP == "" {
			return fmt.Errorf("outbound_network requires an explicit IP policy")
		}
		if err := network.Validate(); err != nil {
			return fmt.Errorf("outbound_network: %w", err)
		}
	}
	if len(n.SplitDNS) > 0 {
		if kernelType != "singbox" || kcfg.CustomConfig != "" {
			return fmt.Errorf("split_dns requires singbox without kernel.custom_config")
		}
		if err := validateDNSRules(n.SplitDNS); err != nil {
			return err
		}
	}
	if err := validateTransportKernel(n.Network, kernelType); err != nil {
		return err
	}
	return nil
}

// singboxUnsupportedTransports lists transport types that sing-box does not support.
var singboxUnsupportedTransports = map[string]bool{
	"xhttp":     true,
	"splithttp": true,
}

func validateTransportKernel(network, kernelType string) error {
	net := strings.ToLower(strings.TrimSpace(network))
	if kernelType == "singbox" && singboxUnsupportedTransports[net] {
		return fmt.Errorf("transport %q is not supported by sing-box kernel; use xray kernel instead", net)
	}
	return nil
}

// ResolveKernelForTransport returns the kernel type required by the given
// transport. If the configured kernel cannot handle the transport, it returns
// the kernel that can. Otherwise it returns configuredKernel unchanged.
// This is used in machine mode to auto-switch kernel per node.
func ResolveKernelForTransport(network, configuredKernel string) string {
	net := strings.ToLower(strings.TrimSpace(network))
	if configuredKernel == "singbox" && singboxUnsupportedTransports[net] {
		return "xray"
	}
	return configuredKernel
}

func normalizeKernelType(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "singbox", "sing-box":
		return "singbox", nil
	case "xray":
		return "xray", nil
	default:
		return "", fmt.Errorf("unsupported kernel type %q", value)
	}
}

func buildAvailableOutboundTags(structured []OutboundConfig, rawTags []string) map[string]struct{} {
	available := map[string]struct{}{
		"direct": {},
		"block":  {},
	}
	for _, outbound := range structured {
		tag := strings.ToLower(strings.TrimSpace(outbound.Tag))
		if tag != "" {
			available[tag] = struct{}{}
		}
	}
	for _, tag := range rawTags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag != "" {
			available[tag] = struct{}{}
		}
	}
	return available
}
