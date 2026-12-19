/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayconf

// Traffic per outbound: for the screen's split into "through the server" and
// "direct" (pkg/xray Status, every VLESS start) and for the Debug build's
// route diagnostics (start option diag_routes). Here rather than in pkg/xray
// because the edit needs what prepare.go's rewrite relies on — keys matched
// case-insensitively as Xray matches them, numbers kept exactly — and two
// copies of those would drift apart. Applied by pkg/xray at Start, on the
// prepared config; Prepare never calls it.

import (
	"errors"
	"strings"
)

// Roles an outbound plays in the diagnostics: what its protocol does, never
// its tag (a provider's string that may name a server).
const (
	RoleProxy  = "proxy"
	RoleDirect = "direct"
	RoleBlock  = "block"
	RoleDNS    = "dns"
	// RoleOther: loopback (its traffic goes out again through another
	// outbound and would be counted twice), a chain hop (an outbound another
	// one dials through, see chainHops: the same bytes again) and an unknown
	// or empty protocol.
	RoleOther = "other"
)

// ProtocolRole maps an outbound protocol, as the config spells it or as Xray
// names it at run time (session.Outbound.Name: "freedom" for "direct" too), to
// its role.
func ProtocolRole(protocol string) string {
	switch strings.ToLower(protocol) {
	case "freedom", "direct":
		return RoleDirect
	case "blackhole", "block":
		return RoleBlock
	case "dns":
		return RoleDNS
	case "loopback", "":
		return RoleOther
	default:
		return RoleProxy
	}
}

// OutboundRole is one outbound's stats tag and role.
type OutboundRole struct {
	Tag  string
	Role string
}

// EnableRouteStats turns on Xray's per-outbound traffic counters
// (outbound>>>TAG>>>traffic>>>uplink/downlink): a stats section if there is
// none, and statsOutboundUplink/Downlink in policy.system, merged into what
// the config has. Xray counts only outbounds with a tag, so an outbound
// without one gets a fresh tag (uniqueTag; nothing can refer to an untagged
// outbound, so no rule or balancer changes meaning — a balancer selector is a
// tag prefix, and the base is chosen so that no plausible one matches it). It
// returns the new config and each outbound's tag and role; a chain hop's role
// is RoleOther, whatever its protocol.
func EnableRouteStats(config []byte) ([]byte, []OutboundRole, error) {
	v, err := decode(config)
	if err != nil {
		return nil, nil, errors.New("config is not valid JSON")
	}
	cfg, ok := v.(map[string]any)
	if !ok {
		return nil, nil, errors.New("config is not a JSON object")
	}
	outs, err := objectList(cfg, "outbounds", "outbound")
	if err != nil {
		return nil, nil, err
	}
	routing, _ := getFold(cfg, "routing")
	routingMap, _ := routing.(map[string]any)
	tunTag := ""
	if ins, err := objectList(cfg, "inbounds", "inbound"); err == nil {
		for _, in := range ins {
			if strings.EqualFold(stringFold(in, "protocol"), "tun") {
				tunTag = stringFold(in, "tag")
			}
		}
	}
	hops := chainHops(outs)
	roles := make([]OutboundRole, 0, len(outs))
	for _, o := range outs {
		tag := stringFold(o, "tag")
		if tag == "" {
			tag = uniqueTag("zz-wgk-diag-untagged", outs, tunTag, routingMap)
			setFold(o, "tag", tag)
		}
		role := ProtocolRole(stringFold(o, "protocol"))
		if hops[tag] {
			role = RoleOther
		}
		roles = append(roles, OutboundRole{Tag: tag, Role: role})
	}

	if v, ok := getFold(cfg, "stats"); !ok || v == nil {
		setFold(cfg, "stats", map[string]any{})
	} else if _, ok := v.(map[string]any); !ok {
		return nil, nil, errors.New("stats is not an object")
	}
	policy := map[string]any{}
	if v, ok := getFold(cfg, "policy"); ok && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, nil, errors.New("policy is not an object")
		}
		policy = m
	}
	system := map[string]any{}
	if v, ok := getFold(policy, "system"); ok && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, nil, errors.New("policy.system is not an object")
		}
		system = m
	}
	setFold(system, "statsOutboundUplink", true)
	setFold(system, "statsOutboundDownlink", true)
	setFold(policy, "system", system)
	setFold(cfg, "policy", policy)

	b, err := marshal(cfg)
	if err != nil {
		return nil, nil, err
	}
	return b, roles, nil
}

// chainHops are the tags other outbounds dial through: streamSettings.sockopt
// .dialerProxy, and proxySettings.tag (Xray's older spelling of the same
// chain). Xray hands such a dial to the hop's handler (transport/internet
// redirect), whose own dials are counted on the hop: a "freedom" fragment hop
// under a VLESS outbound would count the server's traffic a second time, as
// direct. A tag only a hop carries is a hop wherever routing also sends
// traffic to it; that traffic then goes uncounted (rare: a fragment outbound
// is not a routing target).
func chainHops(outs []map[string]any) map[string]bool {
	hops := map[string]bool{}
	for _, o := range outs {
		if ss, ok := getFold(o, "streamSettings"); ok {
			if ssm, ok := ss.(map[string]any); ok {
				if so, ok := getFold(ssm, "sockopt"); ok {
					if som, ok := so.(map[string]any); ok {
						if t := stringFold(som, "dialerProxy"); t != "" {
							hops[t] = true
						}
					}
				}
			}
		}
		if ps, ok := getFold(o, "proxySettings"); ok {
			if psm, ok := ps.(map[string]any); ok {
				if t := stringFold(psm, "tag"); t != "" {
					hops[t] = true
				}
			}
		}
	}
	return hops
}
