/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xrayconf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf/serial"
)

func TestProtocolRole(t *testing.T) {
	for p, want := range map[string]string{
		"vless": RoleProxy, "VLESS": RoleProxy, "trojan": RoleProxy, "http": RoleProxy, "wireguard": RoleProxy,
		"freedom": RoleDirect, "direct": RoleDirect, "Freedom": RoleDirect,
		"blackhole": RoleBlock, "block": RoleBlock,
		"dns": RoleDNS, "loopback": RoleOther, "": RoleOther,
	} {
		if got := ProtocolRole(p); got != want {
			t.Errorf("ProtocolRole(%q) = %q, want %q", p, got, want)
		}
	}
}

// The counters are merged into the provider's policy, whatever its spelling;
// numbers stay as written; an untagged outbound gets a tag no other carries;
// Xray builds the result with outbound counters on.
func TestEnableRouteStats(t *testing.T) {
	config := `{"inbounds":[{"tag":"tun-in","protocol":"tun"}],
		"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a.example","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}]}]}},
			{"tag":"direct","protocol":"direct"},{"tag":"block","protocol":"blackhole"},{"tag":"dns-out","protocol":"dns"},
			{"protocol":"freedom"}],
		"Policy":{"System":{"statsInboundUplink":true,"statsOutboundUplink":false},"levels":{"0":{"connIdle":300}}},
		"stats":{}}`
	out, roles, err := EnableRouteStats([]byte(config))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["Policy"]; ok {
		t.Error("the old spelling of policy is left beside the new one")
	}
	sys := m["policy"].(map[string]any)["system"].(map[string]any)
	if len(sys) != 3 || sys["statsInboundUplink"] != true || sys["statsOutboundUplink"] != true || sys["statsOutboundDownlink"] != true {
		t.Errorf("policy.system = %v", sys)
	}
	got := fmt.Sprint(roles)
	want := "[{zz-wgk-diag-untagged proxy} {direct direct} {block block} {dns-out dns} {zz-wgk-diag-untagged-2 direct}]"
	if got != want {
		t.Errorf("roles\n  %s\nwant\n  %s", got, want)
	}

	// Without a stats section one is added, and numbers stay as written; a
	// stats that is not an object is refused.
	if out2, _, err := EnableRouteStats([]byte(`{"outbounds":[{"tag":"d","protocol":"freedom"}],"n":12345678901234567890}`)); err != nil ||
		!strings.Contains(string(out2), `"stats":{}`) || !strings.Contains(string(out2), "12345678901234567890") {
		t.Errorf("no stats section: %s, %v", out2, err)
	}
	if _, _, err := EnableRouteStats([]byte(`{"stats":1}`)); err == nil {
		t.Error("a stats that is not an object was taken")
	}

	// Xray builds it, and its policy counts outbounds.
	cfg, err := EnforceLog(out, "error")
	if err != nil {
		t.Fatal(err)
	}
	pb, err := serial.LoadJSONConfig(bytes.NewReader(cfg))
	if err != nil {
		t.Fatalf("Xray refuses the config: %v", err)
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	defer inst.Close()
	pm := inst.GetFeature(policy.ManagerType()).(policy.Manager)
	if s := pm.ForSystem().Stats; !s.OutboundUplink || !s.OutboundDownlink || !s.InboundUplink {
		t.Errorf("system stats policy = %+v", s)
	}
	sm := inst.GetFeature(stats.ManagerType()).(stats.Manager)
	for _, r := range roles {
		if sm.GetCounter("outbound>>>"+r.Tag+">>>traffic>>>uplink") == nil {
			t.Errorf("no uplink counter for %s", r.Tag)
		}
	}
}

// An outbound another one dials through — sockopt.dialerProxy or the older
// proxySettings.tag, in any spelling — is a chain hop: RoleOther, whatever
// its protocol, so its bytes (the server's again) are not counted as direct.
func TestEnableRouteStatsChainHops(t *testing.T) {
	config := `{"outbounds":[
		{"tag":"p","protocol":"vless","streamSettings":{"Sockopt":{"DialerProxy":"frag"}}},
		{"tag":"q","protocol":"trojan","proxySettings":{"tag":"hop2"}},
		{"tag":"frag","protocol":"freedom","settings":{"fragment":{"packets":"tlshello"}}},
		{"tag":"hop2","protocol":"vless"},
		{"tag":"direct","protocol":"freedom"}]}`
	_, roles, err := EnableRouteStats([]byte(config))
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(roles)
	want := "[{p proxy} {q proxy} {frag other} {hop2 other} {direct direct}]"
	if got != want {
		t.Errorf("roles\n  %s\nwant\n  %s", got, want)
	}
}
