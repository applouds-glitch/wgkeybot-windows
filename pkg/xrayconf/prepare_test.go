// wgkeybot (not upstream).

package xrayconf

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Secrets of the fixtures below: no error may ever contain one.
const (
	testUUID      = "b831381d-6324-4d53-ad4f-8cda48b30811"
	testPublicKey = "Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw"
	testShortID   = "6ba85179e30d4fc2"
)

// providerConfig is what a Happ-style JSON subscription holds per server:
// VLESS over XHTTP with REALITY, local socks/http inbounds, the stats API,
// routing without geo files, and a dns section.
const providerConfig = `{
  "remarks": "🇳🇱 Amsterdam",
  "log": {"loglevel": "debug", "access": "/sdcard/access.log", "error": "/sdcard/error.log", "dnsLog": true},
  "api": {"tag": "api", "services": ["StatsService"]},
  "metrics": {"tag": "metrics_out"},
  "stats": {},
  "policy": {
    "levels": {"0": {"handshake": 4, "connIdle": 300, "statsUserUplink": true}},
    "system": {"statsOutboundUplink": true}
  },
  "dns": {
    "servers": ["1.1.1.1", {"address": "8.8.8.8", "domains": ["domain:google.com"]}],
    "queryStrategy": "UseIPv4"
  },
  "inbounds": [
    {"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks",
     "settings": {"auth": "noauth", "udp": true},
     "sniffing": {"enabled": true, "destOverride": ["http", "tls"], "routeOnly": true}},
    {"tag": "http", "port": 10809, "listen": "127.0.0.1", "protocol": "http"},
    {"tag": "api", "port": 10085, "listen": "127.0.0.1", "protocol": "dokodemo-door",
     "settings": {"address": "127.0.0.1"}}
  ],
  "outbounds": [
    {"tag": "proxy", "protocol": "vless",
     "settings": {"vnext": [{"address": "nl1.example.net", "port": 443,
       "users": [{"id": "` + testUUID + `", "encryption": "none", "flow": ""}]}]},
     "streamSettings": {"network": "xhttp", "security": "reality",
       "realitySettings": {"serverName": "www.example.com", "fingerprint": "chrome",
         "publicKey": "` + testPublicKey + `", "shortId": "` + testShortID + `", "spiderX": "/"},
       "xhttpSettings": {"path": "/xh", "mode": "auto"}},
     "mux": {"enabled": false, "concurrency": -1}},
    {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIP"}},
    {"tag": "block", "protocol": "blackhole"}
  ],
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
      {"type": "field", "inboundTag": ["socks", "http"], "domain": ["domain:example.ru"], "outboundTag": "direct"},
      {"type": "field", "ip": ["10.0.0.0/8", "192.168.0.0/16"], "outboundTag": "direct"},
      {"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"}
    ]
  }
}`

func mustPrepare(t *testing.T, body string, index int, opts Options) map[string]any {
	t.Helper()
	res := Prepare([]byte(body), index, opts)
	if res.Error != "" {
		t.Fatalf("Prepare: %s", res.Error)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(res.Config), &m); err != nil {
		t.Fatalf("config is not JSON: %v", err)
	}
	return m
}

func rulesOf(t *testing.T, cfg map[string]any) []map[string]any {
	t.Helper()
	routing, _ := cfg["routing"].(map[string]any)
	var out []map[string]any
	for _, r := range routing["rules"].([]any) {
		out = append(out, r.(map[string]any))
	}
	return out
}

func TestPrepareProviderConfig(t *testing.T) {
	cfg := mustPrepare(t, "["+providerConfig+`,{"remarks":"second","outbounds":[{"protocol":"freedom"}]}]`, 0, Options{MTU: 1400, LogLevel: "warning"})

	// One inbound: the tun, under the first inbound's tag, with its sniffing.
	ins := cfg["inbounds"].([]any)
	if len(ins) != 1 {
		t.Fatalf("inbounds = %d, want 1", len(ins))
	}
	tun := ins[0].(map[string]any)
	if tun["protocol"] != "tun" || tun["tag"] != "socks" {
		t.Errorf("tun inbound = %v", tun)
	}
	if mtu := tun["settings"].(map[string]any)["mtu"]; mtu != float64(1400) {
		t.Errorf("mtu = %v", mtu)
	}
	sniff := tun["sniffing"].(map[string]any)
	if sniff["routeOnly"] != true || !reflect.DeepEqual(sniff["destOverride"], []any{"http", "tls"}) {
		t.Errorf("sniffing not copied: %v", sniff)
	}

	// API and metrics gone, with the API's rule; the rest of the rules kept.
	for _, k := range []string{"api", "metrics"} {
		if _, ok := cfg[k]; ok {
			t.Errorf("%s still present", k)
		}
	}
	rules := rulesOf(t, cfg)
	// dns rule first, then the provider's three non-API rules.
	if len(rules) != 4 {
		t.Fatalf("rules = %d (%v), want 4", len(rules), rules)
	}
	if rules[0]["outboundTag"] != "dns-out" || rules[0]["port"] != "53" ||
		!reflect.DeepEqual(rules[0]["inboundTag"], []any{"socks"}) {
		t.Errorf("first rule is not the DNS rule: %v", rules[0])
	}
	if !reflect.DeepEqual(rules[1]["inboundTag"], []any{"socks"}) {
		t.Errorf("socks+http not folded into the tun tag: %v", rules[1]["inboundTag"])
	}
	if rules[1]["outboundTag"] != "direct" || rules[3]["outboundTag"] != "block" {
		t.Errorf("provider rules reordered: %v", rules)
	}
	if cfg["routing"].(map[string]any)["domainStrategy"] != "IPIfNonMatch" {
		t.Error("routing.domainStrategy lost")
	}

	// dns outbound appended last; the first outbound stays the default.
	outs := cfg["outbounds"].([]any)
	if len(outs) != 4 {
		t.Fatalf("outbounds = %d, want 4", len(outs))
	}
	if outs[0].(map[string]any)["tag"] != "proxy" {
		t.Error("first outbound moved")
	}
	if last := outs[3].(map[string]any); last["protocol"] != "dns" || last["tag"] != "dns-out" {
		t.Errorf("dns outbound = %v", last)
	}
	// Numbers survive as written.
	if c := outs[0].(map[string]any)["mux"].(map[string]any)["concurrency"]; c != float64(-1) {
		t.Errorf("mux.concurrency = %v", c)
	}

	// Log: our level, nothing to files, no access or DNS log.
	wantLog := map[string]any{"loglevel": "warning", "access": "none", "dnsLog": false}
	if !reflect.DeepEqual(cfg["log"], wantLog) {
		t.Errorf("log = %v, want %v", cfg["log"], wantLog)
	}

	// Policy merged: the provider's levels and system keys kept, ours added.
	policy := cfg["policy"].(map[string]any)
	if _, ok := policy["levels"].(map[string]any)["0"]; !ok {
		t.Error("policy.levels lost")
	}
	sys := policy["system"].(map[string]any)
	for _, k := range []string{"statsInboundUplink", "statsInboundDownlink", "statsOutboundUplink"} {
		if sys[k] != true {
			t.Errorf("policy.system.%s = %v", k, sys[k])
		}
	}
	if _, ok := cfg["stats"].(map[string]any); !ok {
		t.Error("stats missing")
	}
	// The provider's dns section as written.
	if cfg["dns"].(map[string]any)["queryStrategy"] != "UseIPv4" {
		t.Error("dns section changed")
	}
}

func TestPrepareResultFields(t *testing.T) {
	body := "[" + providerConfig + `,{"outbounds":[{"protocol":"freedom"}]}]`
	res := Prepare([]byte(body), 1, Options{})
	if res.Error != "" || res.Count != 2 || res.Index != 1 {
		t.Fatalf("res = %+v", res)
	}
	if !reflect.DeepEqual(res.Remarks, []string{"🇳🇱 Amsterdam", ""}) {
		t.Errorf("remarks = %q", res.Remarks)
	}
	// The second config has no inbounds and no routing: tun tag "tun",
	// default sniffing, no DNS rule (no dns section).
	var m map[string]any
	_ = json.Unmarshal([]byte(res.Config), &m)
	tun := m["inbounds"].([]any)[0].(map[string]any)
	if tun["tag"] != "tun" {
		t.Errorf("tag = %v", tun["tag"])
	}
	if !reflect.DeepEqual(tun["sniffing"], map[string]any{"enabled": true, "destOverride": []any{"http", "tls", "quic"}}) {
		t.Errorf("default sniffing = %v", tun["sniffing"])
	}
	if mtu := tun["settings"].(map[string]any)["mtu"]; mtu != float64(DefaultMTU) {
		t.Errorf("default mtu = %v", mtu)
	}
	if _, ok := m["routing"]; ok {
		t.Errorf("routing added without a dns section: %v", m["routing"])
	}
	if len(m["outbounds"].([]any)) != 1 {
		t.Error("outbound added without a dns section")
	}
}

func TestPrepareErrors(t *testing.T) {
	big := strings.Repeat(" ", MaxBodySize+1)
	cases := []struct {
		name, body string
		index      int
		want       string
	}{
		{"empty", "  ", 0, "empty"},
		{"not json", `{"outbounds": [` + testUUID, 0, "not valid JSON"},
		{"trailing", `{"outbounds":[{"protocol":"freedom"}]} {"x":1}`, 0, "not valid JSON"},
		{"string", `"` + testUUID + `"`, 0, "neither a config object nor an array"},
		{"empty array", `[]`, 0, "empty array"},
		{"array of non-objects", `[{"outbounds":[{"protocol":"freedom"}]}, "` + testUUID + `"]`, 0, "element 1 is not a JSON object"},
		{"no outbounds", `{"inbounds":[]}`, 0, "no outbounds"},
		{"empty outbounds", `{"outbounds":[]}`, 0, "no outbounds"},
		{"outbounds not array", `{"outbounds":{"id":"` + testUUID + `"}}`, 0, "no outbounds"},
		{"outbounds not array, next to a config", `[{"outbounds":{"id":"` + testUUID + `"}},{"outbounds":[{"protocol":"freedom"}]}]`, 0, "outbound list is not an array"},
		{"only api outbound", `{"api":{"tag":"api"},"outbounds":[{"tag":"api","protocol":"freedom"}]}`, 0, "besides the API"},
		{"index high", `[{"outbounds":[{"protocol":"freedom"}]}]`, 1, "index 1 is out of range: the subscription has 1 config(s)"},
		{"index negative", `{"outbounds":[{"protocol":"freedom"}]}`, -1, "out of range"},
		{"bad inboundTag", `{"outbounds":[{"protocol":"freedom"}],"routing":{"rules":[{"inboundTag":{"id":"` + testUUID + `"},"outboundTag":"x"}]}}`, 0, "inboundTag is neither"},
		{"too big", big, 0, "larger than 4 MiB"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Prepare([]byte(tc.body), tc.index, Options{})
			if res.Config != "" {
				t.Errorf("config not empty on error")
			}
			if !strings.Contains(res.Error, tc.want) {
				t.Errorf("error = %q, want it to contain %q", res.Error, tc.want)
			}
			for _, secret := range []string{testUUID, "8cda48b30811"} {
				if strings.Contains(res.Error, secret) {
					t.Errorf("error leaks the payload: %q", res.Error)
				}
			}
		})
	}
}

func TestPrepareJSONAlwaysValidASCII(t *testing.T) {
	for _, body := range []string{"[" + providerConfig + "]", "garbage", ""} {
		out := PrepareJSON(body, 0, `{"mtu":1280,"log_level":"info"}`)
		for _, c := range []byte(out) {
			if c >= 0x80 {
				t.Fatalf("non-ASCII byte in %q", out)
			}
		}
		var res Result
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("not JSON: %v", err)
		}
		if body == "garbage" && res.Error == "" {
			t.Error("garbage accepted")
		}
		if strings.HasPrefix(body, "[") {
			if res.Error != "" || res.Remarks[0] != "🇳🇱 Amsterdam" {
				t.Errorf("res = %+v", res)
			}
			var cfg map[string]any
			_ = json.Unmarshal([]byte(res.Config), &cfg)
			if cfg["remarks"] != "🇳🇱 Amsterdam" {
				t.Errorf("remarks inside the config = %v", cfg["remarks"])
			}
			if cfg["log"].(map[string]any)["loglevel"] != "info" {
				t.Errorf("log level option ignored")
			}
		}
	}
	// The body as JNI hands it over: the flag as CESU-8 surrogates.
	cesu := strings.ReplaceAll("["+providerConfig+"]", "🇳🇱", "\xed\xa0\xbc\xed\xb7\xb3\xed\xa0\xbc\xed\xb7\xb1")
	var res Result
	_ = json.Unmarshal([]byte(PrepareJSON(cesu, 0, "")), &res)
	if res.Remarks[0] != "🇳🇱 Amsterdam" {
		t.Errorf("modified UTF-8 remarks = %q", res.Remarks[0])
	}
}

func TestParseOptions(t *testing.T) {
	cases := []struct {
		in   string
		want Options
	}{
		{"", Options{MTU: 1500, LogLevel: "warning", Inbound: InboundTUN}},
		{"not json", Options{MTU: 1500, LogLevel: "warning", Inbound: InboundTUN}},
		{`{"mtu":1280,"log_level":"DEBUG"}`, Options{MTU: 1280, LogLevel: "debug", Inbound: InboundTUN}},
		{`{"mtu":100,"log_level":"loud"}`, Options{MTU: 1500, LogLevel: "warning", Inbound: InboundTUN}},
		{`{"mtu":1200}`, Options{MTU: 1200, LogLevel: "warning", Inbound: InboundTUN}},
		{`{"mtu":70000}`, Options{MTU: 1500, LogLevel: "warning", Inbound: InboundTUN}},
		{`{"log_level":"none"}`, Options{MTU: 1500, LogLevel: "none", Inbound: InboundTUN}},
		// Windows-side: the SOCKS inbound and the tun's adapter settings.
		{`{"inbound":" Socks ","socks_listen":"127.0.0.1:1081"}`, Options{MTU: 1500, LogLevel: "warning", Inbound: InboundSOCKS, SocksListen: "127.0.0.1:1081"}},
		{`{"tun_name":"WgKeyBot","tun_routes":["0.0.0.0/0"]}`, Options{MTU: 1500, LogLevel: "warning", Inbound: InboundTUN, TunName: "WgKeyBot", TunRoutes: []string{"0.0.0.0/0"}}},
	}
	for _, tc := range cases {
		if got := ParseOptions(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParseOptions(%q) = %+v, want %+v", tc.in, got, tc.want)
		}
	}
}

func TestPrepareRewriteRules(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
		// wantRules: each rule's inboundTag (nil: absent) and outboundTag.
		wantRules [][2]any
		wantOuts  []string // outbound tags
	}{
		{
			name: "no dns section leaves port 53 alone",
			cfg: `{"inbounds":[{"tag":"in","protocol":"socks","port":1}],
			  "outbounds":[{"tag":"proxy","protocol":"vless"}],
			  "routing":{"rules":[{"inboundTag":"in","outboundTag":"proxy"}]}}`,
			wantRules: [][2]any{{[]any{"in"}, "proxy"}},
			wantOuts:  []string{"proxy"},
		},
		{
			name: "existing dns outbound and rule are reused",
			cfg: `{"dns":{"servers":["1.1.1.1"]},
			  "inbounds":[{"tag":"in","protocol":"socks","port":1}],
			  "outbounds":[{"tag":"proxy","protocol":"vless"},{"tag":"dns-q","protocol":"dns"}],
			  "routing":{"rules":[{"type":"field","inboundTag":["in"],"port":53,"outboundTag":"dns-q"}]}}`,
			wantRules: [][2]any{{[]any{"in"}, "dns-q"}},
			wantOuts:  []string{"proxy", "dns-q"},
		},
		{
			name: "a narrower dns rule gets ours in front",
			cfg: `{"dns":{"servers":["1.1.1.1"]},
			  "inbounds":[{"tag":"in","protocol":"socks","port":1}],
			  "outbounds":[{"tag":"proxy","protocol":"vless"},{"tag":"dns-q","protocol":"dns"}],
			  "routing":{"rules":[{"inboundTag":["in"],"network":"udp","port":"53","outboundTag":"dns-q"}]}}`,
			wantRules: [][2]any{{[]any{"in"}, "dns-q"}, {[]any{"in"}, "dns-q"}},
			wantOuts:  []string{"proxy", "dns-q"},
		},
		{
			name: "untagged dns outbound gets a tag that collides with nothing",
			cfg: `{"dns":{"servers":["1.1.1.1"]},
			  "outbounds":[{"tag":"proxy","protocol":"vless"},{"tag":"dns-out","protocol":"freedom"},{"protocol":"dns"}]}`,
			wantRules: [][2]any{{[]any{"tun"}, "dns-out-2"}},
			wantOuts:  []string{"proxy", "dns-out", "dns-out-2"},
		},
		{
			name: "API-only rule list entries are dropped, not widened",
			cfg: `{"api":{"tag":"api"},
			  "inbounds":[{"tag":"api","protocol":"dokodemo-door","port":1},{"tag":"socks","protocol":"socks","port":2}],
			  "outbounds":[{"tag":"proxy","protocol":"vless"}],
			  "routing":{"rules":[
			    {"inboundTag":["api"],"outboundTag":"api"},
			    {"inboundTag":["api"],"outboundTag":"proxy"},
			    {"inboundTag":["api","socks"],"outboundTag":"proxy"},
			    {"ip":["1.2.3.4"],"outboundTag":"proxy"}]}}`,
			wantRules: [][2]any{{[]any{"socks"}, "proxy"}, {nil, "proxy"}},
			wantOuts:  []string{"proxy"},
		},
		{
			name: "tags the inbounds never had are kept",
			cfg: `{"inbounds":[{"tag":"a","protocol":"socks","port":1},{"tag":"b","protocol":"http","port":2}],
			  "outbounds":[{"tag":"proxy","protocol":"vless"}],
			  "routing":{"rules":[{"inboundTag":["b","dns-module","a"],"outboundTag":"proxy"}]}}`,
			wantRules: [][2]any{{[]any{"a", "dns-module"}, "proxy"}},
			wantOuts:  []string{"proxy"},
		},
		{
			name: "keys in another case are the same keys to Xray",
			cfg: `{"Inbounds":[{"Tag":"x","protocol":"socks","port":1}],
			  "Outbounds":[{"tag":"proxy","protocol":"vless"}],
			  "Routing":{"Rules":[{"InboundTag":["x"],"outboundTag":"proxy"}]}}`,
			wantRules: [][2]any{{[]any{"x"}, "proxy"}},
			wantOuts:  []string{"proxy"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := mustPrepare(t, tc.cfg, 0, Options{})
			for k := range cfg {
				if k != strings.ToLower(k[:1])+k[1:] {
					t.Errorf("a differently cased key survived: %q", k)
				}
			}
			var got [][2]any
			if routing, ok := cfg["routing"].(map[string]any); ok {
				for _, r := range routing["rules"].([]any) {
					m := r.(map[string]any)
					got = append(got, [2]any{m["inboundTag"], m["outboundTag"]})
				}
			}
			if !reflect.DeepEqual(got, tc.wantRules) {
				t.Errorf("rules = %v, want %v", got, tc.wantRules)
			}
			var outs []string
			for _, o := range cfg["outbounds"].([]any) {
				tag, _ := o.(map[string]any)["tag"].(string)
				outs = append(outs, tag)
			}
			if !reflect.DeepEqual(outs, tc.wantOuts) {
				t.Errorf("outbounds = %v, want %v", outs, tc.wantOuts)
			}
		})
	}
}

func TestEnforceLogAndSummarize(t *testing.T) {
	cfg := `{"log":{"loglevel":"info","access":"/data/a.log","error":"/data/e.log","maskAddress":"half"},
	  "inbounds":[{"tag":"t","protocol":"tun"}],"outbounds":[{"protocol":"freedom"},{"protocol":"blackhole"}]}`
	out, err := EnforceLog([]byte(cfg), "")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(out, &m)
	want := map[string]any{"loglevel": "info", "access": "none", "dnsLog": false, "maskAddress": "half"}
	if !reflect.DeepEqual(m["log"], want) {
		t.Errorf("log = %v, want %v", m["log"], want)
	}
	out, _ = EnforceLog([]byte(cfg), "error")
	_ = json.Unmarshal(out, &m)
	if m["log"].(map[string]any)["loglevel"] != "error" {
		t.Error("start log level not applied")
	}
	s, err := Summarize(out)
	if err != nil || s.Outbounds != 2 || s.TunTag != "t" {
		t.Errorf("Summarize = %+v, %v", s, err)
	}
	if _, err := EnforceLog([]byte("{"+testUUID), ""); err == nil || strings.Contains(err.Error(), testUUID) {
		t.Errorf("EnforceLog error = %v", err)
	}
}

// The dns outbound that system DNS goes to runs at a policy level of its own
// with a short connIdle (iOS divergence, see dnsFlowLevel); level 0 and every
// other outbound stay as they were.
func TestPrepareDNSFlowLevel(t *testing.T) {
	dnsLevelKey := "53053"
	cases := []struct {
		name string
		cfg  string
		// wantUserLevel is the dns outbound's settings.userLevel (nil: absent).
		wantUserLevel any
		// wantLevels is policy.levels (nil: absent).
		wantLevels map[string]any
		// wantSettings, when set, is the dns outbound's whole settings.
		wantSettings map[string]any
	}{
		{
			name:          "appended dns outbound, no policy",
			cfg:           `{"dns":{"servers":["1.1.1.1"]},"outbounds":[{"tag":"proxy","protocol":"vless"}]}`,
			wantUserLevel: float64(dnsFlowLevel),
			wantLevels:    map[string]any{dnsLevelKey: map[string]any{"connIdle": float64(dnsFlowConnIdle)}},
		},
		{
			name: "merged with the provider's levels",
			cfg: `{"dns":{"servers":["1.1.1.1"]},"outbounds":[{"tag":"proxy","protocol":"vless"}],
			  "policy":{"levels":{"0":{"handshake":4,"connIdle":300},"1":{"connIdle":30}},"system":{"statsOutboundUplink":true}}}`,
			wantUserLevel: float64(dnsFlowLevel),
			wantLevels: map[string]any{
				"0":         map[string]any{"handshake": float64(4), "connIdle": float64(300)},
				"1":         map[string]any{"connIdle": float64(30)},
				dnsLevelKey: map[string]any{"connIdle": float64(dnsFlowConnIdle)},
			},
		},
		{
			name: "policy without levels",
			cfg: `{"dns":{"servers":["1.1.1.1"]},"outbounds":[{"tag":"proxy","protocol":"vless"}],
			  "policy":{"system":{"statsOutboundUplink":true},"levels":null}}`,
			wantUserLevel: float64(dnsFlowLevel),
			wantLevels:    map[string]any{dnsLevelKey: map[string]any{"connIdle": float64(dnsFlowConnIdle)}},
		},
		{
			name: "levels the provider defines or uses are skipped",
			cfg: `{"dns":{"servers":["1.1.1.1"]},
			  "inbounds":[{"tag":"in","protocol":"vless","port":1,"settings":{"clients":[{"id":"x","level":53055}]}}],
			  "outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"a","port":1,"users":[{"id":"x","level":53054}]}]}},
			    {"tag":"f","protocol":"freedom","settings":{"userLevel":53056}}],
			  "Policy":{"Levels":{"053053":{"connIdle":5}}}}`,
			wantUserLevel: float64(53057),
			wantLevels: map[string]any{
				"053053": map[string]any{"connIdle": float64(5)},
				"53057":  map[string]any{"connIdle": float64(dnsFlowConnIdle)},
			},
		},
		{
			name: "provider's dns outbound without userLevel gets ours, its settings kept",
			cfg: `{"dns":{"servers":["1.1.1.1"]},
			  "outbounds":[{"tag":"proxy","protocol":"vless"},{"tag":"dns-q","protocol":"dns","settings":{"nonIPQuery":"skip"}}]}`,
			wantUserLevel: float64(dnsFlowLevel),
			wantLevels:    map[string]any{dnsLevelKey: map[string]any{"connIdle": float64(dnsFlowConnIdle)}},
			wantSettings:  map[string]any{"nonIPQuery": "skip", "userLevel": float64(dnsFlowLevel)},
		},
		{
			name: "provider's dns outbound at level 0 gets ours",
			cfg: `{"dns":{"servers":["1.1.1.1"]},
			  "outbounds":[{"tag":"proxy","protocol":"vless"},{"tag":"dns-q","protocol":"dns","settings":{"UserLevel":0}}]}`,
			wantUserLevel: float64(dnsFlowLevel),
			wantLevels:    map[string]any{dnsLevelKey: map[string]any{"connIdle": float64(dnsFlowConnIdle)}},
			wantSettings:  map[string]any{"userLevel": float64(dnsFlowLevel)},
		},
		{
			name: "provider's dns outbound with its own level stays",
			cfg: `{"dns":{"servers":["1.1.1.1"]},
			  "outbounds":[{"tag":"proxy","protocol":"vless"},{"tag":"dns-q","protocol":"dns","settings":{"userLevel":7}}],
			  "policy":{"levels":{"7":{"handshake":4}}}}`,
			wantUserLevel: float64(7),
			wantLevels:    map[string]any{"7": map[string]any{"handshake": float64(4)}},
		},
		{
			name: "no dns section: no level",
			cfg: `{"outbounds":[{"tag":"proxy","protocol":"vless"},{"tag":"dns-q","protocol":"dns"}],
			  "policy":{"levels":{"0":{"connIdle":300}}}}`,
			wantUserLevel: nil,
			wantLevels:    map[string]any{"0": map[string]any{"connIdle": float64(300)}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := mustPrepare(t, tc.cfg, 0, Options{})
			var dnsOut map[string]any
			for _, o := range cfg["outbounds"].([]any) {
				m := o.(map[string]any)
				if m["protocol"] == "dns" {
					dnsOut = m
					continue
				}
				// Only the dns outbound is touched.
				if s, ok := m["settings"].(map[string]any); ok {
					if lv, ok := s["userLevel"]; ok && lv != float64(53056) {
						t.Errorf("outbound %v got userLevel %v", m["tag"], lv)
					}
				}
			}
			if dnsOut == nil {
				t.Fatal("no dns outbound")
			}
			settings, _ := dnsOut["settings"].(map[string]any)
			if got := settings["userLevel"]; !reflect.DeepEqual(got, tc.wantUserLevel) {
				t.Errorf("dns outbound userLevel = %v, want %v", got, tc.wantUserLevel)
			}
			if tc.wantSettings != nil && !reflect.DeepEqual(settings, tc.wantSettings) {
				t.Errorf("dns outbound settings = %v, want %v", settings, tc.wantSettings)
			}
			policy := cfg["policy"].(map[string]any)
			for k := range policy {
				if k != strings.ToLower(k[:1])+k[1:] {
					t.Errorf("a differently cased policy key survived: %q", k)
				}
			}
			levels, _ := policy["levels"].(map[string]any)
			if tc.wantLevels == nil {
				if levels != nil {
					t.Errorf("policy.levels = %v, want none", levels)
				}
			} else if !reflect.DeepEqual(levels, tc.wantLevels) {
				t.Errorf("policy.levels = %v, want %v", levels, tc.wantLevels)
			}
			// The system policy the counters need is still merged in.
			if sys := policy["system"].(map[string]any); sys["statsInboundUplink"] != true {
				t.Errorf("policy.system = %v", sys)
			}
			// The tun inbound stays at level 0.
			tun := cfg["inbounds"].([]any)[0].(map[string]any)
			if _, ok := tun["settings"].(map[string]any)["userLevel"]; ok {
				t.Errorf("tun inbound got a userLevel: %v", tun)
			}
		})
	}
}

func TestPrepareDNSFlowLevelErrors(t *testing.T) {
	cases := []struct{ name, cfg, want string }{
		{"levels not an object",
			`{"dns":{"servers":["1.1.1.1"]},"outbounds":[{"protocol":"vless"}],"policy":{"levels":["` + testUUID + `"]}}`,
			"policy.levels is not an object"},
		{"dns settings not an object",
			`{"dns":{"servers":["1.1.1.1"]},"outbounds":[{"protocol":"vless"},{"protocol":"dns","settings":"` + testUUID + `"}]}`,
			"outbound 1: dns outbound settings is not an object"},
		{"dns userLevel a string",
			`{"dns":{"servers":["1.1.1.1"]},"outbounds":[{"protocol":"vless"},{"protocol":"dns","settings":{"userLevel":"` + testUUID + `"}}]}`,
			"dns outbound userLevel is not a number"},
		{"dns userLevel negative",
			`{"dns":{"servers":["1.1.1.1"]},"outbounds":[{"protocol":"vless"},{"protocol":"dns","settings":{"userLevel":-1}}]}`,
			"dns outbound userLevel is not a level number"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Prepare([]byte(tc.cfg), 0, Options{})
			if res.Config != "" {
				t.Errorf("config not empty on error")
			}
			if !strings.Contains(res.Error, tc.want) {
				t.Errorf("error = %q, want it to contain %q", res.Error, tc.want)
			}
			if strings.Contains(res.Error, testUUID) {
				t.Errorf("error leaks the payload: %q", res.Error)
			}
		})
	}
}

// An answer that is JSON but no subscription must not be listed as a server:
// the app saves whatever lists (count > 0) over its last good copy.
func TestPrepareListsNoServerWithoutOutbounds(t *testing.T) {
	for _, body := range []string{
		`{"error":"maintenance"}`,
		`[{"error":"maintenance"},{"outbounds":[]}]`,
		`{"outbounds":{"x":1}}`,
	} {
		res := Prepare([]byte(body), -1, Options{})
		if res.Count != 0 || len(res.Remarks) != 0 || res.Error == "" {
			t.Errorf("%s: count %d, remarks %d, error %q; want nothing listed and an error", body, res.Count, len(res.Remarks), res.Error)
		}
	}
	// One runnable config is enough, and the others keep their indexes.
	res := Prepare([]byte(`[{"remarks":"a"},{"remarks":"b","outbounds":[{"protocol":"freedom"}]}]`), -1, Options{})
	if res.Count != 2 || len(res.Remarks) != 2 || res.Remarks[1] != "b" {
		t.Errorf("count %d, remarks %v; want both listed", res.Count, res.Remarks)
	}
}
