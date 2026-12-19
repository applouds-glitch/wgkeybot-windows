// wgkeybot (not upstream).

package xrayconf

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/tun"
)

// windowsTun are the options winbridge passes for its VPN mode.
func windowsTun() Options {
	return Options{
		MTU:        1400,
		LogLevel:   "error",
		TunName:    "WgKeyBot",
		TunGateway: []string{"172.19.0.1/30"},
		TunDNS:     []string{"1.1.1.1"},
		TunRoutes:  []string{"0.0.0.0/0", " "},
		// IPv6 has no route into the adapter: it may not leave around it, nor
		// may DNS.
		TunBlockLeak: []string{"misconfigtun", "dns"},
	}
}

// preparedInbound runs Prepare on the provider's config and returns its one
// inbound as JSON objects.
func preparedInbound(t *testing.T, opts Options) (Result, map[string]any) {
	t.Helper()
	res := Prepare([]byte("["+providerConfig+"]"), 0, opts)
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal([]byte(res.Config), &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Inbounds) != 1 {
		t.Fatalf("inbounds = %v", cfg.Inbounds)
	}
	return res, cfg.Inbounds[0]
}

// On Windows the tun inbound carries what Xray applies to the adapter
// itself; without those options it is Android's and iOS's (name, MTU).
func TestWindowsTunSettings(t *testing.T) {
	_, in := preparedInbound(t, windowsTun())
	s := in["settings"].(map[string]any)
	if s["name"] != "WgKeyBot" || s["mtu"] != json.Number("1400") && s["mtu"] != float64(1400) {
		t.Errorf("name, mtu = %v, %v", s["name"], s["mtu"])
	}
	for key, want := range map[string][]any{
		"gateway":                {"172.19.0.1/30"},
		"dns":                    {"1.1.1.1"},
		"autoSystemRoutingTable": {"0.0.0.0/0"},
		"autoSystemWfpBlockLeak": {"misconfigtun", "dns"},
	} {
		got, _ := s[key].([]any)
		if !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", key, s[key], want)
		}
	}
	unfiltered := windowsTun()
	unfiltered.TunBlockLeak = []string{" "}
	_, in = preparedInbound(t, unfiltered)
	if _, ok := in["settings"].(map[string]any)["autoSystemWfpBlockLeak"]; ok {
		t.Error("WFP filters written without being asked for")
	}

	_, plain := preparedInbound(t, Options{MTU: 1400})
	ps := plain["settings"].(map[string]any)
	if len(ps) != 2 || ps["name"] != tunName {
		t.Errorf("settings without the Windows options = %v, want name and mtu alone", ps)
	}
}

// Xray builds the Windows tun inbound with every field, and the routes turn
// on the binding of its own sockets to the physical interface.
func TestWindowsTunLoadsInXray(t *testing.T) {
	opts := windowsTun()
	res := Prepare([]byte("["+providerConfig+"]"), 0, opts)
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	pb, err := serial.LoadJSONConfig(bytes.NewReader([]byte(res.Config)))
	if err != nil {
		t.Fatalf("Xray refuses the config: %v", NewRedactor([]byte(res.Config)).Redact(err.Error()))
	}
	msg, err := pb.Inbound[0].ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	tc, ok := msg.(*tun.Config)
	if !ok {
		t.Fatalf("inbound settings = %T", msg)
	}
	if tc.Name != "WgKeyBot" || tc.MTU != 1400 || !slices.Equal(tc.Gateway, []string{"172.19.0.1/30"}) ||
		!slices.Equal(tc.DNS, []string{"1.1.1.1"}) || !slices.Equal(tc.AutoSystemRoutingTable, []string{"0.0.0.0/0"}) {
		t.Errorf("tun config = %+v", tc)
	}
	if tc.AutoOutboundsInterface != "auto" {
		t.Errorf("autoOutboundsInterface = %q, want auto", tc.AutoOutboundsInterface)
	}
	// Xray takes both values, and dns for the ports and the service it is.
	leaks, err := tun.ExpandWfpBlockLeak(tc.AutoSystemWfpBlockLeak)
	if err != nil || !slices.Contains(leaks, "misconfigtun") || !tun.BlocksSystemDNS(leaks) {
		t.Errorf("WFP filters = %v (%v), want misconfigtun and dns", tc.AutoSystemWfpBlockLeak, err)
	}
}

// The SOCKS mode: a SOCKS5 listener on loopback under the provider's tag, so
// its rules keep matching, with UDP, the provider's sniffing and the
// counters the status reads.
func TestSocksInbound(t *testing.T) {
	res, in := preparedInbound(t, Options{Inbound: "SOCKS", SocksListen: "127.0.0.1:10808", LogLevel: "error"})
	if in["protocol"] != "socks" || in["tag"] != "socks" || in["listen"] != "127.0.0.1" {
		t.Errorf("inbound = %v", in)
	}
	if p := in["port"]; p != json.Number("10808") && p != float64(10808) {
		t.Errorf("port = %v", p)
	}
	s := in["settings"].(map[string]any)
	if s["auth"] != "noauth" || s["udp"] != true || s["ip"] != "127.0.0.1" {
		t.Errorf("settings = %v", s)
	}
	if sn, _ := in["sniffing"].(map[string]any); sn["routeOnly"] != true {
		t.Errorf("sniffing = %v, want the provider's", in["sniffing"])
	}

	sum, err := Summarize([]byte(res.Config))
	if err != nil {
		t.Fatal(err)
	}
	if sum.LocalProtocol != "socks" || sum.LocalTag != "socks" || sum.TunTag != "" {
		t.Errorf("summary = %+v", sum)
	}

	pb, err := serial.LoadJSONConfig(bytes.NewReader([]byte(res.Config)))
	if err != nil {
		t.Fatalf("Xray refuses the config: %v", NewRedactor([]byte(res.Config)).Redact(err.Error()))
	}
	msg, err := pb.Inbound[0].ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if sc, ok := msg.(*socks.ServerConfig); !ok || !sc.UdpEnabled {
		t.Fatalf("inbound settings = %T %v", msg, msg)
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatalf("core.New: %v", NewRedactor([]byte(res.Config)).Redact(err.Error()))
	}
	defer inst.Close()
	sm, ok := inst.GetFeature(stats.ManagerType()).(stats.Manager)
	if !ok {
		t.Fatal("no stats manager")
	}
	for _, dir := range []string{"uplink", "downlink"} {
		if sm.GetCounter("inbound>>>socks>>>traffic>>>"+dir) == nil {
			t.Errorf("socks %s counter not registered", dir)
		}
	}
}

// Without a provider tag the SOCKS inbound is "socks", and the rule that
// sends its DNS to Xray's DNS names it.
func TestSocksInboundUntagged(t *testing.T) {
	body := `{"dns": {"servers": ["1.1.1.1"]}, "outbounds": [{"protocol": "freedom"}]}`
	res := Prepare([]byte(body), 0, Options{Inbound: InboundSOCKS})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
		Routing  struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal([]byte(res.Config), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Inbounds[0]["tag"] != "socks" || cfg.Inbounds[0]["listen"] != "127.0.0.1" {
		t.Errorf("inbound = %v, want tag socks on the default address", cfg.Inbounds[0])
	}
	if tags, _ := cfg.Routing.Rules[0]["inboundTag"].([]any); len(tags) != 1 || tags[0] != "socks" {
		t.Errorf("first rule = %v, want DNS from the socks inbound", cfg.Routing.Rules[0])
	}
}

// A listener anywhere but loopback is refused, not corrected: it would open
// the user's server to the local network.
func TestSocksListenRefused(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:1080", "192.168.1.2:1080", "localhost:1080", "127.0.0.1:0", "127.0.0.1", "[::]:1080"} {
		res := Prepare([]byte(providerConfig), 0, Options{Inbound: InboundSOCKS, SocksListen: addr})
		if res.Error == "" || res.Config != "" {
			t.Errorf("%q: accepted", addr)
		}
	}
	if res := Prepare([]byte(providerConfig), 0, Options{Inbound: InboundSOCKS, SocksListen: "[::1]:1080"}); res.Error != "" {
		t.Errorf("IPv6 loopback refused: %s", res.Error)
	}
}

// An unknown inbound kind is the tun, as an empty one.
func TestInboundKindDefaultsToTun(t *testing.T) {
	if got := ParseOptions(`{"inbound": "http"}`).Inbound; got != InboundTUN {
		t.Errorf("inbound = %q, want tun", got)
	}
	_, in := preparedInbound(t, Options{Inbound: "http"})
	if in["protocol"] != "tun" {
		t.Errorf("inbound = %v", in)
	}
}

// Summarize names the first local inbound, tun or socks, and still finds the
// tun inbound behind a socks one, as before the SOCKS mode.
func TestSummarizeLocalInbound(t *testing.T) {
	for _, c := range []struct {
		config                    string
		localTag, localProto, tun string
	}{
		{`{"inbounds":[{"tag":"t","protocol":"tun"}],"outbounds":[{}]}`, "t", "tun", "t"},
		{`{"inbounds":[{"tag":"s","protocol":"SOCKS"}],"outbounds":[{}]}`, "s", "socks", ""},
		{`{"inbounds":[{"tag":"h","protocol":"http"},{"tag":"s","protocol":"socks"},{"tag":"t","protocol":"tun"}],"outbounds":[{}]}`, "s", "socks", "t"},
		{`{"inbounds":[{"tag":"h","protocol":"http"}],"outbounds":[{}]}`, "", "", ""},
	} {
		sum, err := Summarize([]byte(c.config))
		if err != nil {
			t.Fatal(err)
		}
		if sum.LocalTag != c.localTag || sum.LocalProtocol != c.localProto || sum.TunTag != c.tun {
			t.Errorf("%s: summary %+v", c.config, sum)
		}
	}
}
