// wgkeybot (not upstream).

package happrouting

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/infra/conf/serial"
	"google.golang.org/protobuf/proto"

	"github.com/wgkeybot/windows/pkg/happrouting/geodat"
	"github.com/wgkeybot/windows/pkg/xrayconf"
	_ "github.com/wgkeybot/windows/pkg/xraydistro"
)

// The whole path against real Xray (the module in go.mod, the library's own
// distro): a subscription and its routing header → tnlHappRoutingProfile →
// the downloads taken in and cut by tnlHappRoutingSyncGeo → the profile
// applied and Prepare'd by tnlXrayPrepareRouted → Xray's JSON loader and
// core.New with the asset directory → the router picks the outbounds the
// profile names, from the CUT files.
//
// Codes are this file's own (WGKH-…): Xray caches matchers by file and code
// for the life of the process.

// e2eBody is a provider subscription of one server: VLESS, a local socks
// inbound, freedom and blackhole, a dns section, and an own rule that reads
// a geoip code (so the configs' own codes join the cut).
const e2eBody = `[{
  "remarks": "Server E2E",
  "inbounds": [{"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks",
    "settings": {"auth": "noauth", "udp": true},
    "sniffing": {"enabled": true, "destOverride": ["http", "tls"]}}],
  "outbounds": [
    {"tag": "proxy", "protocol": "vless",
     "settings": {"vnext": [{"address": "nl1.example.net", "port": 443,
       "users": [{"id": "5783a3e7-e373-51cd-8642-c83782b807c5", "encryption": "none"}]}]},
     "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "nl1.example.net"}}},
    {"tag": "direct", "protocol": "freedom"},
    {"tag": "block", "protocol": "blackhole"}
  ],
  "dns": {"servers": ["1.1.1.1"]},
  "routing": {"rules": [
    {"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"},
    {"type": "field", "ip": ["geoip:wgkh-own"], "outboundTag": "block"}
  ]}
}]`

func e2eProfile() string {
	return obj(
		"Name", "E2E",
		"GlobalProxy", true,
		"RouteOrder", "block-proxy-direct",
		"RemoteDNSType", "DoH", "RemoteDNSDomain", "https://8.8.8.8/dns-query", "RemoteDNSIP", "8.8.8.8",
		"DomesticDNSType", "DoU", "DomesticDNSIP", "77.88.8.8",
		"Geoipurl", "https://cdn.panel.example/geoip.dat",
		"Geositeurl", "https://cdn.panel.example/geosite.dat",
		"LastUpdated", 1765400000,
		"DirectSites", strs("geosite:wgkh-priv", "geosite:wgkh-ru@ru"),
		"DirectIp", strs("geoip:wgkh-priv", "geoip:!wgkh-not"),
		"ProxySites", strs("domain:blocked.example"),
		"ProxyIp", strs("91.108.4.0/22"),
		// WGKH-GONE is in no file: its entry is dropped, not the profile.
		"BlockSites", strs("geosite:wgkh-ads", "geosite:wgkh-gone"),
		"UseChunkFiles", true,
		"FakeDNS", true,
	).String()
}

func e2eGeoFiles(t *testing.T) (sites, ips []byte) {
	t.Helper()
	ruAttr := &geodata.Domain_Attribute{Key: "ru", TypedValue: &geodata.Domain_Attribute_BoolValue{BoolValue: true}}
	var siteEntries []*geodata.GeoSite
	// Filler the cut must leave behind.
	for i := 0; i < 200; i++ {
		var ds []*geodata.Domain
		for j := 0; j < 50; j++ {
			ds = append(ds, &geodata.Domain{Type: geodata.Domain_Full, Value: "filler" + itoa(i) + "-" + itoa(j) + ".example"})
		}
		siteEntries = append(siteEntries, &geodata.GeoSite{Code: "WGKH-FILL" + itoa(i), Domain: ds})
	}
	siteEntries = append(siteEntries,
		&geodata.GeoSite{Code: "WGKH-PRIV", Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "lan"}}},
		&geodata.GeoSite{Code: "WGKH-RU", Domain: []*geodata.Domain{
			{Type: geodata.Domain_Domain, Value: "ru-site.example", Attribute: []*geodata.Domain_Attribute{ruAttr}},
			{Type: geodata.Domain_Domain, Value: "not-ru.example"},
		}},
		&geodata.GeoSite{Code: "WGKH-ADS", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: "ads.example"}}},
	)
	ipEntries := []*geodata.GeoIP{
		{Code: "WGKH-FILL", Cidr: []*geodata.CIDR{{Ip: []byte{5, 0, 0, 0}, Prefix: 8}}},
		{Code: "WGKH-PRIV", Cidr: []*geodata.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 8}}},
		{Code: "WGKH-NOT", Cidr: []*geodata.CIDR{{Ip: []byte{0, 0, 0, 0}, Prefix: 1}}},
		{Code: "WGKH-OWN", Cidr: []*geodata.CIDR{{Ip: []byte{203, 0, 113, 0}, Prefix: 24}}},
	}
	opts := proto.MarshalOptions{Deterministic: true}
	sites, err := opts.Marshal(&geodata.GeoSiteList{Entry: siteEntries})
	if err != nil {
		t.Fatal(err)
	}
	ips, err = opts.Marshal(&geodata.GeoIPList{Entry: ipEntries})
	if err != nil {
		t.Fatal(err)
	}
	return sites, ips
}

func TestEndToEndCutApplyPrepareLoadInXray(t *testing.T) {
	dir := t.TempDir()
	sites, ips := e2eGeoFiles(t)
	head := "happ://routing/onadd/" + base64.RawURLEncoding.EncodeToString([]byte(e2eProfile()))

	// 1. After the fetch: the profile, its id, the plan.
	var po ProfileOutput
	in := ProfileInput{Fetched: true, Header: head, Bodies: []string{e2eBody}, SubscriptionURL: "https://panel.example/sub/e2e", Dir: dir, NowMs: nowMs}
	if err := json.Unmarshal([]byte(ProfileJSON(mustJSON(t, in))), &po); err != nil {
		t.Fatal(err)
	}
	if po.Error != "" || po.Change != ChangeSet || po.Profile == "" || len(po.ID) != 64 || !po.FakeDNS {
		t.Fatalf("profile output = %+v", po)
	}
	if len(po.Files) != 2 || len(po.WaitFor) != 2 {
		t.Fatalf("files = %+v", po.Files)
	}
	for _, f := range po.Files {
		if f.Plan != PlanDownload || f.Reason != ReasonMissing || f.URL == "" {
			t.Fatalf("plan = %+v", f)
		}
	}
	if !slices.Contains(po.Wanted["geoip.dat"], "WGKH-OWN") {
		t.Fatalf("the config's own code is not wanted: %v", po.Wanted)
	}

	// 2. Swift's downloads land under the names the plan gave.
	for _, f := range po.Files {
		b := sites
		if f.File == GeoIP {
			b = ips
		}
		if err := os.WriteFile(filepath.Join(dir, f.Download), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	so := syncGeo(t, SyncInput{Dir: dir, Profile: po.Profile, Bodies: []string{e2eBody}, NowMs: nowMs, Downloaded: []string{GeoSite, GeoIP}})
	for f, d := range so.Downloads {
		if !d.OK {
			t.Fatalf("download %s: %+v", f, d)
		}
	}
	if !sameCodes(so.Missing, CodeMap{"geosite.dat": {"WGKH-GONE"}}) {
		t.Fatalf("missing = %v", so.Missing)
	}
	cutSites, _ := os.ReadFile(filepath.Join(dir, GeoSite))
	if len(cutSites) == 0 || len(cutSites)*10 > len(sites) {
		t.Fatalf("the geosite cut is %d of %d bytes", len(cutSites), len(sites))
	}
	if o := geodat.Scan(bytes.NewReader(cutSites), int64(len(cutSites)), map[string]bool{"WGKH-FILL0": true, "WGKH-RU": true}); !o.OK || !slices.Equal(o.Found, []string{"WGKH-RU"}) {
		t.Fatalf("the cut holds %+v", o)
	}

	// 3. The profile applied and prepared.
	ri := RoutingInput{Profile: po.Profile, Geo: so.Geo, SubscriptionURL: "https://panel.example/sub/e2e"}
	var rr RoutedResult
	if err := json.Unmarshal([]byte(PrepareRoutedJSON(e2eBody, 0, `{"mtu":1400}`, mustJSON(t, ri))), &rr); err != nil {
		t.Fatal(err)
	}
	if rr.Error != "" || !rr.Routing.Applied || rr.Routing.ID != po.ID ||
		!rr.Routing.FakeDNSWanted || !rr.Routing.FakeDNSApplied || rr.Routing.FakeDNSIgnored {
		t.Fatalf("routed = %+v", rr.Routing)
	}
	if !sameCodes(rr.Routing.DroppedCodes, CodeMap{"geosite.dat": {"WGKH-GONE"}}) || len(rr.Routing.DroppedFiles) != 0 {
		t.Fatalf("dropped = %v %v", rr.Routing.DroppedFiles, rr.Routing.DroppedCodes)
	}
	if strings.Contains(rr.Config, "wgkh-gone") || !strings.Contains(rr.Config, `"ipPool":"198.18.0.0/15"`) ||
		strings.Contains(rr.Config, "2001:2::/48") {
		t.Fatal("the dropped entry is in the config, or the fake pool is not the IPv4 one alone")
	}

	// 4. Real Xray, reading the cut files.
	t.Setenv(platform.AssetLocation, dir)
	cfg, err := xrayconf.EnforceLog([]byte(rr.Config), "error")
	if err != nil {
		t.Fatal(err)
	}
	pb, err := serial.LoadJSONConfig(bytes.NewReader(cfg))
	if err != nil {
		t.Fatalf("Xray refuses the routed config: %v", xrayconf.NewRedactor(cfg).Redact(err.Error()))
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatalf("core.New: %v", xrayconf.NewRedactor(cfg).Redact(err.Error()))
	}
	defer inst.Close()
	router, ok := inst.GetFeature(routing.RouterType()).(routing.Router)
	if !ok {
		t.Fatal("no router")
	}
	pick := func(dest net.Destination) string {
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: dest}})
		r, err := router.PickRoute(routingsession.AsRoutingContext(ctx))
		if err != nil {
			return "(default)"
		}
		return r.GetOutboundTag()
	}
	cases := []struct {
		what string
		dest net.Destination
		want string
	}{
		{"geosite:wgkh-ru@ru", net.TCPDestination(net.DomainAddress("www.ru-site.example"), 443), "direct"},
		{"geosite:wgkh-priv", net.TCPDestination(net.DomainAddress("printer.lan"), 80), "direct"},
		{"geosite:wgkh-ads", net.TCPDestination(net.DomainAddress("ads.example"), 443), "block"},
		{"domain:blocked.example", net.TCPDestination(net.DomainAddress("x.blocked.example"), 443), "proxy"},
		{"the remote resolver's pin", net.TCPDestination(net.ParseAddress("8.8.8.8"), 443), "proxy"},
		{"the domestic resolver's pin", net.UDPDestination(net.ParseAddress("77.88.8.8"), 53), "direct"},
		{"geoip:wgkh-priv", net.TCPDestination(net.ParseAddress("10.1.2.3"), 80), "direct"},
		{"geoip:!wgkh-not (0/1 reversed: 128/1 matches)", net.TCPDestination(net.ParseAddress("198.51.100.7"), 80), "direct"},
		{"the provider's own geoip:wgkh-own", net.TCPDestination(net.ParseAddress("203.0.113.9"), 80), "block"},
		{"ProxyIp", net.TCPDestination(net.ParseAddress("91.108.4.1"), 443), "proxy"},
		{"no rule: the first outbound", net.TCPDestination(net.ParseAddress("5.6.7.8"), 443), "(default)"},
	}
	for _, c := range cases {
		if got := pick(c.dest); got != c.want {
			t.Errorf("%s: %s, want %s", c.what, got, c.want)
		}
	}

	// Xray read the cut, not the original beside it: a code only the
	// original has is refused.
	if _, err := geodata.ParseDomainRules([]string{"geosite:wgkh-fill7"}, geodata.Domain_Substr); err == nil {
		t.Fatal("a code left out of the cut was found")
	}
}

// Without a profile, tnlXrayPrepareRouted answers what tnlXrayPrepare
// answers, field for field, and a profile that cannot be applied gives the
// same plain config with the reason.
func TestPrepareRoutedWithoutProfileIsPrepare(t *testing.T) {
	plain := xrayconf.PrepareJSON(e2eBody, 0, `{"mtu":1400}`)
	var want map[string]any
	if err := json.Unmarshal([]byte(plain), &want); err != nil {
		t.Fatal(err)
	}
	for _, routingJSON := range []string{"", "{}", `{"profile": ""}`, "not json", `{"profile": "{"}`} {
		var got map[string]any
		if err := json.Unmarshal([]byte(PrepareRoutedJSON(e2eBody, 0, `{"mtu":1400}`, routingJSON)), &got); err != nil {
			t.Fatal(err)
		}
		r := got["routing"].(map[string]any)
		delete(got, "routing")
		if r["applied"] != false || r["reason"] == "" {
			t.Errorf("%q: routing %v", routingJSON, r)
		}
		if !jsonEqual(got, want) {
			t.Errorf("%q: not tnlXrayPrepare's answer", routingJSON)
		}
	}
	// The same with an error: a body that is no subscription.
	plainErr := xrayconf.PrepareJSON("[]", 0, "")
	var wantErr, gotErr map[string]any
	_ = json.Unmarshal([]byte(plainErr), &wantErr)
	_ = json.Unmarshal([]byte(PrepareRoutedJSON("[]", 0, "", mustJSON(t, RoutingInput{Profile: e2eProfile()}))), &gotErr)
	delete(gotErr, "routing")
	if !jsonEqual(gotErr, wantErr) {
		t.Errorf("error answer differs: %v vs %v", gotErr, wantErr)
	}

	// The server's own rules read a file that is not on disk: not applied.
	var rr RoutedResult
	_ = json.Unmarshal([]byte(PrepareRoutedJSON(e2eBody, 0, `{"mtu":1400}`, mustJSON(t, RoutingInput{Profile: mustProfile(t, e2eProfile()).JSON()}))), &rr)
	if rr.Routing.Applied || !slices.Equal(rr.Routing.StillMissing, []string{"geoip.dat"}) || rr.Error != "" || rr.Config == "" {
		t.Fatalf("still missing: %+v", rr.Routing)
	}
	var plainRes xrayconf.Result
	_ = json.Unmarshal([]byte(plain), &plainRes)
	if rr.Config != plainRes.Config {
		t.Fatal("the fallback is not the plain config")
	}
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}
