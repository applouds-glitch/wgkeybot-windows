// wgkeybot (not upstream).

package happrouting

import (
	"reflect"
	"slices"
	"testing"
)

// Ported from ui/src/test/java/com/wireguard/android/xray/HappRoutingTest.kt;
// each test names its Kotlin original. The FakeDNS tests are below, under
// "FakeDNS"; fakedns_xray_test.go runs the result in Xray.

// testConfig is a Happ-style config of the subscription: proxy first, then
// direct and block.
const testConfig = `{
  "remarks": "Server A",
  "inbounds": [{"tag": "socks", "port": 10808, "protocol": "socks"}],
  "outbounds": [
    {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "vpn.panel.example", "port": 443}]}},
    {"tag": "direct", "protocol": "freedom"},
    {"tag": "block", "protocol": "blackhole"}
  ],
  "dns": {"servers": ["1.1.1.1", "1.0.0.1"]},
  "routing": {"rules": [{"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"}]}
}`

func config(t *testing.T) map[string]any { return decodeConfig(t, testConfig) }

// bypass is the "Bypass RU" key set, shortened lists, made-up hosts.
func bypass() *Profile {
	return &Profile{
		Name:           "Bypass RU",
		GlobalProxy:    true,
		RouteOrder:     []Category{Block, Proxy, Direct},
		RemoteDNS:      &DNSServer{DoH, "https://8.8.8.8/dns-query", "8.8.8.8"},
		DomesticDNS:    &DNSServer{DoH, "https://77.88.8.8/dns-query", "77.88.8.8"},
		GeoIPURL:       "https://cdn.panel.example/geoip.dat",
		GeoSiteURL:     "https://cdn.panel.example/geosite.dat",
		LastUpdated:    i64(1765400000),
		DNSHosts:       []Host{{"dns.panel.example", "8.8.4.4"}},
		DirectSites:    []string{"geosite:private", "geosite:category-ru"},
		DirectIP:       []string{"geoip:private", "geoip:direct"},
		ProxySites:     []string{"domain:blocked.example"},
		ProxyIP:        []string{"91.108.4.0/22"},
		BlockSites:     []string{"geosite:category-ads-all"},
		BlockIP:        []string{},
		DomainStrategy: "IPIfNonMatch",
		UseChunkFiles:  true,
	}
}

func with(p *Profile, f func(*Profile)) *Profile {
	q := *p
	f(&q)
	return &q
}

func rulesOf(t *testing.T, cfg map[string]any) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, r := range cfg["routing"].(map[string]any)["rules"].([]any) {
		out = append(out, r.(map[string]any))
	}
	return out
}

// "the minimal Happ config gets the complete routing and dns"
func TestMinimalConfigGetsCompleteRoutingAndDNS(t *testing.T) {
	out := Apply(config(t), bypass())
	assertJSON(t, `{
	  "domainStrategy": "IPIfNonMatch",
	  "rules": [
	    {"type": "field", "ip": ["8.8.8.8"], "outboundTag": "proxy"},
	    {"type": "field", "ip": ["77.88.8.8"], "outboundTag": "direct"},
	    {"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"},
	    {"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block"},
	    {"type": "field", "domain": ["domain:blocked.example"], "outboundTag": "proxy"},
	    {"type": "field", "ip": ["91.108.4.0/22"], "outboundTag": "proxy"},
	    {"type": "field", "domain": ["geosite:private", "geosite:category-ru"], "outboundTag": "direct"},
	    {"type": "field", "ip": ["geoip:private", "geoip:direct"], "outboundTag": "direct"}
	  ]}`, out["routing"])
	assertJSON(t, `{
	  "servers": [
	    {"address": "https://8.8.8.8/dns-query"},
	    {"address": "https://77.88.8.8/dns-query", "domains": ["geosite:private", "geosite:category-ru"], "skipFallback": true}
	  ],
	  "hosts": {"dns.panel.example": "8.8.4.4"}}`, out["dns"])
	// Inbounds and outbounds as they were: native replaces the inbounds and adds the dns outbound.
	assertJSON(t, mustJSON(t, config(t)["inbounds"]), out["inbounds"])
	assertJSON(t, mustJSON(t, config(t)["outbounds"]), out["outbounds"])
	if out["remarks"] != "Server A" {
		t.Errorf("remarks = %v", out["remarks"])
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// "the input config is not changed"
func TestInputConfigIsNotChanged(t *testing.T) {
	cfg := config(t)
	before := mustJSON(t, cfg)
	Apply(cfg, with(bypass(), func(p *Profile) { p.GlobalProxy = false }))
	if mustJSON(t, cfg) != before {
		t.Fatal("the input changed")
	}
}

// listOrder: the outbound tags of the profile's list rules, in order
// (resolver pins and the bittorrent rule skipped).
func listOrder(t *testing.T, p *Profile) []string {
	var out []string
	for _, r := range rulesOf(t, Apply(config(t), p))[3:] {
		kind := "all:"
		if _, ok := r["domain"]; ok {
			kind = "sites:"
		} else if _, ok := r["ip"]; ok {
			kind = "ip:"
		}
		out = append(out, kind+r["outboundTag"].(string))
	}
	return out
}

// "RouteOrder decides which list is checked first"
func TestRouteOrderDecides(t *testing.T) {
	cases := []struct {
		p    *Profile
		want []string
	}{
		{bypass(), []string{"sites:block", "sites:proxy", "ip:proxy", "sites:direct", "ip:direct"}},
		{with(bypass(), func(p *Profile) { p.RouteOrder = []Category{Direct, Proxy, Block} }),
			[]string{"sites:direct", "ip:direct", "sites:proxy", "ip:proxy", "sites:block"}},
		{with(bypass(), func(p *Profile) { p.RouteOrder = []Category{Proxy, Direct, Block} }),
			[]string{"sites:proxy", "ip:proxy", "sites:direct", "ip:direct", "sites:block"}},
		// An empty list gives no rule.
		{with(bypass(), func(p *Profile) { p.ProxySites, p.ProxyIP = nil, nil }),
			[]string{"sites:block", "sites:direct", "ip:direct"}},
	}
	for i, c := range cases {
		if got := listOrder(t, c.p); !reflect.DeepEqual(got, c.want) {
			t.Errorf("case %d: %v, want %v", i, got, c.want)
		}
	}
}

// "GlobalProxy decides where unmatched traffic goes"
func TestGlobalProxyDecidesTheDefault(t *testing.T) {
	// True, proxy first: the first outbound already is the default, no rule.
	for _, r := range rulesOf(t, Apply(config(t), bypass())) {
		if _, ok := r["network"]; ok {
			t.Fatal("a catch-all with the proxy first")
		}
	}
	// False: a catch-all to direct, last.
	off := rulesOf(t, Apply(config(t), with(bypass(), func(p *Profile) { p.GlobalProxy = false })))
	assertJSON(t, `{"type": "field", "network": "tcp,udp", "outboundTag": "direct"}`, off[len(off)-1])
	n := 0
	for _, r := range off {
		if _, ok := r["network"]; ok {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d catch-alls", n)
	}
	// True, but direct first in the config: a catch-all to the proxy.
	cfg := config(t)
	obs := cfg["outbounds"].([]any)
	obs[0], obs[1] = obs[1], obs[0]
	on := rulesOf(t, Apply(cfg, bypass()))
	assertJSON(t, `{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}`, on[len(on)-1])
}

// "outbounds are found by protocol when the tags differ"
func TestOutboundsFoundByProtocol(t *testing.T) {
	cfg := decodeConfig(t, `{"outbounds": [
	  {"tag": "vless-reality", "protocol": "vless"},
	  {"protocol": "freedom"},
	  {"tag": "blocked", "protocol": "blackhole"}
	]}`)
	out := Apply(cfg, bypass())
	obs := out["outbounds"].([]any)
	if len(obs) != 3 {
		t.Fatalf("%d outbounds", len(obs))
	}
	// The untagged freedom gets a tag a rule can name.
	if obs[1].(map[string]any)["tag"] != "direct" {
		t.Fatalf("freedom = %v", obs[1])
	}
	var tags []string
	for _, r := range rulesOf(t, out) {
		tags = append(tags, r["outboundTag"].(string))
	}
	if want := []string{"vless-reality", "direct", "blocked", "vless-reality", "vless-reality", "direct", "direct"}; !reflect.DeepEqual(tags, want) {
		t.Fatalf("tags = %v", tags)
	}
}

// "a missing blackhole or freedom is appended, never put first"
func TestMissingOutboundsAreAppended(t *testing.T) {
	cfg := decodeConfig(t, `{"outbounds": [{"tag": "proxy", "protocol": "vless"}]}`)
	out := Apply(cfg, with(bypass(), func(p *Profile) { p.GlobalProxy = false }))
	assertJSON(t, `[{"tag": "proxy", "protocol": "vless"}, {"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}]`, out["outbounds"])
	// Without block lists, no blackhole.
	if n := len(Apply(cfg, with(bypass(), func(p *Profile) { p.BlockSites = nil }))["outbounds"].([]any)); n != 2 {
		t.Errorf("%d outbounds without block lists", n)
	}
	// A tag is trusted over the protocol.
	tagged := decodeConfig(t, `{"outbounds": [{"tag": "proxy", "protocol": "vless"}, {"tag": "block", "protocol": "freedom"}]}`)
	o := Apply(tagged, bypass())
	r := rulesOf(t, o)
	if r[2]["outboundTag"] != "block" || r[1]["outboundTag"] != "direct" || len(o["outbounds"].([]any)) != 3 {
		t.Fatalf("rules %v, outbounds %v", r, o["outbounds"])
	}
}

// "DNS over UDP, resolver host names, hosts merged"
func TestDNSOverUDPHostNamesHostsMerged(t *testing.T) {
	p := with(bypass(), func(p *Profile) {
		p.RemoteDNS = &DNSServer{DoH, "https://dns.resolver.example/dns-query", "9.9.9.9"}
		p.DomesticDNS = &DNSServer{DoU, "", "77.88.8.1"}
		p.DNSHosts = []Host{{"a.example", "1.2.3.4"}}
	})
	cfg := config(t)
	d := cfg["dns"].(map[string]any)
	d["hosts"] = map[string]any{"a.example": "5.6.7.8", "b.example": "5.6.7.9"}
	d["queryStrategy"] = "UseIPv4"
	out := Apply(cfg, p)
	assertJSON(t, `{
	  "servers": [
	    {"address": "https://dns.resolver.example/dns-query"},
	    {"address": "77.88.8.1", "domains": ["geosite:private", "geosite:category-ru"], "skipFallback": true}
	  ],
	  "hosts": {"a.example": "1.2.3.4", "b.example": "5.6.7.9", "dns.resolver.example": "9.9.9.9"},
	  "queryStrategy": "UseIPv4"}`, out["dns"])
	r := rulesOf(t, out)
	assertJSON(t, `{"type": "field", "ip": ["9.9.9.9"], "outboundTag": "proxy"}`, r[0])
	assertJSON(t, `{"type": "field", "domain": ["full:dns.resolver.example"], "outboundTag": "proxy"}`, r[1])
	assertJSON(t, `{"type": "field", "ip": ["77.88.8.1"], "outboundTag": "direct"}`, r[2])
}

// "without a remote resolver the config's own servers stay"
func TestWithoutRemoteResolverOwnServersStay(t *testing.T) {
	out := Apply(config(t), with(bypass(), func(p *Profile) { p.RemoteDNS = nil }))
	assertJSON(t, `{"servers": ["1.1.1.1", "1.0.0.1",
	  {"address": "https://77.88.8.8/dns-query", "domains": ["geosite:private", "geosite:category-ru"], "skipFallback": true}],
	 "hosts": {"dns.panel.example": "8.8.4.4"}}`, out["dns"])
	// No direct sites: the domestic resolver would answer nothing, so it is left out.
	noDirect := Apply(config(t), with(bypass(), func(p *Profile) { p.DirectSites = nil }))
	if n := len(noDirect["dns"].(map[string]any)["servers"].([]any)); n != 1 {
		t.Errorf("%d servers", n)
	}
	// No resolver at all anywhere but the domestic one: it answers everything.
	bare := config(t)
	delete(bare, "dns")
	only := Apply(bare, with(bypass(), func(p *Profile) { p.RemoteDNS, p.DNSHosts = nil, nil }))
	assertJSON(t, `{"servers": [{"address": "https://77.88.8.8/dns-query"}]}`, only["dns"])
}

// "one address for both resolvers is pinned once, to the proxy"
func TestOneAddressPinnedOnce(t *testing.T) {
	r := rulesOf(t, Apply(config(t), with(bypass(), func(p *Profile) { p.DomesticDNS = &DNSServer{DoU, "", "8.8.8.8"} })))
	assertJSON(t, `{"type": "field", "ip": ["8.8.8.8"], "outboundTag": "proxy"}`, r[0])
	assertJSON(t, `{"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"}`, r[1])
}

// "geo files the result needs"
func TestGeoFilesTheResultNeeds(t *testing.T) {
	if got := sorted(RequiredGeoFiles(Apply(config(t), bypass()))); !reflect.DeepEqual(got, []string{"geoip.dat", "geosite.dat"}) {
		t.Errorf("files = %v", got)
	}
	if got := RequiredGeoFiles(config(t)); len(got) != 0 {
		t.Errorf("files of the plain config = %v", got)
	}
	ext := decodeConfig(t, `{"routing": {"rules": [{"ip": "ext:extra.dat:tg", "outboundTag": "proxy"}]},
	  "dns": {"hosts": {"geosite:ru-hosts": "1.1.1.1"}, "servers": [{"address": "1.1.1.1", "expectIPs": ["geoip:ru"]}]}}`)
	if got := sorted(RequiredGeoFiles(ext)); !reflect.DeepEqual(got, []string{"extra.dat", "geoip.dat", "geosite.dat"}) {
		t.Errorf("files = %v", got)
	}
}

// "a missing geo file degrades the profile instead of the connect"
func TestMissingGeoFileDegradesTheProfile(t *testing.T) {
	a := ApplyWithFiles(config(t), bypass(), []string{"geoip.dat"}, nil)
	if !reflect.DeepEqual(a.DroppedFiles, []string{"geosite.dat"}) || len(a.StillMissing) != 0 {
		t.Fatalf("dropped %v, still missing %v", a.DroppedFiles, a.StillMissing)
	}
	if got := RequiredGeoFiles(a.Config); !reflect.DeepEqual(got, []string{"geoip.dat"}) {
		t.Fatalf("files = %v", got)
	}
	// The geosite lists are gone, the rest stays; DNS: the domestic resolver had only geosite domains.
	var kinds []string
	for _, r := range rulesOf(t, a.Config)[3:] {
		k := "ip:"
		if _, ok := r["domain"]; ok {
			k = "sites:"
		}
		kinds = append(kinds, k+r["outboundTag"].(string))
	}
	if want := []string{"sites:proxy", "ip:proxy", "ip:direct"}; !reflect.DeepEqual(kinds, want) {
		t.Fatalf("rules = %v", kinds)
	}
	if n := len(a.Config["dns"].(map[string]any)["servers"].([]any)); n != 1 {
		t.Fatalf("%d servers", n)
	}

	none := ApplyWithFiles(config(t), bypass(), nil, nil)
	if !reflect.DeepEqual(sorted(none.DroppedFiles), []string{"geoip.dat", "geosite.dat"}) || len(RequiredGeoFiles(none.Config)) != 0 {
		t.Fatalf("none: dropped %v", none.DroppedFiles)
	}

	// A file the config's own rules read cannot be dropped: reported for the caller to refuse.
	cfg := config(t)
	routing := cfg["routing"].(map[string]any)
	routing["rules"] = append(routing["rules"].([]any), map[string]any{"ip": []any{"geoip:ru"}, "outboundTag": "direct"})
	if own := ApplyWithFiles(cfg, bypass(), nil, nil); !reflect.DeepEqual(own.StillMissing, []string{"geoip.dat"}) {
		t.Fatalf("still missing = %v", own.StillMissing)
	}

	all := ApplyWithFiles(config(t), bypass(), []string{"geoip.dat", "geosite.dat"}, nil)
	if len(all.DroppedFiles) != 0 || mustJSON(t, all.Config) != mustJSON(t, Apply(config(t), bypass())) {
		t.Fatal("all files: not the plain apply")
	}
}

// ── FakeDNS ───────────────────────────────────────────────────────────────
//
// These pin Happ's layout (defpackage/to9.java of the decompiled Happ APK:
// p() sniffing, f() pool and UseIP, d() the fakedns server; see fakedns.go),
// no longer our Android port's (HappRoutingTest's FakeDNS tests).

func applyWithFake(t *testing.T, cfg map[string]any, p *Profile, fake, ipv6 bool) map[string]any {
	return ApplyFake(cfg, p, fake, ipv6, 0)
}

// "FakeDNS off leaves inbounds, dns servers and no fakedns section"
// (HappRoutingTest; unchanged by the move to Happ's layout).
func TestFakeDNSOffLeavesInbounds(t *testing.T) {
	out := Apply(config(t), bypass())
	if _, ok := out["fakedns"]; ok {
		t.Fatal("a fakedns section")
	}
	if a := out["dns"].(map[string]any)["servers"].([]any)[0].(map[string]any)["address"]; a != "https://8.8.8.8/dns-query" {
		t.Fatalf("first server = %v", a)
	}
	if _, ok := out["inbounds"].([]any)[0].(map[string]any)["sniffing"]; ok {
		t.Fatal("sniffing added")
	}
	if ApplyWithFiles(config(t), bypass(), []string{"geoip.dat", "geosite.dat"}, nil).FakeDNS {
		t.Fatal("Applied.FakeDNS without FakeDNS")
	}
}

// to9.java d() + f() + p(): the exact dns, fakedns and sniffing.
func TestFakeDNSHappDNSFakednsSniffing(t *testing.T) {
	fake := with(bypass(), func(p *Profile) { p.FakeDNS = true })
	out := Apply(config(t), fake)
	// d(): fakedns first, domains = proxy sites then direct sites; e()'s
	// servers (ours, dnsSection) after it unchanged.
	assertJSON(t, `{
	  "servers": [
	    {"address": "fakedns", "domains": ["domain:blocked.example", "geosite:private", "geosite:category-ru"]},
	    {"address": "https://8.8.8.8/dns-query"},
	    {"address": "https://77.88.8.8/dns-query", "domains": ["geosite:private", "geosite:category-ru"], "skipFallback": true}
	  ],
	  "hosts": {"dns.panel.example": "8.8.4.4"}}`, out["dns"])
	// f(): listOf(FakednsBean()).
	assertJSON(t, `[{"ipPool": "198.18.0.0/15", "poolSize": 10000}]`, out["fakedns"])
	// p(): Happ's template sniffing plus fakedns.
	assertJSON(t, `[{"tag": "socks", "port": 10808, "protocol": "socks",
	  "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic", "fakedns"], "metadataOnly": false, "routeOnly": false}}]`, out["inbounds"])
	// f(): the direct freedom has no settings, so no UseIP (Happ skips it).
	assertJSON(t, `{"tag": "direct", "protocol": "freedom"}`, out["outbounds"].([]any)[1])
	// Routing as without FakeDNS.
	assertJSON(t, mustJSON(t, Apply(config(t), bypass())["routing"]), out["routing"])
	// The override wins over the profile, both ways.
	if _, ok := applyWithFake(t, config(t), fake, false, false)["fakedns"]; ok {
		t.Error("fakeDns=false still wrote fakedns")
	}
	if _, ok := applyWithFake(t, config(t), bypass(), true, false)["fakedns"]; !ok {
		t.Error("fakeDns=true wrote no fakedns")
	}
	if !ApplyWithFilesFake(config(t), bypass(), []string{"geoip.dat", "geosite.dat"}, nil, true, false, 0).FakeDNS {
		t.Error("Applied.FakeDNS false")
	}
	// No proxy or direct sites: domains empty, as Happ's empty list.
	bare := with(bypass(), func(p *Profile) { p.ProxySites, p.DirectSites = nil, nil })
	first := applyWithFake(t, config(t), bare, true, false)["dns"].(map[string]any)["servers"].([]any)[0]
	assertJSON(t, `{"address": "fakedns", "domains": []}`, first)
}

// to9.java f(): settings.domainStrategy = "UseIP" on outbounds with protocol
// "freedom" and tag "direct" (here: the outbound Apply routes direct to)
// whose settings exist; nothing else.
func TestFakeDNSUseIPOnTheDirectFreedom(t *testing.T) {
	outbounds := func(cfg map[string]any) []any { return cfg["outbounds"].([]any) }
	cfg := config(t)
	outs := outbounds(cfg)
	outs[1].(map[string]any)["settings"] = map[string]any{"DomainStrategy": "AsIs", "redirect": "127.0.0.1:1"}
	cfg["outbounds"] = append(outs, map[string]any{"tag": "freedom-2", "protocol": "freedom", "settings": map[string]any{}})
	out := outbounds(applyWithFake(t, cfg, bypass(), true, false))
	assertJSON(t, `{"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIP", "redirect": "127.0.0.1:1"}}`, out[1])
	assertJSON(t, `{"tag": "freedom-2", "protocol": "freedom", "settings": {}}`, out[3])

	// The provider's freedom under its own tag is Apply's direct: it gets it.
	own := decodeConfig(t, `{"outbounds": [{"tag": "proxy", "protocol": "vless"}, {"tag": "out-free", "protocol": "freedom", "settings": {}}],
	  "dns": {"servers": ["1.1.1.1"]}}`)
	out = outbounds(applyWithFake(t, own, bypass(), true, false))
	assertJSON(t, `{"tag": "out-free", "protocol": "freedom", "settings": {"domainStrategy": "UseIP"}}`, out[1])

	// A profile that routes nothing direct: Happ's literal tag "direct".
	global := with(bypass(), func(p *Profile) { p.DirectSites, p.DirectIP, p.DomesticDNS = nil, nil, nil })
	lit := decodeConfig(t, `{"outbounds": [{"tag": "proxy", "protocol": "vless"}, {"tag": "direct", "protocol": "freedom", "settings": {}}],
	  "dns": {"servers": ["1.1.1.1"]}}`)
	out = outbounds(applyWithFake(t, lit, global, true, false))
	assertJSON(t, `{"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIP"}}`, out[1])

	// Without FakeDNS nothing is touched.
	out = outbounds(Apply(own, bypass()))
	assertJSON(t, `{"tag": "out-free", "protocol": "freedom", "settings": {}}`, out[1])
}

// to9.java p(): the tun's sniffing is Happ's own, never the provider's.
func TestFakeDNSReplacesTheProvidersSniffing(t *testing.T) {
	cfg := config(t)
	ins := cfg["inbounds"].([]any)
	ins[0].(map[string]any)["Sniffing"] = map[string]any{
		"enabled": true, "destOverride": []any{"http", "TLS"},
		"routeOnly": true, "metadataOnly": true, "domainsExcluded": []any{"courier.push.apple.com"},
	}
	cfg["inbounds"] = append(ins, map[string]any{"tag": "api", "protocol": "dokodemo-door"})
	out := applyWithFake(t, cfg, bypass(), true, false)["inbounds"].([]any)
	happ := `{"enabled": true, "destOverride": ["http", "tls", "quic", "fakedns"], "metadataOnly": false, "routeOnly": false}`
	first := out[0].(map[string]any)
	assertJSON(t, happ, first["sniffing"])
	if _, ok := first["Sniffing"]; ok {
		t.Error("two spellings")
	}
	assertJSON(t, happ, out[1].(map[string]any)["sniffing"])
}

// A config without inbounds, IPv6 (ours), the pool size, a provider's own
// fakedns, no real resolver.
func TestFakeDNSWithoutInboundsIPv6PoolNoResolver(t *testing.T) {
	bare := config(t)
	delete(bare, "inbounds")
	out := applyWithFake(t, bare, bypass(), true, true)
	assertJSON(t, `[{"protocol": "tun", "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic", "fakedns"], "metadataOnly": false, "routeOnly": false}}]`, out["inbounds"])
	// IPv6: ours, Happ's 10000 split.
	assertJSON(t, `[{"ipPool": "198.18.0.0/15", "poolSize": 5000}, {"ipPool": "2001:2::/48", "poolSize": 5000}]`, out["fakedns"])
	for size, want := range map[int]string{
		-1:      `[{"ipPool": "198.18.0.0/15", "poolSize": 10000}]`,
		4096:    `[{"ipPool": "198.18.0.0/15", "poolSize": 4096}]`,
		1000000: `[{"ipPool": "198.18.0.0/15", "poolSize": 65535}]`,
	} {
		assertJSON(t, want, ApplyFake(config(t), bypass(), true, false, size)["fakedns"])
	}
	// The provider's own fakedns entry and pool give way to Happ's.
	own := config(t)
	own["fakedns"] = map[string]any{"ipPool": "10.99.0.0/16", "poolSize": 10}
	own["dns"].(map[string]any)["servers"] = []any{"fakedns", "1.1.1.1"}
	noRemote := applyWithFake(t, own, with(bypass(), func(p *Profile) { p.RemoteDNS = nil }), true, false)
	assertJSON(t, `[{"address": "fakedns", "domains": ["domain:blocked.example", "geosite:private", "geosite:category-ru"]}, "1.1.1.1",
	  {"address": "https://77.88.8.8/dns-query", "domains": ["geosite:private", "geosite:category-ru"], "skipFallback": true}]`,
		noRemote["dns"].(map[string]any)["servers"])
	assertJSON(t, `[{"ipPool": "198.18.0.0/15", "poolSize": 10000}]`, noRemote["fakedns"])
	// No resolver at all to keep behind it: not applied.
	none := config(t)
	delete(none, "dns")
	p := with(bypass(), func(p *Profile) { p.RemoteDNS, p.DomesticDNS = nil, nil })
	a := ApplyWithFilesFake(none, p, []string{"geoip.dat", "geosite.dat"}, nil, true, false, 0)
	if a.FakeDNS {
		t.Error("Applied.FakeDNS without a resolver")
	}
	if _, ok := a.Config["fakedns"]; ok {
		t.Error("a fakedns section without a resolver")
	}
}

// An entry Apply dropped (its geo file is missing) is not in fakedns's
// domains either.
func TestFakeDNSDomainsAfterDrops(t *testing.T) {
	a := ApplyWithFilesFake(config(t), bypass(), []string{"geoip.dat"}, nil, true, false, 0)
	if !a.FakeDNS || !slices.Contains(a.DroppedFiles, "geosite.dat") {
		t.Fatalf("applied %v, dropped %v", a.FakeDNS, a.DroppedFiles)
	}
	assertJSON(t, `{"address": "fakedns", "domains": ["domain:blocked.example"]}`, a.Config["dns"].(map[string]any)["servers"].([]any)[0])
}

// The server's own FakeDNS (ConfigHasFakeDNS): the rule.
func TestConfigHasFakeDNS(t *testing.T) {
	for js, want := range map[string]bool{
		`{"dns": {"servers": ["1.1.1.1", "fakedns"]}}`:                                             true,
		`{"dns": {"servers": [" FakeDNS "]}}`:                                                      true,
		`{"dns": {"servers": [{"address": "FAKEDNS", "domains": ["x.example"]}]}}`:                 true,
		`{"DNS": {"Servers": [{"Address": "fakedns"}]}}`:                                           true,
		`{"dns": {"servers": ["1.1.1.1"]}}`:                                                        false,
		`{"dns": {"servers": ["fakedns+others", "fakedns.example", "https://fakedns/dns-query"]}}`: false,
		`{"dns": {"servers": [{"addr": "fakedns"}]}}`:                                              false,
		`{"dns": {"servers": "fakedns"}}`:                                                          false,
		// A pool and fakedns sniffing without the server hand out nothing.
		`{"fakedns": {"ipPool": "198.18.0.0/15", "poolSize": 65535}, "inbounds": [{"sniffing": {"enabled": true, "destOverride": ["fakedns"]}}], "dns": {"servers": ["1.1.1.1"]}}`: false,
		`{}`: false,
	} {
		if got := ConfigHasFakeDNS(decodeConfig(t, js)); got != want {
			t.Errorf("%s: %v, want %v", js, got, want)
		}
	}
}

// providerFakeDNS is testConfig as the panel of 2026-12-13 sent it: FakeDNS
// on in the server's config (server with domains of its own, a 65535 pool,
// fakedns sniffing), the profile's flag off.
func providerFakeDNS(t *testing.T) map[string]any {
	cfg := config(t)
	cfg["fakedns"] = map[string]any{"ipPool": "198.18.0.0/15", "poolSize": 65535}
	cfg["dns"].(map[string]any)["servers"] = []any{
		map[string]any{"address": "fakedns", "domains": []any{"domain:streaming.example"}, "skipFallback": true},
		"1.1.1.1", "1.0.0.1"}
	cfg["inbounds"].([]any)[0].(map[string]any)["sniffing"] = map[string]any{"enabled": true, "destOverride": []any{"fakedns", "http", "tls", "quic"}, "routeOnly": false}
	return cfg
}

// Profile off, the server's FakeDNS on: on, in Happ's layout; the
// provider's own fakedns entry (and its domains) replaced.
func TestFakeDNSFromTheConfig(t *testing.T) {
	a := ApplyWithFiles(providerFakeDNS(t), bypass(), []string{"geoip.dat", "geosite.dat"}, nil)
	if !a.FakeDNS || !a.FakeDNSFromConfig {
		t.Fatalf("applied %v, from config %v", a.FakeDNS, a.FakeDNSFromConfig)
	}
	assertJSON(t, `[
	    {"address": "fakedns", "domains": ["domain:blocked.example", "geosite:private", "geosite:category-ru"]},
	    {"address": "https://8.8.8.8/dns-query"},
	    {"address": "https://77.88.8.8/dns-query", "domains": ["geosite:private", "geosite:category-ru"], "skipFallback": true}
	  ]`, a.Config["dns"].(map[string]any)["servers"])
	assertJSON(t, `[{"ipPool": "198.18.0.0/15", "poolSize": 10000}]`, a.Config["fakedns"])
	assertJSON(t, `{"enabled": true, "destOverride": ["http", "tls", "quic", "fakedns"], "metadataOnly": false, "routeOnly": false}`,
		a.Config["inbounds"].([]any)[0].(map[string]any)["sniffing"])
	// Apply agrees with ApplyWithFiles.
	assertJSON(t, mustJSON(t, a.Config), Apply(providerFakeDNS(t), bypass()))

	// Profile on and the server's on: the same config, both reported.
	on := ApplyWithFiles(providerFakeDNS(t), with(bypass(), func(p *Profile) { p.FakeDNS = true }), []string{"geoip.dat", "geosite.dat"}, nil)
	if !on.FakeDNS || !on.FakeDNSFromConfig {
		t.Fatalf("applied %v, from config %v", on.FakeDNS, on.FakeDNSFromConfig)
	}
	assertJSON(t, mustJSON(t, a.Config), on.Config)

	// Only a profile's FakeDNS: not from the config.
	if p := ApplyWithFiles(config(t), with(bypass(), func(p *Profile) { p.FakeDNS = true }), []string{"geoip.dat", "geosite.dat"}, nil); !p.FakeDNS || p.FakeDNSFromConfig {
		t.Fatalf("applied %v, from config %v", p.FakeDNS, p.FakeDNSFromConfig)
	}
}

// Both off: no FakeDNS. A pool and fakedns sniffing the server carries
// without its fakedns server are left as they are: they hand out nothing (the
// pool is never filled without the server, an empty LRU costs next to
// nothing, and fakedns sniffing on a real address finds no fake one), and
// xrayconf.Prepare caps the pool anyway.
func TestFakeDNSBothOffLeavesTheLeftovers(t *testing.T) {
	cfg := providerFakeDNS(t)
	cfg["dns"].(map[string]any)["servers"] = []any{"1.1.1.1"}
	a := ApplyWithFiles(cfg, bypass(), []string{"geoip.dat", "geosite.dat"}, nil)
	if a.FakeDNS || a.FakeDNSFromConfig {
		t.Fatalf("applied %v, from config %v", a.FakeDNS, a.FakeDNSFromConfig)
	}
	assertJSON(t, `{"ipPool": "198.18.0.0/15", "poolSize": 65535}`, a.Config["fakedns"])
	assertJSON(t, `{"enabled": true, "destOverride": ["fakedns", "http", "tls", "quic"], "routeOnly": false}`,
		a.Config["inbounds"].([]any)[0].(map[string]any)["sniffing"])
	for _, s := range a.Config["dns"].(map[string]any)["servers"].([]any) {
		if isFakeDNSServer(s) {
			t.Fatal("a fakedns server")
		}
	}
}

// "geo codes the result and a subscription need"
func TestGeoCodesTheResultAndASubscriptionNeed(t *testing.T) {
	want := CodeMap{"geosite.dat": {"CATEGORY-ADS-ALL", "PRIVATE", "CATEGORY-RU"}, "geoip.dat": {"PRIVATE", "DIRECT"}}
	if got := RequiredGeoCodes(Apply(config(t), bypass())); !sameCodes(got, want) {
		t.Errorf("codes = %v", got)
	}
	body := `[{"routing": {"rules": [{"ip": ["geoip:!ru", "ext:extra.dat:tg"], "outboundTag": "direct"}]}},
	  {"dns": {"servers": [{"address": "1.1.1.1", "domains": ["geosite:google@cn"]}]}}, 7]`
	if got := SubscriptionGeoCodes(body); !sameCodes(got, CodeMap{"geoip.dat": {"RU"}, "extra.dat": {"TG"}, "geosite.dat": {"GOOGLE"}}) {
		t.Errorf("subscription codes = %v", got)
	}
	if got := SubscriptionGeoCodes("vless://not-json"); len(got) != 0 {
		t.Errorf("codes of a non-JSON body = %v", got)
	}
}

// "a code missing from its file drops just its entries"
func TestCodeMissingFromItsFileDropsJustItsEntries(t *testing.T) {
	codes := map[string]FileCodes{
		"geosite.dat": {Asked: []string{"CATEGORY-ADS-ALL", "PRIVATE", "CATEGORY-RU"}, Found: []string{"PRIVATE", "CATEGORY-ADS-ALL"}},
		"geoip.dat":   {Asked: []string{"PRIVATE", "DIRECT"}},
	}
	both := []string{"geoip.dat", "geosite.dat"}
	a := ApplyWithFiles(config(t), bypass(), both, codes)
	if !sameCodes(a.DroppedCodes, CodeMap{"geosite.dat": {"CATEGORY-RU"}}) || len(a.StillMissingCodes) != 0 {
		t.Fatalf("dropped %v, still missing %v", a.DroppedCodes, a.StillMissingCodes)
	}
	r := rulesOf(t, a.Config)
	assertJSON(t, `{"type": "field", "domain": ["geosite:private"], "outboundTag": "direct"}`, r[len(r)-2])
	// geoip.dat's codes are unknown: its entries stay.
	assertJSON(t, `{"type": "field", "ip": ["geoip:private", "geoip:direct"], "outboundTag": "direct"}`, r[len(r)-1])
	// The domestic resolver's domains lose it too.
	assertJSON(t, `["geosite:private"]`, a.Config["dns"].(map[string]any)["servers"].([]any)[1].(map[string]any)["domains"])

	// A code the server's own rules need and the file lacks: reported, not dropped.
	cfg := config(t)
	routing := cfg["routing"].(map[string]any)
	routing["rules"] = append(routing["rules"].([]any), map[string]any{"domain": []any{"geosite:category-ru"}, "outboundTag": "direct"})
	if own := ApplyWithFiles(cfg, bypass(), both, codes); !sameCodes(own.StillMissingCodes, CodeMap{"geosite.dat": {"CATEGORY-RU"}}) {
		t.Fatalf("still missing codes = %v", own.StillMissingCodes)
	}

	// Nothing known: as without codes.
	unknown := ApplyWithFiles(config(t), bypass(), both, nil)
	if len(unknown.DroppedCodes) != 0 || mustJSON(t, unknown.Config) != mustJSON(t, Apply(config(t), bypass())) {
		t.Fatal("unknown codes: not the plain apply")
	}
}

// "a config without outbounds is left as it is"
func TestConfigWithoutOutboundsIsLeftAsItIs(t *testing.T) {
	cfg := decodeConfig(t, `{"outbounds": []}`)
	if mustJSON(t, Apply(cfg, bypass())) != mustJSON(t, cfg) {
		t.Fatal("changed")
	}
}
