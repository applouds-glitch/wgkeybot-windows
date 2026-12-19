// wgkeybot (not upstream).

package happrouting

import (
	"bytes"
	"encoding/base64"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Ported from ui/src/test/java/com/wireguard/android/xray/HappRoutingProfileTest.kt;
// each test names its Kotlin original.

// bypassJSON is modelled on the profile seen live on 2026-12-11 (made-up hosts).
func bypassJSON() *jo {
	return obj(
		"Name", "Bypass RU",
		"GlobalProxy", true,
		"RouteOrder", "block-proxy-direct",
		"RemoteDNSType", "DoH",
		"RemoteDNSDomain", "https://8.8.8.8/dns-query",
		"RemoteDNSIP", "8.8.8.8",
		"DomesticDNSType", "DoH",
		"DomesticDNSDomain", "https://77.88.8.8/dns-query",
		"DomesticDNSIP", "77.88.8.8",
		"Geoipurl", "https://cdn.panel.example/geo/geoip.dat",
		"Geositeurl", "https://cdn.panel.example/geo/geosite.dat",
		"LastUpdated", 1765400000,
		"DnsHosts", obj("dns.panel.example", "8.8.4.4"),
		"DirectSites", strs("geosite:private", "geosite:category-ru"),
		"DirectIp", strs("geoip:private", "geoip:direct"),
		"ProxySites", strs("domain:blocked.example"),
		"ProxyIp", strs(),
		"BlockSites", strs("geosite:category-ads-all"),
		"BlockIp", strs(),
		"DomainStrategy", "IPIfNonMatch",
		"FakeDNS", false,
		"UseChunkFiles", true,
	)
}

func parseJo(o *jo) *Profile { return FromJSON(o.String()) }

func i64(n int64) *int64 { return &n }

// "the live key set parses into every field"
func TestLiveKeySetParsesIntoEveryField(t *testing.T) {
	p := FromHeader(addHeader(bypassJSON().String()))
	if p == nil {
		t.Fatal("not parsed")
	}
	want := &Profile{
		Name:           "Bypass RU",
		GlobalProxy:    true,
		RouteOrder:     []Category{Block, Proxy, Direct},
		RemoteDNS:      &DNSServer{DoH, "https://8.8.8.8/dns-query", "8.8.8.8"},
		DomesticDNS:    &DNSServer{DoH, "https://77.88.8.8/dns-query", "77.88.8.8"},
		GeoIPURL:       "https://cdn.panel.example/geo/geoip.dat",
		GeoSiteURL:     "https://cdn.panel.example/geo/geosite.dat",
		LastUpdated:    i64(1765400000),
		DNSHosts:       []Host{{"dns.panel.example", "8.8.4.4"}},
		DirectSites:    []string{"geosite:private", "geosite:category-ru"},
		DirectIP:       []string{"geoip:private", "geoip:direct"},
		ProxySites:     []string{"domain:blocked.example"},
		ProxyIP:        []string{},
		BlockSites:     []string{"geosite:category-ads-all"},
		BlockIP:        []string{},
		DomainStrategy: "IPIfNonMatch",
		FakeDNS:        false,
		UseChunkFiles:  true,
	}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("got  %#v\nwant %#v", p, want)
	}
}

// "both verbs, both alphabets, with and without padding"
func TestBothVerbsBothAlphabetsPadding(t *testing.T) {
	// A Name with '?' and '>' makes the standard and URL-safe encodings differ.
	js := bypassJSON().put("Name", "Bypass RU ??>>").String()
	if base64.StdEncoding.EncodeToString([]byte(js)) == base64.URLEncoding.EncodeToString([]byte(js)) {
		t.Fatal("the test must exercise both alphabets")
	}
	for _, verb := range []string{"add", "onadd", "ADD", "OnAdd"} {
		for _, urlSafe := range []bool{false, true} {
			for _, pad := range []bool{false, true} {
				p := FromHeader(header(js, verb, urlSafe, pad))
				if p == nil || p.Name != "Bypass RU ??>>" {
					t.Errorf("%s %v %v: %v", verb, urlSafe, pad, p)
				}
			}
		}
	}
	// Surrounding spaces, a trailing slash, percent-escaped padding, wrapped lines.
	h := addHeader(js)
	if FromHeader("  "+h+"/  ") == nil {
		t.Error("spaces and slash")
	}
	if FromHeader(strings.ReplaceAll(h, "=", "%3D")) == nil {
		t.Error("percent-escaped padding")
	}
	// Java's MIME encoder: 76-character lines joined by \r\n.
	std := base64.StdEncoding.EncodeToString([]byte(js))
	var mime strings.Builder
	for i := 0; i < len(std); i += 76 {
		if i > 0 {
			mime.WriteString("\r\n")
		}
		mime.WriteString(std[i:min(i+76, len(std))])
	}
	if FromHeader("happ://routing/onadd/"+mime.String()) == nil {
		t.Error("MIME lines")
	}
}

// "garbage is null, never an exception"
func TestGarbageIsNil(t *testing.T) {
	good := addHeader(bypassJSON().String())
	b64 := good[strings.LastIndexByte(good, '/')+1:]
	enc := func(b []byte) string { return "happ://routing/add/" + base64.StdEncoding.EncodeToString(b) }
	for _, v := range []string{
		"", "   ", "happ://routing/add/", "happ://routing/add", "happ://routing/off",
		"happ://routing/delete/" + b64, "vless://" + b64, "https://panel.example/" + b64,
		"happ://routing/add/!!!!", "happ://routing/add/" + b64 + "A", "happ://routing/add/" + b64[:len(b64)-1] + "===",
		enc([]byte("not json")),
		enc([]byte("[1,2]")),
		enc([]byte{0x7b, 0xff, 0x7d}),
		enc([]byte(strings.Repeat("[", 60_000))),
	} {
		if p := FromHeader(v); p != nil {
			t.Errorf("%.60q parsed", v)
		}
	}
}

// "the decoded size is capped at 64 KiB"
func TestDecodedSizeIsCapped(t *testing.T) {
	base := bypassJSON().put("Pad", "").String()
	fits := bypassJSON().put("Pad", strings.Repeat("x", MaxDecodedBytes-len(base))).String()
	if len(fits) != MaxDecodedBytes {
		t.Fatalf("fits is %d bytes", len(fits))
	}
	if FromHeader(addHeader(fits)) == nil {
		t.Error("64 KiB exactly is refused")
	}
	over := bypassJSON().put("Pad", strings.Repeat("x", MaxDecodedBytes-len(base)+1)).String()
	if FromHeader(addHeader(over)) != nil {
		t.Error("past 64 KiB is accepted")
	}
	// Far past the cap is refused before decoding.
	if FromHeader("happ://routing/add/"+strings.Repeat("A", 10_000_000)) != nil {
		t.Error("10 MB accepted")
	}
}

// "routing off is recognised"
func TestRoutingOffIsRecognised(t *testing.T) {
	if !HeaderTurnsOff("happ://routing/off") || !HeaderTurnsOff(" HAPP://routing/off/ ") {
		t.Error("off not recognised")
	}
	if HeaderTurnsOff(addHeader(bypassJSON().String())) || HeaderTurnsOff("") {
		t.Error("off recognised where it is not")
	}
}

// "base64 decoding matches the JDK for every length"
func TestBase64MatchesTheLibraryForEveryLength(t *testing.T) {
	for n := 0; n <= 40; n++ {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i*37 + 11)
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			got, ok := decodeBase64(enc.EncodeToString(b), 1024)
			if !ok || !bytes.Equal(got, b) {
				t.Errorf("len %d", n)
			}
		}
	}
	for _, s := range []string{"AAAAA", "AA=A"} {
		if _, ok := decodeBase64(s, 1024); ok {
			t.Errorf("%s decoded", s)
		}
	}
	if _, ok := decodeBase64("AAAA", 2); ok {
		t.Error("past the cap decoded")
	}
}

// "entries are trimmed, deduplicated, and the unusable ones dropped"
func TestEntriesTrimmedDedupedDropped(t *testing.T) {
	o := bypassJSON().
		put("DirectSites", []any{
			" geosite:private ", "geosite:private", "", 42, jnull,
			"full:a.example", "regexp:^a(", `regexp:^ok\.example$`, "ext:../etc/passwd:x", "ext:my.dat:tag",
			"ext:my.dat:", "has space.example", strings.Repeat("x", MaxEntryLength+1), "geosite:bad tag",
			"keyword:", "plain.example",
		}).
		put("DirectIp", strs(
			"geoip:private", "geoip:!ru", "10.0.0.0/8", "fd00::/8", "1.2.3.4", "::1", "300.1.1.1", "1.2.3.4/33",
			"example.com", "fd00::/129", "ext:ip.dat:ru", "01.2.3.4",
		))
	p := parseJo(o)
	if want := []string{"geosite:private", "full:a.example", `regexp:^ok\.example$`, "ext:my.dat:tag", "plain.example"}; !reflect.DeepEqual(p.DirectSites, want) {
		t.Errorf("DirectSites = %q", p.DirectSites)
	}
	if want := []string{"geoip:private", "geoip:!ru", "10.0.0.0/8", "fd00::/8", "1.2.3.4", "::1", "ext:ip.dat:ru"}; !reflect.DeepEqual(p.DirectIP, want) {
		t.Errorf("DirectIp = %q", p.DirectIP)
	}
	// 42, null, the bad regexp, the path, the empty ext tag, the space, the
	// long one, the bad tag, the empty keyword; then 300.1.1.1, /33, the
	// name, /129 and the leading zero.
	if p.DroppedEntries != 14 {
		t.Errorf("dropped = %d, want 14", p.DroppedEntries)
	}
}

// Not in Kotlin. DEVIATION: regexps are checked with Go's RE2 (what Xray
// compiles them with), not java.util.regex. A lookahead (Java takes it, RE2
// and so Xray refuse it: routing_profile_test.go in xrayconf) is dropped here
// instead of making Xray refuse the whole config; a named group in Go's
// (?P<x>) form, which Java refuses, is kept.
func TestRegexpsAreCheckedAsXrayCompilesThem(t *testing.T) {
	p := parseJo(bypassJSON().put("ProxySites", strs(`regexp:^(?=ads)\w+\.example$`, `regexp:^(?P<x>a)\.example$`)))
	if !reflect.DeepEqual(p.ProxySites, []string{`regexp:^(?P<x>a)\.example$`}) || p.DroppedEntries != 1 {
		t.Fatalf("ProxySites = %q, dropped %d", p.ProxySites, p.DroppedEntries)
	}
}

// "a list past the count cap refuses the profile"
func TestListPastTheCapRefusesTheProfile(t *testing.T) {
	many := make([]any, 0, MaxEntries+1)
	for i := 0; i <= MaxEntries; i++ {
		many = append(many, "full:h"+itoa(i)+".example")
	}
	if parseJo(bypassJSON().put("ProxySites", many)) != nil {
		t.Error("past the cap accepted")
	}
	p := parseJo(bypassJSON().put("ProxySites", many[1:]))
	if p == nil || len(p.ProxySites) != MaxEntries {
		t.Error("the cap itself refused")
	}
}

// "a list that is not an array is empty"
func TestListThatIsNotAnArrayIsEmpty(t *testing.T) {
	p := parseJo(bypassJSON().put("BlockSites", "geosite:ads"))
	if len(p.BlockSites) != 0 || p.DroppedEntries != 1 {
		t.Fatalf("BlockSites = %q, dropped %d", p.BlockSites, p.DroppedEntries)
	}
}

// "URLs must be https"
func TestURLsMustBeHTTPS(t *testing.T) {
	p := parseJo(bypassJSON().put("Geoipurl", "http://cdn.panel.example/geoip.dat").
		put("Geositeurl", "https://user@cdn.panel.example/geosite.dat"))
	if p.GeoIPURL != "" || p.GeoSiteURL != "" || p.DroppedEntries != 2 {
		t.Fatalf("urls kept, dropped %d", p.DroppedEntries)
	}
	if !isHTTPSURL("https://[2001:db8::1]:8443/dns-query") {
		t.Error("IPv6 URL refused")
	}
	for _, bad := range []string{"https://a.example:0/x", "https:///x", "ftp://a.example/x"} {
		if isHTTPSURL(bad) {
			t.Errorf("%s accepted", bad)
		}
	}
}

// "DNS servers need a valid IP or DoH URL"
func TestDNSServersNeedAValidIPOrDoHURL(t *testing.T) {
	// DoH with an http URL falls back to DoU on the IP.
	if p := parseJo(bypassJSON().put("RemoteDNSDomain", "http://8.8.8.8/dns-query")); !reflect.DeepEqual(p.RemoteDNS, &DNSServer{DoU, "", "8.8.8.8"}) {
		t.Errorf("remote = %+v", p.RemoteDNS)
	}
	// DoH with a name and no IP stays DoH.
	if q := parseJo(bypassJSON().put("RemoteDNSDomain", "https://dns.panel.example/dns-query").put("RemoteDNSIP", "")); !reflect.DeepEqual(q.RemoteDNS, &DNSServer{DoH, "https://dns.panel.example/dns-query", ""}) {
		t.Errorf("remote = %+v", q.RemoteDNS)
	}
	// DoU with a name for an IP: no server.
	r := parseJo(bypassJSON().put("DomesticDNSType", "DoU").put("DomesticDNSIP", "dns.panel.example"))
	if r.DomesticDNS != nil || r.DroppedEntries != 1 {
		t.Errorf("domestic = %+v, dropped %d", r.DomesticDNS, r.DroppedEntries)
	}
	// An unknown type is DoU (Happ's default).
	if s := parseJo(bypassJSON().put("DomesticDNSType", "DoT")); !reflect.DeepEqual(s.DomesticDNS, &DNSServer{DoU, "", "77.88.8.8"}) {
		t.Errorf("domestic = %+v", s.DomesticDNS)
	}
	// IPv6.
	if u := parseJo(bypassJSON().put("RemoteDNSType", "DoU").put("RemoteDNSIP", "2001:4860:4860::8888")); u.RemoteDNS == nil || u.RemoteDNS.IP != "2001:4860:4860::8888" {
		t.Errorf("remote = %+v", u.RemoteDNS)
	}
}

// "DnsHosts keeps names to IP literals only"
func TestDNSHostsKeepsNamesToIPLiteralsOnly(t *testing.T) {
	hosts := obj("a.example", "1.1.1.1", "b.example", "b-alias.example",
		"c.example", strs("1.1.1.1"), "bad key", "1.1.1.1", "geosite:ru-hosts", "::1")
	p := parseJo(bypassJSON().put("DnsHosts", hosts))
	if want := []Host{{"a.example", "1.1.1.1"}, {"geosite:ru-hosts", "::1"}}; !reflect.DeepEqual(p.DNSHosts, want) || p.DroppedEntries != 3 {
		t.Fatalf("hosts = %v, dropped %d", p.DNSHosts, p.DroppedEntries)
	}
}

// "booleans, times, orders and strategies in their accepted spellings"
func TestAcceptedSpellings(t *testing.T) {
	p := parseJo(bypassJSON().put("GlobalProxy", "false").put("FakeDNS", "TRUE").put("UseChunkFiles", "nope").
		put("LastUpdated", "1765400001").put("RouteOrder", "Direct-Proxy-Block").put("DomainStrategy", "ipondemand"))
	if p.GlobalProxy || !p.FakeDNS || !p.UseChunkFiles || *p.LastUpdated != 1765400001 ||
		!reflect.DeepEqual(p.RouteOrder, []Category{Direct, Proxy, Block}) || p.DomainStrategy != "IPOnDemand" {
		t.Fatalf("got %#v", p)
	}
	if parseJo(bypassJSON().put("LastUpdated", "")).LastUpdated != nil {
		t.Error(`LastUpdated "" is a time`)
	}
	if parseJo(bypassJSON().put("LastUpdated", -5)).LastUpdated != nil {
		t.Error("LastUpdated -5 is a time")
	}
	if lu := parseJo(bypassJSON().put("LastUpdated", jsonRaw("1765400000.0"))).LastUpdated; lu == nil || *lu != 1765400000 {
		t.Error("LastUpdated 1765400000.0")
	}
	if s := parseJo(bypassJSON().put("DomainStrategy", "UseIP")).DomainStrategy; s != "IPIfNonMatch" {
		t.Errorf("UseIP → %s", s)
	}
	for _, bad := range []string{"block-proxy", "block-block-direct", "block-proxy-direct-x", "", "random"} {
		if o := parseJo(bypassJSON().put("RouteOrder", bad)).RouteOrder; !reflect.DeepEqual(o, DefaultOrder) {
			t.Errorf("%q → %v", bad, o)
		}
	}
	// Missing keys take Happ's defaults.
	bare := FromJSON("{}")
	if !bare.GlobalProxy || !reflect.DeepEqual(bare.RouteOrder, DefaultOrder) || bare.RemoteDNS != nil ||
		bare.GeoIPURL != "" || bare.DomainStrategy != "IPIfNonMatch" || bare.FakeDNS || !bare.UseChunkFiles {
		t.Fatalf("bare = %#v", bare)
	}
}

// jsonRaw is a number written as is.
type jsonRaw string

func (r jsonRaw) MarshalJSON() ([]byte, error) { return []byte(r), nil }

// "unknown keys are ignored"
func TestUnknownKeysAreIgnored(t *testing.T) {
	if !reflect.DeepEqual(parseJo(bypassJSON()), parseJo(bypassJSON().put("Future", obj("x", 1)))) {
		t.Fatal("an unknown key changed the profile")
	}
}

// "toJson round-trips"
func TestJSONRoundTrips(t *testing.T) {
	p := parseJo(bypassJSON().put("GlobalProxy", "false").put("RouteOrder", "proxy-direct-block"))
	if !reflect.DeepEqual(p, FromJSON(p.JSON())) {
		t.Errorf("round trip:\n%#v\n%#v", p, FromJSON(p.JSON()))
	}
	bare := FromJSON("{}")
	if !reflect.DeepEqual(bare, FromJSON(bare.JSON())) {
		t.Error("bare round trip")
	}
	if FromJSON("") != nil || FromJSON("{") != nil {
		t.Error("garbage parsed")
	}
}

// Not in Kotlin: the canonical JSON's key order is the Kotlin toJson's (it
// feeds the id), and DnsHosts keeps the panel's order.
func TestJSONKeyOrder(t *testing.T) {
	p := parseJo(bypassJSON().put("DnsHosts", obj("z.example", "1.1.1.1", "a.example", "2.2.2.2")))
	want := `{"Name":"Bypass RU","GlobalProxy":true,"RouteOrder":"block-proxy-direct",` +
		`"RemoteDNSType":"DoH","RemoteDNSDomain":"https://8.8.8.8/dns-query","RemoteDNSIP":"8.8.8.8",` +
		`"DomesticDNSType":"DoH","DomesticDNSDomain":"https://77.88.8.8/dns-query","DomesticDNSIP":"77.88.8.8",` +
		`"Geoipurl":"https://cdn.panel.example/geo/geoip.dat","Geositeurl":"https://cdn.panel.example/geo/geosite.dat",` +
		`"LastUpdated":1765400000,"DnsHosts":{"z.example":"1.1.1.1","a.example":"2.2.2.2"},` +
		`"DirectSites":["geosite:private","geosite:category-ru"],"DirectIp":["geoip:private","geoip:direct"],` +
		`"ProxySites":["domain:blocked.example"],"ProxyIp":[],"BlockSites":["geosite:category-ads-all"],"BlockIp":[],` +
		`"DomainStrategy":"IPIfNonMatch","FakeDNS":false,"UseChunkFiles":true}`
	if got := p.JSON(); got != want {
		t.Fatalf("JSON =\n%s\nwant\n%s", got, want)
	}
}

// "toString prints no entry and no URL"
func TestStringPrintsNoEntryAndNoURL(t *testing.T) {
	p := parseJo(bypassJSON())
	for _, text := range []string{p.String(), p.Summary()} {
		for _, secret := range []string{"category-ru", "blocked.example", "panel.example", "8.8.4.4", "https"} {
			if strings.Contains(text, secret) {
				t.Errorf("%q holds %q", text, secret)
			}
		}
		if !strings.Contains(text, "Bypass RU") {
			t.Errorf("%q lacks the name", text)
		}
	}
}

// "IP literals"
func TestIPLiterals(t *testing.T) {
	for _, ok := range []string{"0.0.0.0", "255.255.255.255", "::", "::1", "1::", "2001:db8::1", "fe80:0:0:0:0:0:0:1", "::ffff:1.2.3.4", "1:2:3:4:5:6:7:8"} {
		if !IsIPLiteral(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "1.2.3", "1.2.3.4.5", "256.1.1.1", "01.1.1.1", "a.b.c.d", "1:2:3:4:5:6:7:8:9", "1::2::3", ":1", "12345::",
		"1:2:3:4:5:6:7::8", "dns.google", " 1.1.1.1"} {
		if IsIPLiteral(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

// "geo files and the profile without one"
func TestGeoFilesAndTheProfileWithoutOne(t *testing.T) {
	p := parseJo(bypassJSON().put("ProxyIp", strs("ext:extra.dat:tg", "91.108.4.0/22")))
	if !reflect.DeepEqual(sorted(p.GeoFiles()), []string{"extra.dat", "geoip.dat", "geosite.dat"}) {
		t.Fatalf("GeoFiles = %v", p.GeoFiles())
	}
	noSite := p.WithoutGeoFiles([]string{"geosite.dat"})
	if len(noSite.DirectSites) != 0 || !reflect.DeepEqual(noSite.ProxySites, []string{"domain:blocked.example"}) ||
		len(noSite.BlockSites) != 0 || !reflect.DeepEqual(noSite.DirectIP, p.DirectIP) ||
		!reflect.DeepEqual(sorted(noSite.GeoFiles()), []string{"extra.dat", "geoip.dat"}) {
		t.Fatalf("without geosite = %#v", noSite)
	}
	bare := p.WithoutGeoFiles([]string{"geosite.dat", "geoip.dat", "extra.dat"})
	if len(bare.GeoFiles()) != 0 || !reflect.DeepEqual(bare.ProxyIP, []string{"91.108.4.0/22"}) || !reflect.DeepEqual(bare.DNSHosts, p.DNSHosts) {
		t.Fatalf("bare = %#v", bare)
	}
	if !reflect.DeepEqual(p, p.WithoutGeoFiles(nil)) {
		t.Fatal("without nothing changed the profile")
	}
}

// "geo codes as Xray looks them up"
func TestGeoCodesAsXrayLooksThemUp(t *testing.T) {
	type fc struct{ file, code string }
	cases := []struct {
		entry string
		site  bool
		want  *fc
	}{
		{"geosite:category-ru", true, &fc{"geosite.dat", "CATEGORY-RU"}},
		// Attributes are filtered after the entry is loaded: the code is before the first '@'.
		{"geosite:google@cn", true, &fc{"geosite.dat", "GOOGLE"}},
		{"geosite:Google@CN@ads", true, &fc{"geosite.dat", "GOOGLE"}},
		{"ext:extra.dat:tg", true, &fc{"extra.dat", "TG"}},
		{"ext:geoip.dat:private", true, &fc{"geoip.dat", "PRIVATE"}},
		// IP: leading '!'s are a reverse match; an '@' is part of the code there.
		{"geoip:!cn", false, &fc{"geoip.dat", "CN"}},
		{"geoip:!!cn", false, &fc{"geoip.dat", "CN"}},
		{"geoip:ru@x", false, &fc{"geoip.dat", "RU@X"}},
		{"ext:extra.dat:!tg", false, &fc{"extra.dat", "TG"}},
		{"domain:example.ru", true, nil},
		{"full:a.example", true, nil},
		{"regexp:^a$", true, nil},
		{"keyword:ads", true, nil},
		{"plain", true, nil},
		{"10.0.0.0/8", false, nil},
		{"::1", false, nil},
		{"geoip:!", false, nil},
		// A sites entry that reads geoip:... is no geo entry there.
		{"geoip:ru", true, nil},
	}
	for _, c := range cases {
		f, code, ok := geoCodeOf(c.entry, c.site)
		switch {
		case c.want == nil && ok:
			t.Errorf("%s: %s %s, want none", c.entry, f, code)
		case c.want != nil && (!ok || f != c.want.file || code != c.want.code):
			t.Errorf("%s: %s %s %v, want %v", c.entry, f, code, ok, *c.want)
		}
	}
}

// "the profile's codes and the profile without some"
func TestProfileCodesAndWithoutSome(t *testing.T) {
	p := parseJo(bypassJSON().put("ProxyIp", strs("ext:extra.dat:tg", "geoip:!ru", "91.108.4.0/22")))
	codes := p.GeoCodes()
	if !reflect.DeepEqual(codes["extra.dat"], []string{"TG"}) || !slices.Contains(codes["geoip.dat"], "RU") {
		t.Fatalf("codes = %v", codes)
	}
	if !reflect.DeepEqual(sorted(sortedKeys(codes)), sorted(p.GeoFiles())) {
		t.Fatalf("code files %v, geo files %v", sortedKeys(codes), p.GeoFiles())
	}
	noRu := p.WithoutGeoEntries(func(file, code string, _ bool) bool { return file == "geoip.dat" && code == "RU" })
	if !reflect.DeepEqual(noRu.ProxyIP, []string{"ext:extra.dat:tg", "91.108.4.0/22"}) || !reflect.DeepEqual(noRu.DirectSites, p.DirectSites) {
		t.Fatalf("without RU = %#v", noRu)
	}
	if !reflect.DeepEqual(p, p.WithoutGeoEntries(func(string, string, bool) bool { return false })) {
		t.Fatal("dropping nothing changed the profile")
	}
}

// Not in Kotlin: the id follows the subscription and the profile
// (XrayRoutingTest "the refusal key follows the subscription and the profile").
func TestKeyFollowsSubscriptionAndProfile(t *testing.T) {
	p := parseJo(bypassJSON())
	url := "https://panel.example/sub/1"
	k := p.Key(url)
	if len(k) != 64 || k != FromJSON(p.JSON()).Key(url) {
		t.Fatalf("key %q", k)
	}
	q := *p
	q.LastUpdated = i64(1765500000)
	r := *p
	r.GeoSiteURL = "https://cdn.panel.example/v2/geosite.dat"
	s := *p
	s.DirectSites = []string{"geosite:ru"}
	for i, other := range []string{q.Key(url), r.Key(url), s.Key(url), p.Key("https://panel.example/sub/2")} {
		if other == k {
			t.Errorf("change %d keeps the key", i)
		}
	}
}
