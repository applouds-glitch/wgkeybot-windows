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
)

// The default calling sequence "as Happ" (doc.go): the profile is not
// merged; the server runs as delivered through plain Prepare, with the
// profile's geo files, cut by tnlHappRoutingSyncGeo, as Xray's asset
// directory. The cut keeps the codes the server's own routing and dns read
// (WantedCodes with the bodies), so the server's own geo rules load and
// match. Codes are this file's own (WGKA-…): Xray caches matchers by code.

const deliveredBody = `[{
  "remarks": "As delivered",
  "inbounds": [{"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": true}}],
  "outbounds": [
    {"tag": "proxy", "protocol": "vless",
     "settings": {"vnext": [{"address": "nl1.example.net", "port": 443,
       "users": [{"id": "5783a3e7-e373-51cd-8642-c83782b807c5", "encryption": "none"}]}]},
     "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "nl1.example.net"}}},
    {"tag": "direct", "protocol": "freedom"},
    {"tag": "block", "protocol": "blackhole"}
  ],
  "dns": {"servers": ["1.1.1.1", {"address": "77.88.8.8", "domains": ["geosite:wgka-dns"]}]},
  "geodata": {"cron": "@every 1h"},
  "routing": {"domainStrategy": "AsIs", "rules": [
    {"type": "field", "domain": ["geosite:wgka-x"], "outboundTag": "direct"},
    {"type": "field", "ip": ["geoip:wgka-y"], "outboundTag": "block"}
  ]}
}]`

func deliveredGeoFiles(t *testing.T) (sites, ips []byte) {
	t.Helper()
	var siteEntries []*geodata.GeoSite
	for i := 0; i < 100; i++ {
		var ds []*geodata.Domain
		for j := 0; j < 50; j++ {
			ds = append(ds, &geodata.Domain{Type: geodata.Domain_Full, Value: "fill" + itoa(i) + "-" + itoa(j) + ".example"})
		}
		siteEntries = append(siteEntries, &geodata.GeoSite{Code: "WGKA-FILL" + itoa(i), Domain: ds})
	}
	siteEntries = append(siteEntries,
		&geodata.GeoSite{Code: "WGKA-P", Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "profile-only.example"}}},
		&geodata.GeoSite{Code: "WGKA-X", Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "own-x.example"}}},
		&geodata.GeoSite{Code: "WGKA-DNS", Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "own-dns.example"}}},
	)
	ipEntries := []*geodata.GeoIP{
		{Code: "WGKA-FILL", Cidr: []*geodata.CIDR{{Ip: []byte{5, 0, 0, 0}, Prefix: 8}}},
		{Code: "WGKA-Q", Cidr: []*geodata.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 8}}},
		{Code: "WGKA-Y", Cidr: []*geodata.CIDR{{Ip: []byte{203, 0, 113, 0}, Prefix: 24}}},
	}
	opts := proto.MarshalOptions{Deterministic: true}
	var err error
	if sites, err = opts.Marshal(&geodata.GeoSiteList{Entry: siteEntries}); err != nil {
		t.Fatal(err)
	}
	if ips, err = opts.Marshal(&geodata.GeoIPList{Entry: ipEntries}); err != nil {
		t.Fatal(err)
	}
	return sites, ips
}

func TestAsDeliveredKeepsTheServersOwnCodes(t *testing.T) {
	dir := t.TempDir()
	sites, ips := deliveredGeoFiles(t)
	// The profile reads both files, but none of the server's codes.
	profile := obj(
		"Name", "As delivered", "GlobalProxy", true,
		"Geoipurl", "https://cdn.panel.example/geoip.dat",
		"Geositeurl", "https://cdn.panel.example/geosite.dat",
		"DirectSites", strs("geosite:wgka-p"),
		"DirectIp", strs("geoip:wgka-q", "192.0.2.10"),
		"UseChunkFiles", true,
	).String()
	head := "happ://routing/add/" + base64.StdEncoding.EncodeToString([]byte(profile))

	// 1. After the fetch, as now.
	var po ProfileOutput
	in := ProfileInput{Fetched: true, Header: head, Bodies: []string{deliveredBody}, Dir: dir, NowMs: nowMs}
	if err := json.Unmarshal([]byte(ProfileJSON(mustJSON(t, in))), &po); err != nil {
		t.Fatal(err)
	}
	if po.Error != "" || po.Profile == "" || len(po.Files) != 2 {
		t.Fatalf("profile output = %+v", po)
	}
	for file, code := range map[string]string{GeoSite: "WGKA-X", GeoIP: "WGKA-Y"} {
		if !slices.Contains(po.Wanted[file], code) {
			t.Fatalf("the server's own %s is not wanted: %v", code, po.Wanted)
		}
	}
	if !slices.Contains(po.Wanted[GeoSite], "WGKA-DNS") {
		t.Fatalf("the server's own dns code is not wanted: %v", po.Wanted)
	}
	if !slices.Equal(po.DirectCIDRs, []string{"192.0.2.10/32"}) {
		t.Fatalf("direct_cidrs = %v", po.DirectCIDRs)
	}

	// 2. Downloads and the cut, as now.
	for _, f := range po.Files {
		b := sites
		if f.File == GeoIP {
			b = ips
		}
		if err := os.WriteFile(filepath.Join(dir, f.Download), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	so := syncGeo(t, SyncInput{Dir: dir, Profile: po.Profile, Bodies: []string{deliveredBody}, NowMs: nowMs, Downloaded: []string{GeoSite, GeoIP}})
	if len(so.Missing) != 0 {
		t.Fatalf("missing = %v", so.Missing)
	}
	cut, _ := os.ReadFile(filepath.Join(dir, GeoSite))
	if o := geodat.Scan(bytes.NewReader(cut), int64(len(cut)), map[string]bool{"WGKA-X": true, "WGKA-DNS": true, "WGKA-P": true, "WGKA-FILL3": true}); !o.OK ||
		!slices.Equal(sorted(o.Found), []string{"WGKA-DNS", "WGKA-P", "WGKA-X"}) {
		t.Fatalf("the geosite cut holds %+v", o)
	}
	if len(cut)*10 > len(sites) {
		t.Fatalf("the cut is %d of %d bytes", len(cut), len(sites))
	}

	// 3. At connect: plain Prepare (tnlXrayPrepare), the profile not merged.
	res := xrayconf.Prepare([]byte(deliveredBody), 0, xrayconf.Options{MTU: 1500, LogLevel: "error"})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	t.Setenv(platform.AssetLocation, dir)
	pb, err := serial.LoadJSONConfig(bytes.NewReader([]byte(res.Config)))
	if err != nil {
		t.Fatalf("Xray refuses the server as delivered: %v", xrayconf.NewRedactor([]byte(res.Config)).Redact(err.Error()))
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatalf("core.New: %v", xrayconf.NewRedactor([]byte(res.Config)).Redact(err.Error()))
	}
	defer inst.Close()
	router := inst.GetFeature(routing.RouterType()).(routing.Router)
	pick := func(dest net.Destination) string {
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: dest}})
		r, err := router.PickRoute(routingsession.AsRoutingContext(ctx))
		if err != nil {
			return "(default)"
		}
		return r.GetOutboundTag()
	}
	for _, c := range []struct {
		dest net.Destination
		want string
	}{
		{net.TCPDestination(net.DomainAddress("www.own-x.example"), 443), "direct"},
		{net.TCPDestination(net.ParseAddress("203.0.113.9"), 443), "block"},
		// The profile's own lists do not route: it is not merged.
		{net.TCPDestination(net.DomainAddress("www.profile-only.example"), 443), "(default)"},
		{net.TCPDestination(net.ParseAddress("10.1.2.3"), 443), "(default)"},
	} {
		if got := pick(c.dest); got != c.want {
			t.Errorf("%v: %s, want %s", c.dest, got, c.want)
		}
	}
}
