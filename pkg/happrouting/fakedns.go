// wgkeybot (not upstream).

package happrouting

import (
	"sort"
	"strings"
)

// FakeDNS as the Happ client writes it (2026-12-13, the owner's call): read
// from a jadx decompile of Happ's Android APK (../Happ_beta/sources):
// defpackage/to9.java — n() (the builder for a profile's config: p() then
// u(), f(), e(), d()), p() lines 1564-1655 (sniffing), f() lines 354-377
// (fakedns pool, UseIP), e() lines 225-352 (dns servers), d() lines 149-219
// (the fakedns server); su/happ/proxyutility/dto/XRayConfig.java —
// FakednsBean (198.18.0.0/15, poolSize 10000), DnsBean.ServersBean (address,
// port, domains; skipFallback never set), OutSettingsBean.n() (domainStrategy
// "UseIP"), InboundBean.SniffingBean (metadataOnly, routeOnly left null). It
// no longer follows our Android port (HappRouting.applyFakeDns): a DEVIATION
// from our Android app until the owner syncs it.

// FakePoolV4 is Happ's pool (FakednsBean.ipPool), 198.18.0.0/15, RFC 2544's
// benchmark range; FakePoolV6 is ours (Happ writes no IPv6 pool): Xray's own
// IPv6 default (features/dns/fakedns.go FakeIPv6Pool).
const (
	FakePoolV4 = "198.18.0.0/15"
	FakePoolV6 = "2001:2::/48"
)

// FakePoolSize is Happ's pool size (FakednsBean.poolSize), the default here:
// names the pool keeps before Xray hands the oldest name's address to a new
// one. FakePoolSizeMax caps a size asked for: Xray's own default for one
// pool (infra/conf/fakedns.go), what our Android port keeps.
const (
	FakePoolSize    = 10000
	FakePoolSizeMax = 65535
)

const fakeDNS = "fakedns"

// fakePools is the top-level fakedns value: Happ's list of one IPv4 pool
// (f(): xRayConfig.p(listOf(FakednsBean()))) of size names (0 or less:
// FakePoolSize; capped at FakePoolSizeMax). With ipv6 (ours, not Happ's) the
// names are split evenly between the IPv4 pool and an IPv6 one.
func fakePools(ipv6 bool, size int) []any {
	if size <= 0 {
		size = FakePoolSize
	}
	if size > FakePoolSizeMax {
		size = FakePoolSizeMax
	}
	if ipv6 {
		half := (size + 1) / 2
		return []any{
			map[string]any{"ipPool": FakePoolV4, "poolSize": half},
			map[string]any{"ipPool": FakePoolV6, "poolSize": half},
		}
	}
	return []any{map[string]any{"ipPool": FakePoolV4, "poolSize": size}}
}

// fakeDNSSniffing is what Happ's tun inbound sniffs with FakeDNS on: its
// template's sniffing (assets/xray_config_with_tun.json: enabled, http, tls,
// quic; p() writes the same when an inbound has none and the sniffing
// preference is on, its default, to9.java:1579) with enabled forced and
// "fakedns" added (p(), to9.java:1615-1641; m() for a full config,
// to9.java:961). metadataOnly and routeOnly: Happ leaves them out, which Xray
// reads as false; written false here, the same to Xray.
func fakeDNSSniffing() map[string]any {
	return map[string]any{
		"enabled":      true,
		"destOverride": []any{"http", "tls", "quic", fakeDNS},
		"metadataOnly": false,
		"routeOnly":    false,
	}
}

// applyFakeDNS writes Happ's FakeDNS into cfg, whose routing and dns are
// already the profile p's (p as applied: entries dropped for missing geo
// files or codes are not in it). directTag is the outbound Apply routes
// direct to ("" when the profile routes nothing direct).
//
// Happ, in order (to9.java n(), lines 1047-1313):
//  1. p(): sniffing on its inbounds — see fakeDNSSniffing. Here every inbound
//     of the provider's gets it (xrayconf.Prepare copies the first one's
//     onto the tun), the provider's own sniffing replaced, as Happ's tun
//     never carries a provider's (its template's, or in m() the template tun
//     appended). A config without inbounds gets a tun inbound to carry it
//     (else Prepare's default sniffing would leave fakedns out).
//  2. f(): the top-level fakedns, replacing any the config has, and on every
//     outbound with protocol "freedom" and tag "direct" whose settings exist,
//     settings.domainStrategy = "UseIP" (OutSettingsBean.n()). "direct" is
//     directTag here (the outbound Apply uses as direct), else the literal
//     "direct". Happ skips an outbound without settings, and so does this:
//     Happ's own template's direct has none ({"tag":"direct",
//     "protocol":"freedom"}, read by Gson, so null), so in Happ's own configs
//     UseIP is never written; a provider's direct with a settings object gets
//     it here.
//  3. e(): the dns servers (dnsSection here, unchanged by FakeDNS).
//  4. d(): servers.add(0, {"address": "fakedns", "domains": proxySites +
//     directSites}) — port, expectedIPs, skipFallback, tag left out. Happ
//     calls d() only with its "local DNS" preference on (to9.java:1312), the
//     mode where the system's DNS goes into Xray's DNS (dns-in, dns-out, the
//     port-53 rule); without it Happ hands out no fake address at all. The
//     iOS tun always sends the system's DNS into Xray (Prepare's port-53 rule
//     to its dns outbound), which is that mode, so the server is always
//     written here.
//
// FakeDNS is on when the profile says so or the server's config has it by
// itself (ConfigHasFakeDNS). Happ never meets the second case with a profile:
// a full-JSON server runs in Happ with its own dns and fakedns untouched
// (to9.java m()), while here the profile's dns rewrite would drop the
// server's fakedns entry; writing Happ's layout keeps FakeDNS on. The
// server's own fakedns entry is replaced by Happ's, its domains and
// skipFallback included: in Happ's layout fakedns is the first server and in
// the fallback, so every name outside dns.hosts reaches it anyway (the only
// other server with domains is the domestic resolver, whose domains, the
// direct list, are in fakedns's own); what is lost is a provider's choice to
// give fake addresses to some names only (skipFallback), and keeping its
// domains could name geo codes the profile's cut files lack.
//
// Kept beyond Happ, none changing the result for a profile Happ runs:
//   - no real resolver to put after fakedns (no dns servers left): not
//     applied, false. Happ's e() always writes the remote and domestic
//     resolvers (defaults when the profile has none), so Happ never meets it.
//   - a provider's "fakedns" entries in dns.servers are removed: Happ's e()
//     rebuilds the server list, so Happ's has none but its own.
//
// True when applied. Keys are written in one spelling, ours, every other
// spelling of them removed (Xray and Prepare read keys case-insensitively).
func applyFakeDNS(cfg map[string]any, p *Profile, directTag string, ipv6 bool, poolSize int) bool {
	dns := optObject(cfg, "dns")
	if dns == nil {
		return false
	}
	servers, ok := optArray(dns, "servers")
	if !ok {
		return false
	}
	real := make([]any, 0, len(servers))
	for _, s := range servers {
		if !isFakeDNSServer(s) {
			real = append(real, s)
		}
	}
	if len(real) == 0 {
		return false
	}

	// 1. Sniffing.
	var inbounds []any
	if k, ok := keyFold(cfg, "inbounds"); ok {
		if a, ok := cfg[k].([]any); ok && len(a) > 0 {
			inbounds = a
		}
	}
	removeFold(cfg, "inbounds")
	out := []any{}
	if inbounds == nil {
		out = append(out, map[string]any{"protocol": "tun", "sniffing": fakeDNSSniffing()})
	} else {
		for _, e := range inbounds {
			if in, ok := e.(map[string]any); ok {
				removeFold(in, "sniffing")
				in["sniffing"] = fakeDNSSniffing()
			}
			out = append(out, e)
		}
	}
	cfg["inbounds"] = out

	// 2. The pool, and UseIP on the direct freedom.
	removeFold(cfg, fakeDNS)
	cfg[fakeDNS] = fakePools(ipv6, poolSize)
	if directTag == "" {
		directTag = tagDirect
	}
	if outs, ok := optArray(cfg, "outbounds"); ok {
		for _, e := range outs {
			o, ok := e.(map[string]any)
			if !ok || optString(o, "tag") != directTag || !strings.EqualFold(optString(o, "protocol"), "freedom") {
				continue
			}
			k, ok := keyFold(o, "settings")
			if !ok {
				continue
			}
			settings, ok := o[k].(map[string]any)
			if !ok {
				continue
			}
			removeFold(settings, "domainStrategy")
			settings["domainStrategy"] = "UseIP"
		}
	}

	// 4. The fakedns server first.
	domains := make([]any, 0, len(p.ProxySites)+len(p.DirectSites))
	for _, s := range p.ProxySites {
		domains = append(domains, s)
	}
	for _, s := range p.DirectSites {
		domains = append(domains, s)
	}
	dns["servers"] = append([]any{map[string]any{"address": fakeDNS, "domains": domains}}, real...)
	return true
}

// ConfigHasFakeDNS: the server's config turns FakeDNS on by itself — its
// dns.servers (keys in any case, as Xray's encoding/json loader reads them)
// hold an entry Xray's loader takes for its fakedns server (isFakeDNSServer).
// That entry alone is the rule: it is what makes Xray hand out fake addresses
// (with no fakedns section Xray builds a default pool, infra/conf/fakedns.go
// FakeDNSPostProcessingStage; without fakedns sniffing Xray only warns, and
// the fake addresses it then hands out are never mapped back to their names,
// so those connections dial 198.18.x.x and fail). Neither the pool nor the
// sniffing is required: when FakeDNS is turned on for this reason Apply
// writes both (applyFakeDNS), which makes such a half-configured server work
// as its provider meant. A pool or fakedns sniffing without the server hands
// out nothing and does not count. Found 2026-12-13 on a device: a panel that
// turns FakeDNS on in each server's config and leaves the profile's FakeDNS
// "false"; the profile's dns rewrite dropped the server, so no fake address
// was ever handed out.
func ConfigHasFakeDNS(config map[string]any) bool {
	k, ok := keyFold(config, "dns")
	if !ok {
		return false
	}
	dns, _ := config[k].(map[string]any)
	if dns == nil {
		return false
	}
	if k, ok = keyFold(dns, "servers"); !ok {
		return false
	}
	servers, _ := dns[k].([]any)
	for _, s := range servers {
		if isFakeDNSServer(s) {
			return true
		}
	}
	return false
}

// isFakeDNSServer: a dns.servers entry Xray's loader takes for its fakedns
// server — a string, or an object's "address" (key in any case), that after
// trimming surrounding white space (common/net ParseAddress) equals "fakedns"
// in any case (FakeDNSPostProcessingStage, app/dns NewServer: EqualFold).
func isFakeDNSServer(s any) bool {
	switch t := s.(type) {
	case string:
		return strings.EqualFold(strings.TrimSpace(t), fakeDNS)
	case map[string]any:
		k, ok := keyFold(t, "address")
		if !ok {
			return false
		}
		a, _ := t[k].(string)
		return strings.EqualFold(strings.TrimSpace(a), fakeDNS)
	}
	return false
}

// keyFold is the key under which m holds key: the exact spelling, else the
// first that equals it case-insensitively. Go maps have no order, so the
// first in sorted order (it matters only for an object with two misspellings
// of one key).
func keyFold(m map[string]any, key string) (string, bool) {
	if _, ok := m[key]; ok {
		return key, true
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if strings.EqualFold(k, key) {
			return k, true
		}
	}
	return "", false
}

func removeFold(m map[string]any, key string) {
	for k := range m {
		if strings.EqualFold(k, key) {
			delete(m, k)
		}
	}
}
