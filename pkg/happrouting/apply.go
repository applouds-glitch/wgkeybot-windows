// wgkeybot (not upstream).

package happrouting

import (
	"slices"
	"strings"
)

// Port of ui/src/main/java/com/wireguard/android/xray/HappRouting.kt
// (applyFakeDns: fakedns.go).
//
// A Profile applied to one Xray config of the subscription, as Happ applies
// it. Pure: a config in, a new config out, the input untouched.
//
// What xrayconf.Prepare does afterwards shapes what is written here: it
// replaces the inbounds with one tun and, when dns.servers is not empty,
// appends a dns outbound and puts "tun, port 53 → dns" first. So no inbound
// and no dns outbound is added here, and no rule names an inbound. Prepare
// also keeps the first outbound first: traffic no rule matches goes there, so
// that is the default GlobalProxy is checked against.
//
// The rules, in order:
//  1. the profile's own resolvers, pinned: the remote DNS server's address to
//     the proxy, the domestic one's to direct. Xray's DNS module dials them
//     through routing like any other traffic; first, so nothing below can
//     catch them.
//  2. the config's own rules, unchanged and in their order: narrow choices
//     the provider made for that server.
//  3. the profile's lists in RouteOrder, each list its sites rule then its IP
//     rule.
//  4. a final catch-all only when the first outbound is not where GlobalProxy
//     says unmatched traffic goes.
//
// Keys are looked up exactly as the Kotlin original does ("outbounds",
// "routing", "rules", "dns"), not case-folded.

const (
	tagProxy  = "proxy"
	tagDirect = "direct"
	tagBlock  = "block"
)

// notProxy: what a provider's config carries beside its proxy.
var notProxy = []string{"freedom", "blackhole", "dns", "loopback"}

// Apply is p applied to config (a decoded Xray config object) with FakeDNS as
// the profile says and an IPv4-only TUN: Kotlin's apply(config, profile)
// with its defaults. config itself is not changed.
func Apply(config map[string]any, p *Profile) map[string]any {
	return ApplyFake(config, p, p.FakeDNS, false, 0)
}

// ApplyFake is p applied to config; fakeDNS: with Xray's fakedns as Happ
// writes it (applyFakeDNS), also when false if the config has FakeDNS by
// itself (ConfigHasFakeDNS); ipv6: the TUN carries IPv6, so the fake pool has
// an IPv6 part too (ours, not Happ's); poolSize: names the fake pool keeps,
// 0 for Happ's FakePoolSize.
// config itself is not changed. A config without outbounds comes
// back as a copy.
func ApplyFake(config map[string]any, p *Profile, fakeDNS, ipv6 bool, poolSize int) map[string]any {
	// The server's own FakeDNS (ConfigHasFakeDNS) keeps FakeDNS on whatever
	// the profile says: the dns rewrite below would drop its fakedns server.
	fakeDNS = fakeDNS || ConfigHasFakeDNS(config)
	cfg, _ := deepCopy(config).(map[string]any)
	if cfg == nil {
		cfg = map[string]any{}
	}
	outs, _ := optArray(cfg, "outbounds")
	if len(outs) == 0 {
		return cfg
	}

	needDirect := len(p.DirectSites) > 0 || len(p.DirectIP) > 0 || !p.GlobalProxy || p.DomesticDNS != nil
	needBlock := len(p.BlockSites) > 0 || len(p.BlockIP) > 0
	proxyTag := findProxyTag(&outs)
	directTag, blockTag := "", ""
	if needDirect {
		directTag = outboundTag(&outs, tagDirect, "freedom")
	}
	if needBlock {
		blockTag = outboundTag(&outs, tagBlock, "blackhole")
	}
	cfg["outbounds"] = outs
	firstTag, hasFirst := "", false
	if o, ok := outs[0].(map[string]any); ok {
		firstTag, hasFirst = optString(o, "tag"), true
	}

	rules := []any{}
	// 1. The resolvers' own addresses.
	pinned := map[string]bool{}
	if p.RemoteDNS != nil {
		rules = pinResolver(rules, p.RemoteDNS, proxyTag, pinned)
	}
	if directTag != "" && p.DomesticDNS != nil {
		rules = pinResolver(rules, p.DomesticDNS, directTag, pinned)
	}

	// 2. The config's own.
	routing := optObject(cfg, "routing")
	if routing == nil {
		routing = map[string]any{}
	}
	if own, ok := optArray(routing, "rules"); ok {
		rules = append(rules, own...)
	}

	// 3. The profile's, in its order.
	for _, c := range p.RouteOrder {
		var tag string
		switch c {
		case Block:
			tag = blockTag
		case Proxy:
			tag = proxyTag
		case Direct:
			tag = directTag
		}
		if tag == "" {
			continue
		}
		if s := p.Sites(c); len(s) > 0 {
			rules = append(rules, rule("domain", s, tag))
		}
		if ips := p.IPs(c); len(ips) > 0 {
			rules = append(rules, rule("ip", ips, tag))
		}
	}

	// 4. The default.
	defaultTag := directTag
	if p.GlobalProxy {
		defaultTag = proxyTag
	}
	if defaultTag != "" && (!hasFirst || defaultTag != firstTag) {
		rules = append(rules, map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": defaultTag})
	}

	routing["domainStrategy"] = p.DomainStrategy
	routing["rules"] = rules
	cfg["routing"] = routing
	cfg["dns"] = dnsSection(optObject(cfg, "dns"), p)
	if fakeDNS {
		applyFakeDNS(cfg, p, directTag, ipv6, poolSize)
	}
	return cfg
}

func rule(field string, entries []string, tag string) map[string]any {
	return map[string]any{"type": "field", field: toAnyList(entries), "outboundTag": tag}
}

func toAnyList(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// pinResolver adds the rules that send resolver d to tag: its IP, the DoH
// URL's host if that is an IP, or full:<host> if it is a name. An address
// pinned once (the same IP for both) stays with the first, the remote one.
func pinResolver(rules []any, d *DNSServer, tag string, pinned map[string]bool) []any {
	var ips []string
	name := ""
	if d.IP != "" && !pinned[d.IP] {
		pinned[d.IP] = true
		ips = append(ips, d.IP)
	}
	if d.Domain != "" {
		if host, ok := hostOf(d.Domain); ok {
			if IsIPLiteral(host) {
				if !pinned[host] {
					pinned[host] = true
					ips = append(ips, host)
				}
			} else if l := strings.ToLower(host); !pinned[l] {
				pinned[l] = true
				name = host
			}
		}
	}
	if len(ips) > 0 {
		rules = append(rules, rule("ip", ips, tag))
	}
	if name != "" {
		rules = append(rules, rule("domain", []string{"full:" + name}, tag))
	}
	return rules
}

// resolverAddress is what Xray dials for d: the DoH URL, or the IP for DoU.
func resolverAddress(d *DNSServer) string {
	if d.Type == DoH {
		return d.Domain
	}
	return d.IP
}

// dnsSection is the dns section: the config's own with its servers replaced
// and the profile's hosts merged over its own; other keys (queryStrategy, …)
// kept.
//   - The remote resolver first, with no domains: every name not on the
//     direct list goes to it, through the proxy. With none in the profile,
//     the config's own servers keep that place.
//   - The domestic resolver with the direct list's sites as domains and
//     skipFallback: it answers those, and nothing else falls back to it. Alone
//     (no other resolver at all) it answers everything.
//   - Hosts: the config's, then the profile's DnsHosts over them, then each
//     DoH resolver's host name to its DNSIP unless already there.
func dnsSection(own map[string]any, p *Profile) map[string]any {
	dns := map[string]any{}
	if own != nil {
		dns, _ = deepCopy(own).(map[string]any)
	}
	servers := []any{}
	if p.RemoteDNS != nil && resolverAddress(p.RemoteDNS) != "" {
		servers = append(servers, map[string]any{"address": resolverAddress(p.RemoteDNS)})
	} else if s, ok := optArray(own, "servers"); ok {
		servers = append(servers, deepCopy(s).([]any)...)
	}
	if p.DomesticDNS != nil {
		if addr := resolverAddress(p.DomesticDNS); addr != "" {
			server := map[string]any{"address": addr}
			if len(servers) == 0 {
				servers = append(servers, server)
			} else if len(p.DirectSites) > 0 {
				server["domains"] = toAnyList(p.DirectSites)
				server["skipFallback"] = true
				servers = append(servers, server)
			}
		}
	}
	if len(servers) > 0 {
		dns["servers"] = servers
	} else {
		delete(dns, "servers")
	}

	hosts := optObject(dns, "hosts")
	if hosts == nil {
		hosts = map[string]any{}
	}
	for _, h := range p.DNSHosts {
		hosts[h.Name] = h.IP
	}
	for _, d := range []*DNSServer{p.RemoteDNS, p.DomesticDNS} {
		if d == nil || d.IP == "" || d.Domain == "" {
			continue
		}
		host, ok := hostOf(d.Domain)
		if !ok {
			continue
		}
		if _, has := hosts[host]; !IsIPLiteral(host) && !has {
			hosts[host] = d.IP
		}
	}
	if len(hosts) > 0 {
		dns["hosts"] = hosts
	} else {
		delete(dns, "hosts")
	}
	return dns
}

// findProxyTag is the proxy: the outbound tagged "proxy", else the first one
// that is not freedom/blackhole/dns/loopback, else the first; tagged here if
// it had no tag, since a rule can only name a tag.
func findProxyTag(outs *[]any) string {
	if t, ok := findTag(*outs, tagProxy); ok {
		return t
	}
	index := 0
	for i, e := range *outs {
		o, ok := e.(map[string]any)
		if !ok {
			continue
		}
		if t := optString(o, "tag"); t == tagDirect || t == tagBlock {
			continue
		}
		if !slices.Contains(notProxy, strings.ToLower(optString(o, "protocol"))) {
			index = i
			break
		}
	}
	return ensureTag(outs, index, tagProxy)
}

// outboundTag is the outbound tagged tag, else the first of protocol (tagged
// here if it had no tag), else a new one of protocol appended — appended,
// never put in front, because the first outbound is the default route.
func outboundTag(outs *[]any, tag, protocol string) string {
	if t, ok := findTag(*outs, tag); ok {
		return t
	}
	// An outbound under another role's name has that role, whatever its protocol.
	for i, e := range *outs {
		o, ok := e.(map[string]any)
		if !ok {
			continue
		}
		if t := optString(o, "tag"); t != tag && (t == tagProxy || t == tagDirect || t == tagBlock) {
			continue
		}
		if strings.EqualFold(optString(o, "protocol"), protocol) {
			return ensureTag(outs, i, tag)
		}
	}
	fresh := uniqueOutboundTag(*outs, tag)
	*outs = append(*outs, map[string]any{"protocol": protocol, "tag": fresh})
	return fresh
}

func findTag(outs []any, tag string) (string, bool) {
	for _, e := range outs {
		if o, ok := e.(map[string]any); ok && optString(o, "tag") == tag {
			return tag, true
		}
	}
	return "", false
}

func ensureTag(outs *[]any, index int, base string) string {
	o, ok := (*outs)[index].(map[string]any)
	if !ok {
		return base
	}
	if t := optString(o, "tag"); t != "" {
		return t
	}
	t := uniqueOutboundTag(*outs, base)
	o["tag"] = t
	return t
}

func uniqueOutboundTag(outs []any, base string) string {
	taken := map[string]bool{}
	for _, e := range outs {
		if o, ok := e.(map[string]any); ok {
			taken[optString(o, "tag")] = true
		}
	}
	if !taken[base] {
		return base
	}
	n := 2
	for taken[base+"-"+itoa(n)] {
		n++
	}
	return base + "-" + itoa(n)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// ── geo files and codes ───────────────────────────────────────────────────

// Applied is what ApplyWithFiles made: the config, and what it could not keep.
type Applied struct {
	Config map[string]any
	// DroppedFiles: geo files the profile needed and did not get; their
	// entries were left out.
	DroppedFiles []string
	// StillMissing: geo files the result still reads and are not there (the
	// config's own rules need them). Xray will refuse to start; the caller
	// should not try.
	StillMissing []string
	// DroppedCodes: codes the profile names that its geo files lack, by file;
	// their entries were left out.
	DroppedCodes CodeMap
	// StillMissingCodes: codes the config's own rules name that the files
	// lack: as StillMissing.
	StillMissingCodes CodeMap
	// FakeDNS: whether FakeDNS is in the result (asked for or the config's
	// own, and a real resolver to keep behind it).
	FakeDNS bool
	// FakeDNSFromConfig: the server's config has FakeDNS by itself
	// (ConfigHasFakeDNS), whatever the profile says.
	FakeDNSFromConfig bool
}

// ApplyWithFiles is p applied to config without the entries whose geo file
// is not among present, or whose code codes knows the file lacks: the way to
// connect when a download failed or the panel's file has no section for a
// code its profile names, rather than not at all — Xray refuses the whole
// config for one unknown code. A file codes says nothing of keeps all its
// entries.
func ApplyWithFiles(config map[string]any, p *Profile, present []string, codes map[string]FileCodes) Applied {
	return ApplyWithFilesFake(config, p, present, codes, p.FakeDNS, false, 0)
}

// ApplyWithFilesFake is ApplyWithFiles with FakeDNS and IPv6 given, as
// Kotlin's applyWithFiles(config, profile, present, codes, fakeDns, ipv6),
// and the fake pool's size (0: Happ's; see ApplyFake).
func ApplyWithFilesFake(config map[string]any, p *Profile, present []string, codes map[string]FileCodes, fakeDNS, ipv6 bool, poolSize int) Applied {
	var dropped []string
	for _, f := range p.GeoFiles() {
		if !slices.Contains(present, f) {
			dropped = append(dropped, f)
		}
	}
	lacks := func(file, code string, hasCode bool) bool {
		if !hasCode {
			return false
		}
		c, ok := codes[file]
		return ok && c.Lacks(code)
	}
	droppedCodes := CodeMap{}
	pc := p.GeoCodes()
	for _, file := range sortedKeys(pc) {
		if slices.Contains(dropped, file) {
			continue
		}
		for _, c := range pc[file] {
			if lacks(file, c, true) {
				droppedCodes.add(file, c)
			}
		}
	}
	trimmed := p.WithoutGeoEntries(func(file, code string, hasCode bool) bool {
		return slices.Contains(dropped, file) || lacks(file, code, hasCode)
	})
	out := ApplyFake(config, trimmed, fakeDNS, ipv6, poolSize)
	stillMissingCodes := CodeMap{}
	rc := RequiredGeoCodes(out)
	for _, file := range sortedKeys(rc) {
		if !slices.Contains(present, file) {
			continue
		}
		for _, c := range rc[file] {
			if lacks(file, c, true) {
				stillMissingCodes.add(file, c)
			}
		}
	}
	var stillMissing []string
	for _, f := range RequiredGeoFiles(out) {
		if !slices.Contains(present, f) {
			stillMissing = append(stillMissing, f)
		}
	}
	if dropped == nil {
		dropped = []string{}
	}
	if stillMissing == nil {
		stillMissing = []string{}
	}
	fromConfig := ConfigHasFakeDNS(config)
	applied := false
	if fakeDNS || fromConfig {
		if servers, ok := optArray(optObject(out, "dns"), "servers"); ok && len(servers) > 0 {
			applied = isFakeDNSServer(servers[0])
		}
	}
	return Applied{Config: out, DroppedFiles: dropped, StillMissing: stillMissing, DroppedCodes: droppedCodes,
		StillMissingCodes: stillMissingCodes, FakeDNS: applied, FakeDNSFromConfig: fromConfig}
}

// RequiredGeoFiles are the geo files config reads: geoip.dat and
// geosite.dat for geoip: and geosite: entries, and the file of every
// ext:<file>:<tag>, in the routing rules, the DNS servers' domain and IP
// filters and the hosts.
func RequiredGeoFiles(config map[string]any) []string {
	var out []string
	forEachGeoEntry(config, func(e string, site bool) {
		if f := geoFileOf(e, site); f != "" && !slices.Contains(out, f) {
			out = append(out, f)
		}
	})
	return out
}

// RequiredGeoCodes are the geo codes config reads, by file, where
// RequiredGeoFiles looks.
func RequiredGeoCodes(config map[string]any) CodeMap {
	out := CodeMap{}
	forEachGeoEntry(config, func(e string, site bool) {
		if f, c, ok := geoCodeOf(e, site); ok {
			out.add(f, c)
		}
	})
	return out
}

// SubscriptionGeoCodes are the geo codes the configs of a subscription body
// read themselves (an array of configs, or one), by file; nothing for a body
// that is not JSON. With the profile's own they make the set a cut holds
// (WantedCodes): the config's own rules go into the result as they are, and
// Xray needs their codes too.
func SubscriptionGeoCodes(body string) CodeMap {
	text := kotlinTrim(strings.TrimLeft(body, "\uFEFF"))
	var configs []map[string]any
	switch {
	case strings.HasPrefix(text, "["):
		v, err := decodeConfigValue([]byte(text))
		if err == nil {
			if a, ok := v.([]any); ok {
				for _, e := range a {
					if m, ok := e.(map[string]any); ok {
						configs = append(configs, m)
					}
				}
			}
		}
	case strings.HasPrefix(text, "{"):
		v, err := decodeConfigValue([]byte(text))
		if err == nil {
			if m, ok := v.(map[string]any); ok {
				configs = append(configs, m)
			}
		}
	}
	maps := make([]CodeMap, 0, len(configs))
	for _, c := range configs {
		maps = append(maps, RequiredGeoCodes(c))
	}
	return MergeCodes(maps...)
}

func forEachGeoEntry(config map[string]any, fn func(entry string, site bool)) {
	var scan func(v any, site bool)
	scan = func(v any, site bool) {
		switch t := v.(type) {
		case string:
			fn(kotlinTrim(t), site)
		case []any:
			for _, e := range t {
				scan(e, site)
			}
		}
	}
	if routing := optObject(config, "routing"); routing != nil {
		if rules, ok := optArray(routing, "rules"); ok {
			for _, e := range rules {
				r, ok := e.(map[string]any)
				if !ok {
					continue
				}
				scan(r["domain"], true)
				scan(r["domains"], true)
				scan(r["ip"], false)
				scan(r["source"], false)
				scan(r["sourceIP"], false)
			}
		}
	}
	if dns := optObject(config, "dns"); dns != nil {
		if servers, ok := optArray(dns, "servers"); ok {
			for _, e := range servers {
				s, ok := e.(map[string]any)
				if !ok {
					continue
				}
				scan(s["domains"], true)
				scan(s["expectIPs"], false)
				scan(s["expectedIPs"], false)
				scan(s["unexpectedIPs"], false)
			}
		}
		if hosts := optObject(dns, "hosts"); hosts != nil {
			for _, k := range sortedKeys(hosts) {
				scan(k, true)
			}
		}
	}
}
