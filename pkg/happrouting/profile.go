// wgkeybot (not upstream).

package happrouting

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Port of ui/src/main/java/com/wireguard/android/xray/HappRoutingProfile.kt.

// Category is one of the three outbounds a profile routes to, by Happ's names.
type Category int

const (
	Block Category = iota
	Proxy
	Direct
)

// Word is Happ's name of the category.
func (c Category) Word() string {
	switch c {
	case Block:
		return "block"
	case Proxy:
		return "proxy"
	default:
		return "direct"
	}
}

var allCategories = []Category{Block, Proxy, Direct}

// DNSType: Happ offers DoH and DoU only (routing.happ.su); DoT is not offered.
type DNSType int

const (
	DoH DNSType = iota
	DoU
)

// Word is Happ's spelling of the type.
func (t DNSType) Word() string {
	if t == DoH {
		return "DoH"
	}
	return "DoU"
}

// DNSServer is a resolver of the profile; "" is "none" for Domain and IP.
type DNSServer struct {
	Type   DNSType
	Domain string
	IP     string
}

// Host is one DnsHosts entry, kept in the panel's order.
type Host struct {
	Name string
	IP   string
}

// Profile is a Happ routing profile: the routing rules a panel hands out
// beside its Xray JSON subscription, in the response header
// `routing: happ://routing/add/<b64>` (or `onadd`). Field comments are the
// Kotlin original's, shortened. Never print a Profile with %v: use Summary.
type Profile struct {
	// Name: a label for logs.
	Name string
	// GlobalProxy: true sends traffic no rule matched through the proxy,
	// false direct. Happ's default is true.
	GlobalProxy bool
	// RouteOrder: which list is checked first; the first that matches wins.
	RouteOrder []Category
	// RemoteDNS: the resolver for everything but the direct list, reached through the proxy.
	RemoteDNS *DNSServer
	// DomesticDNS: the resolver for the direct list's domains, reached directly.
	DomesticDNS *DNSServer
	// GeoIPURL / GeoSiteURL: where geoip.dat / geosite.dat come from; https only; "" none.
	GeoIPURL   string
	GeoSiteURL string
	// LastUpdated: unix time of the last change; a newer value means
	// "download the geo files again". nil when the profile has none.
	LastUpdated *int64
	// DNSHosts: name → IP, written into Xray's dns.hosts.
	DNSHosts    []Host
	DirectSites []string
	DirectIP    []string
	ProxySites  []string
	ProxyIP     []string
	BlockSites  []string
	BlockIP     []string
	// DomainStrategy: AsIs, IPIfNonMatch or IPOnDemand, as Xray spells them.
	DomainStrategy string
	// FakeDNS: answer the system's DNS from Xray's fake pool and route by
	// name (applyFakeDNS); applied as on Android.
	FakeDNS bool
	// UseChunkFiles: cut the geo files down to the codes in use (geofiles.go).
	UseChunkFiles bool
	// DroppedEntries: how many entries the parse dropped as unusable, for a
	// log line. Not part of the canonical JSON.
	DroppedEntries int
}

// Caps, as in the Kotlin original.
const (
	// MaxDecodedBytes caps the decoded profile: a real one is a few hundred bytes.
	MaxDecodedBytes = 64 * 1024
	// MaxEntries caps one list; a profile past it is not one we trust.
	MaxEntries = 2048
	// MaxEntryLength caps one entry (a long regexp: still fits).
	MaxEntryLength = 512
	// MaxHosts caps DnsHosts.
	MaxHosts      = 256
	MaxNameLength = 128
	MaxURLLength  = 2048
)

// DefaultOrder is Happ's generator default; the order seen live on 2026-12-11.
var DefaultOrder = []Category{Block, Proxy, Direct}

// DefaultDomainStrategy is the strategy of a profile that names none or an unknown one.
const DefaultDomainStrategy = "IPIfNonMatch"

var domainStrategies = []string{"AsIs", "IPIfNonMatch", "IPOnDemand"}

const scheme = "happ://routing/"

var verbs = []string{"add/", "onadd/"}

// Sites is the sites list of c.
func (p *Profile) Sites(c Category) []string {
	switch c {
	case Block:
		return p.BlockSites
	case Proxy:
		return p.ProxySites
	default:
		return p.DirectSites
	}
}

// IPs is the IP list of c.
func (p *Profile) IPs(c Category) []string {
	switch c {
	case Block:
		return p.BlockIP
	case Proxy:
		return p.ProxyIP
	default:
		return p.DirectIP
	}
}

func (p *Profile) allSiteEntries() []string {
	out := make([]string, 0, len(p.DirectSites)+len(p.ProxySites)+len(p.BlockSites)+len(p.DNSHosts))
	out = append(out, p.DirectSites...)
	out = append(out, p.ProxySites...)
	out = append(out, p.BlockSites...)
	for _, h := range p.DNSHosts {
		out = append(out, h.Name)
	}
	return out
}

func (p *Profile) allIPEntries() []string {
	out := make([]string, 0, len(p.DirectIP)+len(p.ProxyIP)+len(p.BlockIP))
	out = append(out, p.DirectIP...)
	out = append(out, p.ProxyIP...)
	return append(out, p.BlockIP...)
}

// GeoFiles are the geo files the profile's entries read (geoip.dat,
// geosite.dat, and the file of every ext:<file>:<tag>), in first-use order.
func (p *Profile) GeoFiles() []string {
	var out []string
	add := func(f string) {
		if f != "" && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	for _, e := range p.allSiteEntries() {
		add(geoFileOf(e, true))
	}
	for _, e := range p.allIPEntries() {
		add(geoFileOf(e, false))
	}
	return out
}

// GeoCodes are the geo codes the profile's entries read, by file, as Xray
// looks them up (geoCodeOf): what a cut of the geo files must hold.
func (p *Profile) GeoCodes() CodeMap {
	out := CodeMap{}
	for _, e := range p.allSiteEntries() {
		if f, c, ok := geoCodeOf(e, true); ok {
			out.add(f, c)
		}
	}
	for _, e := range p.allIPEntries() {
		if f, c, ok := geoCodeOf(e, false); ok {
			out.add(f, c)
		}
	}
	return out
}

// WithoutGeoFiles is the profile without the entries that read one of missing.
func (p *Profile) WithoutGeoFiles(missing []string) *Profile {
	if len(missing) == 0 {
		return p
	}
	return p.WithoutGeoEntries(func(file, _ string, _ bool) bool { return slices.Contains(missing, file) })
}

// WithoutGeoEntries is the profile without the geo entries drop names, given
// each entry's file and code (hasCode false: none Xray would look up).
// Entries that read no geo file stay.
func (p *Profile) WithoutGeoEntries(drop func(file, code string, hasCode bool) bool) *Profile {
	keep := func(e string, site bool) bool {
		file := geoFileOf(e, site)
		if file == "" {
			return true
		}
		_, code, ok := geoCodeOf(e, site)
		return !drop(file, code, ok)
	}
	filter := func(in []string, site bool) []string {
		out := make([]string, 0, len(in))
		for _, e := range in {
			if keep(e, site) {
				out = append(out, e)
			}
		}
		return out
	}
	q := *p
	q.DNSHosts = make([]Host, 0, len(p.DNSHosts))
	for _, h := range p.DNSHosts {
		if keep(h.Name, true) {
			q.DNSHosts = append(q.DNSHosts, h)
		}
	}
	q.DirectSites = filter(p.DirectSites, true)
	q.DirectIP = filter(p.DirectIP, false)
	q.ProxySites = filter(p.ProxySites, true)
	q.ProxyIP = filter(p.ProxyIP, false)
	q.BlockSites = filter(p.BlockSites, true)
	q.BlockIP = filter(p.BlockIP, false)
	return &q
}

func orderWords(order []Category) string {
	words := make([]string, len(order))
	for i, c := range order {
		words[i] = c.Word()
	}
	return strings.Join(words, "-")
}

// JSON is the profile as Happ's JSON (canonical values, the Kotlin toJson's
// key order), to keep beside the cached subscription. It carries the
// panel's URLs and entries: store it, never log it.
func (p *Profile) JSON() string {
	var b strings.Builder
	first := true
	put := func(k, rawValue string) {
		if !first {
			b.WriteByte(',')
		}
		first = false
		b.WriteString(jsonString(k))
		b.WriteByte(':')
		b.WriteString(rawValue)
	}
	list := func(l []string) string {
		if len(l) == 0 {
			return "[]"
		}
		parts := make([]string, len(l))
		for i, s := range l {
			parts[i] = jsonString(s)
		}
		return "[" + strings.Join(parts, ",") + "]"
	}
	putDNS := func(prefix string, d *DNSServer) {
		put(prefix+"DNSType", jsonString(d.Type.Word()))
		if d.Domain != "" {
			put(prefix+"DNSDomain", jsonString(d.Domain))
		}
		if d.IP != "" {
			put(prefix+"DNSIP", jsonString(d.IP))
		}
	}
	b.WriteByte('{')
	put("Name", jsonString(p.Name))
	put("GlobalProxy", strconv.FormatBool(p.GlobalProxy))
	put("RouteOrder", jsonString(orderWords(p.RouteOrder)))
	if p.RemoteDNS != nil {
		putDNS("Remote", p.RemoteDNS)
	}
	if p.DomesticDNS != nil {
		putDNS("Domestic", p.DomesticDNS)
	}
	if p.GeoIPURL != "" {
		put("Geoipurl", jsonString(p.GeoIPURL))
	}
	if p.GeoSiteURL != "" {
		put("Geositeurl", jsonString(p.GeoSiteURL))
	}
	if p.LastUpdated != nil {
		put("LastUpdated", strconv.FormatInt(*p.LastUpdated, 10))
	}
	hosts := make([]string, len(p.DNSHosts))
	for i, h := range p.DNSHosts {
		hosts[i] = jsonString(h.Name) + ":" + jsonString(h.IP)
	}
	put("DnsHosts", "{"+strings.Join(hosts, ",")+"}")
	put("DirectSites", list(p.DirectSites))
	put("DirectIp", list(p.DirectIP))
	put("ProxySites", list(p.ProxySites))
	put("ProxyIp", list(p.ProxyIP))
	put("BlockSites", list(p.BlockSites))
	put("BlockIp", list(p.BlockIP))
	put("DomainStrategy", jsonString(p.DomainStrategy))
	put("FakeDNS", strconv.FormatBool(p.FakeDNS))
	put("UseChunkFiles", strconv.FormatBool(p.UseChunkFiles))
	b.WriteByte('}')
	return b.String()
}

// Summary is a line safe for the log: names and counts, no list entry, no URL.
func (p *Profile) Summary() string {
	s := fmt.Sprintf("%q, global proxy %t, order %s, direct %d+%d, proxy %d+%d, block %d+%d, hosts %d, %s",
		takeUTF16(p.Name, 40), p.GlobalProxy, orderWords(p.RouteOrder),
		len(p.DirectSites), len(p.DirectIP), len(p.ProxySites), len(p.ProxyIP),
		len(p.BlockSites), len(p.BlockIP), len(p.DNSHosts), p.DomainStrategy)
	if p.DroppedEntries > 0 {
		if p.DroppedEntries == 1 {
			s += ", 1 entry dropped"
		} else {
			s += fmt.Sprintf(", %d entries dropped", p.DroppedEntries)
		}
	}
	return s
}

// String is Summary: the payload carries the panel's rules, and a default
// formatting would print every entry into whatever logs the value.
func (p *Profile) String() string { return "HappRoutingProfile(" + p.Summary() + ")" }

// Key is the identity of the profile as served by the subscription at
// subscriptionURL (XrayRouting.key): sha256(urlKey "\n" JSON), hex, where
// urlKey is the hex sha256 of the URL (XraySubscription.urlKey). What a
// refusal is remembered under: new LastUpdated, URLs or entries make a new
// key. The JSON is this port's, so the key is not Android's for the same
// profile; it is stable across iOS builds as long as JSON is. Android's key
// also takes its debug FakeDNS override (xrayfakedns) when it differs from
// the profile; iOS has no such override, so the key is the profile's alone,
// what Android's is without one.
func (p *Profile) Key(subscriptionURL string) string {
	u := sha256.Sum256([]byte(subscriptionURL))
	k := sha256.Sum256([]byte(hex.EncodeToString(u[:]) + "\n" + p.JSON()))
	return hex.EncodeToString(k[:])
}

// ── parsing ───────────────────────────────────────────────────────────────

// FromHeader is the profile in the `routing` header's value, or nil for
// anything else: another link, broken base64, a body past MaxDecodedBytes,
// not UTF-8, not a JSON object, a list past MaxEntries. Both verbs give the
// same profile.
func FromHeader(value string) *Profile {
	b64, ok := payloadOf(value)
	if !ok {
		return nil
	}
	b, ok := decodeBase64(b64, MaxDecodedBytes)
	if !ok || !utf8.Valid(b) {
		return nil
	}
	return FromJSON(string(b))
}

// HeaderTurnsOff is true for happ://routing/off: Happ's link that turns
// routing off. The caller drops a stored profile.
func HeaderTurnsOff(value string) bool {
	v := strings.TrimRight(kotlinTrim(value), "/")
	return asciiEqualFold(v, scheme+"off")
}

// FromJSON is the profile in s (Happ's keys, as JSON writes them), or nil.
func FromJSON(s string) *Profile {
	if s == "" || utf16Len(s) > MaxDecodedBytes {
		return nil
	}
	o, err := decodeOrderedObject(s)
	if err != nil {
		return nil
	}
	return parse(o)
}

func payloadOf(value string) (string, bool) {
	v := kotlinTrim(value)
	if !asciiHasPrefixFold(v, scheme) {
		return "", false
	}
	rest := v[len(scheme):]
	verb := ""
	for _, w := range verbs {
		if asciiHasPrefixFold(rest, w) {
			verb = w
			break
		}
	}
	if verb == "" {
		return "", false
	}
	// A panel that percent-encodes the link turns the padding and the
	// standard alphabet's +/ into escapes; nothing else may appear.
	p := strings.TrimRight(rest[len(verb):], "/")
	p = replaceFold(p, "%3D", "=")
	p = replaceFold(p, "%2B", "+")
	p = replaceFold(p, "%2F", "/")
	return p, p != ""
}

// decodeBase64 decodes s from base64, the standard or the URL-safe
// alphabet, with or without padding, line breaks and spaces ignored; false if
// malformed or past capBytes. Byte for byte the Kotlin decoder's rules.
func decodeBase64(s string, capBytes int) ([]byte, bool) {
	// Checked before the copy: 4 characters per 3 bytes, line breaks aside.
	if len(s) > (capBytes/3+2)*4*2 {
		return nil, false
	}
	chars := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != '\n' && c != '\r' && c != ' ' && c != '\t' {
			chars = append(chars, c)
		}
	}
	end := len(chars)
	pad := 0
	for end > 0 && chars[end-1] == '=' {
		end--
		pad++
	}
	if pad > 2 || (pad > 0 && len(chars)%4 != 0) {
		return nil, false
	}
	if end%4 == 1 {
		return nil, false
	}
	outLen := end / 4 * 3
	switch end % 4 {
	case 2:
		outLen++
	case 3:
		outLen += 2
	}
	if outLen > capBytes {
		return nil, false
	}
	out := make([]byte, 0, outLen)
	acc, bits := 0, 0
	for _, c := range chars[:end] {
		var d int
		switch {
		case c >= 'A' && c <= 'Z':
			d = int(c - 'A')
		case c >= 'a' && c <= 'z':
			d = int(c-'a') + 26
		case c >= '0' && c <= '9':
			d = int(c-'0') + 52
		case c == '+' || c == '-':
			d = 62
		case c == '/' || c == '_':
			d = 63
		default:
			return nil, false
		}
		acc = acc<<6 | d
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
			acc &= 1<<bits - 1
		}
	}
	return out, true
}

func parse(o *object) *Profile {
	dropped := 0
	list := func(key string, site bool) ([]string, bool) {
		v, ok := o.get(key)
		if !ok {
			return []string{}, true
		}
		if _, isNull := v.(jsonNull); isNull {
			return []string{}, true
		}
		arr, isArr := v.([]any)
		if !isArr {
			dropped++
			return []string{}, true
		}
		if len(arr) > MaxEntries {
			return nil, false
		}
		out := make([]string, 0, len(arr))
		for _, x := range arr {
			s, isStr := x.(string)
			if !isStr {
				dropped++
				continue
			}
			e := kotlinTrim(s)
			valid := false
			if site {
				valid = validSite(e)
			} else {
				valid = validIPEntry(e)
			}
			switch {
			case e == "" || slices.Contains(out, e):
			case valid:
				out = append(out, e)
			default:
				dropped++
			}
		}
		return out, true
	}
	directSites, ok1 := list("DirectSites", true)
	directIP, ok2 := list("DirectIp", false)
	proxySites, ok3 := list("ProxySites", true)
	proxyIP, ok4 := list("ProxyIp", false)
	blockSites, ok5 := list("BlockSites", true)
	blockIP, ok6 := list("BlockIp", false)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		return nil
	}

	hosts := []Host{}
	if h, ok := o.get("DnsHosts"); ok {
		switch t := h.(type) {
		case jsonNull:
		case *object:
			if len(t.keys) > MaxHosts {
				return nil
			}
			for _, k := range t.keys {
				key := kotlinTrim(k)
				ipv, _ := t.vals[k].(string)
				_, isStr := t.vals[k].(string)
				ip := kotlinTrim(ipv)
				if validSite(key) && isStr && IsIPLiteral(ip) {
					if i := slices.IndexFunc(hosts, func(e Host) bool { return e.Name == key }); i >= 0 {
						hosts[i].IP = ip
					} else {
						hosts = append(hosts, Host{Name: key, IP: ip})
					}
				} else {
					dropped++
				}
			}
		default:
			dropped++
		}
	}

	url := func(key string) string {
		v, _ := o.get(key)
		s, _ := v.(string)
		u := kotlinTrim(s)
		if u == "" {
			return ""
		}
		if isHTTPSURL(u) {
			return u
		}
		dropped++
		return ""
	}

	name := ""
	if v, ok := o.get("Name"); ok {
		if s, ok := v.(string); ok {
			name = takeUTF16(kotlinTrim(strings.Map(func(r rune) rune {
				if r < ' ' || r == 0x7f {
					return -1
				}
				return r
			}, s)), MaxNameLength)
		}
	}
	p := &Profile{
		Name:           name,
		GlobalProxy:    boolOr(o, "GlobalProxy", true),
		RouteOrder:     DefaultOrder,
		RemoteDNS:      dnsServer(o, "Remote", &dropped),
		DomesticDNS:    dnsServer(o, "Domestic", &dropped),
		GeoIPURL:       url("Geoipurl"),
		GeoSiteURL:     url("Geositeurl"),
		DNSHosts:       hosts,
		DirectSites:    directSites,
		DirectIP:       directIP,
		ProxySites:     proxySites,
		ProxyIP:        proxyIP,
		BlockSites:     blockSites,
		BlockIP:        blockIP,
		DomainStrategy: DefaultDomainStrategy,
		FakeDNS:        boolOr(o, "FakeDNS", false),
		UseChunkFiles:  boolOr(o, "UseChunkFiles", true),
	}
	if v, ok := o.get("RouteOrder"); ok {
		if s, ok := v.(string); ok {
			if order := parseOrder(s); order != nil {
				p.RouteOrder = order
			}
		}
	}
	if v, ok := o.get("LastUpdated"); ok {
		p.LastUpdated = unixTime(v)
	}
	if v, ok := o.get("DomainStrategy"); ok {
		if s, ok := v.(string); ok {
			s = kotlinTrim(s)
			for _, d := range domainStrategies {
				if strings.EqualFold(d, s) {
					p.DomainStrategy = d
					break
				}
			}
		}
	}
	p.DroppedEntries = dropped
	return p
}

// parseOrder takes any permutation of the three words joined by '-' (case and
// spaces ignored); nil for anything else.
func parseOrder(s string) []Category {
	var out []Category
	for _, w := range strings.Split(s, "-") {
		w = strings.ToLower(kotlinTrim(w))
		found := false
		for _, c := range allCategories {
			if c.Word() == w {
				out = append(out, c)
				found = true
				break
			}
		}
		if !found {
			return nil
		}
	}
	if len(out) != 3 || out[0] == out[1] || out[1] == out[2] || out[0] == out[2] {
		return nil
	}
	return out
}

// dnsServer is a resolver from <prefix>DNSType/Domain/IP. DoH needs an https
// Domain; without a usable one the server falls back to DoU on the IP. DoU
// needs the IP. Neither: no server, and the config's own stay.
func dnsServer(o *object, prefix string, dropped *int) *DNSServer {
	str := func(k string) string {
		v, _ := o.get(prefix + k)
		s, _ := v.(string)
		return kotlinTrim(s)
	}
	typeWord := str("DNSType")
	domain := str("DNSDomain")
	ipRaw := str("DNSIP")
	ip := ""
	if ipRaw != "" {
		if IsIPLiteral(ipRaw) {
			ip = ipRaw
		} else {
			*dropped++
		}
	}
	goodDomain := ""
	if domain != "" {
		if isHTTPSURL(domain) {
			goodDomain = domain
		} else {
			*dropped++
		}
	}
	typ := DoU
	if strings.EqualFold(typeWord, "DoH") {
		typ = DoH
	}
	switch {
	case typ == DoH && goodDomain != "":
		return &DNSServer{Type: DoH, Domain: goodDomain, IP: ip}
	case ip != "":
		return &DNSServer{Type: DoU, IP: ip}
	default:
		return nil
	}
}

// boolOr reads a JSON boolean or Happ's string form "true"/"false".
func boolOr(o *object, key string, def bool) bool {
	v, _ := o.get(key)
	switch t := v.(type) {
	case bool:
		return t
	case string:
		switch strings.ToLower(kotlinTrim(t)) {
		case "true":
			return true
		case "false":
			return false
		}
	}
	return def
}

// unixTime reads a number or a numeric string; "" and anything else is none,
// as is a negative value.
func unixTime(v any) *int64 {
	var n int64
	switch t := v.(type) {
	case json.Number:
		if i, err := strconv.ParseInt(t.String(), 10, 64); err == nil {
			n = i
		} else {
			f, err := strconv.ParseFloat(t.String(), 64)
			if err != nil || math.IsInf(f, 0) || math.IsNaN(f) || f != math.Floor(f) {
				return nil
			}
			// Kotlin's Double.toLong saturates.
			switch {
			case f >= math.MaxInt64:
				n = math.MaxInt64
			case f <= math.MinInt64:
				n = math.MinInt64
			default:
				n = int64(f)
			}
		}
	case string:
		i, err := strconv.ParseInt(kotlinTrim(t), 10, 64)
		if err != nil {
			return nil
		}
		n = i
	default:
		return nil
	}
	if n < 0 {
		return nil
	}
	return &n
}

func isHTTPSURL(s string) bool {
	if utf16Len(s) > MaxURLLength || !asciiHasPrefixFold(s, "https://") {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	h, ok := hostOf(s)
	return ok && h != ""
}

// hostOf is the host of an https URL (no brackets on IPv6).
func hostOf(url string) (string, bool) {
	if !asciiHasPrefixFold(url, "https://") {
		return "", false
	}
	authority := url[8:]
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority = authority[:i]
	}
	if strings.Contains(authority, "@") {
		return "", false
	}
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return "", false
		}
		h := authority[1:end]
		return h, isIPv6(h)
	}
	host, port, hasPort := strings.Cut(authority, ":")
	if hasPort {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", false
		}
	}
	if host == "" {
		return "", false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return "", false
		}
	}
	return host, true
}

// ── entries ───────────────────────────────────────────────────────────────

// isTag is the Kotlin TAG_RE, [A-Za-z0-9!@_.\-]+.
func isTag(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("!@_.-", c) >= 0) {
			return false
		}
	}
	return true
}

// isFileName is the Kotlin FILE_RE, [A-Za-z0-9_\-][A-Za-z0-9_.\-]*.
func isFileName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || (i > 0 && c == '.')
		if !ok {
			return false
		}
	}
	return true
}

// validSite: a sites entry Xray takes (geosite:, ext:<file>:<tag>, regexp:,
// domain:, full:, keyword:, dotless:, or a plain substring). Refused:
// whitespace and control characters, an ext: file that is a path, a regexp
// that does not compile. DEVIATION: the regexp is compiled with Go's regexp
// (RE2, what Xray's matcher compiles it with), not java.util.regex.
func validSite(e string) bool {
	if e == "" || utf16Len(e) > MaxEntryLength {
		return false
	}
	for _, r := range e {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	switch {
	case asciiHasPrefixFold(e, "geosite:"):
		return isTag(e[8:])
	case asciiHasPrefixFold(e, "ext:"):
		return extFile(e) != ""
	case asciiHasPrefixFold(e, "regexp:"):
		if len(e) <= 7 {
			return false
		}
		_, err := regexp.Compile(e[7:])
		return err == nil
	case asciiHasPrefixFold(e, "domain:"), asciiHasPrefixFold(e, "full:"),
		asciiHasPrefixFold(e, "keyword:"), asciiHasPrefixFold(e, "dotless:"):
		_, after, _ := strings.Cut(e, ":")
		return after != ""
	default:
		return true
	}
}

// validIPEntry: geoip:[!]tag, ext:<file>:<tag>, an IP or a CIDR.
func validIPEntry(e string) bool {
	if e == "" || utf16Len(e) > MaxEntryLength {
		return false
	}
	switch {
	case asciiHasPrefixFold(e, "geoip:"):
		return isTag(e[6:])
	case asciiHasPrefixFold(e, "ext:"):
		return extFile(e) != ""
	default:
		return isCIDROrIP(e)
	}
}

// extFile is the file of an ext:<file>:<tag> entry, or "" when it is no such
// entry or the file is a path.
func extFile(e string) string {
	if !asciiHasPrefixFold(e, "ext:") {
		return ""
	}
	file, tag, _ := strings.Cut(e[4:], ":")
	if file == "" || tag == "" || file == "." || file == ".." {
		return ""
	}
	if !isFileName(file) || !isTag(tag) {
		return ""
	}
	return file
}

// geoFileOf is the geo file entry e reads, or "" for one that reads none.
func geoFileOf(e string, site bool) string {
	switch {
	case site && asciiHasPrefixFold(e, "geosite:"):
		return GeoSite
	case !site && asciiHasPrefixFold(e, "geoip:"):
		return GeoIP
	case asciiHasPrefixFold(e, "ext:"):
		return extFile(e)
	default:
		return ""
	}
}

// geoCodeOf is the geo file and the code entry e makes Xray look up, false
// for an entry that reads no geo file. As Xray parses it
// (common/geodata/rule_parser.go, re-checked 2026-12-13 against the module in
// go.mod): a sites entry's code is the part before the first '@'; an IP
// entry's code loses its leading '!'s but keeps any '@'; either is
// upper-cased (strings.ToUpper, as Xray) and must equal the file's code byte
// for byte.
func geoCodeOf(e string, site bool) (file, code string, ok bool) {
	file = geoFileOf(e, site)
	if file == "" {
		return "", "", false
	}
	var rest string
	switch {
	case site && asciiHasPrefixFold(e, "geosite:"):
		rest = e[8:]
	case !site && asciiHasPrefixFold(e, "geoip:"):
		rest = e[6:]
	default:
		_, rest, _ = strings.Cut(e[4:], ":")
	}
	if site {
		rest, _, _ = strings.Cut(rest, "@")
	} else {
		rest = strings.TrimLeft(rest, "!")
	}
	if rest == "" {
		return "", "", false
	}
	return file, strings.ToUpper(rest), true
}

func isCIDROrIP(s string) bool {
	ip, bits, hasSlash := strings.Cut(s, "/")
	if !hasSlash {
		return IsIPLiteral(s)
	}
	if bits == "" || len(bits) > 3 {
		return false
	}
	for i := 0; i < len(bits); i++ {
		if bits[i] < '0' || bits[i] > '9' {
			return false
		}
	}
	n, _ := strconv.Atoi(bits)
	switch {
	case isIPv4(ip):
		return n <= 32
	case isIPv6(ip):
		return n <= 128
	default:
		return false
	}
}

// IsIPLiteral: an IPv4 or IPv6 literal, checked by hand (never a lookup).
func IsIPLiteral(s string) bool { return isIPv4(s) || isIPv6(s) }

func isIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 || (len(p) > 1 && p[0] == '0') {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
		if n, _ := strconv.Atoi(p); n > 255 {
			return false
		}
	}
	return true
}

func isIPv6(s string) bool {
	if len(s) < 2 || len(s) > 45 || !strings.Contains(s, ":") {
		return false
	}
	halves := strings.Split(s, "::")
	if len(halves) > 2 {
		return false
	}
	groups := func(h string) []string {
		if h == "" {
			return nil
		}
		return strings.Split(h, ":")
	}
	all := groups(halves[0])
	if len(halves) == 2 {
		all = append(all, groups(halves[1])...)
	}
	units := 0
	for i, g := range all {
		if i == len(all)-1 && strings.Contains(g, ".") {
			if !isIPv4(g) {
				return false
			}
			units += 2
			continue
		}
		if g == "" || len(g) > 4 {
			return false
		}
		for j := 0; j < len(g); j++ {
			c := g[j]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
		units++
	}
	if len(halves) == 2 {
		return units <= 7
	}
	return units == 8
}

// ── Kotlin string semantics ───────────────────────────────────────────────

// kotlinTrim is Kotlin's String.trim(): it strips Char.isWhitespace, which
// is Java's isWhitespace or isSpaceChar — the Unicode space separators
// (non-breaking ones included), line and paragraph separators, \t \n \v \f
// \r and \u001C–\u001F; not U+0085, which Go's TrimSpace would take.
func kotlinTrim(s string) string {
	return strings.TrimFunc(s, func(r rune) bool {
		switch {
		case r == '\t', r == '\n', r == '\v', r == '\f', r == '\r':
			return true
		case r >= 0x1c && r <= 0x1f:
			return true
		}
		return unicode.In(r, unicode.Zs, unicode.Zl, unicode.Zp)
	})
}

// asciiHasPrefixFold: s starts with prefix (ASCII), ASCII case ignored.
func asciiHasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && asciiEqualFold(s[:len(prefix)], prefix)
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// replaceFold replaces every ASCII-case-insensitive occurrence of old.
func replaceFold(s, old, repl string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if asciiHasPrefixFold(s[i:], old) {
			b.WriteString(repl)
			i += len(old)
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// utf16Len is the length Kotlin's String.length reports.
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

// takeUTF16 is Kotlin's take(n) in UTF-16 units, never splitting a pair.
func takeUTF16(s string, n int) string {
	used := 0
	for i, r := range s {
		l := utf16.RuneLen(r)
		if used+l > n {
			return s[:i]
		}
		used += l
	}
	return s
}
