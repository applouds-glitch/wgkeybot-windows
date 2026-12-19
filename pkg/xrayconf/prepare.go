// wgkeybot (not upstream).

// Package xrayconf turns a provider's Xray subscription into a config that
// Xray-core can run on the app's TUN (wgXrayPrepare), and keeps the secrets in
// that config out of the log (Redactor).
//
// On Windows (wgkeybot-windows, 2026-12-13) this is the iOS copy
// (wgkeybot-ios e2e1886, a85d54f) with one addition, local_inbound.go: the
// tun inbound also carries what Xray sets up on the Wintun adapter itself,
// and the SOCKS mode gets a SOCKS5 listener in its place, and the fakedns
// pools can be left as the provider wrote them (Options.KeepFakePools).
// The other iOS-side rewrites stay as iOS wrote them: the XHTTP upload cap
// runs only when its options are passed, and the dns outbound's short
// connIdle level applies always.
//
// It is pure Go with no cgo and no Xray import, so `go test ./xrayconf/` runs
// on a developer machine like dnstun/ does; the test that feeds the result to
// Xray's own loader lives here too, as a test-only import.
//
// The body carries the user's UUIDs and keys: no error this package returns
// holds any part of it. A message says what was wrong with the structure, and
// where (config N, rule K), never a value — not even the one character a JSON
// syntax error would quote.
package xrayconf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// MaxBodySize bounds the subscription body. A JSON subscription is a few
// configs of a few KiB each; 4 MiB is far past any real one and still small
// enough to parse twice on a phone.
const MaxBodySize = 4 << 20

// Options are the app's settings for the rewritten config.
type Options struct {
	// MTU of the tun inbound: the same value the VpnService gave the TUN.
	MTU int `json:"mtu"`
	// LogLevel is Xray's error-log level: debug, info, warning, error or none.
	LogLevel string `json:"log_level"`
	// MaxFakePool caps the names all fakedns pools keep together (see
	// capFakePools); 0 or less is DefaultMaxFakePool. iOS-side.
	MaxFakePool int `json:"max_fake_pool"`
	// XHTTPMaxPostBytes caps the body of each XHTTP packet-up POST, bytes;
	// 0 or less leaves the config alone. XHTTPMinPostIntervalMs caps the
	// wait between those POSTs, where the size was lowered; 0 or less leaves
	// it. iOS-side (see capXHTTPUpload).
	XHTTPMaxPostBytes      int `json:"xhttp_max_post_bytes"`
	XHTTPMinPostIntervalMs int `json:"xhttp_min_post_interval_ms"`
	// KeepFakePools leaves the provider's fakedns pools as delivered: no cap
	// and no default pools written in its place (capFakePools), Android's
	// behaviour and Happ's for a full-JSON server. Windows-side: the cap is
	// the iOS extension's, for its 50 MB.
	KeepFakePools bool `json:"keep_fake_pools"`

	// Inbound is what takes the place of the provider's inbounds: InboundTUN
	// (the default) or InboundSOCKS. Windows-side, like the fields below
	// (wgkeybot-windows, 2026-12-13): Android and iOS hand Xray a TUN
	// descriptor and run only the tun inbound.
	Inbound string `json:"inbound"`
	// TunName is the Wintun adapter the tun inbound opens by name
	// (proxy/tun/tun_windows.go: OpenAdapter first, CreateAdapter only when
	// there is none), tunName when empty.
	TunName string `json:"tun_name"`
	// TunGateway, TunDNS, TunRoutes and TunBlockLeak are what Xray applies to
	// that adapter itself at start and takes off at stop: its addresses
	// (gateway), its DNS servers, the routes into it (autoSystemRoutingTable,
	// which also binds Xray's own sockets to the physical interface:
	// autoOutboundsInterface "auto") and the WFP leak filters
	// (autoSystemWfpBlockLeak). Each one left out when empty, as on Android
	// and iOS, where the VPN service sets the interface up.
	TunGateway   []string `json:"tun_gateway"`
	TunDNS       []string `json:"tun_dns"`
	TunRoutes    []string `json:"tun_routes"`
	TunBlockLeak []string `json:"tun_block_leak"`
	// SocksListen is the SOCKS inbound's address, a loopback IP and a port
	// ("127.0.0.1:1080" when empty): the app's SOCKS mode, no adapter and no
	// administrator rights.
	SocksListen string `json:"socks_listen"`
}

// The inbounds Prepare can put in place of the provider's.
const (
	// InboundTUN: Xray's tun inbound on the app's TUN.
	InboundTUN = "tun"
	// InboundSOCKS: a local SOCKS5 listener (CONNECT and UDP ASSOCIATE) at
	// Options.SocksListen.
	InboundSOCKS = "socks"
)

// DefaultSocksListen is the SOCKS inbound's address when the app names none:
// the Windows app's default SOCKS port.
const DefaultSocksListen = "127.0.0.1:1080"

// DefaultMTU is the tun inbound's MTU when the app names none: Xray's own
// default, and the VpnService's unless the app sets another.
const DefaultMTU = 1500

// Result is wgXrayPrepare's answer, marshalled as it stands.
type Result struct {
	Error   string   `json:"error"`
	Count   int      `json:"count"`
	Index   int      `json:"index"`
	Remarks []string `json:"remarks"`
	Config  string   `json:"config"`
	// FakePool says capFakePools changed the fakedns pools; absent when it
	// did not. iOS-side (see capFakePools).
	FakePool *FakePoolCap `json:"fake_pool,omitempty"`
	// XHTTPUpload says what capXHTTPUpload did; present whenever
	// xhttp_max_post_bytes is passed, absent otherwise. iOS-side.
	XHTTPUpload *XHTTPUploadCap `json:"xhttp_upload,omitempty"`
}

// ParseOptions reads the options JSON. An empty string, or one that is not an
// object, gives the defaults: the options are the app's own, and a typo there
// is no reason to refuse the user's subscription.
func ParseOptions(s string) Options {
	var o Options
	if strings.TrimSpace(s) != "" {
		_ = json.Unmarshal([]byte(s), &o)
	}
	if o.MTU <= 0 {
		o.MTU = DefaultMTU
	}
	// The tun inbound's MTU must be the one the VpnService gave the TUN
	// (the stack sizes what it writes by it), so any value an interface can
	// have is taken as it is — 1200, the TURN default, included, although
	// below 1280 the TUN carries no IPv6. Below IPv4's 576 or above 65535 it
	// is a bug on the app's side: take the default rather than build a
	// broken inbound.
	if o.MTU < 576 || o.MTU > 65535 {
		o.MTU = DefaultMTU
	}
	o.LogLevel = NormalizeLogLevel(o.LogLevel)
	o.Inbound = normalizeInbound(o.Inbound)
	return o
}

// normalizeInbound maps the app's inbound kind to one Prepare builds,
// InboundTUN when it is empty or unknown.
func normalizeInbound(kind string) string {
	if strings.EqualFold(strings.TrimSpace(kind), InboundSOCKS) {
		return InboundSOCKS
	}
	return InboundTUN
}

// NormalizeLogLevel maps the app's level to one Xray knows, "warning" when it
// is empty or unknown — the level at which Xray names no destination the user
// opens ("processing from … to …" is Info).
func NormalizeLogLevel(level string) string {
	switch l := strings.ToLower(strings.TrimSpace(level)); l {
	case "debug", "info", "warning", "error", "none":
		return l
	default:
		return "warning"
	}
}

// Prepare parses the subscription body (a JSON array of Xray configs, or one
// config object), picks the one at index and rewrites it for the TUN. It
// never fails half-way: either Error is empty and Config is the runnable
// config, or Config is empty. Count and Remarks are filled whenever the body
// itself is a subscription (one of its configs has outbounds), so the app can
// still list the servers next to the error.
func Prepare(body []byte, index int, opts Options) Result {
	res := Result{Index: index, Remarks: []string{}}
	configs, err := splitSubscription(body)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	// A JSON object is not yet a subscription: an error page such as
	// {"error":"maintenance"} with HTTP 200 would list as one nameless server,
	// and the app would save it over its last good copy and never ask the
	// spare address (Android 903c7d64). So with no outbound in any config
	// nothing is counted. One config with outbounds is enough, and the others
	// stay in their places: the index is the app's.
	if !anyOutbounds(configs) {
		res.Error = "subscription has no outbounds in any config"
		return res
	}
	res.Count = len(configs)
	for _, c := range configs {
		r, _ := getFold(c, "remarks")
		s, _ := r.(string)
		res.Remarks = append(res.Remarks, s)
	}
	if index < 0 || index >= len(configs) {
		res.Error = fmt.Sprintf("index %d is out of range: the subscription has %d config(s)", index, len(configs))
		return res
	}
	if opts.MTU == 0 {
		opts.MTU = DefaultMTU
	}
	opts.LogLevel = NormalizeLogLevel(opts.LogLevel)
	opts.Inbound = normalizeInbound(opts.Inbound)
	if opts.MaxFakePool <= 0 {
		opts.MaxFakePool = DefaultMaxFakePool
	}
	out, rep, err := rewrite(configs[index], opts)
	if err != nil {
		res.Error = fmt.Sprintf("config %d: %v", index, err)
		return res
	}
	res.Config = string(out)
	res.FakePool = rep.fakePool
	res.XHTTPUpload = rep.xhttpUpload
	return res
}

// PrepareJSON is Prepare behind wgXrayPrepare: strings in, the Result as JSON
// out, with every non-ASCII character escaped (ASCIIJSON) so it crosses JNI's
// NewStringUTF intact.
func PrepareJSON(body string, index int, optionsJSON string) string {
	var res Result
	if len(body) > MaxBodySize {
		res = Result{Index: index, Remarks: []string{}, Error: "subscription body is larger than 4 MiB"}
	} else {
		res = Prepare([]byte(JavaUTF8(body)), index, ParseOptions(optionsJSON))
	}
	b, err := marshal(res)
	if err != nil {
		// Only strings and ints in there; this cannot happen, but the
		// contract is "always valid JSON".
		return `{"error":"internal error: result not encodable","count":0,"index":0,"remarks":[],"config":""}`
	}
	return string(ASCIIJSON(b))
}

// splitSubscription returns the configs of the body as decoded objects.
func splitSubscription(body []byte) ([]map[string]any, error) {
	if len(body) > MaxBodySize {
		return nil, errors.New("subscription body is larger than 4 MiB")
	}
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, errors.New("subscription body is empty")
	}
	v, err := decode(body)
	if err != nil {
		return nil, errors.New("subscription body is not valid JSON")
	}
	switch t := v.(type) {
	case map[string]any:
		return []map[string]any{t}, nil
	case []any:
		if len(t) == 0 {
			return nil, errors.New("subscription is an empty array")
		}
		out := make([]map[string]any, 0, len(t))
		for i, e := range t {
			m, ok := e.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("subscription element %d is not a JSON object", i)
			}
			out = append(out, m)
		}
		return out, nil
	default:
		return nil, errors.New("subscription is neither a config object nor an array of config objects")
	}
}

// decode keeps numbers as json.Number, so a value goes back out exactly as the
// provider wrote it (a float64 round trip would turn a large integer into
// 1e+21, or lose its last digits).
func decode(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	// Trailing data after the value is a broken body, not a second config.
	var extra any
	if err := d.Decode(&extra); err == nil {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

// marshal encodes without HTML escaping (Xray reads JSON, not HTML) and
// without encoding/json's trailing newline.
func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// ── field access ─────────────────────────────────────────────────────────────
//
// Xray decodes its config with encoding/json into structs, and that matches
// keys case-insensitively: "Inbounds" is the inbounds as much as "inbounds".
// A rewrite that looked for the exact spelling alone would leave a provider's
// "Inbounds" in place next to our tun, and Xray would run both. So every
// lookup here folds case, and every key we write first drops all spellings of
// it.

// getFold returns the value under key, the exact spelling first, then any
// spelling that equals it case-insensitively.
func getFold(m map[string]any, key string) (any, bool) {
	if m == nil {
		return nil, false
	}
	if v, ok := m[key]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

// delFold removes every spelling of key.
func delFold(m map[string]any, key string) {
	for k := range m {
		if strings.EqualFold(k, key) {
			delete(m, k)
		}
	}
}

// setFold replaces every spelling of key with key itself.
func setFold(m map[string]any, key string, v any) {
	delFold(m, key)
	m[key] = v
}

func stringFold(m map[string]any, key string) string {
	v, _ := getFold(m, key)
	s, _ := v.(string)
	return s
}

// stringList reads a value the way Xray's StringList does: an array of
// strings, or one string split at commas.
func stringList(v any) ([]string, bool) {
	switch t := v.(type) {
	case nil:
		return nil, true
	case string:
		return strings.Split(t, ","), true
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func toAnyList(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// ── the rewrite ──────────────────────────────────────────────────────────────

// defaultSniffing is the tun's sniffing when the provider's first inbound has
// none. Without it a connection from the TUN carries only an IP address, and
// every domain rule of the provider's routing (and its REALITY/XHTTP setups
// that route by SNI) would miss.
func defaultSniffing() map[string]any {
	return map[string]any{
		"enabled":      true,
		"destOverride": []any{"http", "tls", "quic"},
	}
}

// tunName is a fixed interface name. Android ignores it (the TUN is the
// VpnService's descriptor), but without one Xray's config builder picks a
// free utunN by listing the system's interfaces, which on Android 11+ is a
// netlink call the app may not make.
const tunName = "xray0"

// rewriteReport is what rewrite changed beyond the config's own text.
type rewriteReport struct {
	fakePool    *FakePoolCap
	xhttpUpload *XHTTPUploadCap
}

func rewrite(cfg map[string]any, opts Options) ([]byte, rewriteReport, error) {
	// Work on a copy: the caller's map is not ours to change. orig stays the
	// provider's config as written (nothing below writes into a map it did
	// not copy), for the levels it uses.
	orig := cfg
	cfg = shallowCopy(cfg)

	var inbounds []map[string]any
	if v, ok := getFold(cfg, "inbounds"); ok && v != nil {
		arr, ok := v.([]any)
		if !ok {
			return nil, rewriteReport{}, errors.New("inbounds is not an array")
		}
		for i, e := range arr {
			m, ok := e.(map[string]any)
			if !ok {
				return nil, rewriteReport{}, fmt.Errorf("inbound %d is not an object", i)
			}
			inbounds = append(inbounds, m)
		}
	}

	outbounds, err := objectList(cfg, "outbounds", "outbound")
	if err != nil {
		return nil, rewriteReport{}, err
	}
	if len(outbounds) == 0 {
		return nil, rewriteReport{}, errors.New("config has no outbounds")
	}

	var routing map[string]any
	if v, ok := getFold(cfg, "routing"); ok && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, rewriteReport{}, errors.New("routing is not an object")
		}
		routing = shallowCopy(m)
	}
	rules, err := objectList(routing, "rules", "routing rule")
	if err != nil {
		return nil, rewriteReport{}, err
	}

	// The API: its section, the metrics section (an HTTP listener of its own),
	// the rules that route its inbound to it and any outbound under its tag.
	// Nothing in the app talks to them, and every one of them is a listener
	// on the phone.
	apiTag := ""
	if v, ok := getFold(cfg, "api"); ok {
		if m, ok := v.(map[string]any); ok {
			apiTag = stringFold(m, "tag")
		}
	}
	delFold(cfg, "api")
	delFold(cfg, "metrics")
	// The geodata section (Xray's app/geodata, in this Xray: a cron that
	// re-reads the geo files and, with "assets", downloads up to 256 MiB per
	// file through the config's own outbound and swaps them into the asset
	// directory). iOS-side divergence from the Android copy, 2026-12-13: the
	// Happ client drops it from a full-JSON server it connects to
	// (decompiled APK, to9.java:600-602 in m(): g91.g0(config, "geodata"),
	// reached with z true from the VPN's l(4, …), zo9.java:295; its other
	// branch reads the config through a Gson class with no geodata field, so
	// the key is gone there too), and so does this: the geo files are the app's
	// (downloaded, checked and cut to the codes in use by pkg/happrouting),
	// and a whole original swapped in by Xray would undo the cut — the heap
	// of the full geosite (pkg/happrouting TestMeasureGeoHeap) inside the 50 MB
	// extension — and race the app's own writes.
	delFold(cfg, "geodata")
	apiInbounds := map[string]bool{}
	if apiTag != "" {
		kept := rules[:0:0]
		for _, r := range rules {
			if stringFold(r, "outboundTag") == apiTag {
				v, _ := getFold(r, "inboundTag")
				tags, _ := stringList(v)
				for _, t := range tags {
					apiInbounds[t] = true
				}
				continue
			}
			kept = append(kept, r)
		}
		rules = kept
		keptOut := outbounds[:0:0]
		for _, o := range outbounds {
			if stringFold(o, "tag") != apiTag {
				keptOut = append(keptOut, o)
			}
		}
		outbounds = keptOut
		if len(outbounds) == 0 {
			return nil, rewriteReport{}, errors.New("config has no outbounds besides the API's")
		}
	}

	// The tun takes the place of the first inbound that is not the API's: its
	// tag, so the provider's rules that name it keep matching, and its
	// sniffing, so they keep matching for the same reasons.
	tunTag := ""
	var sniffing any
	removed := map[string]bool{}
	first := true
	for _, in := range inbounds {
		tag := stringFold(in, "tag")
		if apiInbounds[tag] && tag != "" {
			continue
		}
		if first {
			first = false
			tunTag = tag
			if s, ok := getFold(in, "sniffing"); ok && s != nil {
				sniffing = s
			}
		}
		if tag != "" {
			removed[tag] = true
		}
	}
	if tunTag == "" {
		// The SOCKS inbound keeps the name of what it is: a rule written
		// for an untagged provider inbound names none of them anyway.
		tunTag = opts.Inbound
	}
	if sniffing == nil {
		sniffing = defaultSniffing()
	}
	local, err := localInbound(tunTag, sniffing, opts)
	if err != nil {
		return nil, rewriteReport{}, err
	}

	// Rules: what named a removed inbound names the tun now; what named only
	// the API's inbound goes. A rule whose inboundTag list ends up empty is
	// dropped rather than kept without it: without the field it would match
	// every inbound, the tun included.
	newRules := make([]any, 0, len(rules)+1)
	for i, r := range rules {
		r = shallowCopy(r)
		if v, ok := getFold(r, "inboundTag"); ok && v != nil {
			tags, ok := stringList(v)
			if !ok {
				return nil, rewriteReport{}, fmt.Errorf("routing rule %d: inboundTag is neither a string nor an array of strings", i)
			}
			seen := map[string]bool{}
			var out []string
			for _, t := range tags {
				t = strings.TrimSpace(t)
				if apiInbounds[t] {
					continue
				}
				if removed[t] {
					t = tunTag
				}
				if !seen[t] {
					seen[t] = true
					out = append(out, t)
				}
			}
			if len(out) == 0 {
				continue
			}
			setFold(r, "inboundTag", toAnyList(out))
		}
		newRules = append(newRules, r)
	}

	setFold(cfg, "inbounds", []any{local})

	// DNS: with name servers of its own the provider means names to be
	// resolved by Xray's DNS module, and a query arriving on the TUN reaches
	// that module only through a dns outbound. Without a dns section nothing
	// changes: port 53 is then ordinary traffic and takes the provider's
	// routing to whatever server the VpnService named.
	outList := make([]any, 0, len(outbounds)+1)
	for _, o := range outbounds {
		outList = append(outList, o)
	}
	// dnsLevel is the policy level withDNSFlowLevel gave the dns outbound,
	// nil when it gave none.
	var dnsLevel *uint32
	if hasDNSServers(cfg) && !routingIsScript(routing) {
		dnsTag := ""
		dnsIdx := -1
		for i, o := range outbounds {
			if !strings.EqualFold(stringFold(o, "protocol"), "dns") {
				continue
			}
			dnsIdx = i
			dnsTag = stringFold(o, "tag")
			if dnsTag == "" {
				// An untagged dns outbound cannot be named by a rule: give
				// it a tag. Not the first outbound's place in the list,
				// which stays the default route.
				o = shallowCopy(o)
				dnsTag = uniqueTag("dns-out", outbounds, tunTag, routing)
				setFold(o, "tag", dnsTag)
				outList[i] = o
			}
			break
		}
		if dnsTag == "" {
			dnsTag = uniqueTag("dns-out", outbounds, tunTag, routing)
			// Appended, never prepended: the first outbound is where
			// traffic that no rule matches goes.
			outList = append(outList, map[string]any{"protocol": "dns", "tag": dnsTag})
			dnsIdx = len(outList) - 1
		}
		o, level, err := withDNSFlowLevel(outList[dnsIdx].(map[string]any), orig)
		if err != nil {
			return nil, rewriteReport{}, fmt.Errorf("outbound %d: %v", dnsIdx, err)
		}
		outList[dnsIdx] = o
		dnsLevel = level
		if len(newRules) == 0 || !isDNSRule(newRules[0].(map[string]any), tunTag, dnsTag) {
			rule := map[string]any{
				"type":        "field",
				"inboundTag":  []any{tunTag},
				"port":        "53",
				"outboundTag": dnsTag,
			}
			newRules = append([]any{rule}, newRules...)
		}
	}
	setFold(cfg, "outbounds", outList)

	if routing != nil || len(newRules) > 0 {
		if routing == nil {
			routing = map[string]any{}
		}
		if !routingIsScript(routing) || len(newRules) > 0 {
			setFold(routing, "rules", newRules)
		}
		setFold(cfg, "routing", routing)
	}

	setFold(cfg, "log", logSection(cfg, opts.LogLevel))

	// Traffic counters for wgXrayStatus: the stats feature, and the system
	// policy that makes the tun inbound count what passes it (proxy/tun's
	// Handler.Init registers inbound>>>TAG>>>traffic>>>uplink/downlink only
	// when these are on). Merged into the provider's policy, not over it.
	if v, ok := getFold(cfg, "stats"); !ok || v == nil {
		setFold(cfg, "stats", map[string]any{})
	} else if _, ok := v.(map[string]any); !ok {
		return nil, rewriteReport{}, errors.New("stats is not an object")
	}
	policy := map[string]any{}
	if v, ok := getFold(cfg, "policy"); ok && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, rewriteReport{}, errors.New("policy is not an object")
		}
		policy = shallowCopy(m)
	}
	system := map[string]any{}
	if v, ok := getFold(policy, "system"); ok && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, rewriteReport{}, errors.New("policy.system is not an object")
		}
		system = shallowCopy(m)
	}
	setFold(system, "statsInboundUplink", true)
	setFold(system, "statsInboundDownlink", true)
	setFold(policy, "system", system)
	if dnsLevel != nil {
		levels := map[string]any{}
		if v, ok := getFold(policy, "levels"); ok && v != nil {
			m, ok := v.(map[string]any)
			if !ok {
				return nil, rewriteReport{}, errors.New("policy.levels is not an object")
			}
			levels = shallowCopy(m)
		}
		// Only connIdle: Xray starts every level it is given from its
		// defaults and overrides just the fields the level sets (see
		// dnsFlowLevel), so handshake, uplinkOnly, downlinkOnly and the
		// buffer stay what level 0 has. The key is free in every spelling:
		// withDNSFlowLevel picked a number no key of the provider's parses to.
		levels[strconv.FormatUint(uint64(*dnsLevel), 10)] = map[string]any{"connIdle": dnsFlowConnIdle}
		setFold(policy, "levels", levels)
	}
	setFold(cfg, "policy", policy)

	rep := rewriteReport{
		fakePool:    capFakePools(cfg, opts),
		xhttpUpload: capXHTTPUpload(cfg, opts),
	}

	out, err := marshal(cfg)
	if err != nil {
		return nil, rewriteReport{}, err
	}
	return out, rep, nil
}

// ── short-lived DNS flows (iOS) ──────────────────────────────────────────────
//
// iOS-side divergence from the Android copy of this package (2026-12-12; port
// back to Android if wanted). Xray's dns outbound (proxy/dns Handler.Process)
// keeps every flow until CancelAfterInactivity fires after its level's
// connIdle, and level 0's is 300 s. iOS sends each DNS query from a new UDP
// source port, so each query is a flow of its own that stayed five minutes
// with 4–5 goroutines and their buffers: an iPhone profile of the packet
// tunnel showed 245 flows parked in proxy/dns, 1049 goroutines climbing past
// 1500 within minutes of browsing, 9.9 MB of goroutine stacks, the footprint
// creeping 21 → 34.6 MB with no more traffic — under a 50 MB jetsam cap. The
// dns outbound that system DNS is routed to therefore runs at a level of its
// own whose connIdle is 10 s. Level 0, and with it every proxied connection,
// keeps its idle timeout.
//
// The level is built from Xray's defaults: infra/conf Policy.Build leaves the
// timeouts the JSON does not set nil (infra/conf/policy.go:18-53), and
// app/policy.New starts each configured level from defaultPolicy() and
// overrides only the non-nil fields (app/policy/manager.go:23-27,
// app/policy/config.go:17-61). So {"connIdle": 10} gives handshake 60 s,
// uplinkOnly 1 s, downlinkOnly 1 s and the platform's buffer, as level 0.
//
// The timer checks once per connIdle and fires at the first check that saw no
// activity since the one before, so a flow ends 10–20 s after its last packet
// (one query and its answer: about 20 s) instead of 300–600 s.

// dnsFlowLevel is the policy level of the dns outbound, unless the provider's
// config already uses that number; then the next free one.
const dnsFlowLevel = 53053

// dnsFlowConnIdle is that level's connIdle, in seconds.
const dnsFlowConnIdle = 10

// withDNSFlowLevel gives the dns outbound o (the one system DNS is routed to)
// the level of its own, and returns the outbound and that level. When the
// provider's dns outbound already names a non-zero userLevel it is the
// provider's choice and stays, outbound and level alike — even when that level
// sets no connIdle and so idles 300 s like level 0 — and the level is nil.
func withDNSFlowLevel(o, orig map[string]any) (map[string]any, *uint32, error) {
	settings := map[string]any{}
	if v, ok := getFold(o, "settings"); ok && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, nil, errors.New("dns outbound settings is not an object")
		}
		settings = shallowCopy(m)
	}
	if v, ok := getFold(settings, "userLevel"); ok && v != nil {
		num, ok := v.(json.Number)
		if !ok {
			return nil, nil, errors.New("dns outbound userLevel is not a number")
		}
		n, ok := levelNumber(num)
		if !ok {
			return nil, nil, errors.New("dns outbound userLevel is not a level number")
		}
		if n != 0 {
			return o, nil, nil
		}
	}
	used := map[uint32]bool{}
	if p, ok := getFold(orig, "policy"); ok {
		if pm, ok := p.(map[string]any); ok {
			if l, ok := getFold(pm, "levels"); ok {
				if lm, ok := l.(map[string]any); ok {
					for k := range lm {
						if n, err := strconv.ParseUint(k, 10, 32); err == nil {
							used[uint32(n)] = true
						}
					}
				}
			}
		}
	}
	usedLevels(orig, used)
	level := uint32(dnsFlowLevel)
	for used[level] {
		level++
	}
	setFold(settings, "userLevel", level)
	o = shallowCopy(o)
	setFold(o, "settings", settings)
	return o, &level, nil
}

// usedLevels collects the value of every "level" or "userLevel" key at any
// depth of v (the users and settings of inbounds and outbounds, and anything
// else that spells it so — taking one too many only moves our level along).
// withDNSFlowLevel adds the keys of policy.levels itself. A key that is not a
// number Xray could read as a level cannot collide and is skipped.
func usedLevels(v any, used map[uint32]bool) {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if strings.EqualFold(k, "level") || strings.EqualFold(k, "userLevel") {
				if n, ok := levelNumber(e); ok {
					used[n] = true
				}
			}
			usedLevels(e, used)
		}
	case []any:
		for _, e := range t {
			usedLevels(e, used)
		}
	}
}

// levelNumber reads a level as Xray's uint32 fields take it: a JSON number
// (decode keeps it as json.Number). A digit string is read too, for the
// collision check only — Xray itself would refuse it.
func levelNumber(v any) (uint32, bool) {
	var s string
	switch t := v.(type) {
	case json.Number:
		s = t.String()
	case string:
		s = t
	default:
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
}

// anyOutbounds: at least one config carries a non-empty outbounds array.
func anyOutbounds(configs []map[string]any) bool {
	for _, c := range configs {
		v, _ := getFold(c, "outbounds")
		if list, ok := v.([]any); ok && len(list) > 0 {
			return true
		}
	}
	return false
}

// objectList reads m[key] as an array of objects; absent or null is empty.
func objectList(m map[string]any, key, what string) ([]map[string]any, error) {
	v, ok := getFold(m, key)
	if !ok || v == nil {
		return nil, nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s list is not an array", what)
	}
	out := make([]map[string]any, 0, len(arr))
	for i, e := range arr {
		o, ok := e.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s %d is not an object", what, i)
		}
		out = append(out, o)
	}
	return out, nil
}

func shallowCopy(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func hasDNSServers(cfg map[string]any) bool {
	v, ok := getFold(cfg, "dns")
	if !ok {
		return false
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	s, _ := getFold(m, "servers")
	arr, _ := s.([]any)
	return len(arr) > 0
}

// routingIsScript: Xray's routing may be a script instead of rules, and then
// refuses rules next to it. There is nothing we can add to such a routing.
func routingIsScript(routing map[string]any) bool {
	return stringFold(routing, "script") != ""
}

// isDNSRule reports whether r already sends the tun's port 53, all of it, to
// the dns outbound: the provider's own copy of the rule we would add.
func isDNSRule(r map[string]any, tunTag, dnsTag string) bool {
	for k := range r {
		switch strings.ToLower(k) {
		case "type", "ruletag", "inboundtag", "port", "outboundtag":
		default:
			// Anything else narrows the match (network, domain, ip…).
			return false
		}
	}
	if stringFold(r, "outboundTag") != dnsTag {
		return false
	}
	switch p, _ := getFold(r, "port"); t := p.(type) {
	case string:
		if strings.TrimSpace(t) != "53" {
			return false
		}
	case json.Number:
		if t.String() != "53" {
			return false
		}
	default:
		return false
	}
	if v, ok := getFold(r, "inboundTag"); ok && v != nil {
		tags, _ := stringList(v)
		for _, t := range tags {
			if t == tunTag {
				return true
			}
		}
		return false
	}
	return true
}

// uniqueTag returns base, or base-2, base-3… whichever no outbound, balancer or
// the tun carries.
func uniqueTag(base string, outbounds []map[string]any, tunTag string, routing map[string]any) string {
	taken := map[string]bool{tunTag: true}
	for _, o := range outbounds {
		taken[stringFold(o, "tag")] = true
	}
	if bs, err := objectList(routing, "balancers", "balancer"); err == nil {
		for _, b := range bs {
			taken[stringFold(b, "tag")] = true
		}
	}
	tag := base
	for n := 2; taken[tag]; n++ {
		tag = fmt.Sprintf("%s-%d", base, n)
	}
	return tag
}

// Summary is what the start log says about a config: never the config.
type Summary struct {
	Outbounds int
	TunTag    string
	// LocalTag is the tag of the inbound Prepare put in place (the tun, or
	// the SOCKS listener on Windows); LocalProtocol says which ("tun",
	// "socks"). Empty when there is neither.
	LocalTag      string
	LocalProtocol string
}

// Summarize reads the outbound count and the local inbound's tag.
func Summarize(config []byte) (Summary, error) {
	v, err := decode(config)
	if err != nil {
		return Summary{}, errors.New("config is not valid JSON")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return Summary{}, errors.New("config is not a JSON object")
	}
	var s Summary
	outs, err := objectList(m, "outbounds", "outbound")
	if err != nil {
		return Summary{}, err
	}
	s.Outbounds = len(outs)
	ins, err := objectList(m, "inbounds", "inbound")
	if err != nil {
		return Summary{}, err
	}
	for _, in := range ins {
		p := strings.ToLower(stringFold(in, "protocol"))
		if p != "tun" && p != "socks" {
			continue
		}
		if s.LocalTag == "" && s.LocalProtocol == "" {
			s.LocalTag, s.LocalProtocol = stringFold(in, "tag"), p
		}
		if p == "tun" {
			s.TunTag = stringFold(in, "tag")
			break
		}
	}
	return s, nil
}

// EnforceLog applies the log rules of the rewrite to a config about to start:
// wgXrayStart's log_level (when given; otherwise the config's own, which
// Prepare set), no access log, no DNS log, no log file. wgXrayStart does it
// itself rather than trust that the config came from Prepare unchanged — a
// config with an access log would put every site the user opens into the
// journal the user exports.
func EnforceLog(config []byte, level string) ([]byte, error) {
	v, err := decode(config)
	if err != nil {
		return nil, errors.New("config is not valid JSON")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("config is not a JSON object")
	}
	if strings.TrimSpace(level) == "" {
		if l, ok := getFold(m, "log"); ok {
			if lm, ok := l.(map[string]any); ok {
				level = stringFold(lm, "loglevel")
			}
		}
	}
	setFold(m, "log", logSection(m, level))
	return marshal(m)
}

// logSection is the log section we run with: the given level, no access log
// (it names every site the user opens), no DNS log (the same, by name), and no
// file anywhere — the error log goes to Xray's console handler, which the app
// replaces with one that writes to logcat through the Redactor. Only the
// provider's maskAddress survives: it hides more, never less.
func logSection(cfg map[string]any, level string) map[string]any {
	logCfg := map[string]any{
		"loglevel": NormalizeLogLevel(level),
		"access":   "none",
		"dnsLog":   false,
	}
	if l, ok := getFold(cfg, "log"); ok {
		if lm, ok := l.(map[string]any); ok {
			if mask := stringFold(lm, "maskAddress"); mask != "" {
				logCfg["maskAddress"] = mask
			}
		}
	}
	return logCfg
}

// ── fakedns pool cap (iOS) ───────────────────────────────────────────────────
//
// iOS-side divergence from the Android copy of this package (2026-12-13; port
// back to Android if wanted, with its own max_fake_pool). Xray's fakedns pool
// keeps every name it hands an address until it is full, and never shrinks:
// measured on the host (pkg/happrouting TestMeasureFakePool), about 352 bytes
// per 20-byte name, 395 for 64, 585 for 253 — so a provider's 65535 (or
// Xray's own default pools, 2 × 32768, when the config names the fakedns
// server without a fakedns section) holds 22–38 MB once full, under the
// extension's 50 MB jetsam cap. Every config Prepare writes therefore keeps
// at most MaxFakePool names across its pools (DefaultMaxFakePool, the Happ
// client's own poolSize, 3.5–5.9 MB full):
//   - a pool section of the provider's: each pool's poolSize at most
//     MaxFakePool / (number of pools) — Xray's own split for two pools is
//     half each; a smaller pool is left as it is;
//   - the fakedns server in dns.servers but no section (or null): Xray would
//     build its defaults (infra/conf/fakedns.go FakeDNSPostProcessingStage:
//     IPv4 and IPv6 pools of 32768 each, or one of 65535 when
//     dns.queryStrategy is UseIPv4 or UseIPv6); the same pools are written
//     explicitly at the capped sizes, so the default never applies;
//   - a TUN that carries no IPv6 (MTU below 1280, see ParseOptions): its IPv6
//     pools are dropped when an IPv4 pool remains. Xray then answers an AAAA
//     query with no fake address: the fakedns server returns an empty answer
//     and Xray's DNS asks the next server (app/dns serialQuery), so the app
//     gets the real AAAA, if any, which it cannot reach without IPv6 on the
//     TUN, and uses the A record's fake IPv4 address as before.
// Result.FakePool reports a change (names before and after), nothing else.

// DefaultMaxFakePool is MaxFakePool's default: the Happ client's poolSize
// (FakednsBean, 10000).
const DefaultMaxFakePool = 10000

// FakePoolCap is what capFakePools changed: names across the pools before
// (Xray's default when the section was absent) and after.
type FakePoolCap struct {
	Was int `json:"was"`
	Now int `json:"now"`
	// Written: the section was absent and Xray's default pools were written,
	// capped.
	Written bool `json:"written,omitempty"`
	// IPv6Dropped: IPv6 pools were dropped (the TUN carries no IPv6).
	IPv6Dropped bool `json:"ipv6_dropped,omitempty"`
}

// Xray's own pools (features/dns/fakedns.go FakeIPv4Pool, FakeIPv6Pool).
const (
	fakeIPv4Pool = "198.18.0.0/15"
	fakeIPv6Pool = "2001:2::/48"
)

// capFakePools caps cfg's fakedns pools in place (cfg is rewrite's copy; the
// provider's own maps are copied before they change) and says what changed,
// nil when nothing did.
func capFakePools(cfg map[string]any, opts Options) *FakePoolCap {
	if opts.KeepFakePools {
		return nil
	}
	max := opts.MaxFakePool
	if max <= 0 {
		max = DefaultMaxFakePool
	}
	noIPv6 := opts.MTU > 0 && opts.MTU < 1280
	v, ok := getFold(cfg, "fakedns")
	if !ok || v == nil {
		if !hasFakeDNSServer(cfg) {
			return nil
		}
		return writeDefaultPools(cfg, max, noIPv6)
	}

	var pools []map[string]any
	single := false
	switch t := v.(type) {
	case map[string]any:
		pools, single = []map[string]any{t}, true
	case []any:
		for _, e := range t {
			m, ok := e.(map[string]any)
			if !ok {
				return nil // not a pool list Xray loads; it refuses it itself
			}
			pools = append(pools, m)
		}
	default:
		return nil
	}
	if len(pools) == 0 {
		return nil
	}
	report := &FakePoolCap{}
	for _, p := range pools {
		if n, ok := poolSize(p); ok {
			report.Was += n
		}
	}
	if noIPv6 {
		var v4 []map[string]any
		for _, p := range pools {
			if !isIPv6Pool(p) {
				v4 = append(v4, p)
			}
		}
		if len(v4) > 0 && len(v4) < len(pools) {
			pools, report.IPv6Dropped = v4, true
		}
	}
	per := max / len(pools)
	if per < 1 {
		per = 1
	}
	changed := report.IPv6Dropped
	out := make([]any, 0, len(pools))
	for _, p := range pools {
		if n, ok := poolSize(p); ok {
			if n > per {
				p = shallowCopy(p)
				setFold(p, "poolSize", per)
				n, changed = per, true
			}
			report.Now += n
		}
		out = append(out, p)
	}
	if !changed {
		return nil
	}
	if single {
		setFold(cfg, "fakedns", out[0])
	} else {
		setFold(cfg, "fakedns", out)
	}
	return report
}

// writeDefaultPools writes the pools Xray would build for a fakedns server
// without a fakedns section, capped to max names.
func writeDefaultPools(cfg map[string]any, max int, noIPv6 bool) *FakePoolCap {
	v4, v6 := true, true
	if d, ok := getFold(cfg, "dns"); ok {
		if m, ok := d.(map[string]any); ok {
			switch strings.ToLower(stringFold(m, "queryStrategy")) {
			case "useip4", "useipv4", "use_ip4", "use_ipv4", "use_ip_v4", "use-ip4", "use-ipv4", "use-ip-v4":
				v6 = false
			case "useip6", "useipv6", "use_ip6", "use_ipv6", "use_ip_v6", "use-ip6", "use-ipv6", "use-ip-v6":
				v4 = false
			}
		}
	}
	report := &FakePoolCap{Written: true}
	switch {
	case v4 && v6 && noIPv6:
		report.Was, report.Now, report.IPv6Dropped = 2*32768, max, true
		setFold(cfg, "fakedns", map[string]any{"ipPool": fakeIPv4Pool, "poolSize": max})
	case v4 && v6:
		half := max / 2
		if half < 1 {
			half = 1
		}
		report.Was, report.Now = 2*32768, 2*half
		setFold(cfg, "fakedns", []any{
			map[string]any{"ipPool": fakeIPv4Pool, "poolSize": half},
			map[string]any{"ipPool": fakeIPv6Pool, "poolSize": half},
		})
	case v4:
		report.Was, report.Now = 65535, max
		setFold(cfg, "fakedns", map[string]any{"ipPool": fakeIPv4Pool, "poolSize": max})
	default:
		// IPv6 only: the one pool there is stays, MTU or not.
		report.Was, report.Now = 65535, max
		setFold(cfg, "fakedns", map[string]any{"ipPool": fakeIPv6Pool, "poolSize": max})
	}
	return report
}

// hasFakeDNSServer: dns.servers names Xray's fakedns server, as its loader
// reads it (a string or an object's address, trimmed, in any case).
func hasFakeDNSServer(cfg map[string]any) bool {
	d, _ := getFold(cfg, "dns")
	m, _ := d.(map[string]any)
	if m == nil {
		return false
	}
	s, _ := getFold(m, "servers")
	arr, _ := s.([]any)
	for _, e := range arr {
		var a string
		switch t := e.(type) {
		case string:
			a = t
		case map[string]any:
			a = stringFold(t, "address")
		}
		if strings.EqualFold(strings.TrimSpace(a), "fakedns") {
			return true
		}
	}
	return false
}

// poolSize reads a pool's poolSize as Xray does (an integer).
func poolSize(p map[string]any) (int, bool) {
	v, _ := getFold(p, "poolSize")
	switch t := v.(type) {
	case json.Number:
		n, err := strconv.ParseInt(string(t), 10, 64)
		if err != nil || n < 0 || n > 1<<31 {
			return 0, false
		}
		return int(n), true
	case float64:
		if t < 0 || t > 1<<31 || t != float64(int64(t)) {
			return 0, false
		}
		return int(t), true
	case int:
		return t, t >= 0
	}
	return 0, false
}

// isIPv6Pool: the pool's ipPool is an IPv6 range.
func isIPv6Pool(p map[string]any) bool {
	_, n, err := net.ParseCIDR(strings.TrimSpace(stringFold(p, "ipPool")))
	return err == nil && n.IP.To4() == nil
}
