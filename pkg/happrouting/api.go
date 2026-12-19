// wgkeybot (not upstream).

package happrouting

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/wgkeybot/windows/pkg/xrayconf"
)

// The three JSON entry points behind the bridge (tnlHappRoutingProfile,
// tnlHappRoutingSyncGeo, tnlXrayPrepareRouted). Strings in, one JSON object
// out, always valid JSON; an error is a field, never a panic. The outputs
// carry the profile's URLs and entries where Swift needs them (to download,
// to store): Swift must not log them — "summary", "log", "notes", file names
// and codes are the parts safe for a log.

// ── tnlHappRoutingProfile ─────────────────────────────────────────────────

// ProfileInput is tnlHappRoutingProfile's input.
type ProfileInput struct {
	// Fetched: true after a subscription fetch that gave a usable body
	// (Header, FromSpare apply); false to look at the stored profile only.
	Fetched bool `json:"fetched"`
	// Header is the value of the fetch's "routing" response header, "" none.
	Header string `json:"header"`
	// FromSpare: the answer came from the panel's spare address.
	FromSpare bool `json:"from_spare"`
	// Previous is the stored profile ("profile" of an earlier call), "" none.
	Previous string `json:"previous"`
	// Bodies are the subscription's bodies (normally one): their configs' own
	// geo codes join the profile's in the cut.
	Bodies []string `json:"bodies"`
	// SubscriptionURL only feeds the id (hashed, never echoed).
	SubscriptionURL string `json:"subscription_url"`
	// Dir is the asset directory (tnlXrayStart's asset_dir); "" — nothing is
	// on disk.
	Dir string `json:"dir"`
	// State is the geo state string of the last tnlHappRoutingSyncGeo, "" none.
	State string `json:"state"`
	// NowMs is the wall clock, unix milliseconds.
	NowMs int64 `json:"now_ms"`
	// TunCIDR is the TUN's own IPv4 network, which direct_cidrs never
	// overlaps; "" or not an IPv4 prefix: DefaultTunCIDR.
	TunCIDR string `json:"tun_cidr"`
	// DirectIncludeCIDRs: direct_cidrs takes the profile's IPv4 CIDRs too
	// (/8 or longer), not only its single addresses as Happ does.
	DirectIncludeCIDRs bool `json:"direct_include_cidrs"`
}

// FileOutput is one geo file the profile reads and what to do about it.
type FileOutput struct {
	File string `json:"file"`
	// Original is where the download is kept (geosite.full.dat).
	Original string `json:"original"`
	// Download is the name in Dir a finished download goes to before
	// tnlHappRoutingSyncGeo takes it (geosite.dat.download).
	Download string `json:"download"`
	// URL is the profile's URL for the file ("" none): secret, never log it.
	URL string `json:"url"`
	// Plan is keep, download or unavailable; Reason (download only) is
	// missing, url_changed or newer.
	Plan   PlanKind `json:"plan"`
	Reason Reason   `json:"reason"`
}

// ProfileOutput is tnlHappRoutingProfile's answer.
type ProfileOutput struct {
	Error string `json:"error"`
	// Change: none, set, same, off, dropped, unreadable (Fetched) or stored.
	Change Change `json:"change"`
	// Log is a line for the log (no entry, no URL).
	Log string `json:"log"`
	// Profile is the profile to store ("" none: drop the stored one).
	Profile string `json:"profile"`
	Summary string `json:"summary"`
	Name    string `json:"name"`
	// ID marks a refused profile (sha256 hex; see Profile.Key).
	ID            string `json:"id"`
	FakeDNS       bool   `json:"fake_dns"`
	UseChunkFiles bool   `json:"use_chunk_files"`
	// Needed are the geo files the profile reads; Present those on disk
	// (original or loaded name); WaitFor those missing that a URL can bring
	// (what a connect may wait for, Kotlin presentAfterWait).
	Needed  []string `json:"needed"`
	Present []string `json:"present"`
	WaitFor []string `json:"wait_for"`
	// Files is the download plan, in Needed order.
	Files []FileOutput `json:"files"`
	// Wanted are the codes a cut holds, by file (profile's and configs' own).
	Wanted CodeMap `json:"wanted"`
	// DirectCIDRs are the routes to leave out of the tunnel (Swift:
	// NEIPv4Settings.excludedRoutes): the profile's DirectIp single IPv4
	// addresses as /32, as Happ excludes them (see DirectCIDRs). Provider
	// data: never log them. DirectCIDRsSkipped counts its other DirectIp
	// entries.
	DirectCIDRs        []string `json:"direct_cidrs"`
	DirectCIDRsSkipped int      `json:"direct_cidrs_skipped"`
}

// ChangeStored is the change of a call that did not follow a fetch.
const ChangeStored Change = "stored"

// ProfileJSON is tnlHappRoutingProfile: the header after a fetch (or the
// stored profile), and the geo files it needs.
func ProfileJSON(input string) string {
	var in ProfileInput
	out := ProfileOutput{Needed: []string{}, Present: []string{}, WaitFor: []string{}, Files: []FileOutput{}, Wanted: CodeMap{},
		DirectCIDRs: []string{}}
	if err := json.Unmarshal([]byte(input), &in); err != nil {
		out.Error = "input is not a JSON object"
		return encode(out)
	}
	var r AfterFetchResult
	if in.Fetched {
		r = AfterFetch(in.Header, in.Previous, in.FromSpare)
		out.Log = Describe(r)
	} else if p := FromJSON(in.Previous); p != nil {
		r = AfterFetchResult{p.JSON(), ChangeStored}
		out.Log = "saved routing profile " + p.Summary()
	} else {
		r = AfterFetchResult{"", ChangeNone}
		out.Log = "no routing profile"
	}
	out.Change = r.Change
	out.Profile = r.ProfileJSON
	p := FromJSON(r.ProfileJSON)
	if p == nil {
		return encode(out)
	}
	out.Summary = p.Summary()
	out.Name = p.Name
	out.ID = p.Key(in.SubscriptionURL)
	out.FakeDNS = p.FakeDNS
	out.UseChunkFiles = p.UseChunkFiles
	out.Needed = append(out.Needed, p.GeoFiles()...)
	out.Wanted = WantedCodes(p, in.Bodies...)
	out.DirectCIDRs, out.DirectCIDRsSkipped = DirectCIDRs(p, in.TunCIDR, in.DirectIncludeCIDRs)
	// Counts only: the addresses are the provider's.
	out.Log += "; direct IPs: " + itoa(len(out.DirectCIDRs)) + " left out of the tunnel, " + itoa(out.DirectCIDRsSkipped) + " skipped"
	originals := []string{}
	if in.Dir != "" {
		out.Present = Present(in.Dir, out.Needed)
		originals = PresentOriginals(in.Dir, out.Needed)
	}
	plans := PlanFiles(p, ParseState(in.State), originals, in.NowMs)
	for _, f := range out.Needed {
		pl := plans[f]
		url := URLFor(p, f)
		out.Files = append(out.Files, FileOutput{
			File: f, Original: OriginalName(f), Download: DownloadName(f),
			URL: url, Plan: pl.Kind, Reason: pl.Reason,
		})
		if url != "" && !slices.Contains(out.Present, f) {
			out.WaitFor = append(out.WaitFor, f)
		}
	}
	return encode(out)
}

// ── tnlHappRoutingSyncGeo ─────────────────────────────────────────────────

// SyncInput is tnlHappRoutingSyncGeo's input.
type SyncInput struct {
	// Dir is the asset directory (tnlXrayStart's asset_dir).
	Dir string `json:"dir"`
	// Profile is the stored profile ("profile" of tnlHappRoutingProfile).
	Profile string `json:"profile"`
	// Bodies: as in ProfileInput.
	Bodies []string `json:"bodies"`
	// State is the geo state string of the last call, "" none.
	State string `json:"state"`
	// NowMs is the wall clock, unix milliseconds.
	NowMs int64 `json:"now_ms"`
	// Downloaded are the files whose download Swift finished into
	// Dir/<file>.download since the last call.
	Downloaded []string `json:"downloaded"`
}

// DownloadOutcome is what became of one finished download.
type DownloadOutcome struct {
	OK bool `json:"ok"`
	// Detail is safe to log: sizes and reasons, never a URL or path.
	Detail string `json:"detail"`
}

// Geo is what the files Xray loads hold: tnlXrayPrepareRouted's "geo".
type Geo struct {
	// Present are the geo files the profile reads that are on disk.
	Present []string `json:"present"`
	// Codes is, by file, what is known of the wanted codes ("found": null —
	// unknown: the file could not be read).
	Codes map[string]FileCodes `json:"codes"`
}

// SyncOutput is tnlHappRoutingSyncGeo's answer.
type SyncOutput struct {
	Error string `json:"error"`
	// State is the geo state to keep (contains URLs: store, never log).
	State        string                     `json:"state"`
	StateChanged bool                       `json:"state_changed"`
	Downloads    map[string]DownloadOutcome `json:"downloads"`
	Geo          Geo                        `json:"geo"`
	// Missing are, by file, the wanted codes known to be absent (log-safe).
	Missing CodeMap `json:"missing"`
	// Notes are lines for the log (file names, codes, sizes).
	Notes []string `json:"notes"`
}

// staleDownloadAge: a .download file not handed over and older than this is
// an abandoned one (two attempts of Happ's 3-minute deadline, and margin).
const staleDownloadAge = 15 * time.Minute

// SyncGeoJSON is tnlHappRoutingSyncGeo: the finished downloads taken in, the
// files Xray loads made right for the profile (cut or whole), and which codes
// they hold. Cheap when nothing changed (no file is read). Blocking: a cut
// reads the whole original. Not to run in two processes at once on one
// directory.
func SyncGeoJSON(input string) string {
	var in SyncInput
	out := SyncOutput{Downloads: map[string]DownloadOutcome{}, Geo: Geo{Present: []string{}, Codes: map[string]FileCodes{}},
		Missing: CodeMap{}, Notes: []string{}}
	if err := json.Unmarshal([]byte(input), &in); err != nil {
		out.Error = "input is not a JSON object"
		return encode(out)
	}
	before := ParseState(in.State)
	out.State = before.JSON()
	p := FromJSON(in.Profile)
	if p == nil {
		out.Error = "no usable profile"
		return encode(out)
	}
	if in.Dir == "" {
		out.Error = "no directory"
		return encode(out)
	}
	if err := os.MkdirAll(in.Dir, 0o700); err != nil {
		out.Error = "the directory cannot be made"
		return encode(out)
	}

	mu.Lock()
	defer mu.Unlock()
	CleanLeftovers(in.Dir)
	state := adoptLegacyLocked(in.Dir, before)
	needed := p.GeoFiles()
	for _, f := range in.Downloaded {
		if _, done := out.Downloads[f]; done {
			continue
		}
		url := URLFor(p, f)
		if url == "" || !slices.Contains(needed, f) {
			if IsCuttable(f) {
				_ = os.Remove(filepath.Join(in.Dir, DownloadName(f)))
			}
			out.Downloads[f] = DownloadOutcome{Detail: "not a file this profile downloads"}
			continue
		}
		ok, detail := AcceptDownload(in.Dir, f)
		out.Downloads[f] = DownloadOutcome{OK: ok, Detail: detail}
		if ok {
			state = state.withSource(f, Source{URL: url, LastUpdated: p.LastUpdated, DownloadedAtMs: in.NowMs})
		}
	}
	removeAbandonedDownloads(in.Dir, in.Downloaded)

	d := deriveLocked(in.Dir, state, WantedCodes(p, in.Bodies...), p.UseChunkFiles)
	out.State = d.State.JSON()
	out.StateChanged = !d.State.Equal(before)
	out.Geo.Present = Present(in.Dir, needed)
	out.Geo.Codes = d.Codes
	for f, c := range d.Codes {
		if m := c.Missing(); len(m) > 0 {
			out.Missing[f] = m
		}
	}
	out.Notes = append(out.Notes, d.Notes...)
	return encode(out)
}

func removeAbandonedDownloads(dir string, handed []string) {
	for _, f := range []string{GeoIP, GeoSite} {
		if slices.Contains(handed, f) {
			continue
		}
		path := filepath.Join(dir, DownloadName(f))
		if fi, err := os.Stat(path); err == nil && time.Since(fi.ModTime()) > staleDownloadAge {
			_ = os.Remove(path)
		}
	}
}

// ── tnlXrayPrepareRouted ──────────────────────────────────────────────────

// RoutingInput is tnlXrayPrepareRouted's routingJSON.
type RoutingInput struct {
	// Profile is the stored profile; "" — prepare without one.
	Profile string `json:"profile"`
	// Geo is "geo" of the last tnlHappRoutingSyncGeo for this profile.
	Geo Geo `json:"geo"`
	// SubscriptionURL only feeds the id (hashed, never echoed).
	SubscriptionURL string `json:"subscription_url"`
	// IPv6: the TUN carries IPv6 (Android's ipv6), so the fake pool gets an
	// IPv6 part (ours: Happ writes an IPv4 pool only). The iOS VLESS path's TUN
	// is IPv4-only: false, the default.
	IPv6 bool `json:"ipv6"`
	// FakePoolSize: names Xray's fake pool keeps (split between the IPv4 and
	// IPv6 pools with IPv6), 0 or absent for Happ's 10000 (FakePoolSize),
	// capped at 65535. Each name held costs the extension heap: about 345
	// bytes for a 20-byte name, 390 for 64, 580 for 253 (TestMeasureFakePool,
	// 2026-12-13): 3.5–5.9 MB at 10000, 22–38 MB at 65535. The pool never
	// shrinks while the tunnel runs (Xray drops the oldest name only when it
	// is full).
	FakePoolSize int `json:"fake_pool_size"`
}

// RoutingOutput says what became of the profile.
type RoutingOutput struct {
	// Applied: the config carries the profile. False: it is the server
	// prepared without one (Reason says why), as tnlXrayPrepare makes it.
	Applied bool   `json:"applied"`
	Reason  string `json:"reason"`
	Summary string `json:"summary"`
	ID      string `json:"id"`
	// DroppedFiles / DroppedCodes: the profile's entries left out for a geo
	// file not on disk or a code its file lacks.
	DroppedFiles []string `json:"dropped_files"`
	DroppedCodes CodeMap  `json:"dropped_codes"`
	// StillMissing / StillMissingCodes: what the server's own rules read and
	// is not there (then Applied is false).
	StillMissing      []string `json:"still_missing"`
	StillMissingCodes CodeMap  `json:"still_missing_codes"`
	// FakeDNSWanted: the profile asks for FakeDNS.
	FakeDNSWanted bool `json:"fake_dns_wanted"`
	// FakeDNSFromConfig: the server's own config has FakeDNS (a "fakedns"
	// dns server, ConfigHasFakeDNS), which keeps FakeDNS on whatever the
	// profile says. Set when the server could be read.
	FakeDNSFromConfig bool `json:"fake_dns_from_config"`
	// FakeDNSApplied: the config carries FakeDNS (wanted or the config's
	// own, and a real resolver to keep behind it).
	FakeDNSApplied bool `json:"fake_dns_applied"`
	// FakeDNSIgnored: kept for the Swift decoder of the first version; FakeDNS
	// is applied since 2026-12-13, so it is always false.
	FakeDNSIgnored bool `json:"fake_dns_ignored"`
}

// RoutedResult is tnlXrayPrepareRouted's answer: tnlXrayPrepare's fields and
// "routing".
type RoutedResult struct {
	xrayconf.Result
	Routing RoutingOutput `json:"routing"`
}

// PrepareRoutedJSON is tnlXrayPrepareRouted: server index of the
// subscription with the profile applied (ApplyWithFiles), then
// xrayconf.Prepare, as Android's XrayConnect.route. Whenever the profile
// cannot be applied — none, the server unreadable, the server's own rules
// reading what is not on disk, Prepare refusing the routed config — the
// answer is the server prepared without it, exactly as tnlXrayPrepare
// answers, and routing.reason says why.
func PrepareRoutedJSON(body string, index int, optionsJSON, routingJSON string) string {
	opts := xrayconf.ParseOptions(optionsJSON)
	plain := func() xrayconf.Result {
		if len(body) > xrayconf.MaxBodySize {
			return xrayconf.Result{Index: index, Remarks: []string{}, Error: "subscription body is larger than 4 MiB"}
		}
		return xrayconf.Prepare([]byte(xrayconf.JavaUTF8(body)), index, opts)
	}
	ro := RoutingOutput{DroppedFiles: []string{}, DroppedCodes: CodeMap{}, StillMissing: []string{}, StillMissingCodes: CodeMap{}}
	notApplied := func(reason string) string {
		ro.Reason = reason
		return encodeASCII(RoutedResult{Result: plain(), Routing: ro})
	}

	var in RoutingInput
	if strings.TrimSpace(routingJSON) != "" {
		if err := json.Unmarshal([]byte(routingJSON), &in); err != nil {
			return notApplied("the routing input is not a JSON object")
		}
	}
	if strings.TrimSpace(in.Profile) == "" {
		return notApplied("no routing profile")
	}
	p := FromJSON(in.Profile)
	if p == nil {
		return notApplied("the routing profile is not readable")
	}
	ro.Summary = p.Summary()
	ro.ID = p.Key(in.SubscriptionURL)
	// Android's key adds its debug xrayfakedns override; iOS has none, so the
	// id is the profile's alone (Profile.Key).
	ro.FakeDNSWanted = p.FakeDNS
	if len(body) > xrayconf.MaxBodySize {
		return notApplied("the subscription body is too large")
	}
	text := xrayconf.JavaUTF8(body)
	configs, single, ok := splitBody(text)
	if !ok || index < 0 || index >= len(configs) {
		return notApplied("the server could not be read for the routing profile")
	}
	server, ok := configs[index].(map[string]any)
	if !ok || (single && index != 0) {
		return notApplied("the server could not be read for the routing profile")
	}

	ro.FakeDNSFromConfig = ConfigHasFakeDNS(server)
	codes := in.Geo.Codes
	if codes == nil {
		codes = map[string]FileCodes{}
	}
	// fakeDns = knobs.fakeDns ?: profile.fakeDns on Android (XrayConnect.route);
	// iOS has no debug knob.
	a := ApplyWithFilesFake(server, p, in.Geo.Present, codes, p.FakeDNS, in.IPv6, in.FakePoolSize)
	ro.DroppedFiles = a.DroppedFiles
	ro.DroppedCodes = a.DroppedCodes
	ro.StillMissing = a.StillMissing
	ro.StillMissingCodes = a.StillMissingCodes
	if len(a.StillMissing) > 0 || len(a.StillMissingCodes) > 0 {
		return notApplied("the server's own rules read geo files or codes that are not on disk")
	}

	var routedBody []byte
	var err error
	if single {
		routedBody, err = marshal(a.Config)
	} else {
		arr := append([]any{}, configs...)
		arr[index] = a.Config
		routedBody, err = marshal(arr)
	}
	if err != nil {
		return notApplied("the routed config could not be encoded")
	}
	res := xrayconf.Prepare(routedBody, index, opts)
	if res.Error != "" {
		// Prepare's messages say where, never a value.
		return notApplied("the config with the routing profile was not usable: " + res.Error)
	}
	ro.Applied = true
	ro.FakeDNSApplied = a.FakeDNS
	return encodeASCII(RoutedResult{Result: res, Routing: ro})
}

// splitBody reads a subscription body as Android's serverConfig does: an
// array of configs, or one config (single).
func splitBody(text string) (configs []any, single bool, ok bool) {
	t := kotlinTrim(strings.TrimLeft(text, "\uFEFF"))
	switch {
	case strings.HasPrefix(t, "["):
		v, err := decodeConfigValue([]byte(t))
		if err != nil {
			return nil, false, false
		}
		a, isArr := v.([]any)
		return a, false, isArr
	case strings.HasPrefix(t, "{"):
		v, err := decodeConfigValue([]byte(t))
		if err != nil {
			return nil, false, false
		}
		m, isObj := v.(map[string]any)
		if !isObj {
			return nil, false, false
		}
		return []any{m}, true, true
	}
	return nil, false, false
}

func encode(v any) string {
	b, err := marshal(v)
	if err != nil {
		return `{"error":"internal error: result not encodable"}`
	}
	return string(b)
}

// encodeASCII is encode with tnlXrayPrepare's escaping (xrayconf.ASCIIJSON),
// so the prepared config reads the same through either export.
func encodeASCII(v any) string {
	b, err := marshal(v)
	if err != nil {
		return `{"error":"internal error: result not encodable","count":0,"index":0,"remarks":[],"config":"","routing":{"applied":false}}`
	}
	return string(xrayconf.ASCIIJSON(b))
}
