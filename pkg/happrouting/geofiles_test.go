// wgkeybot (not upstream).

package happrouting

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Ported from ui/src/test/java/com/wireguard/android/xray/XrayGeoFilesTest.kt;
// each test names its Kotlin original. The download tests are not ported
// (the download is Swift's); AcceptDownload, which takes their place for the
// checks of a finished download, has tests of its own here.

const (
	ipURL   = "https://cdn.panel.example/geo/geoip.dat"
	siteURL = "https://cdn.panel.example/geo/geosite.dat"
	day     = int64(24 * 60 * 60 * 1000)
	nowMs   = int64(1_765_400_000_000)
)

func geoProfile(t *testing.T) *Profile {
	return mustProfile(t, `{"Name": "Bypass RU", "Geoipurl": "`+ipURL+`", "Geositeurl": "`+siteURL+`", "LastUpdated": 200,
	 "DirectSites": ["geosite:category-ru"], "DirectIp": ["geoip:private"]}`)
}

func fresh(url string, last *int64, at int64) Source {
	return Source{URL: url, LastUpdated: last, DownloadedAtMs: at}
}

func freshDefault(url string) Source { return fresh(url, i64(200), nowMs-day) }

func stateOf(files map[string]Source, loaded map[string]Loaded) State {
	s := State{Files: map[string]Source{}, Loaded: map[string]Loaded{}}
	for k, v := range files {
		s.Files[k] = v
	}
	for k, v := range loaded {
		s = s.withLoaded(k, v)
	}
	return s
}

// "the download policy"
func TestDownloadPolicy(t *testing.T) {
	p0 := geoProfile(t)
	both := []string{"geoip.dat", "geosite.dat"}
	upToDate := stateOf(map[string]Source{"geoip.dat": freshDefault(ipURL), "geosite.dat": freshDefault(siteURL)}, nil)
	plan := func(p *Profile, s State, present []string, at int64) map[string]Plan {
		return PlanFiles(p, s, present, at)
	}
	keep := Plan{Kind: PlanKeep}

	if got := plan(p0, upToDate, both, nowMs); !reflect.DeepEqual(got, map[string]Plan{"geosite.dat": keep, "geoip.dat": keep}) {
		t.Errorf("all there: %v", got)
	}
	check := func(name string, got, want Plan) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	check("missing", plan(p0, upToDate, []string{"geosite.dat"}, nowMs)["geoip.dat"], Plan{PlanDownload, ipURL, ReasonMissing})
	noURL := with(p0, func(p *Profile) { p.GeoIPURL = "" })
	check("missing with no URL", plan(noURL, upToDate, []string{"geosite.dat"}, nowMs)["geoip.dat"], Plan{Kind: PlanUnavailable})
	check("present with no URL", plan(noURL, upToDate, both, nowMs)["geoip.dat"], keep)
	moved := with(p0, func(p *Profile) { p.GeoSiteURL = "https://cdn.panel.example/v2/geosite.dat" })
	check("another URL", plan(moved, upToDate, both, nowMs)["geosite.dat"], Plan{PlanDownload, "https://cdn.panel.example/v2/geosite.dat", ReasonURLChanged})
	check("no record", plan(p0, stateOf(map[string]Source{"geosite.dat": freshDefault(siteURL)}, nil), both, nowMs)["geoip.dat"], Plan{PlanDownload, ipURL, ReasonURLChanged})
	old := stateOf(map[string]Source{"geoip.dat": fresh(ipURL, i64(200), nowMs-8*day), "geosite.dat": fresh(siteURL, i64(200), nowMs-8*day)}, nil)
	newer := with(p0, func(p *Profile) { p.LastUpdated = i64(300) })
	check("newer, a week ago", plan(newer, old, both, nowMs)["geoip.dat"], Plan{PlanDownload, ipURL, ReasonNewer})
	check("newer, a day ago", plan(newer, upToDate, both, nowMs)["geoip.dat"], keep)
	week := stateOf(map[string]Source{"geoip.dat": fresh(ipURL, i64(200), nowMs-7*day)}, nil)
	check("exactly a week", plan(newer, week, both, nowMs)["geoip.dat"], Plan{PlanDownload, ipURL, ReasonNewer})
	check("clock behind", plan(newer, old, both, nowMs-30*day)["geoip.dat"], Plan{PlanDownload, ipURL, ReasonNewer})
	check("older", plan(with(p0, func(p *Profile) { p.LastUpdated = i64(100) }), old, both, nowMs)["geoip.dat"], keep)
	check("equal", plan(p0, old, both, nowMs)["geoip.dat"], keep)
	check("profile has none", plan(with(p0, func(p *Profile) { p.LastUpdated = nil }), old, both, nowMs)["geoip.dat"], keep)
	undated := stateOf(map[string]Source{"geoip.dat": fresh(ipURL, nil, nowMs-8*day)}, nil)
	check("file came with none", plan(p0, undated, both, nowMs)["geoip.dat"], Plan{PlanDownload, ipURL, ReasonNewer})
	// Only the files the profile reads are planned; an ext: file cannot be downloaded.
	onlyIP := with(p0, func(p *Profile) { p.DirectSites = nil })
	if got := plan(onlyIP, upToDate, both, nowMs); len(got) != 1 || got["geoip.dat"] != keep {
		t.Errorf("only ip: %v", got)
	}
	ext := with(p0, func(p *Profile) { p.DirectSites, p.DirectIP = []string{"ext:extra.dat:tg"}, nil })
	if got := plan(ext, upToDate, both, nowMs); !reflect.DeepEqual(got, map[string]Plan{"extra.dat": {Kind: PlanUnavailable}}) {
		t.Errorf("ext: %v", got)
	}
	if got := plan(ext, upToDate, []string{"extra.dat"}, nowMs); !reflect.DeepEqual(got, map[string]Plan{"extra.dat": keep}) {
		t.Errorf("ext present: %v", got)
	}
}

// "plans print no URL"
func TestPlansPrintNoURL(t *testing.T) {
	if s := (Plan{PlanDownload, ipURL, ReasonMissing}).String(); strings.Contains(s, "panel.example") {
		t.Fatal(s)
	}
}

// "the state round-trips, and garbage is an empty state"
func TestStateRoundTripsGarbageIsEmpty(t *testing.T) {
	s := stateOf(map[string]Source{"geoip.dat": freshDefault(ipURL), "geosite.dat": fresh(siteURL, nil, nowMs-day)}, nil)
	if got := ParseState(s.JSON()); !reflect.DeepEqual(got, s) {
		t.Fatalf("round trip: %+v", got)
	}
	empty := stateOf(nil, nil)
	for _, bad := range []string{"", "{", "[]", `{"files": 3}`, `{"files": {"geoip.dat": {"url": ""}}}`} {
		if got := ParseState(bad); !reflect.DeepEqual(got, empty) {
			t.Errorf("%q: %+v", bad, got)
		}
	}
}

// "the re-cut policy"
func TestReCutPolicy(t *testing.T) {
	w := []string{"CATEGORY-RU", "GOOGLE"}
	cut := func(wanted []string, original string, found []string) *Loaded {
		return &Loaded{ModeCut, original, wanted, found}
	}
	full := func(wanted []string, original string, found []string) *Loaded {
		return &Loaded{ModeFull, original, wanted, found}
	}
	plus := append(append([]string{}, w...), "ADS")
	cases := []struct {
		name    string
		r       *Loaded
		present bool
		id      string
		chunk   bool
		wanted  []string
		want    Work
	}{
		// Cut asked.
		{"cut, same", cut(w, "10:1", w), true, "10:1", true, w, WorkNone},
		{"no record", nil, true, "10:1", true, w, WorkCut},
		{"cut not on disk", cut(w, "10:1", w), false, "10:1", true, w, WorkCut},
		{"a new download", cut(w, "10:1", w), true, "11:2", true, w, WorkCut},
		{"fewer codes", cut(w, "10:1", w), true, "10:1", true, []string{"GOOGLE"}, WorkCut},
		{"more codes", cut(w, "10:1", w), true, "10:1", true, plus, WorkCut},
		{"the full file was loaded", full(w, "10:1", w), true, "10:1", true, w, WorkCut},
		// This original could not be read: loaded whole, not tried again until it changes.
		{"unreadable", full(w, "10:1", nil), true, "10:1", true, w, WorkNone},
		{"unreadable, not on disk", full(w, "10:1", nil), false, "10:1", true, w, WorkLink},
		{"unreadable, new download", full(w, "10:1", nil), true, "11:2", true, w, WorkCut},
		// Whole asked.
		{"whole, same", full(w, "10:1", w), true, "10:1", false, w, WorkNone},
		{"whole, codes known from more", full(w, "10:1", w), true, "10:1", false, []string{"GOOGLE"}, WorkNone},
		{"whole, more codes", full(w, "10:1", w), true, "10:1", false, plus, WorkScan},
		{"whole after a cut", cut(w, "10:1", w), true, "10:1", false, w, WorkLink},
		{"whole after a cut, more codes", cut(w, "10:1", w), true, "10:1", false, plus, WorkLinkAndScan},
		{"whole, new download", full(w, "10:1", w), true, "11:2", false, w, WorkLinkAndScan},
		{"whole, no record", nil, true, "10:1", false, w, WorkLinkAndScan},
		{"whole, not on disk", full(w, "10:1", w), false, "10:1", false, w, WorkLink},
		{"whole, unreadable", full(w, "10:1", nil), true, "10:1", false, plus, WorkNone},
	}
	for _, c := range cases {
		if got := DecideWork(c.r, c.present, c.id, c.chunk, c.wanted); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// "loaded records round-trip, and a broken one is dropped"
func TestLoadedRecordsRoundTrip(t *testing.T) {
	s := stateOf(map[string]Source{"geoip.dat": freshDefault(ipURL)}, map[string]Loaded{
		"geosite.dat": {ModeCut, "10:1", []string{"RU", "GOOGLE"}, []string{"RU"}},
		"geoip.dat":   {ModeFull, "20:2", []string{"PRIVATE"}, nil},
	})
	if got := ParseState(s.JSON()); !reflect.DeepEqual(got, s) {
		t.Fatalf("round trip: %+v", got)
	}
	broken := `{"files": {}, "loaded": {"geosite.dat": {"mode": "cut", "original": "1:1", "wanted": ["RU"]},
	  "geoip.dat": {"mode": "sliced", "original": "1:1", "wanted": []}, "x.dat": {"mode": "full", "wanted": []}}}`
	if got := ParseState(broken); !reflect.DeepEqual(got, stateOf(nil, nil)) {
		t.Fatalf("broken: %+v", got)
	}
	// A state from before the cut reads as one with no records.
	old := `{"files": {"geoip.dat": {"url": "` + ipURL + `", "last_updated": 200, "downloaded_at": ` + strconv.FormatInt(nowMs-day, 10) + `}}}`
	if got := ParseState(old); !reflect.DeepEqual(got, stateOf(map[string]Source{"geoip.dat": freshDefault(ipURL)}, nil)) {
		t.Fatalf("old: %+v", got)
	}
}

// ── the cut ───────────────────────────────────────────────────────────────

var (
	ruSite   = gpSite("CATEGORY-RU", gpDomain(2, "ru"), gpDomain(3, "gosuslugi.example"))
	googleS  = gpSite("GOOGLE", gpDomain(2, "google.example", "cn"))
	adsSite  = gpSite("CATEGORY-ADS-ALL", gpDomain(3, "ads.example"))
	sites    = gpList(ruSite, googleS, adsSite)
	privIP   = gpIP("PRIVATE", []byte{10, 0, 0, 0}, 8)
	ruIP     = gpIP("RU", []byte{5, 0, 0, 0}, 8)
	ips      = gpList(ruIP, privIP)
	geoBytes = append([]byte{0x0A, 0x05, 0x0A, 0x02, 'r', 'u', 0x12}, seq(1000)...)
)

func seq(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

type geoDir struct {
	t   *testing.T
	dir string
}

func newGeoDir(t *testing.T) geoDir { return geoDir{t, t.TempDir()} }

func (g geoDir) original(name string) string { return filepath.Join(g.dir, OriginalName(name)) }
func (g geoDir) loaded(name string) string   { return filepath.Join(g.dir, name) }

func (g geoDir) putOriginal(name string, b []byte, mtime int64) {
	g.t.Helper()
	if err := os.WriteFile(g.original(name), b, 0o600); err != nil {
		g.t.Fatal(err)
	}
	mt := time.UnixMilli(mtime)
	if err := os.Chtimes(g.original(name), mt, mt); err != nil {
		g.t.Fatal(err)
	}
}

func (g geoDir) read(path string) []byte {
	g.t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		g.t.Fatal(err)
	}
	return b
}

func (g geoDir) leftovers() []string {
	var out []string
	entries, _ := os.ReadDir(g.dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".part") {
			out = append(out, e.Name())
		}
	}
	return out
}

func sameFile(t *testing.T, a, b string) bool {
	t.Helper()
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}

// noLinks stands in for a file system without hard links (the Kotlin JVM
// tests' stub of Os.link); restored after the test.
func noLinks(t *testing.T) {
	old := linker
	linker = func(string, string) bool { return false }
	t.Cleanup(func() { linker = old })
}

// derive is the Kotlin derive(dir, wanted, chunk): the state read from and
// written to the test's own record, as geo_state.json was.
type deriver struct {
	g     geoDir
	state State
}

func (d *deriver) derive(wanted CodeMap, chunk bool) Derived {
	r := Derive(d.g.dir, AdoptLegacy(d.g.dir, d.state), wanted, chunk)
	d.state = r.State
	return r
}

// "the cut holds exactly the wanted codes, and the missing ones are known"
func TestCutHoldsExactlyTheWantedCodes(t *testing.T) {
	noLinks(t)
	g := newGeoDir(t)
	g.putOriginal("geosite.dat", sites, nowMs)
	g.putOriginal("geoip.dat", ips, nowMs)
	d := &deriver{g: g, state: stateOf(nil, nil)}
	wanted := CodeMap{"geosite.dat": {"GOOGLE", "CATEGORY-RU", "CATEGORY-GOV-RU"}, "geoip.dat": {"PRIVATE"}}
	r := d.derive(wanted, true)
	if !bytes.Equal(g.read(g.loaded("geosite.dat")), gpList(ruSite, googleS)) || !bytes.Equal(g.read(g.loaded("geoip.dat")), gpList(privIP)) {
		t.Fatal("the cut is not the kept entries")
	}
	gs := r.Codes["geosite.dat"]
	if !reflect.DeepEqual(gs.Missing(), []string{"CATEGORY-GOV-RU"}) || !gs.Lacks("CATEGORY-GOV-RU") || gs.Lacks("GOOGLE") || gs.Lacks("OTHER") {
		t.Fatalf("geosite codes = %+v", gs)
	}
	if !reflect.DeepEqual(r.Codes["geoip.dat"].Found, []string{"PRIVATE"}) {
		t.Fatalf("geoip codes = %+v", r.Codes["geoip.dat"])
	}
	// The originals are untouched, the state records the cut.
	if !bytes.Equal(g.read(g.original("geosite.dat")), sites) || d.state.Loaded["geosite.dat"].Mode != ModeCut {
		t.Fatal("original touched or no cut record")
	}
	if l := g.leftovers(); len(l) != 0 {
		t.Fatalf("leftovers %v", l)
	}

	// The same again: nothing to do, the same answer.
	again := d.derive(wanted, true)
	if len(again.Notes) != 0 || !reflect.DeepEqual(codesSorted(again.Codes), codesSorted(r.Codes)) {
		t.Fatalf("again: notes %v, codes %v", again.Notes, again.Codes)
	}

	// Another set of codes: cut again.
	d.derive(CodeMap{"geosite.dat": {"CATEGORY-ADS-ALL"}}, true)
	if !bytes.Equal(g.read(g.loaded("geosite.dat")), gpList(adsSite)) {
		t.Fatal("not cut again for other codes")
	}

	// A new download (another file under the original's name): cut again from it.
	gov := gpSite("CATEGORY-GOV-RU", gpDomain(2, "gov.example"))
	g.putOriginal("geosite.dat", gpList(adsSite, gov), nowMs+60_000)
	n := d.derive(wanted, true)
	if !bytes.Equal(g.read(g.loaded("geosite.dat")), gpList(gov)) {
		t.Fatal("not cut from the new download")
	}
	if got := sorted(n.Codes["geosite.dat"].Missing()); !reflect.DeepEqual(got, []string{"CATEGORY-RU", "GOOGLE"}) {
		t.Fatalf("missing = %v", got)
	}
}

func codesSorted(m map[string]FileCodes) map[string]FileCodes {
	out := map[string]FileCodes{}
	for k, v := range m {
		c := FileCodes{Asked: sorted(v.Asked)}
		if v.Found != nil {
			c.Found = sorted(v.Found)
		}
		out[k] = c
	}
	return out
}

// "switching between the cut and the full file, with real hard links"
func TestSwitchingCutAndFullWithHardLinks(t *testing.T) {
	g := newGeoDir(t)
	g.putOriginal("geosite.dat", sites, nowMs)
	d := &deriver{g: g, state: stateOf(nil, nil)}
	wanted := CodeMap{"geosite.dat": {"GOOGLE"}}
	d.derive(wanted, true)
	if !bytes.Equal(g.read(g.loaded("geosite.dat")), gpList(googleS)) {
		t.Fatal("no cut")
	}
	// UseChunkFiles off: the full file, linked, no second copy; the codes known from the cut's record.
	full := d.derive(wanted, false)
	if !sameFile(t, g.loaded("geosite.dat"), g.original("geosite.dat")) {
		t.Fatal("not linked")
	}
	if !reflect.DeepEqual(full.Codes["geosite.dat"].Found, []string{"GOOGLE"}) || len(full.Notes) != 1 {
		t.Fatalf("full: %+v, notes %v", full.Codes, full.Notes)
	}
	// A code the cut was not asked about: read from the full file.
	more := d.derive(CodeMap{"geosite.dat": {"GOOGLE", "NOPE"}}, false)
	if !reflect.DeepEqual(more.Codes["geosite.dat"].Missing(), []string{"NOPE"}) || !sameFile(t, g.loaded("geosite.dat"), g.original("geosite.dat")) {
		t.Fatalf("more: %+v", more.Codes)
	}
	// And back: the cut goes in under a new name, the linked original is not written through.
	d.derive(wanted, true)
	if !bytes.Equal(g.read(g.loaded("geosite.dat")), gpList(googleS)) || !bytes.Equal(g.read(g.original("geosite.dat")), sites) ||
		sameFile(t, g.loaded("geosite.dat"), g.original("geosite.dat")) {
		t.Fatal("the cut wrote through the link")
	}
	if l := g.leftovers(); len(l) != 0 {
		t.Fatalf("leftovers %v", l)
	}
}

// "without links the full file is copied"
func TestWithoutLinksTheFullFileIsCopied(t *testing.T) {
	noLinks(t)
	g := newGeoDir(t)
	g.putOriginal("geosite.dat", sites, nowMs)
	d := &deriver{g: g, state: stateOf(nil, nil)}
	r := d.derive(CodeMap{"geosite.dat": {"GOOGLE"}}, false)
	if !bytes.Equal(g.read(g.loaded("geosite.dat")), sites) || sameFile(t, g.loaded("geosite.dat"), g.original("geosite.dat")) {
		t.Fatal("not a copy")
	}
	if !reflect.DeepEqual(r.Codes["geosite.dat"].Found, []string{"GOOGLE"}) {
		t.Fatalf("codes %+v", r.Codes)
	}
}

// "an original that is no geo list is loaded whole, its codes unknown, and not cut again"
func TestUnreadableOriginalIsLoadedWhole(t *testing.T) {
	noLinks(t)
	g := newGeoDir(t)
	broken := sites[:len(sites)-2]
	g.putOriginal("geosite.dat", broken, nowMs)
	d := &deriver{g: g, state: stateOf(nil, nil)}
	r := d.derive(CodeMap{"geosite.dat": {"GOOGLE"}}, true)
	if !bytes.Equal(g.read(g.loaded("geosite.dat")), broken) {
		t.Fatal("not loaded whole")
	}
	if c := r.Codes["geosite.dat"]; c.Found != nil || c.Lacks("GOOGLE") {
		t.Fatalf("codes %+v", c)
	}
	notCut := false
	for _, n := range r.Notes {
		if strings.HasPrefix(n, "geosite.dat: not cut") {
			notCut = true
		}
	}
	if !notCut {
		t.Fatalf("notes %v", r.Notes)
	}
	if again := d.derive(CodeMap{"geosite.dat": {"GOOGLE", "RU"}}, true); len(again.Notes) != 0 {
		t.Fatalf("tried again: %v", again.Notes)
	}
	// A good download replaces it: cut then.
	g.putOriginal("geosite.dat", sites, nowMs+60_000)
	d.derive(CodeMap{"geosite.dat": {"GOOGLE"}}, true)
	if !bytes.Equal(g.read(g.loaded("geosite.dat")), gpList(googleS)) {
		t.Fatal("not cut after a good download")
	}
}

// "an install from before the cut keeps its files and gets an original"
// (the Kotlin test runs sync; here the same steps SyncGeoJSON runs).
func TestLegacyInstallGetsAnOriginal(t *testing.T) {
	g := newGeoDir(t)
	for name, b := range map[string][]byte{"geosite.dat": sites, "geoip.dat": ips} {
		if err := os.WriteFile(g.loaded(name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]Source{"geosite.dat": freshDefault(siteURL), "geoip.dat": freshDefault(ipURL)}
	if got := sorted(Present(g.dir, []string{"geoip.dat", "geosite.dat"})); !reflect.DeepEqual(got, []string{"geoip.dat", "geosite.dat"}) {
		t.Fatalf("present %v", got)
	}
	p := geoProfile(t)
	out := syncGeo(t, SyncInput{Dir: g.dir, Profile: p.JSON(), State: stateOf(files, nil).JSON(), NowMs: nowMs})
	if len(out.Downloads) != 0 {
		t.Fatalf("downloads %v", out.Downloads)
	}
	if !bytes.Equal(g.read(g.original("geosite.dat")), sites) || !bytes.Equal(g.read(g.original("geoip.dat")), ips) ||
		!bytes.Equal(g.read(g.loaded("geosite.dat")), gpList(ruSite)) || !bytes.Equal(g.read(g.loaded("geoip.dat")), gpList(privIP)) {
		t.Fatal("not adopted and cut")
	}
	if got := ParseState(out.State).Files; !reflect.DeepEqual(got, files) {
		t.Fatalf("files %v", got)
	}
	if l := g.leftovers(); len(l) != 0 {
		t.Fatalf("leftovers %v", l)
	}
}

// "a cut whose original is gone is read where it is, and the original fetched again"
func TestCutWhoseOriginalIsGone(t *testing.T) {
	noLinks(t)
	g := newGeoDir(t)
	g.putOriginal("geosite.dat", sites, nowMs)
	d := &deriver{g: g, state: stateOf(nil, nil)}
	d.derive(CodeMap{"geosite.dat": {"CATEGORY-RU"}}, true)
	_ = os.Remove(g.original("geosite.dat"))
	r := d.derive(CodeMap{"geosite.dat": {"CATEGORY-RU", "GOOGLE"}}, true)
	if !reflect.DeepEqual(r.Codes["geosite.dat"].Missing(), []string{"GOOGLE"}) || !bytes.Equal(g.read(g.loaded("geosite.dat")), gpList(ruSite)) {
		t.Fatalf("codes %+v", r.Codes)
	}
	// Not taken for an original from before.
	if _, err := os.Stat(g.original("geosite.dat")); err == nil {
		t.Fatal("the cut was adopted as an original")
	}
	p := geoProfile(t)
	plans := PlanFiles(p, d.state, PresentOriginals(g.dir, p.GeoFiles()), nowMs)
	if plans["geosite.dat"] != (Plan{PlanDownload, siteURL, ReasonMissing}) {
		t.Fatalf("plan %v", plans["geosite.dat"])
	}
}

// "an ext file is read in place, never cut"
func TestExtFileIsReadInPlace(t *testing.T) {
	g := newGeoDir(t)
	if err := os.WriteFile(filepath.Join(g.dir, "extra.dat"), sites, 0o600); err != nil {
		t.Fatal(err)
	}
	d := &deriver{g: g, state: stateOf(nil, nil)}
	r := d.derive(CodeMap{"extra.dat": {"GOOGLE", "NOPE"}}, true)
	if !reflect.DeepEqual(r.Codes["extra.dat"].Missing(), []string{"NOPE"}) || !bytes.Equal(g.read(filepath.Join(g.dir, "extra.dat")), sites) {
		t.Fatalf("codes %+v", r.Codes)
	}
	if _, err := os.Stat(filepath.Join(g.dir, "extra.full.dat")); err == nil {
		t.Fatal("an original was made for an ext file")
	}
}

// "a download goes to the original and the cut follows"
func TestDownloadGoesToTheOriginalAndTheCutFollows(t *testing.T) {
	noLinks(t)
	g := newGeoDir(t)
	p := geoProfile(t)
	for name, b := range map[string][]byte{"geosite.dat": sites, "geoip.dat": ips} {
		if err := os.WriteFile(filepath.Join(g.dir, DownloadName(name)), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := syncGeo(t, SyncInput{Dir: g.dir, Profile: p.JSON(), NowMs: nowMs, Downloaded: []string{"geosite.dat", "geoip.dat"}})
	if got := sorted(s.Geo.Present); !reflect.DeepEqual(got, []string{"geoip.dat", "geosite.dat"}) {
		t.Fatalf("present %v", got)
	}
	if !bytes.Equal(g.read(g.loaded("geosite.dat")), gpList(ruSite)) || !bytes.Equal(g.read(g.loaded("geoip.dat")), gpList(privIP)) {
		t.Fatal("not cut")
	}
	if !bytes.Equal(g.read(g.original("geosite.dat")), sites) {
		t.Fatal("the download is not the original")
	}
	st := ParseState(s.State)
	if !reflect.DeepEqual(st.Files["geoip.dat"], Source{ipURL, i64(200), nowMs}) {
		t.Fatalf("source %+v", st.Files["geoip.dat"])
	}
	// The profile without UseChunkFiles: the next sync loads the full files.
	q := with(p, func(p *Profile) { p.UseChunkFiles = false })
	syncGeo(t, SyncInput{Dir: g.dir, Profile: q.JSON(), State: s.State, NowMs: nowMs + 1000})
	if !bytes.Equal(g.read(g.loaded("geosite.dat")), sites) || !bytes.Equal(g.read(g.loaded("geoip.dat")), ips) {
		t.Fatal("not the full files")
	}
}

// "sync downloads what is due and records where it came from", the part
// that is Go's here: the download that arrived is recorded; geoBytes is no
// list Xray could step through (a zero tag after the first entry), so the
// file Xray loads is the whole download and its codes are unknown; nothing
// due the next time leaves the state untouched.
func TestSyncRecordsWhatArrived(t *testing.T) {
	noLinks(t)
	g := newGeoDir(t)
	p := geoProfile(t)
	if err := os.WriteFile(filepath.Join(g.dir, "xray-123.part"), []byte("left by a crash"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(g.dir, DownloadName("geoip.dat")), geoBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	first := syncGeo(t, SyncInput{Dir: g.dir, Profile: p.JSON(), NowMs: nowMs, Downloaded: []string{"geoip.dat"}})
	if !reflect.DeepEqual(first.Geo.Present, []string{"geoip.dat"}) {
		t.Fatalf("present %v", first.Geo.Present)
	}
	st := ParseState(first.State)
	if !reflect.DeepEqual(st.Files, map[string]Source{"geoip.dat": {ipURL, i64(200), nowMs}}) {
		t.Fatalf("files %v", st.Files)
	}
	if !bytes.Equal(g.read(g.original("geoip.dat")), geoBytes) || !bytes.Equal(g.read(g.loaded("geoip.dat")), geoBytes) {
		t.Fatal("not the whole download")
	}
	want := Loaded{ModeFull, idOf(g.original("geoip.dat")), []string{"PRIVATE"}, nil}
	if !reflect.DeepEqual(st.Loaded["geoip.dat"], want) {
		t.Fatalf("loaded %+v, want %+v", st.Loaded["geoip.dat"], want)
	}
	if l := g.leftovers(); len(l) != 0 {
		t.Fatalf("leftovers %v", l)
	}
	// Plans now: only geosite.dat to download.
	plans := PlanFiles(p, st, PresentOriginals(g.dir, p.GeoFiles()), nowMs+1000)
	if plans["geosite.dat"].Kind != PlanDownload || plans["geoip.dat"].Kind != PlanKeep {
		t.Fatalf("plans %v", plans)
	}
	// Nothing due: the state untouched, no notes.
	third := syncGeo(t, SyncInput{Dir: g.dir, Profile: p.JSON(), State: first.State, NowMs: nowMs + 2000})
	if third.StateChanged || third.State != first.State || len(third.Notes) != 0 {
		t.Fatalf("third: changed %v, notes %v", third.StateChanged, third.Notes)
	}
}

// Not in Kotlin (its download did these checks): a finished download that is
// no geo file, empty, or for a file the profile does not download is refused
// and removed, the old original kept.
func TestAcceptDownloadRefusals(t *testing.T) {
	g := newGeoDir(t)
	p := geoProfile(t)
	g.putOriginal("geoip.dat", ips, nowMs)
	for name, body := range map[string][]byte{"html": []byte("<html>blocked</html>"), "empty": {}} {
		if err := os.WriteFile(filepath.Join(g.dir, DownloadName("geoip.dat")), body, 0o600); err != nil {
			t.Fatal(err)
		}
		out := syncGeo(t, SyncInput{Dir: g.dir, Profile: p.JSON(), NowMs: nowMs, Downloaded: []string{"geoip.dat"}})
		d := out.Downloads["geoip.dat"]
		if d.OK || !strings.HasPrefix(d.Detail, "not a geo file") {
			t.Errorf("%s: %+v", name, d)
		}
		if _, err := os.Stat(filepath.Join(g.dir, DownloadName("geoip.dat"))); err == nil {
			t.Errorf("%s: the download is still there", name)
		}
		if !bytes.Equal(g.read(g.original("geoip.dat")), ips) {
			t.Errorf("%s: the original changed", name)
		}
		if _, ok := ParseState(out.State).Files["geoip.dat"]; ok {
			t.Errorf("%s: recorded", name)
		}
	}
	// A profile without a URL for it: not one this profile downloads.
	if err := os.WriteFile(filepath.Join(g.dir, DownloadName("geoip.dat")), ips, 0o600); err != nil {
		t.Fatal(err)
	}
	q := with(p, func(p *Profile) { p.GeoIPURL = "" })
	out := syncGeo(t, SyncInput{Dir: g.dir, Profile: q.JSON(), NowMs: nowMs, Downloaded: []string{"geoip.dat", "../x"}})
	if out.Downloads["geoip.dat"].OK || out.Downloads["../x"].OK {
		t.Fatalf("downloads %+v", out.Downloads)
	}
	// Missing download file: refused, nothing else.
	out = syncGeo(t, SyncInput{Dir: g.dir, Profile: p.JSON(), NowMs: nowMs, Downloaded: []string{"geosite.dat"}})
	if d := out.Downloads["geosite.dat"]; d.OK || d.Detail != "no download" {
		t.Fatalf("missing: %+v", d)
	}
	for _, d := range out.Downloads {
		if strings.Contains(d.Detail, g.dir) {
			t.Fatalf("a path in %q", d.Detail)
		}
	}
}

// An abandoned download is removed once stale; a fresh one (perhaps still
// being written) stays.
func TestAbandonedDownloadsAreRemovedWhenStale(t *testing.T) {
	g := newGeoDir(t)
	p := geoProfile(t)
	stale := filepath.Join(g.dir, DownloadName("geoip.dat"))
	fresh := filepath.Join(g.dir, DownloadName("geosite.dat"))
	for _, f := range []string{stale, fresh} {
		if err := os.WriteFile(f, ips, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(stale, old, old)
	syncGeo(t, SyncInput{Dir: g.dir, Profile: p.JSON(), NowMs: nowMs})
	if _, err := os.Stat(stale); err == nil {
		t.Error("the stale download stayed")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("the fresh download was removed")
	}
}

func syncGeo(t *testing.T, in SyncInput) SyncOutput {
	t.Helper()
	var out SyncOutput
	if err := jsonUnmarshal(SyncGeoJSON(mustJSON(t, in)), &out); err != nil {
		t.Fatal(err)
	}
	if out.Error != "" {
		t.Fatalf("sync: %s", out.Error)
	}
	return out
}
