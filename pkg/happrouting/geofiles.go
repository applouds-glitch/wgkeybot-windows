// wgkeybot (not upstream).

package happrouting

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wgkeybot/windows/pkg/happrouting/geodat"
)

// The pure side of ui/src/main/java/com/wireguard/android/xray/XrayGeoFiles.kt:
// when to download (PlanFiles), the names on disk, the record of what the
// loaded file is (State), the re-cut policy (Work) and the cut/link/scan in
// the asset directory (Derive). The download itself is Swift's (URLSession);
// it lands under DownloadName and AcceptDownload checks it and moves it over
// the original, as the Kotlin download's temporary file and rename did.
//
// Layout of the asset directory (the one tnlXrayStart's asset_dir names):
//   - geoip.full.dat, geosite.full.dat: the downloads (OriginalName), names
//     Xray never opens;
//   - geoip.dat, geosite.dat: what Xray loads — the cut with UseChunkFiles,
//     else a hard link to the original (a copy where a link cannot be made);
//   - ext:<file> files are read where they are and never changed;
//   - xray-*.part: temporary files of a write; leftovers are removed.
//
// The Kotlin original keeps its State in geo_state.json in that directory.
// Here the State is a JSON string the caller keeps (the lead's call,
// 2026-12-13): same content, same format.

// The geo files a profile can name a URL for.
const (
	GeoIP   = "geoip.dat"
	GeoSite = "geosite.dat"
)

// MaxBytes caps a download: jsdelivr serves GitHub files up to 20 MB.
const MaxBytes = 64 << 20

// MinRefreshMs: Happ updates geo files at most once a week.
const MinRefreshMs = int64(7 * 24 * 60 * 60 * 1000)

const (
	partPrefix = "xray-"
	partSuffix = ".part"
	// downloadSuffix: where Swift leaves a finished download (iOS only).
	downloadSuffix = ".download"
)

// IsCuttable: the files with an original kept beside the one Xray loads.
func IsCuttable(file string) bool { return file == GeoIP || file == GeoSite }

// OriginalName is where the download of file is kept: geoip.full.dat for
// geoip.dat; an ext: file is its own original.
func OriginalName(file string) string {
	if IsCuttable(file) {
		return strings.TrimSuffix(file, ".dat") + ".full.dat"
	}
	return file
}

// DownloadName is where Swift writes a download of file, in the asset
// directory, before AcceptDownload checks it and renames it over the original.
func DownloadName(file string) string { return file + downloadSuffix }

// URLFor is the URL p names for file, "" if none.
func URLFor(p *Profile, file string) string {
	switch file {
	case GeoIP:
		return p.GeoIPURL
	case GeoSite:
		return p.GeoSiteURL
	}
	return ""
}

// ── code sets ─────────────────────────────────────────────────────────────

// CodeMap is geo codes by file; each list in first-use order, no repeats.
type CodeMap map[string][]string

func (m CodeMap) add(file, code string) {
	if !slices.Contains(m[file], code) {
		m[file] = append(m[file], code)
	}
}

// MergeCodes is the union of maps, file by file.
func MergeCodes(maps ...CodeMap) CodeMap {
	out := CodeMap{}
	for _, m := range maps {
		for _, f := range sortedKeys(m) {
			for _, c := range m[f] {
				out.add(f, c)
			}
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// setOf is s sorted, without repeats, never nil.
func setOf(s []string) []string {
	out := append([]string{}, s...)
	sort.Strings(out)
	return slices.Compact(out)
}

func sameSet(a, b []string) bool { return slices.Equal(setOf(a), setOf(b)) }

func containsAll(have, want []string) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

func intersect(a, b []string) []string {
	out := []string{}
	for _, x := range a {
		if slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

// FileCodes is what is known of the codes of one geo file: of those Asked,
// the file has Found; Found nil: nothing is known (it could not be read).
type FileCodes struct {
	Asked []string `json:"asked"`
	Found []string `json:"found"`
}

// Lacks: known to be absent — asked, and not found. A code never asked
// about is not.
func (c FileCodes) Lacks(code string) bool {
	return c.Found != nil && slices.Contains(c.Asked, code) && !slices.Contains(c.Found, code)
}

// Missing are the codes known to be absent.
func (c FileCodes) Missing() []string {
	out := []string{}
	if c.Found == nil {
		return out
	}
	for _, a := range c.Asked {
		if !slices.Contains(c.Found, a) {
			out = append(out, a)
		}
	}
	return out
}

// ── state ─────────────────────────────────────────────────────────────────

// Source is where an on-disk file came from.
type Source struct {
	URL            string
	LastUpdated    *int64
	DownloadedAtMs int64
}

// Mode is how the file Xray loads was made from its original.
type Mode string

const (
	// ModeFull: the original itself (a hard link, or a copy).
	ModeFull Mode = "full"
	// ModeCut: the original's entries for Loaded.Wanted only.
	ModeCut Mode = "cut"
)

// Loaded is the record of a loaded file: made in Mode from the original
// Original (its id); of the codes Wanted, the original has Found — nil when
// the original could not be read as a geo list (then Mode is full, and
// nothing is tried again until the original changes). Sets are kept sorted.
type Loaded struct {
	Mode     Mode
	Original string
	Wanted   []string
	Found    []string
}

// State is the Source of each file downloaded so far and the Loaded record
// of each file Xray loads.
type State struct {
	Files  map[string]Source
	Loaded map[string]Loaded
}

func (s State) clone() State {
	out := State{Files: map[string]Source{}, Loaded: map[string]Loaded{}}
	for k, v := range s.Files {
		out.Files[k] = v
	}
	for k, v := range s.Loaded {
		out.Loaded[k] = v
	}
	return out
}

func (s State) withSource(file string, src Source) State {
	out := s.clone()
	out.Files[file] = src
	return out
}

func (s State) withLoaded(file string, r Loaded) State {
	out := s.clone()
	r.Wanted = setOf(r.Wanted)
	if r.Found != nil {
		r.Found = setOf(r.Found)
	}
	out.Loaded[file] = r
	return out
}

// Equal compares states by content.
func (s State) Equal(o State) bool { return s.JSON() == o.JSON() }

// JSON is the state as the Kotlin geo_state.json writes it:
// {"files": {name: {"url", "downloaded_at", "last_updated"?}},
//
//	"loaded": {name: {"mode", "original", "wanted": [...], "found": [...]?}}}
//
// It holds the profile's URLs: keep it, never log it.
func (s State) JSON() string {
	type fileJ struct {
		URL          string `json:"url"`
		DownloadedAt int64  `json:"downloaded_at"`
		LastUpdated  *int64 `json:"last_updated,omitempty"`
	}
	type loadedJ struct {
		Mode     string    `json:"mode"`
		Original string    `json:"original"`
		Wanted   []string  `json:"wanted"`
		Found    *[]string `json:"found,omitempty"`
	}
	files := map[string]fileJ{}
	for k, v := range s.Files {
		files[k] = fileJ{URL: v.URL, DownloadedAt: v.DownloadedAtMs, LastUpdated: v.LastUpdated}
	}
	loaded := map[string]loadedJ{}
	for k, v := range s.Loaded {
		e := loadedJ{Mode: string(v.Mode), Original: v.Original, Wanted: setOf(v.Wanted)}
		if v.Found != nil {
			f := setOf(v.Found)
			e.Found = &f
		}
		loaded[k] = e
	}
	b, err := marshal(struct {
		Files  map[string]fileJ   `json:"files"`
		Loaded map[string]loadedJ `json:"loaded"`
	}{files, loaded})
	if err != nil {
		return `{"files":{},"loaded":{}}`
	}
	return string(b)
}

// ParseState is the state in text, or an empty one for anything unreadable:
// every file is then downloaded again. A record that cannot be read is no
// record: the file is made again.
func ParseState(text string) State {
	out := State{Files: map[string]Source{}, Loaded: map[string]Loaded{}}
	v, err := decodeConfigValue([]byte(text))
	if err != nil {
		return out
	}
	top, ok := v.(map[string]any)
	if !ok {
		return out
	}
	files := optObject(top, "files")
	if files == nil {
		return out
	}
	for name, ev := range files {
		e, ok := ev.(map[string]any)
		if !ok {
			continue
		}
		url, _ := e["url"].(string)
		if url == "" {
			continue
		}
		src := Source{URL: url}
		if lv, has := e["last_updated"]; has {
			if n, ok := optLong(lv); ok && n >= 0 {
				src.LastUpdated = &n
			}
		}
		if n, ok := optLong(e["downloaded_at"]); ok {
			src.DownloadedAtMs = n
		}
		out.Files[name] = src
	}
	loaded := optObject(top, "loaded")
	for name, ev := range loaded {
		e, ok := ev.(map[string]any)
		if !ok {
			continue
		}
		mode := Mode(optString(e, "mode"))
		if mode != ModeFull && mode != ModeCut {
			continue
		}
		original, _ := e["original"].(string)
		if original == "" {
			continue
		}
		wanted, ok := stringArray(e["wanted"])
		if !ok {
			continue
		}
		var found []string
		if fv, has := e["found"]; has {
			f, ok := stringArray(fv)
			if !ok {
				continue
			}
			found = f
		}
		if mode == ModeCut && found == nil {
			continue
		}
		r := Loaded{Mode: mode, Original: original, Wanted: setOf(wanted)}
		if found != nil {
			r.Found = setOf(found)
		}
		out.Loaded[name] = r
	}
	return out
}

func optLong(v any) (int64, bool) {
	switch t := v.(type) {
	case json.Number:
		if n, err := strconv.ParseInt(t.String(), 10, 64); err == nil {
			return n, true
		}
		if f, err := t.Float64(); err == nil {
			return int64(f), true
		}
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64); err == nil {
			return n, true
		}
	}
	return 0, false
}

func stringArray(v any) ([]string, bool) {
	a, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := []string{}
	for _, e := range a {
		s, ok := e.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// ── the download policy ───────────────────────────────────────────────────

// PlanKind is what to do about one file.
type PlanKind string

const (
	// PlanKeep: the file on disk is the one the profile names, and not due.
	PlanKeep PlanKind = "keep"
	// PlanDownload: download URL.
	PlanDownload PlanKind = "download"
	// PlanUnavailable: not on disk, and the profile names no URL for it.
	PlanUnavailable PlanKind = "unavailable"
)

// Reason is why a file is downloaded.
type Reason string

const (
	// ReasonMissing: not on disk.
	ReasonMissing Reason = "missing"
	// ReasonURLChanged: on disk, from another URL or from nowhere recorded.
	ReasonURLChanged Reason = "url_changed"
	// ReasonNewer: the profile's LastUpdated is newer than the file's (or that had none).
	ReasonNewer Reason = "newer"
)

// Plan is what to do about one file. String carries no URL.
type Plan struct {
	Kind   PlanKind
	URL    string
	Reason Reason
}

func (p Plan) String() string {
	if p.Kind == PlanDownload {
		return "Download(" + string(p.Reason) + ")"
	}
	return string(p.Kind)
}

// PlanFiles decides, for each geo file p reads (in GeoFiles order), given
// which originals are present on disk, the state they came with and the
// time nowMs:
//   - missing: download it if the profile names a URL, else unavailable;
//   - on disk with no URL in the profile: keep it;
//   - another URL than recorded, or none recorded: download;
//   - the profile's LastUpdated newer than recorded, or recorded none:
//     download, but not within MinRefreshMs of the last download; a clock
//     behind the last download counts as due;
//   - else keep it.
//
// ext: files are no profile's to name a URL for: present is kept, absent is
// unavailable.
func PlanFiles(p *Profile, s State, present []string, nowMs int64) map[string]Plan {
	out := map[string]Plan{}
	for _, file := range p.GeoFiles() {
		url := URLFor(p, file)
		src, recorded := s.Files[file]
		switch {
		case !slices.Contains(present, file):
			if url != "" {
				out[file] = Plan{Kind: PlanDownload, URL: url, Reason: ReasonMissing}
			} else {
				out[file] = Plan{Kind: PlanUnavailable}
			}
		case url == "":
			out[file] = Plan{Kind: PlanKeep}
		case !recorded || src.URL != url:
			out[file] = Plan{Kind: PlanDownload, URL: url, Reason: ReasonURLChanged}
		case p.LastUpdated != nil && (src.LastUpdated == nil || *p.LastUpdated > *src.LastUpdated):
			age := nowMs - src.DownloadedAtMs
			if age >= 0 && age < MinRefreshMs {
				out[file] = Plan{Kind: PlanKeep}
			} else {
				out[file] = Plan{Kind: PlanDownload, URL: url, Reason: ReasonNewer}
			}
		default:
			out[file] = Plan{Kind: PlanKeep}
		}
	}
	return out
}

// ── the files on disk ─────────────────────────────────────────────────────

func nonEmpty(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Size() > 0
}

func isFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// Present: which of files can be had in dir — the original or the file Xray
// loads is there (an install from before the cut has only the latter).
func Present(dir string, files []string) []string {
	out := []string{}
	for _, f := range files {
		if nonEmpty(filepath.Join(dir, OriginalName(f))) || nonEmpty(filepath.Join(dir, f)) {
			out = append(out, f)
		}
	}
	return out
}

// PresentOriginals: which of files have their original in dir — what
// PlanFiles decides downloads by.
func PresentOriginals(dir string, files []string) []string {
	out := []string{}
	for _, f := range files {
		if nonEmpty(filepath.Join(dir, OriginalName(f))) {
			out = append(out, f)
		}
	}
	return out
}

// idOf is the identity of an original: a new download is a new file, so a
// new size or mtime (milliseconds, as Java's lastModified).
func idOf(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return "0:0"
	}
	return fmt.Sprintf("%d:%d", fi.Size(), fi.ModTime().UnixMilli())
}

// mu: the cut, the link and the state record of one process at a time.
// Another process writing the same directory is the caller's to prevent.
var mu sync.Mutex

// CleanLeftovers removes the temporary files of a write the process died
// in; never read, only space.
func CleanLeftovers(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, partPrefix) && strings.HasSuffix(n, partSuffix) {
			_ = os.Remove(filepath.Join(dir, n))
		}
	}
}

// AcceptDownload checks the download of file that Swift left under
// DownloadName in dir — at most MaxBytes, and looking like a geo file (first
// byte 0x0A), so an HTML error page is never kept — then fsyncs it and
// renames it over the original. ok false: refused and removed, the old
// original in place. The detail is safe to log (sizes, never a path).
func AcceptDownload(dir, file string) (ok bool, detail string) {
	if !IsCuttable(file) {
		return false, "not a file a profile can name a URL for"
	}
	path := filepath.Join(dir, DownloadName(file))
	fail := func(d string) (bool, string) {
		_ = os.Remove(path)
		return false, d
	}
	f, err := os.Open(path)
	if err != nil {
		return false, "no download"
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return fail("not a regular file")
	}
	size := fi.Size()
	if size > MaxBytes {
		f.Close()
		return fail(fmt.Sprintf("larger than %d MiB", MaxBytes>>20))
	}
	first := make([]byte, 1)
	n, _ := io.ReadFull(f, first)
	if size == 0 || !geodat.LooksLikeGeoFile(first[:n]) {
		f.Close()
		return fail(fmt.Sprintf("not a geo file (%d bytes)", size))
	}
	_ = f.Sync()
	f.Close()
	if err := os.Rename(path, filepath.Join(dir, OriginalName(file))); err != nil {
		return fail("the rename failed")
	}
	return true, fmt.Sprintf("%d bytes", size)
}

// RemoveStaleDownloads removes download files of geo files other than keep:
// a download Swift abandoned.
func RemoveStaleDownloads(dir string, keep []string) {
	for _, f := range []string{GeoIP, GeoSite} {
		if !slices.Contains(keep, f) {
			_ = os.Remove(filepath.Join(dir, DownloadName(f)))
		}
	}
}

// ── the files Xray loads ──────────────────────────────────────────────────

// Work is what to do about a loaded file.
type Work string

const (
	// WorkNone: it is what is asked for, and its codes are known.
	WorkNone Work = "none"
	// WorkCut: cut it again from the original.
	WorkCut Work = "cut"
	// WorkLink: make it the original again; its codes are known from the record.
	WorkLink Work = "link"
	// WorkScan: it is the original; read which codes it has.
	WorkScan Work = "scan"
	// WorkLinkAndScan: make it the original again, and read its codes.
	WorkLinkAndScan Work = "link_and_scan"
)

// DecideWork is the re-cut policy for one loaded file, given its record,
// whether it is on disk, the identity of its original now, whether the
// profile asks for the cut (chunk) and the codes wanted:
//   - cut asked: nothing to do when the record is a cut of this original for
//     exactly these codes and the file is there; else cut. Not when this
//     original could not be read before (record without Found): it is loaded
//     whole, and tried again only once it changes;
//   - whole asked (or the cut impossible): the file must be this original
//     (else link), and its codes known — from a record of this original whose
//     codes cover wanted, cut or whole — or read (scan).
func DecideWork(record *Loaded, loadedPresent bool, originalID string, chunk bool, wanted []string) Work {
	same := record != nil && record.Original == originalID
	unreadable := same && record.Found == nil
	if chunk && !unreadable {
		if same && loadedPresent && record.Mode == ModeCut && sameSet(record.Wanted, wanted) {
			return WorkNone
		}
		return WorkCut
	}
	linked := same && loadedPresent && record.Mode == ModeFull
	known := unreadable || (same && containsAll(record.Wanted, wanted))
	switch {
	case linked && known:
		return WorkNone
	case linked:
		return WorkScan
	case known:
		return WorkLink
	default:
		return WorkLinkAndScan
	}
}

// Derived is what Derive found and did: the state with the new records, the
// FileCodes of each file asked about (none for a file not on disk), and
// lines for the log (file names, codes, sizes, problems; never a URL or path).
type Derived struct {
	State State
	Codes map[string]FileCodes
	Notes []string
}

// Derive makes the files Xray loads right for the codes wanted (by file) in
// dir — cut with chunk, whole without (DecideWork) — and says what is known
// of their codes. An ext: file is read where it is, never changed. Blocking
// (a cut reads the whole original). Never fails for a file's content.
func Derive(dir string, initial State, wanted CodeMap, chunk bool) Derived {
	mu.Lock()
	defer mu.Unlock()
	return deriveLocked(dir, initial, wanted, chunk)
}

func deriveLocked(dir string, initial State, wanted CodeMap, chunk bool) Derived {
	state := initial.clone()
	codes := map[string]FileCodes{}
	notes := []string{}
	for _, file := range sortedKeys(wanted) {
		asked := append([]string{}, wanted[file]...)
		// Xray reads a file by a name that must stay in its asset directory;
		// the names here come from ext: entries checked by extFile.
		if !isFileName(file) {
			continue
		}
		if !IsCuttable(file) {
			if p := filepath.Join(dir, file); isFile(p) {
				codes[file] = scanCodes(p, asked, file, &notes)
			}
			continue
		}
		original := filepath.Join(dir, OriginalName(file))
		loaded := filepath.Join(dir, file)
		if !nonEmpty(original) {
			// A cut whose original is gone (deleted by hand): what it holds
			// is what Xray gets.
			if isFile(loaded) {
				codes[file] = scanCodes(loaded, asked, file, &notes)
			}
			continue
		}
		id := idOf(original)
		var record *Loaded
		if r, ok := state.Loaded[file]; ok {
			record = &r
		}
		started := time.Now()
		ms := func() int64 { return time.Since(started).Milliseconds() }
		switch w := DecideWork(record, isFile(loaded), id, chunk, asked); w {
		case WorkNone:
			codes[file] = knownCodes(asked, record.Found)
		case WorkCut:
			o, origSize := cutInto(dir, original, loaded, asked)
			if o.OK {
				state = state.withLoaded(file, Loaded{Mode: ModeCut, Original: id, Wanted: asked, Found: o.Found})
				codes[file] = FileCodes{Asked: asked, Found: o.Found}
				notes = append(notes, fmt.Sprintf("%s: cut to %d of %d code(s), %d of %d bytes, %d entries read, in %d ms",
					file, len(o.Found), len(asked), o.Written, origSize, o.Entries, ms()))
			} else {
				codes[file] = FileCodes{Asked: asked}
				notes = append(notes, fmt.Sprintf("%s: not cut (%s)", file, o.Detail))
				if placeNoted(dir, original, loaded, file, &notes) {
					state = state.withLoaded(file, Loaded{Mode: ModeFull, Original: id, Wanted: asked})
				}
			}
		case WorkLink:
			codes[file] = knownCodes(asked, record.Found)
			if placeNoted(dir, original, loaded, file, &notes) {
				r := *record
				r.Mode = ModeFull
				state = state.withLoaded(file, r)
			}
		case WorkScan, WorkLinkAndScan:
			c := scanCodes(original, asked, file, &notes)
			codes[file] = c
			if w == WorkScan || placeNoted(dir, original, loaded, file, &notes) {
				state = state.withLoaded(file, Loaded{Mode: ModeFull, Original: id, Wanted: asked, Found: c.Found})
			}
		}
	}
	return Derived{State: state, Codes: codes, Notes: notes}
}

// knownCodes is FileCodes from a record's found (nil: unknown).
func knownCodes(asked, found []string) FileCodes {
	if found == nil {
		return FileCodes{Asked: asked}
	}
	return FileCodes{Asked: asked, Found: intersect(asked, found)}
}

func placeNoted(dir, original, loaded, name string, notes *[]string) bool {
	ok := place(dir, original, loaded)
	if ok {
		size := int64(0)
		if fi, err := os.Stat(original); err == nil {
			size = fi.Size()
		}
		*notes = append(*notes, fmt.Sprintf("%s: the full file is loaded (%d bytes)", name, size))
	} else {
		*notes = append(*notes, name+": the full file could not be put in place")
	}
	return ok
}

func scanCodes(path string, asked []string, name string, notes *[]string) FileCodes {
	o := geodat.Outcome{Detail: "the file cannot be opened"}
	if f, err := os.Open(path); err == nil {
		if fi, err := f.Stat(); err == nil {
			o = geodat.Scan(f, fi.Size(), want(asked))
		}
		f.Close()
	}
	if !o.OK {
		*notes = append(*notes, fmt.Sprintf("%s: not readable as a geo list (%s); its codes are not checked", name, o.Detail))
		return FileCodes{Asked: asked}
	}
	return FileCodes{Asked: asked, Found: o.Found}
}

func want(codes []string) map[string]bool {
	m := make(map[string]bool, len(codes))
	for _, c := range codes {
		m[c] = true
	}
	return m
}

// cutInto writes original's entries for asked into loaded, through a
// temporary file renamed over it; the outcome and the original's size.
func cutInto(dir, original, loaded string, asked []string) (geodat.Outcome, int64) {
	in, err := os.Open(original)
	if err != nil {
		return geodat.Outcome{Detail: "the original cannot be opened"}, 0
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return geodat.Outcome{Detail: "the original cannot be read"}, 0
	}
	part, err := os.CreateTemp(dir, partPrefix+"*"+partSuffix)
	if err != nil {
		return geodat.Outcome{Detail: "no temporary file"}, fi.Size()
	}
	tmp := part.Name()
	defer os.Remove(tmp) // after a rename there is nothing under the name
	out := bufio.NewWriterSize(part, geodat.BufferSize)
	o := geodat.Cut(in, fi.Size(), want(asked), out)
	if o.OK {
		if out.Flush() != nil || part.Sync() != nil {
			o = geodat.Outcome{Detail: "the write failed"}
		}
	}
	if part.Close() != nil && o.OK {
		o = geodat.Outcome{Detail: "the write failed"}
	}
	if o.OK && os.Rename(tmp, loaded) != nil {
		o = geodat.Outcome{Detail: "the rename failed"}
	}
	return o, fi.Size()
}

// linker hard-links from to to and says whether it did; tests stand in for
// a file system without links. Checked afterwards: only a name that is
// really there, of the same size, counts.
var linker = func(from, to string) bool {
	if os.Link(from, to) != nil {
		return false
	}
	a, err1 := os.Stat(from)
	b, err2 := os.Stat(to)
	return err1 == nil && err2 == nil && b.Mode().IsRegular() && a.Size() == b.Size()
}

// place makes to the same file as from: a hard link (no second copy of 20
// MB) or a copy, under a temporary name renamed over to, so to is whole at
// every moment. Never writes through an existing name: a loaded file may be
// a link to the original, and writing into it would change both.
func place(dir, from, to string) bool {
	part, err := os.CreateTemp(dir, partPrefix+"*"+partSuffix)
	if err != nil {
		return false
	}
	tmp := part.Name()
	part.Close()
	_ = os.Remove(tmp)
	defer os.Remove(tmp)
	if !linker(from, tmp) {
		// Only the name: a link that half-happened must not be written through.
		_ = os.Remove(tmp)
		if !copyFile(from, tmp) {
			return false
		}
	}
	return os.Rename(tmp, to) == nil
}

func copyFile(from, to string) bool {
	in, err := os.Open(from)
	if err != nil {
		return false
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false
	}
	_, err = io.CopyBuffer(out, in, make([]byte, geodat.BufferSize))
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err == nil
}

// AdoptLegacy: an install from before the cut has its downloads under the
// names Xray loads, and no original. Each one becomes the original (place: a
// link, so no copy and no moment without the loaded file), and the loaded
// file is recorded as whole. Not a file recorded as a cut: that is no
// original, and its original will be downloaded again (PlanFiles: missing).
func AdoptLegacy(dir string, s State) State {
	mu.Lock()
	defer mu.Unlock()
	return adoptLegacyLocked(dir, s)
}

func adoptLegacyLocked(dir string, s State) State {
	state := s.clone()
	for _, file := range []string{GeoIP, GeoSite} {
		original := filepath.Join(dir, OriginalName(file))
		loaded := filepath.Join(dir, file)
		if nonEmpty(original) || !nonEmpty(loaded) {
			continue
		}
		if r, ok := state.Loaded[file]; ok && r.Mode == ModeCut {
			continue
		}
		if place(dir, loaded, original) {
			state = state.withLoaded(file, Loaded{Mode: ModeFull, Original: idOf(original), Wanted: []string{}, Found: []string{}})
		}
	}
	return state
}
