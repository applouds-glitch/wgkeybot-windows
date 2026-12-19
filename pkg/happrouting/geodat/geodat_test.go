// wgkeybot (not upstream).

package geodat

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Ported from ui/src/test/java/com/wireguard/android/xray/GeoDatTest.kt
// (each test names its Kotlin original). gp is that file's GeoProto: a tiny
// protobuf encoder for geosite/geoip lists; made-up codes and domains only.

func varint(v uint64) []byte {
	var out []byte
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func field(num int, payload []byte) []byte {
	return cat(varint(uint64(num)<<3|2), varint(uint64(len(payload))), payload)
}

func varintField(num int, v uint64) []byte { return cat(varint(uint64(num)<<3), varint(v)) }

func str(num int, s string) []byte { return field(num, []byte(s)) }

// domain: Domain { type = 1; value = 2; attribute = 3 { key = 1 } }.
func domain(typ int, value string, attrs ...string) []byte {
	out := cat(varintField(1, uint64(typ)), str(2, value))
	for _, a := range attrs {
		out = cat(out, field(3, str(1, a)))
	}
	return out
}

// site: GeoSite { code = 1; domain = 2 }.
func site(code string, domains ...[]byte) []byte {
	out := str(1, code)
	for _, d := range domains {
		out = cat(out, field(2, d))
	}
	return out
}

type cidr struct {
	ip     []byte
	prefix int
}

// ip: GeoIP { code = 1; cidr = 2 { ip = 1; prefix = 2 } }.
func ip(code string, cidrs ...cidr) []byte {
	out := str(1, code)
	for _, c := range cidrs {
		out = cat(out, field(2, cat(field(1, c.ip), varintField(2, uint64(c.prefix)))))
	}
	return out
}

// list: each entry as top-level field 1.
func list(entries ...[]byte) []byte {
	var out []byte
	for _, e := range entries {
		out = cat(out, field(1, e))
	}
	return out
}

func set(codes ...string) map[string]bool {
	m := map[string]bool{}
	for _, c := range codes {
		m[c] = true
	}
	return m
}

var (
	ruSite   = site("CATEGORY-RU", domain(2, "ru"), domain(3, "gosuslugi.example"))
	google   = site("GOOGLE", domain(2, "google.example", "cn"), domain(2, "gstatic.example"))
	adsSite  = site("CATEGORY-ADS-ALL", domain(3, "ads.example"))
	siteFile = list(ruSite, google, adsSite)
)

func cutBytes(t *testing.T, b []byte, wanted map[string]bool, r io.Reader) (Outcome, []byte) {
	t.Helper()
	if r == nil {
		r = bytes.NewReader(b)
	}
	var out bytes.Buffer
	return Cut(r, int64(len(b)), wanted, &out), out.Bytes()
}

func sameSet(a, b []string) bool {
	m := map[string]bool{}
	for _, x := range a {
		m[x] = true
	}
	if len(m) != len(b) {
		return false
	}
	for _, x := range b {
		if !m[x] {
			return false
		}
	}
	return true
}

// GeoDatTest "wanted entries are copied byte for byte, the rest is gone".
func TestCutCopiesWantedEntriesByteForByte(t *testing.T) {
	o, b := cutBytes(t, siteFile, set("GOOGLE", "CATEGORY-RU"), nil)
	want := Outcome{OK: true, Found: []string{"CATEGORY-RU", "GOOGLE"}, Entries: 3, Written: int64(len(b))}
	if !reflect.DeepEqual(o, want) {
		t.Fatalf("outcome = %+v, want %+v", o, want)
	}
	// File order, each entry with its own header: the attributes (google@cn) stay.
	if !bytes.Equal(b, list(ruSite, google)) {
		t.Fatal("the cut is not the list of the kept entries")
	}
}

// GeoDatTest "missing codes are simply not found".
func TestMissingCodesAreNotFound(t *testing.T) {
	o, b := cutBytes(t, siteFile, set("CATEGORY-GOV-RU", "ADS"), nil)
	if !o.OK || len(o.Found) != 0 || o.Entries != 3 || o.Written != 0 || len(b) != 0 {
		t.Fatalf("outcome = %+v, %d bytes", o, len(b))
	}
	s := Scan(bytes.NewReader(siteFile), int64(len(siteFile)), set("CATEGORY-ADS-ALL", "NOPE"))
	if !s.OK || !reflect.DeepEqual(s.Found, []string{"CATEGORY-ADS-ALL"}) || s.Entries != 3 || s.Written != 0 {
		t.Fatalf("scan = %+v", s)
	}
}

// GeoDatTest "codes match as Xray matches them - byte for byte, the rule upper-cased by the caller".
func TestCodesMatchByteForByte(t *testing.T) {
	lower := list(site("private", domain(2, "lan")))
	if o := Scan(bytes.NewReader(lower), int64(len(lower)), set("PRIVATE")); !o.OK || len(o.Found) != 0 || o.Entries != 1 {
		t.Fatalf("PRIVATE in a lower-case file = %+v", o)
	}
	if o := Scan(bytes.NewReader(lower), int64(len(lower)), set("private")); !reflect.DeepEqual(o.Found, []string{"private"}) {
		t.Fatalf("private = %+v", o)
	}
}

// GeoDatTest "only the first entry of a code is kept, as Xray reads only that one".
func TestOnlyTheFirstEntryOfACodeIsKept(t *testing.T) {
	second := site("GOOGLE", domain(2, "other.example"))
	_, b := cutBytes(t, list(google, second), set("GOOGLE"), nil)
	if !bytes.Equal(b, list(google)) {
		t.Fatal("the second GOOGLE entry was kept")
	}
}

// GeoDatTest "an entry whose code Xray cannot find does not count".
func TestEntryXrayCannotFindDoesNotCount(t *testing.T) {
	late := list(cat(field(2, domain(2, "x.example")), str(1, "LATE")))
	if o := Scan(bytes.NewReader(late), int64(len(late)), set("LATE")); !o.OK || len(o.Found) != 0 {
		t.Fatalf("a code not first = %+v", o)
	}
	long := strings.Repeat("A", 128)
	l := list(site(long))
	if o := Scan(bytes.NewReader(l), int64(len(l)), set(long)); !o.OK || len(o.Found) != 0 {
		t.Fatalf("a 128-byte code = %+v", o)
	}
	max := strings.Repeat("B", 127)
	m := list(site(max, domain(2, "b.example")))
	if o := Scan(bytes.NewReader(m), int64(len(m)), set(max)); !reflect.DeepEqual(o.Found, []string{max}) {
		t.Fatalf("a 127-byte code = %+v", o)
	}
}

// GeoDatTest "geoip lists cut the same way".
func TestGeoIPListsCutTheSameWay(t *testing.T) {
	ruIP := ip("RU", cidr{[]byte{5, 0, 0, 0}, 8}, cidr{[]byte{77, 88, 0, 0}, 16})
	priv := ip("PRIVATE", cidr{[]byte{10, 0, 0, 0}, 8})
	v6 := ip("CN", cidr{bytes.Repeat([]byte{0x20}, 16), 32})
	f := list(ruIP, priv, v6)
	o, b := cutBytes(t, f, set("PRIVATE", "CN"), nil)
	if !sameSet(o.Found, []string{"PRIVATE", "CN"}) || !bytes.Equal(b, list(priv, v6)) {
		t.Fatalf("outcome = %+v", o)
	}
}

// trickle hands out at most 7 bytes a read, as a slow disk might.
type trickle struct{ r io.Reader }

func (t trickle) Read(p []byte) (int, error) {
	if len(p) > 7 {
		p = p[:7]
	}
	return t.r.Read(p)
}

// GeoDatTest "an entry larger than the buffer streams through intact".
func TestEntryLargerThanTheBufferStreams(t *testing.T) {
	ds := make([][]byte, 20_000)
	for i := range ds {
		ds[i] = domain(2, "d"+strconv.Itoa(i)+".example")
	}
	big := site("BIG", ds...)
	if len(big) <= 200_000 {
		t.Fatalf("big is %d bytes", len(big))
	}
	f := list(ruSite, big, adsSite)
	o, b := cutBytes(t, f, set("BIG", "CATEGORY-ADS-ALL"), trickle{bytes.NewReader(f)})
	if !sameSet(o.Found, []string{"BIG", "CATEGORY-ADS-ALL"}) || !bytes.Equal(b, list(big, adsSite)) {
		t.Fatalf("outcome = %+v", o)
	}
}

// failingReader gives n good bytes one at a time, then fails.
type failingReader struct {
	data []byte
	n    int
}

func (f *failingReader) Read(p []byte) (int, error) {
	if f.n >= 10 {
		return 0, errors.New("disk /private/secret/path")
	}
	p[0] = f.data[f.n]
	f.n++
	return 1, nil
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full at /private/secret") }

// GeoDatTest "broken input fails safe, never throws".
func TestBrokenInputFailsSafe(t *testing.T) {
	failures := []struct {
		what string
		b    []byte
	}{
		{"truncated inside an entry", siteFile[:len(siteFile)-3]},
		{"truncated inside the code", siteFile[:6]},
		{"a length past the end", cat(varint(0x0A), varint(1_000_000), []byte{0x0A, 0x01, 'A'})},
		{"a varint past 64 bits", cat([]byte{0x0A}, bytes.Repeat([]byte{0xFF}, 10), []byte{0x01})},
		{"a varint top-level field", cat(varintField(1, 5), field(1, ruSite))},
		{"a fixed64 top-level field", cat([]byte{0x09}, make([]byte, 8), field(1, ruSite))},
		{"a group", []byte{0x0B, 0x0C}},
		{"field number zero", []byte{0x02, 0x01, 0x00}},
		{"a two-byte tag", cat(field(16, []byte{1}), field(1, ruSite))},
		{"an empty entry", cat(list(ruSite), []byte{0x0A, 0x00})},
		{"an HTML page", []byte("<html>blocked</html>")},
	}
	for _, f := range failures {
		var out bytes.Buffer
		o := Cut(bytes.NewReader(f.b), int64(len(f.b)), set("CATEGORY-RU", "A"), &out)
		if o.OK || o.Detail == "" {
			t.Errorf("%s: %+v", f.what, o)
		}
	}
	// An I/O error midway: no error text (it may carry a path).
	o := Cut(&failingReader{data: siteFile}, int64(len(siteFile)), set("GOOGLE"), &bytes.Buffer{})
	if o.OK || !strings.HasPrefix(o.Detail, "read error") || strings.Contains(o.Detail, "secret") {
		t.Fatalf("I/O error = %+v", o)
	}
	// Not in Kotlin (its writer is a BufferedOutputStream there): a write error.
	o = Cut(bytes.NewReader(siteFile), int64(len(siteFile)), set("GOOGLE"), failingWriter{})
	if o.OK || !strings.HasPrefix(o.Detail, "write error") || strings.Contains(o.Detail, "secret") {
		t.Fatalf("write error = %+v", o)
	}
}

// GeoDatTest "an empty file and other top-level fields".
func TestEmptyFileAndOtherTopLevelFields(t *testing.T) {
	if o := Scan(bytes.NewReader(nil), 0, set("RU")); !reflect.DeepEqual(o, Outcome{OK: true, Found: []string{}}) {
		t.Fatalf("empty = %+v", o)
	}
	// A length-delimited field other than 1 is stepped over (Xray's seek
	// does too) and not copied.
	other := cat(field(2, []byte{1, 2, 3}), field(1, adsSite))
	o, b := cutBytes(t, other, set("CATEGORY-ADS-ALL"), nil)
	if !reflect.DeepEqual(o, Outcome{OK: true, Found: []string{"CATEGORY-ADS-ALL"}, Entries: 1, Written: int64(len(b))}) || !bytes.Equal(b, list(adsSite)) {
		t.Fatalf("outcome = %+v", o)
	}
}

// Not in Kotlin: a reader that returns (0, nil) forever ends as an error, not
// a hang.
type stuck struct{}

func (stuck) Read([]byte) (int, error) { return 0, nil }

func TestReaderThatNeverProgressesFails(t *testing.T) {
	if o := Scan(stuck{}, 10, set("RU")); o.OK {
		t.Fatalf("outcome = %+v", o)
	}
}
