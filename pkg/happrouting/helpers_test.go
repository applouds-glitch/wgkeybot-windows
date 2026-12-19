// wgkeybot (not upstream).

package happrouting

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"sort"
	"testing"
)

// jo is an ordered JSON object for building test inputs, as the Kotlin
// tests build them with org.json: put on an existing key keeps its place.
type jo struct {
	keys []string
	vals map[string]any
}

func obj(kv ...any) *jo {
	o := &jo{vals: map[string]any{}}
	for i := 0; i+1 < len(kv); i += 2 {
		o.put(kv[i].(string), kv[i+1])
	}
	return o
}

func (o *jo) put(k string, v any) *jo {
	if _, ok := o.vals[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[k] = v
	return o
}

func (o *jo) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		vb, err := marshal(o.vals[k])
		if err != nil {
			return nil, err
		}
		b.Write(vb)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func (o *jo) String() string {
	b, err := o.MarshalJSON()
	if err != nil {
		panic(err)
	}
	return string(b)
}

// jnull stands for org.json's JSONObject.NULL in a list.
var jnull = json.RawMessage("null")

func strs(s ...string) []any {
	out := make([]any, len(s))
	for i, e := range s {
		out[i] = e
	}
	return out
}

// header is HappRoutingProfileTest's header(json, verb, urlSafe, pad).
func header(js, verb string, urlSafe, pad bool) string {
	var enc *base64.Encoding
	switch {
	case urlSafe && pad:
		enc = base64.URLEncoding
	case urlSafe:
		enc = base64.RawURLEncoding
	case pad:
		enc = base64.StdEncoding
	default:
		enc = base64.RawStdEncoding
	}
	return "happ://routing/" + verb + "/" + enc.EncodeToString([]byte(js))
}

func addHeader(js string) string { return header(js, "add", false, true) }

func mustProfile(t *testing.T, js string) *Profile {
	t.Helper()
	p := FromJSON(js)
	if p == nil {
		t.Fatalf("not a profile")
	}
	return p
}

// decodeJSON decodes s for comparing JSON by content (numbers as float64).
func decodeJSON(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("bad JSON in the test: %v\n%s", err, s)
	}
	return v
}

// canon re-decodes a value through JSON, so json.Number and float64 compare.
func canon(t *testing.T, v any) any {
	t.Helper()
	b, err := marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return decodeJSON(t, string(b))
}

func assertJSON(t *testing.T, expected string, actual any) {
	t.Helper()
	e := decodeJSON(t, expected)
	a := canon(t, actual)
	if !reflect.DeepEqual(e, a) {
		eb, _ := json.Marshal(e)
		ab, _ := json.Marshal(a)
		t.Fatalf("JSON differs:\nwant %s\n got %s", eb, ab)
	}
}

func sorted(s []string) []string {
	out := append([]string{}, s...)
	sort.Strings(out)
	return out
}

// sameCodes compares code maps as Kotlin compares Map<String, Set<String>>.
func sameCodes(a, b CodeMap) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !reflect.DeepEqual(sorted(v), sorted(b[k])) {
			return false
		}
	}
	return true
}

func decodeConfig(t *testing.T, s string) map[string]any {
	t.Helper()
	v, err := decodeConfigValue([]byte(s))
	if err != nil {
		t.Fatalf("bad config in the test: %v", err)
	}
	return v.(map[string]any)
}

func jsonUnmarshal(s string, v any) error { return json.Unmarshal([]byte(s), v) }

// gp*: XrayGeoFilesTest's GeoProto (GeoDatTest.kt), a tiny protobuf encoder
// for geosite/geoip lists.

func gpVarint(v uint64) []byte {
	var out []byte
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}

func gpField(num int, payload []byte) []byte {
	return bytes.Join([][]byte{gpVarint(uint64(num)<<3 | 2), gpVarint(uint64(len(payload))), payload}, nil)
}

func gpVarintField(num int, v uint64) []byte { return append(gpVarint(uint64(num)<<3), gpVarint(v)...) }

func gpDomain(typ int, value string, attrs ...string) []byte {
	out := append(gpVarintField(1, uint64(typ)), gpField(2, []byte(value))...)
	for _, a := range attrs {
		out = append(out, gpField(3, gpField(1, []byte(a)))...)
	}
	return out
}

func gpSite(code string, domains ...[]byte) []byte {
	out := gpField(1, []byte(code))
	for _, d := range domains {
		out = append(out, gpField(2, d)...)
	}
	return out
}

func gpIP(code string, ip []byte, prefix int) []byte {
	return append(gpField(1, []byte(code)), gpField(2, append(gpField(1, ip), gpVarintField(2, uint64(prefix))...))...)
}

func gpList(entries ...[]byte) []byte {
	var out []byte
	for _, e := range entries {
		out = append(out, gpField(1, e)...)
	}
	return out
}
