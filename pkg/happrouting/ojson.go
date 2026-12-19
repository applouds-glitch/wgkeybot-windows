// wgkeybot (not upstream).

package happrouting

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

// The Kotlin original reads the profile with Android's org.json, whose
// JSONObject keeps its keys in document order (a LinkedHashMap) — the order of
// DnsHosts, and so of the profile's canonical JSON, follows the panel's. This
// is the same reader in Go: an object is its keys in order and a map; a key
// given twice keeps its first place and its last value (org.json's put);
// numbers stay json.Number; anything after the first value is ignored, as
// org.json's JSONObject(String) ignores it.

// object is a JSON object with its keys in document order.
type object struct {
	keys []string
	vals map[string]any
}

// jsonNull is JSON's null inside a decoded value (absent is "not in the map").
type jsonNull struct{}

func (o *object) get(k string) (any, bool) {
	if o == nil {
		return nil, false
	}
	v, ok := o.vals[k]
	return v, ok
}

func (o *object) put(k string, v any) {
	if _, ok := o.vals[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[k] = v
}

func newObject() *object { return &object{vals: map[string]any{}} }

// maxDepth bounds the nesting the reader follows: a profile is two levels
// deep, and 64 KiB of '[' must not grow a stack of 64 Ki frames.
const maxDepth = 64

var errDepth = errors.New("nested too deep")

// decodeOrderedObject reads the JSON object at the start of s, or fails for
// anything else.
func decodeOrderedObject(s string) (*object, error) {
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber()
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	if t != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	return readObject(d, 1)
}

func readValue(d *json.Decoder, t json.Token, depth int) (any, error) {
	switch v := t.(type) {
	case json.Delim:
		if depth >= maxDepth {
			return nil, errDepth
		}
		switch v {
		case '{':
			return readObject(d, depth+1)
		case '[':
			return readArray(d, depth+1)
		}
		return nil, errors.New("unexpected delimiter")
	case nil:
		return jsonNull{}, nil
	default:
		return v, nil
	}
}

func readObject(d *json.Decoder, depth int) (*object, error) {
	o := newObject()
	for {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		if t == json.Delim('}') {
			return o, nil
		}
		k, ok := t.(string)
		if !ok {
			return nil, errors.New("key is not a string")
		}
		t, err = d.Token()
		if err != nil {
			return nil, err
		}
		v, err := readValue(d, t, depth)
		if err != nil {
			return nil, err
		}
		o.put(k, v)
	}
}

func readArray(d *json.Decoder, depth int) ([]any, error) {
	out := []any{}
	for {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		if t == json.Delim(']') {
			return out, nil
		}
		v, err := readValue(d, t, depth)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
}

// ── plain decoding of configs (as xrayconf decodes them) ───────────────────

// decodeConfigValue reads the first JSON value of b with numbers as
// json.Number (so a value goes back out exactly as the provider wrote it),
// objects as map[string]any. Trailing data is ignored, as org.json ignores it.
func decodeConfigValue(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// marshal encodes without HTML escaping and without the trailing newline.
func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// jsonString is s as a JSON string literal (no HTML escaping).
func jsonString(s string) string {
	b, err := marshal(s)
	if err != nil {
		return `""`
	}
	return string(b)
}

// deepCopy copies maps and slices of a decoded value; leaves are immutable.
func deepCopy(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = deepCopy(e)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = deepCopy(e)
		}
		return out
	default:
		return v
	}
}

// optString is org.json's optString on Android: a string as it is, any other
// value as its text (null is "null"), absent is "".
func optString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok {
		return ""
	}
	return valueText(v)
}

func valueText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return "null"
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	default:
		b, err := marshal(t)
		if err != nil {
			return ""
		}
		return string(b)
	}
}

// optObject is org.json's optJSONObject: the object under key, or nil.
func optObject(m map[string]any, key string) map[string]any {
	o, _ := m[key].(map[string]any)
	return o
}

// optArray is org.json's optJSONArray: the array under key, or nil (absent or
// not an array). ok tells an empty array from none.
func optArray(m map[string]any, key string) ([]any, bool) {
	a, ok := m[key].([]any)
	return a, ok
}
