// wgkeybot (not upstream).

package xrayconf

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

// The XHTTP upload cap (capXHTTPUpload, iOS, 2026-12-13): each case is
// prepared, and both the provider's config as delivered and the prepared one
// are built by Xray's own loader, so the effective values are the ones Xray
// reads — not the ones the JSON seems to say.

const xhttpOptions = `{"xhttp_max_post_bytes":262144,"xhttp_min_post_interval_ms":10}`

// xhttpServer is a server whose outbounds are given; outbound fragments are
// spliced into vless outbounds as their streamSettings.
func xhttpServer(streams ...string) string {
	var outs []string
	for i, s := range streams {
		outs = append(outs, fmt.Sprintf(`{"tag": "p%d", "protocol": "vless",
     "settings": {"vnext": [{"address": "10.0.0.1", "port": 443,
       "users": [{"id": "`+testUUID+`", "encryption": "none"}]}]},
     "streamSettings": %s}`, i, s))
	}
	return `[{"remarks": "X",
  "inbounds": [{"tag": "socks", "port": 10808, "protocol": "socks"}],
  "outbounds": [` + strings.Join(outs, ",") + `, {"tag": "direct", "protocol": "freedom"}]}]`
}

const realityFields = `"security": "reality", "realitySettings": {"serverName": "www.example.com", "fingerprint": "chrome",
  "publicKey": "` + testPublicKey + `", "shortId": "` + testShortID + `"}`

// builtXHTTP loads cfg into Xray (and core.New) and returns, per outbound,
// the effective scMaxEachPostBytes and scMinPostsIntervalMs of its XHTTP
// transport, nil for an outbound that is not XHTTP.
func builtXHTTP(t *testing.T, cfg []byte) [][4]int32 {
	t.Helper()
	pb, err := serial.LoadJSONConfig(strings.NewReader(string(cfg)))
	if err != nil {
		t.Fatalf("Xray refuses the config: %v", err)
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	inst.Close()
	var out [][4]int32
	for _, o := range pb.Outbound {
		m, err := o.SenderSettings.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		ss := m.(*proxyman.SenderConfig).GetStreamSettings()
		if ss == nil || ss.ProtocolName != "splithttp" {
			out = append(out, [4]int32{-1, -1, -1, -1})
			continue
		}
		s, err := ss.GetTransportSettingsFor("splithttp")
		if err != nil {
			t.Fatal(err)
		}
		c := s.(*splithttp.Config)
		p, i := c.GetNormalizedScMaxEachPostBytes(), c.GetNormalizedScMinPostsIntervalMs()
		out = append(out, [4]int32{p.From, p.To, i.From, i.To})
	}
	return out
}

// asDelivered is the body's first config as the provider wrote it, for Xray.
func asDelivered(t *testing.T, body string) []byte {
	t.Helper()
	var raw []json.RawMessage
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		t.Fatal(err)
	}
	return raw[0]
}

func prepareXHTTP(t *testing.T, body, optionsJSON string) (map[string]any, Result) {
	t.Helper()
	var res Result
	if err := json.Unmarshal([]byte(PrepareJSON(body, 0, optionsJSON)), &res); err != nil {
		t.Fatal(err)
	}
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(res.Config), &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg, res
}

func streamOf(t *testing.T, cfg map[string]any, i int) map[string]any {
	t.Helper()
	o := cfg["outbounds"].([]any)[i].(map[string]any)
	return o["streamSettings"].(map[string]any)
}

func TestXHTTPUploadCap(t *testing.T) {
	const capped, def = 262144, 1000000
	for _, c := range []struct {
		name, stream string
		before       [4]int32 // effective as delivered: post from/to, interval from/to
		after        [4]int32 // effective as prepared
		report       XHTTPUploadCap
		// xs, when set, is the xhttpSettings (or what key names) expected
		key, xs string
	}{
		{name: "absent",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x"}}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{capped, capped, 10, 10},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{30, 10}},
			key:    "xhttpSettings", xs: `{"path": "/x", "scMaxEachPostBytes": 262144, "scMinPostsIntervalMs": 10}`},
		{name: "number, packet-up",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x", "mode": "packet-up", "scMaxEachPostBytes": 1000000, "scMinPostsIntervalMs": 30}}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{capped, capped, 10, 10},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{30, 10}}},
		{name: "number already smaller: nothing changes, not even the interval",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x", "scMaxEachPostBytes": 100000, "scMinPostsIntervalMs": 50}}`,
			before: [4]int32{100000, 100000, 50, 50}, after: [4]int32{100000, 100000, 50, 50},
			report: XHTTPUploadCap{0, 0, WasNow{100000, 100000}, WasNow{}},
			key:    "xhttpSettings", xs: `{"path": "/x", "scMaxEachPostBytes": 100000, "scMinPostsIntervalMs": 50}`},
		{name: "number equal to the option",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x", "scMaxEachPostBytes": 262144}}`,
			before: [4]int32{capped, capped, 30, 30}, after: [4]int32{capped, capped, 30, 30},
			report: XHTTPUploadCap{0, 0, WasNow{capped, capped}, WasNow{}}},
		{name: "range above the option on both ends",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x", "scMaxEachPostBytes": "500000-1000000", "scMinPostsIntervalMs": "20-50"}}`,
			before: [4]int32{500000, def, 20, 50}, after: [4]int32{capped, capped, 10, 10},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{50, 10}},
			key:    "xhttpSettings", xs: `{"path": "/x", "scMaxEachPostBytes": 262144, "scMinPostsIntervalMs": 10}`},
		{name: "range across the option; interval from 0 (no wait) stays",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x", "scMaxEachPostBytes": "100000-1000000", "scMinPostsIntervalMs": "0-50"}}`,
			before: [4]int32{100000, def, 0, 50}, after: [4]int32{100000, capped, 0, 50},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{0, 0}},
			key:    "xhttpSettings", xs: `{"path": "/x", "scMaxEachPostBytes": "100000-262144", "scMinPostsIntervalMs": "0-50"}`},
		{name: "reversed range, interval range across the option",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x", "scMaxEachPostBytes": "1000000-100000", "scMinPostsIntervalMs": "5-40"}}`,
			before: [4]int32{100000, def, 5, 40}, after: [4]int32{100000, capped, 5, 10},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{40, 10}}},
		{name: "interval already below the option is never raised",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x", "scMinPostsIntervalMs": 5}}`,
			before: [4]int32{def, def, 5, 5}, after: [4]int32{capped, capped, 5, 5},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{5, 5}}},
		{name: "string number",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x", "scMaxEachPostBytes": "1000000"}}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{capped, capped, 10, 10},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{30, 10}}},
		{name: "in extra: Xray reads extra alone, the outer value is never read",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x", "scMaxEachPostBytes": 100000,
			  "extra": {"scMaxEachPostBytes": 1000000, "scMinPostsIntervalMs": 30, "xPaddingBytes": "100-1000"}}}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{capped, capped, 10, 10},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{30, 10}},
			key:    "xhttpSettings", xs: `{"path": "/x", "scMaxEachPostBytes": 100000,
			  "extra": {"scMaxEachPostBytes": 262144, "scMinPostsIntervalMs": 10, "xPaddingBytes": "100-1000"}}`},
		{name: "extra without the keys hides a small outer value",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x", "scMaxEachPostBytes": 50000, "scMinPostsIntervalMs": 100,
			  "extra": {"xPaddingBytes": "100-1000"}}}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{capped, capped, 10, 10},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{30, 10}},
			key:    "xhttpSettings", xs: `{"path": "/x", "scMaxEachPostBytes": 50000, "scMinPostsIntervalMs": 100,
			  "extra": {"xPaddingBytes": "100-1000", "scMaxEachPostBytes": 262144, "scMinPostsIntervalMs": 10}}`},
		{name: "extra null still replaces the settings",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x", "scMaxEachPostBytes": 50000, "extra": null}}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{capped, capped, 10, 10},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{30, 10}},
			key:    "xhttpSettings", xs: `{"path": "/x", "scMaxEachPostBytes": 50000,
			  "extra": {"scMaxEachPostBytes": 262144, "scMinPostsIntervalMs": 10}}`},
		{name: "mode in extra is not read; the outer stream-up is",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x", "mode": "stream-up", "extra": {"mode": "packet-up"}}}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{def, def, 30, 30},
			report: XHTTPUploadCap{0, 1, WasNow{}, WasNow{}}},
		{name: "xhttpSettings wins over splithttpSettings",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x"}, "splithttpSettings": {"path": "/s", "scMaxEachPostBytes": 50000}}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{capped, capped, 10, 10},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{30, 10}}},
		{name: "null xhttpSettings: splithttpSettings is read",
			stream: `{"network": "splithttp", "xhttpSettings": null, "splithttpSettings": {"path": "/s", "scMaxEachPostBytes": "800000-900000"}}`,
			before: [4]int32{800000, 900000, 30, 30}, after: [4]int32{capped, capped, 10, 10},
			report: XHTTPUploadCap{1, 0, WasNow{900000, capped}, WasNow{30, 10}},
			key:    "splithttpSettings", xs: `{"path": "/s", "scMaxEachPostBytes": 262144, "scMinPostsIntervalMs": 10}`},
		{name: "keys in other spellings",
			stream: `{"Network": "XHTTP", "XhttpSettings": {"path": "/x", "ScMaxEachPostBytes": 1000000}}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{capped, capped, 10, 10},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{30, 10}},
			key:    "xhttpSettings", xs: `{"path": "/x", "scMaxEachPostBytes": 262144, "scMinPostsIntervalMs": 10}`},
		{name: "method is read before network",
			stream: `{"method": "xhttp", "network": "raw", "xhttpSettings": {"path": "/x"}}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{capped, capped, 10, 10},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{30, 10}}},
		{name: "stream-one",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x", "mode": "stream-one"}}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{def, def, 30, 30},
			report: XHTTPUploadCap{0, 1, WasNow{}, WasNow{}}},
		{name: "auto with REALITY dials stream-one",
			stream: `{"network": "xhttp", ` + realityFields + `, "xhttpSettings": {"path": "/x", "mode": "auto"}}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{def, def, 30, 30},
			report: XHTTPUploadCap{0, 1, WasNow{}, WasNow{}}},
		{name: "packet-up with REALITY",
			stream: `{"network": "xhttp", ` + realityFields + `, "xhttpSettings": {"path": "/x", "mode": "packet-up"}}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{capped, capped, 10, 10},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{30, 10}}},
		{name: "no settings object: Xray's zero config, left alone",
			stream: `{"network": "xhttp"}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{def, def, 30, 30},
			report: XHTTPUploadCap{}},
		{name: "downloadSettings is not touched",
			stream: `{"network": "xhttp", "xhttpSettings": {"path": "/x", "downloadSettings": {"address": "192.0.2.2", "port": 443,
			  "network": "xhttp", "xhttpSettings": {"path": "/d", "scMaxEachPostBytes": 1000000}}}}`,
			before: [4]int32{def, def, 30, 30}, after: [4]int32{capped, capped, 10, 10},
			report: XHTTPUploadCap{1, 0, WasNow{def, capped}, WasNow{30, 10}},
			key:    "xhttpSettings", xs: `{"path": "/x", "scMaxEachPostBytes": 262144, "scMinPostsIntervalMs": 10,
			  "downloadSettings": {"address": "192.0.2.2", "port": 443,
			  "network": "xhttp", "xhttpSettings": {"path": "/d", "scMaxEachPostBytes": 1000000}}}`},
		{name: "not XHTTP",
			stream: `{"network": "raw", "xhttpSettings": {"path": "/x"}}`,
			before: [4]int32{-1, -1, -1, -1}, after: [4]int32{-1, -1, -1, -1},
			report: XHTTPUploadCap{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			body := xhttpServer(c.stream)
			if got := builtXHTTP(t, asDelivered(t, body))[0]; got != c.before {
				t.Fatalf("as delivered Xray reads %v, the case says %v", got, c.before)
			}
			cfg, res := prepareXHTTP(t, body, xhttpOptions)
			if got := builtXHTTP(t, []byte(res.Config))[0]; got != c.after {
				t.Errorf("prepared, Xray reads %v, want %v", got, c.after)
			}
			if res.XHTTPUpload == nil || *res.XHTTPUpload != c.report {
				t.Errorf("report %+v, want %+v", res.XHTTPUpload, c.report)
			}
			if c.key != "" {
				sameJSON(t, c.xs, streamOf(t, cfg, 0)[c.key])
			}
		})
	}
}

// Without the option nothing changes and the answer has no xhttp_upload; the
// interval alone does nothing either.
func TestXHTTPUploadCapOff(t *testing.T) {
	body := xhttpServer(`{"network": "xhttp", "xhttpSettings": {"path": "/x", "scMaxEachPostBytes": 1000000}}`)
	for _, opts := range []string{``, `{}`, `{"xhttp_max_post_bytes":0,"xhttp_min_post_interval_ms":10}`, `{"xhttp_max_post_bytes":-1}`} {
		cfg, res := prepareXHTTP(t, body, opts)
		if res.XHTTPUpload != nil {
			t.Errorf("%s: report %+v", opts, res.XHTTPUpload)
		}
		if strings.Contains(PrepareJSON(body, 0, opts), "xhttp_upload") {
			t.Errorf("%s: xhttp_upload in the answer", opts)
		}
		sameJSON(t, `{"path": "/x", "scMaxEachPostBytes": 1000000}`, streamOf(t, cfg, 0)["xhttpSettings"])
	}
}

// Passed but nothing to match: the field is there, with zeros.
func TestXHTTPUploadReportZeros(t *testing.T) {
	body := xhttpServer(`{"network": "raw"}`)
	out := PrepareJSON(body, 0, xhttpOptions)
	if !strings.Contains(out, `"xhttp_upload":{"outbounds_changed":0,"outbounds_stream_mode":0,"post_bytes":{"was":0,"now":0},"interval_ms":{"was":0,"now":0}}`) {
		t.Errorf("answer %s", out)
	}
}

// Several outbounds: counts add up, was/now are the largest, and the
// provider's maps (the decoded body) are not written into.
func TestXHTTPUploadSeveralOutbounds(t *testing.T) {
	body := xhttpServer(
		`{"network": "xhttp", "xhttpSettings": {"path": "/a", "scMaxEachPostBytes": 500000, "scMinPostsIntervalMs": 20}}`,
		`{"network": "xhttp", "xhttpSettings": {"path": "/b", "mode": "stream-up"}}`,
		`{"network": "xhttp", "xhttpSettings": {"path": "/c", "scMaxEachPostBytes": 100000}}`,
		`{"network": "xhttp", "xhttpSettings": {"path": "/d"}}`,
	)
	configs, err := splitSubscription([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	before, _ := marshal(configs[0])
	out, rep, err := rewrite(configs[0], ParseOptions(`{"xhttp_max_post_bytes":200000,"xhttp_min_post_interval_ms":10}`))
	if err != nil {
		t.Fatal(err)
	}
	if after, _ := marshal(configs[0]); string(after) != string(before) {
		t.Error("the provider's config was written into")
	}
	want := XHTTPUploadCap{OutboundsChanged: 2, OutboundsStreamMode: 1, PostBytes: WasNow{def1M, 200000}, IntervalMs: WasNow{30, 10}}
	if rep.xhttpUpload == nil || *rep.xhttpUpload != want {
		t.Errorf("report %+v, want %+v", rep.xhttpUpload, want)
	}
	got := builtXHTTP(t, out)
	for i, w := range [][4]int32{{200000, 200000, 10, 10}, {def1M, def1M, 30, 30}, {100000, 100000, 30, 30}, {200000, 200000, 10, 10}, {-1, -1, -1, -1}} {
		if got[i] != w {
			t.Errorf("outbound %d: Xray reads %v, want %v", i, got[i], w)
		}
	}
}

const def1M = xhttpDefaultMaxPostBytes

// A value Xray refuses is left for Xray to refuse: no change, no count.
func TestXHTTPUploadUnreadable(t *testing.T) {
	for _, v := range []string{`1e6`, `"big"`, `true`, `1000000.5`} {
		cfg, res := prepareXHTTP(t, xhttpServer(`{"network": "xhttp", "xhttpSettings": {"path": "/x", "scMaxEachPostBytes": `+v+`}}`), xhttpOptions)
		if res.XHTTPUpload == nil || *res.XHTTPUpload != (XHTTPUploadCap{}) {
			t.Errorf("%s: report %+v", v, res.XHTTPUpload)
		}
		sameJSON(t, `{"path": "/x", "scMaxEachPostBytes": `+v+`}`, streamOf(t, cfg, 0)["xhttpSettings"])
	}
}

func TestParseInt32RangeLikeXray(t *testing.T) {
	for _, c := range []struct {
		in       string
		from, to int32
		ok       bool
	}{
		{`5`, 5, 5, true}, {`"5"`, 5, 5, true}, {`"10-20"`, 10, 20, true}, {`"20-10"`, 10, 20, true},
		{`"-5-10"`, -5, 10, true}, {`"-10--5"`, -10, -5, true}, {`""`, 0, 0, true}, {`null`, 0, 0, true},
		{`" 5"`, 0, 0, false}, {`"5-"`, 0, 0, false}, {`1.5`, 0, 0, false}, {`{}`, 0, 0, false},
	} {
		v, err := decode([]byte(`{"k": ` + c.in + `}`))
		if err != nil {
			t.Fatal(err)
		}
		from, to, ok := readInt32Range(v.(map[string]any), "k")
		if ok != c.ok || (ok && (from != c.from || to != c.to)) {
			t.Errorf("%s: %d %d %v, want %d %d %v", c.in, from, to, ok, c.from, c.to, c.ok)
		}
	}
}
