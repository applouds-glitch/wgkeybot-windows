// wgkeybot (not upstream).

package xrayconf

// ── XHTTP packet-up upload size (iOS) ────────────────────────────────────────
//
// iOS-side divergence from the Android copy of this package and from the Happ
// client, owner's decision 2026-12-13, Debug build first; off unless the app
// passes xhttp_max_post_bytes. Happ runs a server's XHTTP settings as they
// are and, per the owner, simply loses the VPN on the same upload; here the
// extension would be killed at its 50 MB jetsam limit. On the device, a
// speed-test upload at 210–260 Mbit/s through a VLESS XHTTP packet-up server
// grew the footprint by 20–28 MB within seconds, and at 16:44 iOS killed the
// extension at a 49.7 MB peak. The heap at a burst: ~10.5 MB of POST bodies
// (splithttp Config.FillPacketRequest copies each chunk, up to
// scMaxEachPostBytes, default 1 000 000 bytes, and the body stays until the
// server answers; the dialer's upload loop starts a POST per chunk, paced only
// by scMinPostsIntervalMs, default 30 ms) and ~11 MB of 8 KiB buffers (the
// session's upload pipe, sized by scMaxEachPostBytes, and the tun's queues).
// The kernel's send queue was ~0 then: what waits is in Go's heap. On the host
// (pkg/xray upload_repro_darwin_test.go, 8 uploads at 200 Mbit/s) the default
// held 23–26 MiB live; 256 KiB POSTs ~11 MiB, but one connection reached only
// ~70 Mbit/s; 256 KiB with a 10 ms interval ~11 MiB with one connection at
// 136–181 Mbit/s. The app passes those two: xhttp_max_post_bytes 262144 and
// xhttp_min_post_interval_ms 10.
//
// What changes, per outbound whose stream network is xhttp or splithttp (or
// whose "method", which this Xray reads before "network", is) and whose
// upload is packet-up:
//   - scMaxEachPostBytes becomes min(the config's, the option): absent is
//     Xray's default 1 000 000; a range "from-to" has both ends capped. Never
//     raised.
//   - Only where that lowered it, scMinPostsIntervalMs becomes min(the
//     config's, the option); absent is Xray's 30. Never raised, and a range
//     starting at 0 or below (Xray then does not wait at all) stays.
//   - Nothing else: xmux, padding and scMaxBufferedPosts stay the provider's.
//     A smaller POST is within what the server accepts (its hub refuses a
//     body only above its own scMaxEachPostBytes). Order: the upload loop
//     (splithttp dialer.go) waits until a POST's body is written to the
//     connection (httptrace WroteRequest) before it starts the next, so on
//     one connection the server gets them in order; they can overtake each
//     other only when xmux moves the session to another connection (every
//     600–900 requests by default), and then by about what the old
//     connection still had queued. The server's reorder window
//     (scMaxBufferedPosts, 30 POSTs; upload_queue.go "packet queue is too
//     large") is far above that, though 30 POSTs of 256 KiB are a quarter of
//     the bytes 30 of 1 MB were: a stall of the old connection at that moment
//     trips it 4 times sooner.
//
// Where Xray reads them (infra/conf transport_internet.go, transport_method.go
// SplitHTTPConfig.Build): xhttpSettings when it is not null, otherwise
// splithttpSettings; and inside it, when "extra" is there at all (null
// included), every setting but host, path and mode comes from extra alone —
// the outer scMaxEachPostBytes is then never read. So the keys are written in
// extra when it is present and next to path otherwise; the place Xray does not
// read is left as it was.
//
// Packet-up: mode packet-up, or auto/absent unless the security is REALITY
// (the dialer then uses stream-one, or stream-up with downloadSettings).
// stream-up and stream-one carry the upload in one long request and are only
// counted. An outbound with no XHTTP settings object at all runs Xray's
// zero-valued transport config, which a written object would not reproduce
// (Build fills defaults the zero config lacks), so it is left alone too.
// downloadSettings is not touched: its xhttpSettings serve the download GET
// only; every upload request goes through the outer settings (splithttp
// dialer.go: PostPacket and stream-up use requestURL/httpClient).
//
// Result.XHTTPUpload is present whenever xhttp_max_post_bytes is passed (zeros
// when no outbound matched) and absent otherwise: unlike fake_pool, which is
// absent when nothing changed, so the app can tell "passed, nothing to do"
// from "not passed".

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Xray's own values for absent settings (transport/internet/splithttp
// config.go GetNormalizedScMaxEachPostBytes, GetNormalizedScMinPostsIntervalMs).
const (
	xhttpDefaultMaxPostBytes = 1000000
	xhttpDefaultPostInterval = 30
)

// XHTTPUploadCap is what capXHTTPUpload did.
type XHTTPUploadCap struct {
	// OutboundsChanged: packet-up outbounds whose POST size was lowered.
	OutboundsChanged int `json:"outbounds_changed"`
	// OutboundsStreamMode: XHTTP outbounds left alone because they upload in
	// stream-up or stream-one.
	OutboundsStreamMode int `json:"outbounds_stream_mode"`
	// PostBytes: the largest effective scMaxEachPostBytes of the packet-up
	// outbounds before and after.
	PostBytes WasNow `json:"post_bytes"`
	// IntervalMs: the largest effective scMinPostsIntervalMs of the changed
	// outbounds before and after (0 for a range from 0: no wait).
	IntervalMs WasNow `json:"interval_ms"`
}

// WasNow is a value before and after a change.
type WasNow struct {
	Was int `json:"was"`
	Now int `json:"now"`
}

// capXHTTPUpload applies the options to cfg's outbounds in place (cfg is
// rewrite's copy; the provider's own maps are copied before they change). nil
// when xhttp_max_post_bytes is not passed.
func capXHTTPUpload(cfg map[string]any, opts Options) *XHTTPUploadCap {
	if opts.XHTTPMaxPostBytes <= 0 {
		return nil
	}
	report := &XHTTPUploadCap{}
	v, _ := getFold(cfg, "outbounds")
	list, ok := v.([]any)
	if !ok {
		return report
	}
	out := make([]any, len(list))
	copy(out, list)
	changed := false
	for i, e := range list {
		o, ok := e.(map[string]any)
		if !ok {
			continue
		}
		if no := capOutboundUpload(o, opts, report); no != nil {
			out[i] = no
			changed = true
		}
	}
	if changed {
		setFold(cfg, "outbounds", out)
	}
	return report
}

// capOutboundUpload returns the outbound with its upload capped, nil when it
// stays as it is.
func capOutboundUpload(o map[string]any, opts Options, report *XHTTPUploadCap) map[string]any {
	v, _ := getFold(o, "streamSettings")
	ss, ok := v.(map[string]any)
	if !ok || !isXHTTPStream(ss) {
		return nil
	}
	key := ""
	var xs map[string]any
	for _, k := range []string{"xhttpSettings", "splithttpSettings"} {
		if v, ok := getFold(ss, k); ok && v != nil {
			m, ok := v.(map[string]any)
			if !ok {
				return nil // Xray refuses it itself
			}
			key, xs = k, m
			break
		}
	}
	if xs == nil {
		return nil // Xray's zero-valued config: see the comment above
	}

	// The mode is the outer one's even with extra (Build copies it over).
	mode := ""
	if v, ok := getFold(xs, "mode"); ok && v != nil {
		s, ok := v.(string)
		if !ok {
			return nil
		}
		mode = s
	}
	switch mode {
	case "", "auto":
		if strings.EqualFold(stringFold(ss, "security"), "reality") {
			report.OutboundsStreamMode++
			return nil
		}
	case "packet-up":
	case "stream-up", "stream-one":
		report.OutboundsStreamMode++
		return nil
	default:
		return nil // Xray refuses the mode
	}

	var target map[string]any
	ev, inExtra := getFold(xs, "extra")
	if inExtra {
		switch t := ev.(type) {
		case nil:
			// extra: null still replaces the settings, with a zero config.
			target = map[string]any{}
		case map[string]any:
			target = shallowCopy(t)
		default:
			return nil // Xray refuses it
		}
	} else {
		target = shallowCopy(xs)
	}

	from, to, ok := readInt32Range(target, "scMaxEachPostBytes")
	if !ok {
		return nil
	}
	if to == 0 {
		from, to = xhttpDefaultMaxPostBytes, xhttpDefaultMaxPostBytes
	}
	report.PostBytes.Was = max(report.PostBytes.Was, int(to))
	limit := int32(min(opts.XHTTPMaxPostBytes, 1<<31-1))
	if to <= limit {
		report.PostBytes.Now = max(report.PostBytes.Now, int(to))
		return nil
	}
	ifrom, ito, ok := readInt32Range(target, "scMinPostsIntervalMs")
	if !ok {
		return nil // Xray refuses it; change nothing in an outbound it cannot build
	}

	from, to = min(from, limit), min(to, limit)
	writeInt32Range(target, "scMaxEachPostBytes", from, to)
	report.PostBytes.Now = max(report.PostBytes.Now, int(to))
	report.OutboundsChanged++

	if ito == 0 {
		ifrom, ito = xhttpDefaultPostInterval, xhttpDefaultPostInterval
	}
	was := postIntervalMax(ifrom, ito)
	now := was
	if opts.XHTTPMinPostIntervalMs > 0 {
		ilimit := int32(min(opts.XHTTPMinPostIntervalMs, 1<<31-1))
		if was > int(ilimit) {
			ifrom, ito = min(ifrom, ilimit), min(ito, ilimit)
			writeInt32Range(target, "scMinPostsIntervalMs", ifrom, ito)
			now = postIntervalMax(ifrom, ito)
		}
	}
	report.IntervalMs.Was = max(report.IntervalMs.Was, was)
	report.IntervalMs.Now = max(report.IntervalMs.Now, now)

	if inExtra {
		xs = shallowCopy(xs)
		setFold(xs, "extra", target)
	} else {
		xs = target
	}
	ss = shallowCopy(ss)
	setFold(ss, key, xs)
	o = shallowCopy(o)
	setFold(o, "streamSettings", ss)
	return o
}

// isXHTTPStream: the stream's transport is XHTTP as Xray reads it — "method"
// when it is not null, else "network", either "xhttp" or "splithttp" in any
// case (infra/conf TransportProtocol.Build).
func isXHTTPStream(ss map[string]any) bool {
	v, ok := getFold(ss, "method")
	if !ok || v == nil {
		v, _ = getFold(ss, "network")
	}
	s, _ := v.(string)
	switch strings.ToLower(s) {
	case "xhttp", "splithttp":
		return true
	}
	return false
}

// postIntervalMax is the longest wait between POSTs a range gives: the upload
// loop waits only when from is above 0 (splithttp dialer.go).
func postIntervalMax(from, to int32) int {
	if from <= 0 {
		return 0
	}
	return int(to)
}

// readInt32Range reads m[key] as Xray's Int32Range does (infra/conf
// common.go): an integer, a string "n" or "from-to" (negative ends allowed,
// the pair put in order), or absent, null or "" for 0. ok is false for
// anything Xray refuses.
func readInt32Range(m map[string]any, key string) (from, to int32, ok bool) {
	v, present := getFold(m, key)
	if !present || v == nil {
		return 0, 0, true
	}
	switch t := v.(type) {
	case json.Number:
		n, err := strconv.ParseInt(t.String(), 10, 32)
		if err != nil {
			return 0, 0, false
		}
		return int32(n), int32(n), true
	case string:
		l, r, err := parseRangeString(t)
		if err != nil {
			return 0, 0, false
		}
		from, to = int32(l), int32(r)
		if from > to {
			from, to = to, from
		}
		return from, to, true
	}
	return 0, 0, false
}

// parseRangeString is Xray's ParseRangeString (infra/conf common.go).
func parseRangeString(s string) (int, int, error) {
	if n, err := strconv.Atoi(s); err == nil {
		return n, n, nil
	}
	if s == "" {
		return 0, 0, nil
	}
	var pair []string
	if strings.HasPrefix(s, "-") {
		parts := strings.SplitN(s, "-", 3)
		if len(parts) == 3 {
			pair = []string{parts[0] + "-" + parts[1], parts[2]}
		}
	} else {
		pair = strings.SplitN(s, "-", 2)
	}
	if len(pair) == 2 {
		l, err := strconv.Atoi(pair[0])
		r, err2 := strconv.Atoi(pair[1])
		if err == nil && err2 == nil {
			return l, r, nil
		}
	}
	return 0, 0, fmt.Errorf("not a range")
}

// writeInt32Range writes a number when the ends meet, "from-to" otherwise.
func writeInt32Range(m map[string]any, key string, from, to int32) {
	if from == to {
		setFold(m, key, int(from))
		return
	}
	setFold(m, key, fmt.Sprintf("%d-%d", from, to))
}
