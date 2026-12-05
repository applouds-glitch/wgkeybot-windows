/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wgkeybot/windows/pkg/dnstun"
)

// From Android api_route_test.go / ApiRouteTest.kt (96161dda) and iOS
// api_route_test.go, on the app's chain rather than the credential fetch
// (Windows has none). No test of api= in ab.txt: Windows has no override.
//
// The tests never print a URL of the mirror or a tunnel config: both hold what
// the source keeps masked.

const testAPIOrigin = "https://api.test"

func TestAPIDirectWays(t *testing.T) {
	p, m := apiWayPrimary, apiWayMirror
	if got := apiDirectWays(false); !slices.Equal(got, []apiWay{p, m}) {
		t.Errorf("unmarked: %v, want the API's address, then the mirror", got)
	}
	if got := apiDirectWays(true); !slices.Equal(got, []apiWay{m, p}) {
		t.Errorf("marked: %v, want the mirror first", got)
	}
}

// One failure of the API's own address puts the mirror first for a day; an
// answer from it lifts the mark at once (the user's call, 2026-12-05).
func TestAPIMirrorFirstMark(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	if apiMirrorFirst(dir, now) {
		t.Fatal("the mirror first with no mark")
	}
	apiNotePrimary(dir, false, now)
	if !apiMirrorFirst(dir, now.Add(time.Minute)) || !apiMirrorFirst(dir, now.Add(apiMirrorFirstFor-time.Second)) {
		t.Error("a fresh mark does not put the mirror first")
	}
	if apiMirrorFirst(dir, now.Add(apiMirrorFirstFor)) {
		t.Error("the mark outlived apiMirrorFirstFor")
	}
	// The clock moved back past the mark.
	if apiMirrorFirst(dir, now.Add(-time.Minute)) {
		t.Error("a mark from the future counts")
	}
	apiNotePrimary(dir, true, now)
	if apiMirrorFirst(dir, now) {
		t.Error("an answer did not lift the mark")
	}
	if _, err := os.Stat(filepath.Join(dir, apiRouteFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file stayed: %v", err)
	}

	// A file this build cannot read puts nothing first; Android's and iOS's
	// own format reads.
	for _, bad := range []string{"", "not json", `{"v":2,"primary_failed_ms":1}`, `{"v":1}`} {
		os.WriteFile(filepath.Join(dir, apiRouteFileName), []byte(bad), 0o600)
		if apiMirrorFirst(dir, now) {
			t.Errorf("%q put the mirror first", bad)
		}
	}
	os.WriteFile(filepath.Join(dir, apiRouteFileName), []byte(`{"v":1,"primary_failed_ms":1765000000123}`), 0o600)
	if !apiMirrorFirst(dir, time.UnixMilli(1765000000123).Add(time.Hour)) {
		t.Error("the other apps' mark does not read")
	}

	// No folder: nothing is kept, nothing breaks.
	apiNotePrimary("", false, now)
	if apiMirrorFirst("", now) {
		t.Error("a mark without a folder")
	}
}

// An import and a refresh fail together: each one's mark lands (before the
// lock, the second rename of the shared temp file found nothing; the Pixel,
// 2026-12-05).
func TestAPIMarksWrittenAtOnceAllLand(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := apiWriteMark(dir, false, time.Now()); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if !apiMirrorFirst(dir, time.Now()) {
		t.Error("no mark after concurrent failures")
	}
	if lifted, err := apiWriteMark(dir, true, time.Now()); !lifted || err != nil {
		t.Errorf("lift: %v, %v", lifted, err)
	}
	if lifted, err := apiWriteMark(dir, true, time.Now()); lifted || err != nil {
		t.Errorf("lift with no mark: %v, %v", lifted, err)
	}
}

// Android DnsTunnelFallbackTest: link-local and scoped DNS servers are left
// out, and so are loopback and unspecified ones; each server comes once.
func TestAPIUsableResolvers(t *testing.T) {
	got := apiUsableResolvers([]string{
		"192.168.1.1", " 192.168.1.1 ", "127.0.0.1", "0.0.0.0", "169.254.1.1",
		"fe80::1%12", "::1", "2001:db8::53%3", "::ffff:10.0.0.1", "not an address", "",
	})
	want := []string{"192.168.1.1", "2001:db8::53", "10.0.0.1"}
	if !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// apiFake is the network as a test tells it: what each way answers (nil: no
// answer at all), the ways asked in order, and our tunnel's state.
type apiFake struct {
	t       *testing.T
	primary *int
	mirror  *int
	ours    *int // through our tunnel
	tunnel  *int // the DNS tunnel
	state   []APIOurTunnel
	asked   []string
	cfg     dnstun.Config
	target  string
}

func code(c int) *int { return &c }

func (f *apiFake) answer(way string, c *int) (int, []byte, error) {
	f.asked = append(f.asked, way)
	if c == nil {
		return 0, nil, errors.New("dial tcp: i/o timeout")
	}
	return *c, []byte(`{"from":"` + way + `"}`), nil
}

func (f *apiFake) direct(_ context.Context, target string, _ map[string]string) (int, []byte, error) {
	switch {
	case strings.HasPrefix(target, testAPIOrigin+"/"):
		return f.answer("direct", f.primary)
	case strings.HasPrefix(target, apiMirrorBase()+"/"):
		return f.answer("mirror", f.mirror)
	}
	f.t.Error("asked an address neither the API's nor the mirror's")
	return 0, nil, errors.New("unknown address")
}

// ourTunnel answers from state, one entry per question; the last one stays.
func (f *apiFake) ourTunnel() APIOurTunnel {
	if len(f.state) == 0 {
		return APIOurTunnel{Physical: true}
	}
	st := f.state[0]
	if len(f.state) > 1 {
		f.state = f.state[1:]
	}
	if st.Through != nil {
		st.Through = func(_ context.Context, target string, _ map[string]string) (int, []byte, error) {
			if target != testAPIOrigin+"/api/v1/config" {
				f.t.Error("our tunnel asked another address than the API's own")
			}
			return f.answer("our tunnel", f.ours)
		}
	}
	return st
}

func (f *apiFake) client(dir string) *APIClient {
	return &APIClient{
		Primary:   testAPIOrigin,
		Dir:       dir,
		Direct:    f.direct,
		OurTunnel: f.ourTunnel,
		Resolvers: func() []string { return []string{"fe80::1%4", "192.0.2.53"} },
		dnsTunnel: func(_ context.Context, cfg dnstun.Config, target string, _ map[string]string) (dnstun.Response, error) {
			f.asked = append(f.asked, "dns tunnel")
			f.cfg, f.target = cfg, target
			if f.tunnel == nil {
				return dnstun.Response{}, errors.New("dnstun: no session")
			}
			return dnstun.Response{Status: *f.tunnel, Body: []byte(`{"from":"dns tunnel"}`), Transport: "udp"}, nil
		},
	}
}

func requireMirror(t *testing.T) {
	t.Helper()
	host, err := dnstun.BuiltinMirror()
	if err != nil || apiMirrorBase() != "https://"+host {
		t.Fatal("no mirror built in")
	}
}

// The API's address answers: nothing else is asked, and the answer lifts a
// mark left from a whitelisted network.
func TestAPIAnswerAtItsOwnAddress(t *testing.T) {
	requireMirror(t)
	dir := t.TempDir()
	f := &apiFake{t: t, primary: code(200)}
	ans, err := f.client(dir).Get(context.Background(), "/api/v1/config", nil)
	if err != nil || ans.Status != 200 || ans.Way != "direct" || !slices.Equal(f.asked, []string{"direct"}) {
		t.Fatalf("%+v, %v, asked %v", ans, err, f.asked)
	}

	apiNotePrimary(dir, false, time.Now())
	f.asked = nil
	if _, err := f.client(dir).Get(context.Background(), "/api/v1/config", nil); err != nil {
		t.Fatal(err)
	}
	// Marked: the mirror first, and here it got nothing.
	if !slices.Equal(f.asked, []string{"mirror", "direct"}) {
		t.Errorf("asked %v", f.asked)
	}
	if apiMirrorFirst(dir, time.Now()) {
		t.Error("the API's address answered and the mark stayed")
	}
}

// A whitelist that drops the API's address but lets the CDN through: the
// mirror answers, the DNS tunnel is not started, and the next request asks the
// mirror first.
func TestAPIMirrorWhenTheAPIsAddressGetsNoAnswer(t *testing.T) {
	requireMirror(t)
	dir := t.TempDir()
	f := &apiFake{t: t, mirror: code(200)}
	ans, err := f.client(dir).Get(context.Background(), "/api/v1/config", nil)
	if err != nil || ans.Way != "mirror" || !slices.Equal(f.asked, []string{"direct", "mirror"}) {
		t.Fatalf("%+v, %v, asked %v", ans, err, f.asked)
	}
	if !apiMirrorFirst(dir, time.Now()) {
		t.Error("no mark after the API's address got no answer")
	}
	f.asked = nil
	if _, err := f.client(dir).Get(context.Background(), "/api/v1/config", nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.asked, []string{"mirror"}) {
		t.Errorf("after the mark, asked %v", f.asked)
	}
}

// Any answer is the server's word: a 503 or a 401 at the mirror is not asked
// again through the DNS tunnel, and neither is a 404 at the API's address.
func TestAPIAnyAnswerIsFinal(t *testing.T) {
	requireMirror(t)
	for _, tc := range []struct {
		name            string
		primary, mirror *int
		want            int
		asked           []string
	}{
		{"503 at the mirror", nil, code(503), 503, []string{"direct", "mirror"}},
		{"401 at the mirror", nil, code(401), 401, []string{"direct", "mirror"}},
		{"404 at the API's address", code(404), code(200), 404, []string{"direct"}},
	} {
		f := &apiFake{t: t, primary: tc.primary, mirror: tc.mirror, tunnel: code(200)}
		ans, err := f.client(t.TempDir()).Get(context.Background(), "/api/v1/init/tok", nil)
		if err != nil || ans.Status != tc.want || !slices.Equal(f.asked, tc.asked) {
			t.Errorf("%s: %+v, %v, asked %v", tc.name, ans, err, f.asked)
		}
	}
}

// Neither address answers and our tunnel is down: the DNS tunnel, the
// network's own resolvers first, then the built-in ones; the tickets in the
// app's folder; the API's own address, which the tunnel's exit reaches.
func TestAPIDNSTunnelLast(t *testing.T) {
	requireMirror(t)
	dir := t.TempDir()
	f := &apiFake{t: t, tunnel: code(200)}
	ans, err := f.client(dir).Get(context.Background(), "/api/v1/config", nil)
	if err != nil || ans.Status != 200 || ans.Way != "DNS tunnel over udp" ||
		!slices.Equal(f.asked, []string{"direct", "mirror", "dns tunnel"}) {
		t.Fatalf("%+v, %v, asked %v", ans, err, f.asked)
	}
	if f.target != testAPIOrigin+"/api/v1/config" {
		t.Error("the DNS tunnel asked another address than the API's own")
	}
	if len(f.cfg.Resolvers) < 2 || f.cfg.Resolvers[0] != "192.0.2.53" {
		t.Error("the network's resolver does not come first, or the built-in ones do not follow")
	}
	if f.cfg.TicketFile != filepath.Join(dir, dnstunTicketFileName) {
		t.Errorf("tickets in %q", f.cfg.TicketFile)
	}
	if len(f.cfg.Domains) == 0 {
		t.Error("the built-in server was not taken")
	}
	if !apiMirrorFirst(dir, time.Now()) {
		t.Error("no mark after the API's address got no answer")
	}
}

// No way answers: the caller gets the first way's failure — its kind picks
// what the user reads — not the DNS tunnel's.
func TestAPIUnreachableCarriesTheFirstFailure(t *testing.T) {
	requireMirror(t)
	f := &apiFake{t: t}
	_, err := f.client(t.TempDir()).Get(context.Background(), "/api/v1/config", nil)
	var unreachable *APIUnreachableError
	if !errors.As(err, &unreachable) || err.Error() != "dial tcp: i/o timeout" ||
		!slices.Equal(f.asked, []string{"direct", "mirror", "dns tunnel"}) {
		t.Fatalf("%v, asked %v", err, f.asked)
	}
}

// Our tunnel up in VPN mode (the rule of Android f6d0b5a0): both addresses
// through it, never the DNS tunnel, and no mark — the request went into the
// tunnel, not over the physical network.
func TestAPIWithOurVPNUpNoDNSTunnelNoMark(t *testing.T) {
	requireMirror(t)
	dir := t.TempDir()
	f := &apiFake{t: t, tunnel: code(200), state: []APIOurTunnel{{Up: true}}}
	_, err := f.client(dir).Get(context.Background(), "/api/v1/config", nil)
	var unreachable *APIUnreachableError
	if !errors.As(err, &unreachable) || !slices.Equal(f.asked, []string{"direct", "mirror"}) {
		t.Fatalf("%v, asked %v", err, f.asked)
	}
	if apiMirrorFirst(dir, time.Now()) {
		t.Error("a request into our tunnel marked the API's address")
	}

	// And an answer through it does not lift a mark either.
	apiNotePrimary(dir, false, time.Now())
	f = &apiFake{t: t, primary: code(200), mirror: code(200), state: []APIOurTunnel{{Up: true}}}
	if _, err := f.client(dir).Get(context.Background(), "/api/v1/config", nil); err != nil {
		t.Fatal(err)
	}
	if !apiMirrorFirst(dir, time.Now()) {
		t.Error("an answer through our tunnel lifted the mark")
	}
}

// A connect that takes our tunnel up during the direct requests' wait: no DNS
// tunnel after them, and no mark from a failure that may have gone into it.
func TestAPIOurTunnelRisingDuringTheWait(t *testing.T) {
	requireMirror(t)
	dir := t.TempDir()
	f := &apiFake{t: t, tunnel: code(200), state: []APIOurTunnel{{Physical: true}, {Up: true}}}
	if _, err := f.client(dir).Get(context.Background(), "/api/v1/config", nil); err == nil {
		t.Fatal("an answer from nowhere")
	}
	if !slices.Equal(f.asked, []string{"direct", "mirror"}) {
		t.Errorf("asked %v", f.asked)
	}
	if apiMirrorFirst(dir, time.Now()) {
		t.Error("marked after our tunnel came up")
	}
}

// SOCKS mode, our tunnel up: through its netstack first. It answers: nothing
// else is asked. It does not: the API's address and the mirror over the
// physical network — which the system's traffic still takes, so their failure
// marks — and never the DNS tunnel.
func TestAPIWithOurSOCKSUpThroughItThenDirect(t *testing.T) {
	requireMirror(t)
	dir := t.TempDir()
	// Through only has to be there: apiFake.ourTunnel puts its own in.
	socks := APIOurTunnel{Up: true, Physical: true, Through: func(context.Context, string, map[string]string) (int, []byte, error) {
		return 0, nil, errors.New("not the fake's")
	}}
	f := &apiFake{t: t, ours: code(200), primary: code(200), state: []APIOurTunnel{socks}}
	ans, err := f.client(dir).Get(context.Background(), "/api/v1/config", nil)
	if err != nil || ans.Way != "our tunnel" || !slices.Equal(f.asked, []string{"our tunnel"}) {
		t.Fatalf("%+v, %v, asked %v", ans, err, f.asked)
	}

	f = &apiFake{t: t, mirror: code(200), tunnel: code(200), state: []APIOurTunnel{socks}}
	ans, err = f.client(dir).Get(context.Background(), "/api/v1/config", nil)
	if err != nil || ans.Way != "mirror" || !slices.Equal(f.asked, []string{"our tunnel", "direct", "mirror"}) {
		t.Fatalf("%+v, %v, asked %v", ans, err, f.asked)
	}
	if !apiMirrorFirst(dir, time.Now()) {
		t.Error("no mark after the API's address got no answer over the physical network")
	}

	f = &apiFake{t: t, tunnel: code(200), state: []APIOurTunnel{socks}}
	_, err = f.client(dir).Get(context.Background(), "/api/v1/config", nil)
	if err == nil || !slices.Equal(f.asked, []string{"our tunnel", "mirror", "direct"}) {
		t.Fatalf("%v, asked %v", err, f.asked)
	}
}

// A request cancelled during the wait says nothing about the network: no
// mark, no DNS tunnel, and the caller gets the cancellation.
func TestAPICancelledLeavesNoMark(t *testing.T) {
	requireMirror(t)
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	f := &apiFake{t: t, tunnel: code(200)}
	c := f.client(dir)
	c.Direct = func(context.Context, string, map[string]string) (int, []byte, error) {
		f.asked = append(f.asked, "direct")
		cancel()
		return 0, nil, context.Canceled
	}
	if _, err := c.Get(ctx, "/api/v1/config", nil); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
	if !slices.Equal(f.asked, []string{"direct"}) || apiMirrorFirst(dir, time.Now()) {
		t.Errorf("asked %v, marked %v", f.asked, apiMirrorFirst(dir, time.Now()))
	}
}

// A way that hangs is given up after its bound, and says so: the user reads
// "no answer", not a context's deadline.
func TestAPIDirectRequestBounded(t *testing.T) {
	requireMirror(t)
	prev := apiDirectTimeout
	apiDirectTimeout = 50 * time.Millisecond
	t.Cleanup(func() { apiDirectTimeout = prev })
	f := &apiFake{t: t}
	c := f.client(t.TempDir())
	c.Direct = func(ctx context.Context, _ string, _ map[string]string) (int, []byte, error) {
		<-ctx.Done()
		return 0, nil, ctx.Err()
	}
	start := time.Now()
	_, err := c.Get(context.Background(), "/api/v1/config", nil)
	if !errors.Is(err, ErrAPINoAnswer) || strings.Contains(err.Error(), "deadline") {
		t.Errorf("got %v", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("took %v", took)
	}
}

// The mirror's failures do not name it: they reach the log and the error the
// user reads.
func TestAPIMirrorErrorsDoNotNameIt(t *testing.T) {
	requireMirror(t)
	host, _ := dnstun.BuiltinMirror()
	dir := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "api.log")
	SetLogFilePath(logPath)
	t.Cleanup(func() { SetLogFilePath("") })

	apiNotePrimary(dir, false, time.Now()) // the mirror first: its error is the one returned
	f := &apiFake{t: t}
	c := f.client(dir)
	c.Direct = func(_ context.Context, target string, _ map[string]string) (int, []byte, error) {
		u, _ := url.Parse(target)
		return 0, nil, errors.New("dial tcp: lookup " + strings.ToUpper(u.Hostname()) + ": no such host")
	}
	_, err := c.Get(context.Background(), "/api/v1/config", nil)
	if err == nil {
		t.Fatal("an answer from nowhere")
	}
	if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(host)) {
		t.Error("the returned error names the mirror's host")
	}
	if !strings.Contains(err.Error(), "lookup <mirror>:") {
		t.Error("the returned error is not the mirror's, with its host masked")
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(strings.ToLower(string(b)), strings.ToLower(host)) {
		t.Error("the log names the mirror's host")
	}
}

// The init path carries the user's token: the log names the path without it.
func TestAPILogKeepsTheInitTokenOut(t *testing.T) {
	requireMirror(t)
	const token = "SECRET-INIT-TOKEN"
	logPath := filepath.Join(t.TempDir(), "api.log")
	SetLogFilePath(logPath)
	t.Cleanup(func() { SetLogFilePath("") })
	f := &apiFake{t: t, tunnel: code(404)}
	if _, err := f.client(t.TempDir()).Get(context.Background(), "/api/v1/init/"+token, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), token) {
		t.Error("the log has the token")
	}
	if !strings.Contains(string(b), "GET /api/v1/init/…") {
		t.Error("the log does not name the path")
	}
}
