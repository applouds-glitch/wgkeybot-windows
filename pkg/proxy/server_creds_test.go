/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wgkeybot/windows/pkg/dnstun"
)

// Port of Android's server_creds_test.go. Windows: the ways to the server are
// the app's APIClient, here with every transport replaced (credsAPI); our
// tunnel is up once its WireGuard is (ourTunnelAttached).

// apiReply is one answer of the server's; nil where a way gets none.
type apiReply struct {
	status int
	body   string
}

func reply(status int, body string) *apiReply { return &apiReply{status, body} }

// credsAPI is our API as a credential fetch meets it. primary, mirror and
// tunnel answer over the physical network — the API's address, the mirror,
// the DNS tunnel — and ours through our tunnel: SOCKS mode's netstack, or, in
// VPN mode with WireGuard up, a plain dial, which goes into wintun.
type credsAPI struct {
	t                *testing.T
	primary, mirror  *apiReply
	ours, tunnel     *apiReply
	socks            bool // our tunnel in SOCKS mode; VPN mode otherwise
	noOutside        bool // VPN mode with no way past the tunnel
	busy             bool // the tray raises our tunnel, WireGuard not up yet
	onDirect         func()
	dir              string
	mu               sync.Mutex
	asked            []string
	headers          []map[string]string
	tunnelResolvers  []string
	tunnelTargetSeen string
}

func (f *credsAPI) answer(way string, h map[string]string, r *apiReply) (int, []byte, error) {
	f.mu.Lock()
	f.asked = append(f.asked, way)
	f.headers = append(f.headers, h)
	f.mu.Unlock()
	if r == nil {
		return 0, nil, errors.New("dial tcp: i/o timeout")
	}
	return r.status, []byte(r.body), nil
}

func (f *credsAPI) askedWays() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.asked)
}

// target names the address asked: the API's own, or the mirror.
func (f *credsAPI) target(target string) (mirror bool) {
	switch target {
	case testAPIOrigin + serverCredsPath:
		return false
	case apiMirrorBase() + serverCredsPath:
		return true
	}
	f.t.Errorf("asked an address neither the API's nor the mirror's for the credentials")
	return false
}

// direct is a plain dial: over the physical network, or into wintun with our
// VPN's WireGuard up.
func (f *credsAPI) direct(_ context.Context, target string, h map[string]string) (int, []byte, error) {
	if f.onDirect != nil {
		f.onDirect()
	}
	mirror := f.target(target)
	if ourTunnelAttached() && !f.socks {
		if mirror {
			return f.answer("our tunnel mirror", h, f.ours)
		}
		return f.answer("our tunnel", h, f.ours)
	}
	if mirror {
		return f.answer("mirror", h, f.mirror)
	}
	return f.answer("direct", h, f.primary)
}

// outside is VPN mode's way past our tunnel: each address with its bypass
// route, over the physical network.
func (f *credsAPI) outside(_ context.Context, target string, h map[string]string) (int, []byte, error) {
	if f.target(target) {
		return f.answer("outside mirror", h, f.mirror)
	}
	return f.answer("outside", h, f.primary)
}

func (f *credsAPI) through(_ context.Context, target string, h map[string]string) (int, []byte, error) {
	if f.target(target) {
		f.t.Error("asked the mirror through the netstack")
	}
	return f.answer("our tunnel", h, f.ours)
}

// ourTunnel is the tray's view: up while it raises our tunnel or WireGuard is.
func (f *credsAPI) ourTunnel() APIOurTunnel {
	if !f.busy && !ourTunnelAttached() {
		return APIOurTunnel{Physical: true}
	}
	if f.socks {
		return APIOurTunnel{Up: true, Physical: true, Through: f.through}
	}
	st := APIOurTunnel{Up: true}
	if !f.noOutside {
		st.Outside = f.outside
	}
	return st
}

func (f *credsAPI) client(dir string) *APIClient {
	f.dir = dir
	return &APIClient{
		Primary:   testAPIOrigin,
		Dir:       dir,
		Direct:    f.direct,
		OurTunnel: f.ourTunnel,
		Resolvers: func() []string { return []string{"192.0.2.53"} },
		dnsTunnel: func(_ context.Context, cfg dnstun.Config, target string, h map[string]string) (dnstun.Response, error) {
			f.mu.Lock()
			f.tunnelResolvers, f.tunnelTargetSeen = cfg.Resolvers, target
			f.mu.Unlock()
			status, body, err := f.answer("dns tunnel", h, f.tunnel)
			if err != nil {
				return dnstun.Response{}, errors.New("dnstun: no session")
			}
			return dnstun.Response{Status: status, Body: body, Transport: "udp"}, nil
		},
	}
}

// withServerSource names our server as the credential source for one test,
// under the app session token, its ways f's (none for a nil f), with our
// tunnel down.
func withServerSource(t *testing.T, token string, f *credsAPI) *atomic.Bool {
	t.Helper()
	requireMirror(t)
	prev := credsSource.Load()
	t.Cleanup(func() { credsSource.Store(prev) })
	var api *APIClient
	if f != nil {
		f.t = t
		api = f.client(t.TempDir())
	}
	applyCredsSource(CredsSource{Server: true, Token: token, AppVersion: "2.9.0", API: api})
	return withOurTunnel(t, false)
}

// withOurTunnel sets our WireGuard up or down for one test; the flag it
// returns moves it.
func withOurTunnel(t *testing.T, up bool) *atomic.Bool {
	t.Helper()
	prev := ourTunnelAttached
	t.Cleanup(func() { ourTunnelAttached = prev })
	attached := new(atomic.Bool)
	attached.Store(up)
	ourTunnelAttached = attached.Load
	return attached
}

// contractCreds is a 200 answer of the contract (2026-12-03), ending life from
// now.
func contractCreds(life time.Duration) string {
	end := time.Now().Add(life).Unix()
	return fmt.Sprintf(`{"username":"%d:abc","credential":"secret","servers":["155.212.199.165:19302","95.163.34.10:3478"],"expires_at":%d}`, end, end)
}

// okCreds is an answer good for hours, for the tests that do not look at its
// lifetime.
func okCreds() *apiReply { return reply(200, contractCreds(7*time.Hour+30*time.Minute)) }

func TestServerCredsAreAskedDirectlyWithTheAppsSession(t *testing.T) {
	f := &credsAPI{primary: okCreds(), tunnel: okCreds()}
	withServerSource(t, " tok-1 ", f)

	user, pass, addrs, life, err := fetchServerCreds(context.Background(), "ignored-link")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(user, ":abc") || pass != "secret" || len(addrs) != 2 || life < 27000-2 || life > 27000 {
		t.Errorf("got %q %q %v %d", user, pass, addrs, life)
	}
	if !slices.Equal(f.askedWays(), []string{"direct"}) {
		t.Errorf("asked %v", f.askedWays())
	}
	got := f.headers[0]
	if got["Authorization"] != "Bearer tok-1" || got["X-App-Version"] != "2.9.0" || got["Accept"] != "application/json" {
		t.Errorf("headers %v", got)
	}
}

// A whitelist: neither the API's address nor the mirror gets an answer, the
// DNS tunnel does — at the API's own address, with the session.
func TestServerCredsGoThroughTheDNSTunnelWhenTheServerCannotBeReached(t *testing.T) {
	f := &credsAPI{tunnel: okCreds()}
	withServerSource(t, "tok", f)

	user, _, _, _, err := fetchServerCreds(context.Background(), "")
	if err != nil || user == "" {
		t.Fatalf("got %q, %v", user, err)
	}
	if !slices.Equal(f.askedWays(), []string{"direct", "mirror", "dns tunnel"}) {
		t.Errorf("asked %v", f.askedWays())
	}
	if h := f.headers[2]; h["Authorization"] != "Bearer tok" {
		t.Errorf("the tunnel request lost the session: %v", h)
	}
	if f.tunnelTargetSeen != testAPIOrigin+serverCredsPath {
		t.Error("the DNS tunnel asked another address than the API's own")
	}
	// The mirror answering: no DNS tunnel, and the next request asks it first.
	f = &credsAPI{mirror: okCreds(), tunnel: okCreds()}
	withServerSource(t, "tok", f)
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.askedWays(), []string{"direct", "mirror"}) || !apiMirrorFirst(f.dir, time.Now()) {
		t.Errorf("asked %v, mirror first %v", f.askedWays(), apiMirrorFirst(f.dir, time.Now()))
	}
}

// An answer from the server is its word: the mirror or the DNS tunnel would
// hear the same.
func TestAServerAnswerIsNotAskedAgainThroughTheTunnel(t *testing.T) {
	for _, status := range []int{401, 403, 429, 503} {
		f := &credsAPI{primary: reply(status, `{"error":"no"}`), mirror: okCreds(), tunnel: okCreds()}
		withServerSource(t, "tok", f)
		_, _, _, _, err := fetchServerCreds(context.Background(), "")
		if err == nil || !slices.Equal(f.askedWays(), []string{"direct"}) {
			t.Errorf("HTTP %d: err %v, asked %v", status, err, f.askedWays())
		}
	}
	f := &credsAPI{mirror: reply(503, `{"error":"no creds"}`), tunnel: okCreds()}
	withServerSource(t, "tok", f)
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); !errors.Is(err, errServerCredsUnavailable) ||
		errors.Is(err, errServerUnreachable) || !slices.Equal(f.askedWays(), []string{"direct", "mirror"}) {
		t.Errorf("503 at the mirror: %v, asked %v", err, f.askedWays())
	}
}

func TestServerCredsFailuresAreTold(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"session refused", 401, `{"error":"subscription expired"}`, errServerCredsUnauthorized},
		{"turn disabled", 403, `{"error":"turn disabled"}`, errServerCredsUnavailable},
		{"mint empty", 503, `{"error":"creds temporarily unavailable"}`, errServerCredsUnavailable},
		{"throttled", 429, `{"error":"too many requests"}`, errServerCredsUnavailable},
		{"day spent", 429, `{"error":"daily limit"}`, errServerCredsUnavailable},
		{"gateway", 502, `<html>`, errServerCredsUnavailable},
		{"not JSON", 200, `<html>`, errServerCredsUnavailable},
		{"no credential", 200, `{"username":"u","servers":["1.2.3.4:3478"]}`, errServerCredsUnavailable},
		{"no relay", 200, `{"username":"u","credential":"c","servers":["not an address"]}`, errServerCredsUnavailable},
		{"a host name", 200, `{"username":"u","credential":"c","servers":["relay.example:3478"]}`, errServerCredsUnavailable},
	} {
		_, _, _, _, err := parseServerCreds(tc.status, []byte(tc.body), time.Now())
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: the error names the credential", tc.name)
		}
	}
	// What the server said reaches the log, a credential never.
	for status, reason := range map[int]string{401: "subscription expired", 429: "daily limit", 403: "turn disabled"} {
		_, _, _, _, err := parseServerCreds(status, []byte(`{"error":"`+reason+`"}`), time.Now())
		if err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("HTTP %d lost the server's reason: %v", status, err)
		}
	}
}

// A server that names relays as TURN URLs rather than addresses; of a mixed
// list, the addresses alone.
func TestServerCredsTakeTurnURLs(t *testing.T) {
	_, _, addrs, _, err := parseServerCreds(200, []byte(
		`{"username":"u","credential":"c","urls":["turn:155.212.199.165:19302?transport=udp","turns:95.163.34.10:443?transport=tcp"]}`), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 2 || addrs[0] != "155.212.199.165:19302" || addrs[1] != "95.163.34.10:443" {
		t.Errorf("addrs %v", addrs)
	}
	_, _, addrs, _, err = parseServerCreds(200, []byte(
		`{"username":"u","credential":"c","servers":["relay.example:3478"," 95.163.34.10:3478 "]}`), time.Now())
	if err != nil || !slices.Equal(addrs, []string{"95.163.34.10:3478"}) {
		t.Errorf("mixed list: %v, %v", addrs, err)
	}
}

func TestServerCredsNeedTheAppsSession(t *testing.T) {
	f := &credsAPI{primary: okCreds()}
	withServerSource(t, "  ", f)
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); !errors.Is(err, errServerCredsUnauthorized) {
		t.Errorf("no token: %v", err)
	}
	if len(f.askedWays()) != 0 {
		t.Errorf("asked %v without a session", f.askedWays())
	}
	setCredsSource("vk", "tok", "2.9.0")
	if _, ok := serverCredsSource(); ok {
		t.Error("the VK source read as the server")
	}
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); !errors.Is(err, errServerCredsUnauthorized) {
		t.Errorf("VK source: %v", err)
	}
	withServerSource(t, "tok", nil)
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); !errors.Is(err, errServerUnreachable) {
		t.Errorf("no way to the API: %v", err)
	}
}

func TestServerCredsKeyIsItsOwn(t *testing.T) {
	k := serverCredsKey("tok")
	if k == serverCredsKey("other") || k == vkAccountKey("tok") || strings.Contains(k, "tok") {
		t.Errorf("key %q", k)
	}
	if !strings.HasPrefix(k, "server:") {
		t.Errorf("key %q does not say whose it is", k)
	}
}

// The subscription running out mid-session ends it, as a call needing an
// account does; an empty mint is waited out.
func TestServerRefusalIsTerminalMidSession(t *testing.T) {
	if !isTerminalCredError(errServerCredsUnauthorized) {
		t.Error("a refused session is retried forever")
	}
	if isTerminalCredError(errServerCredsUnavailable) {
		t.Error("an empty mint ends the session")
	}
}

// No answer from the server by any way tried is told apart from an answer
// without a credential: the start says "this network" for the one (-11) and
// "later" for the other (-10) — Android 27766611.
func TestServerCredsNoAnswerAtAllIsUnreachable(t *testing.T) {
	f := &credsAPI{}
	withServerSource(t, "tok", f)
	_, _, _, _, err := fetchServerCreds(context.Background(), "")
	if !errors.Is(err, errServerCredsUnavailable) || !errors.Is(err, errServerUnreachable) {
		t.Errorf("direct, mirror and DNS tunnel without an answer: %v", err)
	}
	// Still the kind a slot keeps its old credential through.
	if isTerminalCredError(err) {
		t.Error("an unreachable server ends the session")
	}
	if !slices.Equal(f.askedWays(), []string{"direct", "mirror", "dns tunnel"}) {
		t.Errorf("asked %v", f.askedWays())
	}

	f = &credsAPI{tunnel: reply(503, `{"error":"no creds"}`)}
	withServerSource(t, "tok", f)
	_, _, _, _, err = fetchServerCreds(context.Background(), "")
	if !errors.Is(err, errServerCredsUnavailable) || errors.Is(err, errServerUnreachable) {
		t.Errorf("an answer through the DNS tunnel read as no answer: %v", err)
	}

	// Our tunnel up: through it and past it, all without an answer.
	f = &credsAPI{tunnel: okCreds()}
	withServerSource(t, "tok", f)
	withOurTunnel(t, true)
	_, _, _, _, err = fetchServerCreds(context.Background(), "")
	if !errors.Is(err, errServerUnreachable) {
		t.Errorf("our tunnel and past it without an answer: %v", err)
	}
}

// The contract's 503 while the mint has nothing.
func TestServerCredsNoCredsIsUnavailable(t *testing.T) {
	_, _, _, _, err := parseServerCreds(503, []byte(`{"error":"no creds"}`), time.Now())
	if !errors.Is(err, errServerCredsUnavailable) || !strings.Contains(err.Error(), "no creds") {
		t.Errorf("503: %v", err)
	}
}

// The lifetime is expires_at less the device's clock; ttl only without it.
func TestServerCredsLifetimeIsExpiresAtLessTheClock(t *testing.T) {
	now := time.Unix(1_782_850_000, 0)
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"contract", `{"username":"1782857000:1","credential":"c","servers":["95.163.34.160:19302"],"expires_at":1782857000}`, 7000},
		{"expires_at wins over ttl", `{"username":"u","credential":"c","servers":["95.163.34.160:19302"],"expires_at":1782857000,"ttl":60}`, 7000},
		{"ttl alone", `{"username":"u","credential":"c","servers":["95.163.34.160:19302"],"ttl":3600}`, 3600},
		{"neither", `{"username":"u","credential":"c","servers":["95.163.34.160:19302"]}`, 0},
		// A clock that stands past the end: the server called the credential
		// good, so it is taken, with no lifetime (credsDeadlines' fallback).
		{"clock ahead", `{"username":"u","credential":"c","servers":["95.163.34.160:19302"],"expires_at":1782849000}`, 0},
	} {
		user, _, addrs, life, err := parseServerCreds(200, []byte(tc.body), now)
		if err != nil || user == "" || len(addrs) != 1 {
			t.Errorf("%s: %q %v %v", tc.name, user, addrs, err)
		}
		if life != tc.want {
			t.Errorf("%s: lifetime %d, want %d", tc.name, life, tc.want)
		}
	}
}

func TestCredsDeadlines(t *testing.T) {
	now := time.Unix(1_782_850_000, 0)
	near := func(got, want time.Time) bool { d := got.Sub(want); return d > -time.Second && d < time.Second }

	// Hours: due 25 minutes before the end.
	due, valid := credsDeadlines(7000, "1782857000:1", now)
	if !near(valid, time.Unix(1_782_857_000, 0)) || !near(due, valid.Add(-25*time.Minute)) {
		t.Errorf("7000 s: due %v valid %v", due.Sub(now), valid.Sub(now))
	}
	// Under twice that: half way, not at once.
	due, valid = credsDeadlines(1800, "u", now)
	if !near(valid, now.Add(30*time.Minute)) || !near(due, now.Add(15*time.Minute)) {
		t.Errorf("1800 s: due %v valid %v", due.Sub(now), valid.Sub(now))
	}
	// Days: no further than the cache's cap, the end as stated.
	due, valid = credsDeadlines(3*86400, "u", now)
	if !near(due, now.Add(time.Duration(defaultCycleSecs)*time.Second)) || !near(valid, now.Add(72*time.Hour)) {
		t.Errorf("3 days: due %v valid %v", due.Sub(now), valid.Sub(now))
	}
	// VK states nothing: as before, and no end to keep it by.
	stamp := now.Add(6 * time.Hour)
	due, valid = credsDeadlines(0, stampedUser(stamp, "vk"), now)
	if !valid.IsZero() || !near(due, stamp.Add(-credentialExpiryBuffer)) {
		t.Errorf("VK: due %v valid %v", due.Sub(now), valid)
	}
	due, valid = credsDeadlines(0, "plain", now)
	if !valid.IsZero() || !near(due, now.Add(credentialLifetime-cacheSafetyMargin)) {
		t.Errorf("no stamp: due %v valid %v", due.Sub(now), valid)
	}
}

func TestKeepCredsOnFailure(t *testing.T) {
	now := time.Unix(1_782_850_000, 0)
	held := TurnCredentials{Username: "u", Password: "p", Link: "L", ExpiresAt: now.Add(-time.Second), ValidUntil: now.Add(20 * time.Minute)}
	empty := fmt.Errorf("%w: HTTP 503 %q", errServerCredsUnavailable, "no creds")

	next, ok := keepCredsOnFailure(held, "L", empty, 0, now)
	if !ok || next != now.Add(30*time.Second) {
		t.Errorf("first failure: %v %v", ok, next.Sub(now))
	}
	if next, _ = keepCredsOnFailure(held, "L", empty, 2, now); next != now.Add(2*time.Minute) {
		t.Errorf("third failure waits %v", next.Sub(now))
	}
	if next, _ = keepCredsOnFailure(held, "L", empty, 40, now); next != now.Add(5*time.Minute) {
		t.Errorf("the backoff grows past its cap: %v", next.Sub(now))
	}
	// Never past the end, less the margin a new allocation needs.
	short := held
	short.ValidUntil = now.Add(3 * time.Minute)
	if next, ok = keepCredsOnFailure(short, "L", empty, 3, now); !ok || next != short.ValidUntil.Add(-cacheSafetyMargin) {
		t.Errorf("near the end: %v %v", ok, next.Sub(now))
	}
	// No answer at all is kept through too.
	silent := fmt.Errorf("%w: %w: dial tcp: i/o timeout", errServerCredsUnavailable, errServerUnreachable)
	if _, ok = keepCredsOnFailure(held, "L", silent, 0, now); !ok {
		t.Error("an unreachable server lost the credential in hand")
	}

	for name, tc := range map[string]struct {
		prev TurnCredentials
		link string
		err  error
	}{
		"session refused": {held, "L", fmt.Errorf("%w: HTTP 401", errServerCredsUnauthorized)},
		"stopped":         {held, "L", context.Canceled},
		"other link":      {held, "M", empty},
		"VK credential":   {TurnCredentials{Username: "u", Link: "L", ExpiresAt: now.Add(-time.Second)}, "L", empty},
		"ended":           {TurnCredentials{Username: "u", Link: "L", ValidUntil: now.Add(30 * time.Second)}, "L", empty},
		"empty slot":      {TurnCredentials{}, "L", empty},
	} {
		if _, ok := keepCredsOnFailure(tc.prev, tc.link, tc.err, 0, now); ok {
			t.Errorf("%s: kept", name)
		}
	}
}

// The contract's client cycle on the slot: an answer, its successor due ahead
// of the end, a 503 that keeps the old one with a backoff, the successor.
func TestServerCredsSlotKeepsTheOldCredentialUntilASuccessorComes(t *testing.T) {
	withServerCredsStore(t)
	startServerCreds([]string{credsLinkA}, time.Now())

	var answer struct {
		user string
		err  error
	}
	fetch := func(context.Context, string) (string, string, []string, int, error) {
		if answer.err != nil {
			return "", "", nil, 0, answer.err
		}
		return answer.user, "p", credsRelays, 7200, nil
	}
	answer.user = "old"
	if u, _, _, err := getCredsCached(context.Background(), credsLinkA, 0, fetch); err != nil || u != "old" {
		t.Fatalf("first fetch: %q %v", u, err)
	}
	cache := getStreamCache(0)
	if d := time.Until(cache.creds.ExpiresAt); d < 94*time.Minute || d > 95*time.Minute {
		t.Errorf("due in %v, want 25 min before the 2 h end", d)
	}
	if credsDueAhead(0, credsLinkA, time.Now()) {
		t.Error("due at once")
	}

	// Due; the server is empty.
	cache.creds.ExpiresAt = time.Now().Add(-time.Second)
	if !credsDueAhead(0, credsLinkA, time.Now()) {
		t.Fatal("not due")
	}
	answer.err = fmt.Errorf("%w: HTTP 503 %q", errServerCredsUnavailable, "no creds")
	if u, _, _, err := getCredsCached(context.Background(), credsLinkA, 0, fetch); err != nil || u != "old" {
		t.Fatalf("503 lost the old credential: %q %v", u, err)
	}
	if d := time.Until(cache.creds.ExpiresAt); d < 29*time.Second || d > 30*time.Second {
		t.Errorf("first retry in %v", d)
	}
	// Kept on disk with its end: the next process keeps it too.
	restartServerCreds([]string{credsLinkA}, time.Now())
	cache = getStreamCache(0)
	if cache.creds.Username != "old" || time.Until(cache.creds.ValidUntil) < 119*time.Minute {
		t.Fatalf("restart: %q, good for %v", cache.creds.Username, time.Until(cache.creds.ValidUntil))
	}
	cache.creds.ExpiresAt = time.Now().Add(-time.Second)
	if u, _, _, err := getCredsCached(context.Background(), credsLinkA, 0, fetch); err != nil || u != "old" {
		t.Fatalf("503 after the restart: %q %v", u, err)
	}
	cache.creds.ExpiresAt = time.Now().Add(-time.Second)
	getCredsCached(context.Background(), credsLinkA, 0, fetch)
	if d := time.Until(cache.creds.ExpiresAt); d < 59*time.Second || d > 60*time.Second {
		t.Errorf("second retry in %v, want the backoff doubled", d)
	}

	// The successor comes: the backoff starts over.
	cache.creds.ExpiresAt = time.Now().Add(-time.Second)
	answer.user, answer.err = "new", nil
	if u, _, _, err := getCredsCached(context.Background(), credsLinkA, 0, fetch); err != nil || u != "new" {
		t.Fatalf("successor: %q %v", u, err)
	}
	if cache.keptTries != 0 {
		t.Errorf("keptTries %d after a successor", cache.keptTries)
	}

	// Refused by the relays: not kept for want of a successor.
	refreshGroupCreds(0, "new")
	answer.err = fmt.Errorf("%w: HTTP 503 %q", errServerCredsUnavailable, "no creds")
	if u, _, _, err := getCredsCached(context.Background(), credsLinkA, 0, fetch); err == nil {
		t.Errorf("a refused credential was served again: %q", u)
	}
}

func TestRenewServerCredsAheadFetchesTheSuccessorOfADueSlot(t *testing.T) {
	withServerCredsStore(t)
	setStreamsPerCred(4)
	links := []string{credsLinkA, credsLinkB}
	startServerCreds(links, time.Now())
	prevTick := serverCredsRenewTick
	serverCredsRenewTick = 5 * time.Millisecond
	t.Cleanup(func() { serverCredsRenewTick = prevTick })

	fetched := make(chan string, 8)
	var n atomic.Int32
	fetch := func(_ context.Context, link string) (string, string, []string, int, error) {
		k := n.Add(1)
		fetched <- link
		return fmt.Sprintf("u%d", k), "p", credsRelays, 7200, nil
	}
	for g, lk := range links {
		if _, _, _, err := getCredsCached(context.Background(), lk, g*4, fetch); err != nil {
			t.Fatal(err)
		}
		<-fetched
	}
	// Group 1 due, group 0 not.
	due := getStreamCache(4)
	due.mutex.Lock()
	due.creds.ExpiresAt = time.Now().Add(-time.Second)
	due.mutex.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { renewServerCredsAhead(ctx, links, fetch); close(done) }()
	select {
	case lk := <-fetched:
		if lk != credsLinkB {
			t.Errorf("renewed %q, not the due group's link", lk)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the due slot was not renewed")
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	select {
	case lk := <-fetched:
		t.Errorf("renewed %q as well", lk)
	default:
	}
	if u := slotHolds(4); u != "u3" {
		t.Errorf("group 1 holds %q", u)
	}
	if u := slotHolds(0); u != "u1" {
		t.Errorf("group 0 holds %q", u)
	}
}

func slotHolds(streamID int) string {
	cache := getStreamCache(streamID)
	cache.mutex.RLock()
	defer cache.mutex.RUnlock()
	return cache.creds.Username
}

// With our tunnel up — a renewal, a rotation, a transport rebuilt under it —
// the request goes through the tunnel: in VPN mode a plain dial, into wintun;
// in SOCKS mode its netstack. The DNS tunnel is never started (2026-12-03).
func TestWithOurTunnelUpServerCredsGoThroughIt(t *testing.T) {
	for _, socks := range []bool{false, true} {
		f := &credsAPI{socks: socks, ours: okCreds(), primary: okCreds(), tunnel: okCreds()}
		withServerSource(t, "tok", f)
		withOurTunnel(t, true)
		if user, _, _, _, err := fetchServerCreds(context.Background(), ""); err != nil || user == "" {
			t.Fatalf("SOCKS %v: got %q, %v", socks, user, err)
		}
		if !slices.Equal(f.askedWays(), []string{"our tunnel"}) {
			t.Errorf("SOCKS %v: asked %v", socks, f.askedWays())
		}
		if h := f.headers[0]; h["Authorization"] != "Bearer tok" {
			t.Errorf("SOCKS %v: through our tunnel without the session: %v", socks, h)
		}
	}
}

// Through our tunnel failing — the relays carry nothing just then — the
// request goes over the physical network: in VPN mode past the tunnel, each
// address with its bypass route; in SOCKS mode a plain dial. Never the DNS
// tunnel.
func TestWithOurTunnelUpAFailureGoesPastItNotToTheDNSTunnel(t *testing.T) {
	for _, tc := range []struct {
		name        string
		socks       bool
		primary     *apiReply
		asked       []string
		unreachable bool
	}{
		{"VPN, the API's address answers past it", false, okCreds(), []string{"our tunnel", "outside"}, false},
		{"VPN, nothing answers", false, nil, []string{"our tunnel", "outside", "outside mirror"}, true},
		{"SOCKS, the API's address answers directly", true, okCreds(), []string{"our tunnel", "direct"}, false},
		{"SOCKS, nothing answers", true, nil, []string{"our tunnel", "direct", "mirror"}, true},
	} {
		f := &credsAPI{socks: tc.socks, primary: tc.primary, tunnel: okCreds()}
		withServerSource(t, "tok", f)
		withOurTunnel(t, true)
		_, _, _, _, err := fetchServerCreds(context.Background(), "")
		if !slices.Equal(f.askedWays(), tc.asked) {
			t.Errorf("%s: asked %v, want %v", tc.name, f.askedWays(), tc.asked)
		}
		if tc.unreachable != (err != nil) || (err != nil && !errors.Is(err, errServerUnreachable)) {
			t.Errorf("%s: %v", tc.name, err)
		}
		for _, h := range f.headers {
			if h["Authorization"] != "Bearer tok" {
				t.Errorf("%s: a request without the session: %v", tc.name, h)
			}
		}
	}
}

// VPN mode with no way past the tunnel: both addresses through it, and still
// no DNS tunnel.
func TestWithOurVPNUpAndNoWayPastItServerCredsStayInIt(t *testing.T) {
	f := &credsAPI{noOutside: true, primary: okCreds(), mirror: okCreds(), tunnel: okCreds()}
	withServerSource(t, "tok", f)
	withOurTunnel(t, true)
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); !errors.Is(err, errServerUnreachable) {
		t.Errorf("got %v", err)
	}
	if !slices.Equal(f.askedWays(), []string{"our tunnel", "our tunnel mirror"}) {
		t.Errorf("asked %v", f.askedWays())
	}
	if apiMirrorFirst(f.dir, time.Now()) {
		t.Error("requests into our tunnel marked the API's address")
	}
}

// Past our tunnel is the physical network: the API's address getting no
// answer there marks it, as a direct request's does with the tunnel down.
func TestServerCredsPastOurTunnelMarkTheAPIsAddress(t *testing.T) {
	f := &credsAPI{mirror: okCreds()}
	withServerSource(t, "tok", f)
	withOurTunnel(t, true)
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.askedWays(), []string{"our tunnel", "outside", "outside mirror"}) {
		t.Errorf("asked %v", f.askedWays())
	}
	if !apiMirrorFirst(f.dir, time.Now()) {
		t.Error("no mark after the API's address got no answer past our tunnel")
	}
}

// Our tunnel coming up while the direct requests waited: the DNS tunnel is not
// started after all.
func TestServerCredsSkipTheDNSTunnelWhenOurTunnelCameUpMeanwhile(t *testing.T) {
	f := &credsAPI{tunnel: okCreds()}
	attached := withServerSource(t, "tok", f)
	f.onDirect = func() { attached.Store(true) }
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); !errors.Is(err, errServerCredsUnavailable) {
		t.Errorf("got %v", err)
	}
	for _, way := range f.askedWays() {
		if way == "dns tunnel" {
			t.Error("the DNS tunnel was started with our tunnel up")
		}
	}
}

// A start's fetch comes before WireGuard: the tray is raising our tunnel, but
// nothing of ours is routed, and the DNS tunnel is free to carry it — the
// app's own requests would not take it then (APIOurTunnel.Up).
func TestServerCredsOfAStartMayTakeTheDNSTunnel(t *testing.T) {
	for _, socks := range []bool{false, true} {
		f := &credsAPI{busy: true, socks: socks, tunnel: okCreds()}
		withServerSource(t, "tok", f)
		if _, _, _, _, err := fetchServerCreds(context.Background(), ""); err != nil {
			t.Fatalf("SOCKS %v: %v", socks, err)
		}
		if !slices.Equal(f.askedWays(), []string{"direct", "mirror", "dns tunnel"}) {
			t.Errorf("SOCKS %v: asked %v", socks, f.askedWays())
		}
	}
}

// The log has what happened, never the session's token, the credential's
// password or the mirror's host.
func TestServerCredsLogKeepsTheSecretsOut(t *testing.T) {
	const token = "SECRET-SESSION-TOKEN"
	logPath := filepath.Join(t.TempDir(), "creds.log")
	SetLogFilePath(logPath)
	t.Cleanup(func() { SetLogFilePath("") })

	f := &credsAPI{mirror: okCreds()}
	withServerSource(t, token, f)
	if _, _, _, _, err := fetchServerCreds(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	f = &credsAPI{primary: reply(401, `{"error":"unauthorized"}`)}
	withServerSource(t, token, f)
	fetchServerCreds(context.Background(), "")

	b, _ := os.ReadFile(logPath)
	log := string(b)
	host, _ := dnstun.BuiltinMirror()
	if strings.Contains(log, token) || strings.Contains(log, "secret") || (host != "" && strings.Contains(log, host)) {
		t.Errorf("the log has a secret:\n%s", log)
	}
	if !strings.Contains(log, "from our server (mirror)") || !strings.Contains(log, "HTTP 401") {
		t.Errorf("the log does not say what happened:\n%s", log)
	}
}

// StartProxy's codes for a start our server gave nothing to reach the tray as
// statuses of their own.
func TestBootStatusNamesTheServerRefusals(t *testing.T) {
	for rc, want := range map[int32]ReadyStatus{
		startServerCredsUnauthorized: ReadyStatusServerCredsUnauthorized,
		startServerCredsUnavailable:  ReadyStatusServerCredsUnavailable,
		startServerUnreachable:       ReadyStatusServerUnreachable,
	} {
		b := &bootState{result: rc}
		if got := b.status(); got != want {
			t.Errorf("StartProxy %d: status %v, want %v", rc, got, want)
		}
	}
	if startServerCredsUnauthorized != -9 || startServerCredsUnavailable != -10 || startServerUnreachable != -11 ||
		ReadyStatusServerCredsUnauthorized != 9 || ReadyStatusServerCredsUnavailable != 10 || ReadyStatusServerUnreachable != 11 {
		t.Error("the codes the tray reads moved")
	}
}

// A start on our server's credentials that has none when its window closes is
// about the server, whatever VK did: VK is not asked at all (iOS 2026-12-03).
func TestAStartWithoutServerCredsTimesOutOnTheServer(t *testing.T) {
	prev := currentStart.Load()
	t.Cleanup(func() { currentStart.Store(prev) })

	tun, _ := tunnelWithBoot()
	e := beginStartEvidenceFrom(true)
	if got := tun.WaitReady(50 * time.Millisecond); got != ReadyStatusServerCredsUnavailable {
		t.Fatalf("deadline with no credential from our server: %v, want ReadyStatusServerCredsUnavailable", got)
	}
	if e.timeoutCode() != startServerCredsUnavailable || vkUnreachableSoFar() {
		t.Fatal("the start's timeout read as VK's")
	}
	e.creds.Store(true)
	if got := tun.WaitReady(50 * time.Millisecond); got != ReadyStatusError {
		t.Fatalf("deadline with a credential in hand: %v, want ReadyStatusError", got)
	}
	if e.timeoutCode() != -1 {
		t.Fatalf("timeout code %d with a credential", e.timeoutCode())
	}
	// On VK's credentials nothing changed.
	beginStartEvidenceFrom(false)
	if got := tun.WaitReady(50 * time.Millisecond); got != ReadyStatusVKUnreachable || serverCredsMissingSoFar() {
		t.Fatalf("VK's start: %v", got)
	}
}

// The prefetch through StartProxy itself: our server refusing the session,
// having nothing, and not reachable at all end the start at once, each with
// its own code.
func TestAStartOnServerCredsEndsWithTheServersAnswer(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    *credsAPI
		want int32
	}{
		{"refused", &credsAPI{primary: reply(401, `{"error":"subscription expired"}`)}, startServerCredsUnauthorized},
		{"nothing to give", &credsAPI{primary: reply(429, `{"error":"daily limit"}`)}, startServerCredsUnavailable},
		{"unreachable", &credsAPI{}, startServerUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withServerCredsStore(t)
			withStartSignIn(t)
			withServerSource(t, "tok", tc.f)
			src := *credsSource.Load()
			prevGet := globalGetCreds
			t.Cleanup(func() { globalGetCreds = prevGet })
			code := StartProxy(StartProxyParams{
				PeerAddr:       "127.0.0.1:51820",
				VKLink:         "https://vk.com/call/join/" + credsLinkA + "," + "https://vk.com/call/join/" + credsLinkB,
				Mode:           "nodtls",
				StreamNum:      2,
				ListenAddr:     "127.0.0.1:0",
				PeerType:       "VK",
				StreamsPerCred: 1,
				CredsSource:    CredsSource{Server: true, Token: src.token, AppVersion: src.appVersion, API: src.api},
			})
			if code != tc.want {
				t.Fatalf("StartProxy = %d, want %d", code, tc.want)
			}
			for _, way := range tc.f.askedWays() {
				if way == "our tunnel" {
					t.Error("a start's fetch went through our tunnel, which is down")
				}
			}
		})
	}
}
