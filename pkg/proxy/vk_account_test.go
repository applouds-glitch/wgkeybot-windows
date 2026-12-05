/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"
	"testing"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/kiper292/tls-client"
)

const testVKCookie = "remixsid=sid; p=pp"

// vkAccountScript answers the anonymous flow with 960 (VK since 2026-12-02)
// and the signed-in flow as VK and OK did for the iOS client; override
// replaces one method's answer.
type vkAccountScript struct {
	t        *testing.T
	override map[string]string
	seen     []string
	join     url.Values
	login    url.Values
	// agent — the User-Agent web_token was asked with.
	agent string
}

func (s *vkAccountScript) client() scriptedHTTPClient {
	return scriptedHTTPClient{do: func(r *fhttp.Request) (*fhttp.Response, error) {
		form := url.Values{}
		if r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			form, _ = url.ParseQuery(string(body))
		}
		method := form.Get("method")
		if method == "" {
			method = r.URL.Query().Get("method")
		}
		if method == "" {
			method = strings.TrimPrefix(r.URL.Path, "/method/")
		}
		if r.URL.Query().Get("act") == "web_token" {
			method = "web_token"
			s.agent = r.Header.Get("User-Agent")
		}
		s.seen = append(s.seen, method)

		host := r.URL.Hostname()
		cookie := r.Header.Get("Cookie")
		vkHost := host == "vk.ru" || strings.HasSuffix(host, ".vk.ru")
		switch method {
		case "web_token", "calls.getSettings", "messages.getCallToken":
			if cookie != testVKCookie {
				s.t.Errorf("%s on %s: Cookie %q, want the VK session", method, host, cookie)
			}
		case "auth.anonymLogin", "vchat.joinConversationByLink":
			if cookie != "" && !vkHost {
				s.t.Errorf("%s on %s carried the VK session cookies", method, host)
			}
		}
		if method == "messages.getCallToken" || method == "calls.getSettings" {
			if r.Header.Get("Authorization") != "Bearer web-token" {
				s.t.Errorf("%s without the web token", method)
			}
		}
		if method == "auth.anonymLogin" && form.Get("session_data") != "" {
			s.login = form
		}
		if method == "vchat.joinConversationByLink" && form.Get("session_key") != "" {
			s.join = form
		}
		if body, ok := s.override[method]; ok {
			return jsonHTTP(body), nil
		}
		switch method {
		case "auth.getAnonymToken":
			return jsonHTTP(`{"response":{"token":"anon"}}`), nil
		case "messages.getCallPreview":
			return jsonHTTP(`{"error":{"error_code":960,"error_msg":"Call requires auth: anonymous calls are disabled"}}`), nil
		case "web_token":
			return jsonHTTP(`{"type":"okay","data":{"access_token":"web-token","expires":1}}`), nil
		case "calls.getSettings":
			return jsonHTTP(`{"response":{"settings":{"public_key":"OKKEY"}}}`), nil
		case "messages.getCallToken":
			return jsonHTTP(`{"response":{"token":"call-token","api_base_url":"https://api.okcdn.ru/"}}`), nil
		case "auth.anonymLogin":
			return jsonHTTP(`{"session_key":"session"}`), nil
		case "vchat.joinConversationByLink":
			return jsonHTTP(`{"turn_server":{"username":"u","credential":"p","urls":["turn:127.0.0.1:3478?transport=udp"]}}`), nil
		}
		s.t.Fatalf("unexpected method %s", method)
		return nil, nil
	}}
}

func withVKAccount(t *testing.T, cookie string) {
	t.Helper()
	prev, prevUA := vkAccountCookieHeader(), vkAccountUserAgentValue()
	setVKAccountCookie(cookie)
	// No sign-in browser: the account path keeps the scripted session client.
	setVKAccountUserAgent("")
	t.Cleanup(func() {
		setVKAccountCookie(prev)
		setVKAccountUserAgent(prevUA)
	})
}

// testWebView2UA is what the tray's sign-in window reports: the WebView2
// runtime is Edge, its UA a desktop Chrome's with "Edg/" after it.
const testWebView2UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0"

// 2026-12-02 (Android 09d1cd83): the requests made as the user go out as the
// browser the user signed in with — its User-Agent, on a client of its own —
// not as the session's identity, which the anonymous flow keeps.
func TestFetchVkCredsAsTheSignInBrowser(t *testing.T) {
	withVKAccount(t, testVKCookie)
	setVKAccountUserAgent(testWebView2UA)
	legacy := stubLegacyChain(t)
	session, account := &vkAccountScript{t: t}, &vkAccountScript{t: t}
	var asked string
	prev := newVKAccountClient
	newVKAccountClient = func(_ vkDialMaker, ua string) (tlsclient.HttpClient, Profile, int, error) {
		asked = ua
		p, major, ok := vkAccountIdentity(ua)
		if !ok {
			t.Fatalf("no identity for %q", ua)
		}
		return idleClosingClient{account.client()}, p, major, nil
	}
	t.Cleanup(func() { newVKAccountClient = prev })

	persona, _ := vkSessionIdentity()
	if _, _, _, _, err := fetchVkCredsVia(context.Background(), "join-id", session.client(), persona); err != nil {
		t.Fatal(err)
	}
	if asked != testWebView2UA {
		t.Fatalf("account client asked for %q", asked)
	}
	if account.agent != testWebView2UA {
		t.Fatalf("web_token went out as %q", account.agent)
	}
	if account.join == nil || account.join.Get("joinLink") != "join-id" {
		t.Fatalf("join form %v", account.join)
	}
	for _, m := range session.seen {
		if m == "web_token" || m == "messages.getCallToken" {
			t.Fatalf("the session client made the account's %s", m)
		}
	}
	if n := legacy(); n != 0 {
		t.Fatalf("legacy chain entered %d times", n)
	}
}

// idleClosingClient is a scripted client the caller may close, as it closes the
// account's own.
type idleClosingClient struct{ scriptedHTTPClient }

func (idleClosingClient) CloseIdleConnections() {}

func TestVKAccountIdentity(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ua    string
		major int
	}{
		{"webview2", testWebView2UA, 158},
		{"padded", "  " + testWebView2UA + "\n", 158},
		{"android webview", "Mozilla/5.0 (Linux; Android 16; Pixel 8 Build/BP2A.250605.031; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/142.0.7444.171 Mobile Safari/537.36", 142},
		{"none", "", 0},
		{"no chrome", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148", 0},
		{"header injection", "Mozilla/5.0 Chrome/142.0.0.0\r\nX-Evil: 1", 0},
		{"too long", "Mozilla/5.0 Chrome/142.0.0.0 " + strings.Repeat("x", 600), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, major, ok := vkAccountIdentity(tc.ua)
			if ok != (tc.major > 0) || major != tc.major {
				t.Fatalf("got %d %v, want %d", major, ok, tc.major)
			}
			if ok && (p.UserAgent != strings.TrimSpace(tc.ua) || p.AcceptLanguage != vkRussianAcceptLanguage) {
				t.Fatalf("profile %+v", p)
			}
		})
	}
}

// WebView2 follows Edge, which Windows updates every four weeks, so its major
// runs ahead of the specs the TLS fork ships (Edge 158 by 2026-12, as Android's
// WebView): such a major takes the newest spec, the session's own 151.
func TestWebView2MajorsLandOnAShippedSpec(t *testing.T) {
	_, major, ok := vkAccountIdentity(testWebView2UA)
	if !ok {
		t.Fatal("no identity for the WebView2 UA")
	}
	for major, want := range map[int]int{major: 151, 151: 151, 146: 146, 145: 144, 140: 131} {
		if got := leadingInt(vkChromeClientProfile(major).GetClientHelloId().Version); got != want {
			t.Errorf("Chrome/%d: the %d spec, want %d", major, got, want)
		}
	}
}

// The tag names a browser in the log without the string: the same UA, the same
// tag.
func TestVKUserAgentTag(t *testing.T) {
	tag := vkUserAgentTag(testWebView2UA)
	if len(tag) != 6 || tag != VKUserAgentTag("  "+testWebView2UA+" ") || tag == vkUserAgentTag(strings.Replace(testWebView2UA, "158", "159", -1)) {
		t.Fatalf("tag %q", tag)
	}
}

// 2026-12-02: anonymous joins refused (960) and a VK account signed in — the
// credential comes from the account, never from the legacy captcha chain, and
// the join carries the OK session of the account, not an anonymToken.
func TestFetchVkCredsJoinsAsTheAccountWhenAnonymousIsRefused(t *testing.T) {
	withVKAccount(t, testVKCookie)
	legacy := stubLegacyChain(t)
	s := &vkAccountScript{t: t}

	user, pass, addrs, _, err := fetchVkCredsVia(context.Background(), "join-id", s.client(), Profile{})
	if err != nil || user != "u" || pass != "p" || len(addrs) != 1 || addrs[0] != "127.0.0.1:3478" {
		t.Fatalf("got %q %q %v, err %v", user, pass, addrs, err)
	}
	if n := legacy(); n != 0 {
		t.Fatalf("legacy chain entered %d times", n)
	}
	if s.join.Get("joinLink") != "join-id" || s.join.Has("anonymToken") || s.join.Get("application_key") != "OKKEY" {
		t.Fatalf("join form %v", s.join)
	}
	var sd map[string]interface{}
	if err := json.Unmarshal([]byte(s.login.Get("session_data")), &sd); err != nil || sd["auth_token"] != "call-token" {
		t.Fatalf("anonymLogin session_data %q (%v)", s.login.Get("session_data"), err)
	}
}

// Nobody signed in: the start stops on CALL_REQUIRES_AUTH at once, without
// the legacy chain's ~7 s of tokens that end in 9005 all the same.
func TestFetchVkCredsStopsOnRefusedAnonymousWithoutAccount(t *testing.T) {
	withVKAccount(t, "")
	legacy := stubLegacyChain(t)
	s := &vkAccountScript{t: t}

	_, _, _, _, err := fetchVkCredsVia(context.Background(), "join-id", s.client(), Profile{})
	if !errors.Is(err, errCallRequiresAuth) || errors.Is(err, errVKAccountRejected) {
		t.Fatalf("want CALL_REQUIRES_AUTH, got %v", err)
	}
	if n := legacy(); n != 0 {
		t.Fatalf("legacy chain entered %d times", n)
	}
	for _, m := range s.seen {
		if m == "web_token" {
			t.Fatal("asked for a web token with no account")
		}
	}
}

// The anonymous flow still works: the account is not touched.
func TestFetchVkCredsKeepsAnonymousWhileVKAllowsIt(t *testing.T) {
	withVKAccount(t, testVKCookie)
	s := &vkAccountScript{t: t, override: map[string]string{
		"messages.getCallPreview":     `{"response":{"user_id":1,"secret":"secret"}}`,
		"messages.getAnonymCallToken": `{"response":{"token":"ok-token"}}`,
	}}
	if _, _, _, _, err := fetchVkCredsVia(context.Background(), "join-id", s.client(), Profile{}); err != nil {
		t.Fatal(err)
	}
	for _, m := range s.seen {
		if m == "web_token" {
			t.Fatal("the account was used while anonymous joins worked")
		}
	}
}

// A session VK no longer accepts is the app's cue to ask for a new sign-in:
// VK_LOGIN_REJECTED, under CALL_REQUIRES_AUTH so every terminal path stops.
// Anything else on the way stays an ordinary failure the worker retries.
func TestVKAccountRejection(t *testing.T) {
	for _, tc := range []struct {
		name, method, body         string
		rejected, banned, terminal bool
	}{
		{"signed out", "web_token", `{"type":"error","error_info":"not logged in"}`, true, false, true},
		{"token revoked", "messages.getCallToken", `{"error":{"error_code":5,"error_msg":"User authorization failed"}}`, true, false, true},
		// 2026-12-02, a fresh sign-in: the web token came, then this on every try.
		{"account banned", "calls.getSettings", `{"error":{"error_code":18,"error_msg":"User was deleted or banned"}}`, true, true, true},
		{"VK busy", "messages.getCallToken", `{"error":{"error_code":10,"error_msg":"Internal server error"}}`, false, false, false},
		{"OK refuses", "vchat.joinConversationByLink", `{"error_code":457,"error_msg":"UNAUTHORIZED_RESTRICTION"}`, false, false, false},
		// 2026-12-03 (Android 09d1cd83): the own call, started at 18:31, was gone
		// by 01:23 — a dead call, not a failure to retry (isOKCallGone).
		{"call gone", "vchat.joinConversationByLink", `{"error_code":1107,"error_msg":"EXTERNAL_API_ERROR : 9000:Call not found"}`, false, false, true},
		{"no OK base", "messages.getCallToken", `{"response":{"token":"t","api_base_url":"http://api.okcdn.ru"}}`, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &vkAccountScript{t: t, override: map[string]string{tc.method: tc.body}}
			_, _, _, _, err := getVKCredsViaAccount(context.Background(), "join-id", testVKCookie, s.client(), Profile{})
			if err == nil {
				t.Fatal("no error")
			}
			if errors.Is(err, errVKAccountRejected) != tc.rejected || errors.Is(err, errVKAccountBanned) != tc.banned ||
				isTerminalCredError(err) != tc.terminal {
				t.Fatalf("rejected=%v banned=%v terminal=%v: %v", errors.Is(err, errVKAccountRejected),
					errors.Is(err, errVKAccountBanned), isTerminalCredError(err), err)
			}
			if strings.Contains(err.Error(), "sid") || strings.Contains(err.Error(), "web-token") {
				t.Fatalf("error leaks the session: %v", err)
			}
		})
	}
}

func TestVKAccountOKEndpoint(t *testing.T) {
	for in, want := range map[string]string{
		"https://api.okcdn.ru/":          "https://api.okcdn.ru/fb.do",
		"https://api.okcdn.ru":           "https://api.okcdn.ru/fb.do",
		"https://api.okcdn.ru/fb.do":     "https://api.okcdn.ru/fb.do",
		"https://calls.okcdn.ru/api?x=1": "https://calls.okcdn.ru/api/fb.do",
	} {
		if got, err := vkAccountOKEndpoint(in); err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "http://api.okcdn.ru", "okcdn.ru/fb.do"} {
		if _, err := vkAccountOKEndpoint(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestVKAccountKey(t *testing.T) {
	if k := vkAccountKey(""); k != "" {
		t.Fatalf("nobody signed in: %q", k)
	}
	a, again, b := vkAccountKey(testVKCookie), vkAccountKey(testVKCookie), vkAccountKey("remixsid=sid2; p=pp")
	if a == "" || a != again || a == b {
		t.Fatalf("keys %q %q %q", a, again, b)
	}
}

// A start VK refused the signed-in account for ends in its own status, so the
// tray can forget the session (-7) or ask for another account (-8); -6 stays
// the relays that carried nothing (Windows' own code, start_outcome.go).
func TestBootStatusNamesTheAccountRefusals(t *testing.T) {
	for rc, want := range map[int32]ReadyStatus{
		startVKAccountRejected:  ReadyStatusVKAccountRejected,
		startVKAccountBanned:    ReadyStatusVKAccountBanned,
		-2:                      ReadyStatusAuthRequired,
		startRelaysCarryNothing: ReadyStatusRelaysCarryNothing,
	} {
		b := &bootState{result: rc}
		if got := b.status(); got != want {
			t.Errorf("StartProxy %d: status %v, want %v", rc, got, want)
		}
	}
}

// withStartSignIn starts the test from a process no proxy start has named a
// sign-in in yet.
func withStartSignIn(t *testing.T) {
	t.Helper()
	reset := func() {
		startSignIn.Lock()
		startSignIn.key, startSignIn.started = "", false
		startSignIn.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

// noFetch fails the test if the slot goes to VK: it holds a credential.
func noFetch(t *testing.T) fetchFunc {
	return func(context.Context, string) (string, string, []string, int, error) {
		t.Error("went to VK for a credential the slot holds")
		return "", "", nil, 0, errors.New("no fetch")
	}
}

func slotUser(t *testing.T, group int, fn fetchFunc) string {
	t.Helper()
	user, _, _, err := getCredsCached(context.Background(), "link", group*streamsPerCredValue(), fn)
	if err != nil {
		t.Fatal(err)
	}
	return user
}

// A credential serves only the VK sign-in that fetched it: after a sign-out,
// or a sign-in as another session, the start goes to VK, and the sign-in
// before does not get it back either (Android TestTurnCredsKeptPerVKSignIn,
// its in-process half — Windows keeps no file of credentials).
func TestCredsKeptPerVKSignIn(t *testing.T) {
	const group = 92
	dropCredSlot(t, group)
	withStartSignIn(t)
	acctA, acctB := vkAccountKey("remixsid=a; p=a"), vkAccountKey("remixsid=b; p=b")

	dropCredsOfAnotherSignIn(acctA)
	fillSlot(t, group, "userA")

	// The same sign-in: the next start serves it.
	dropCredsOfAnotherSignIn(acctA)
	if got := slotUser(t, group, noFetch(t)); got != "userA" {
		t.Fatalf("the same sign-in: %s", got)
	}

	// Signed out: the account's credential is dropped.
	dropCredsOfAnotherSignIn("")
	if got := slotUser(t, group, fixedCreds("anon")); got != "anon" {
		t.Fatalf("signed out, served %s", got)
	}

	// Signed in as B: the anonymous one is dropped as well.
	dropCredsOfAnotherSignIn(acctB)
	if got := slotUser(t, group, fixedCreds("userB")); got != "userB" {
		t.Fatalf("signed in as B, served %s", got)
	}

	// Back to A: B's credential is dropped, and A's of before is not back.
	dropCredsOfAnotherSignIn(acctA)
	if got := slotUser(t, group, fixedCreds("userA2")); got != "userA2" {
		t.Fatalf("back to A, served %s", got)
	}
}

// The first start of a process names a sign-in nothing came before: that is
// no change, and the slots stay.
func TestFirstStartOfAProcessDropsNothing(t *testing.T) {
	const group = 91
	dropCredSlot(t, group)
	withStartSignIn(t)
	fillSlot(t, group, "user")

	dropCredsOfAnotherSignIn(vkAccountKey("remixsid=a; p=a"))
	if got := slotUser(t, group, noFetch(t)); got != "user" {
		t.Fatalf("first start of a process: %s", got)
	}
}
