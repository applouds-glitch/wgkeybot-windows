/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wgkeybot/windows/pkg/dnstun"
)

// From iOS dnstun_side_test.go, and a live check of the chain's last way.

func decodeDNSTunnelResult(t *testing.T, s string) dnstunResult {
	t.Helper()
	var r dnstunResult
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		t.Fatalf("not JSON: %q: %v", s, err)
	}
	return r
}

// Input the tunnel cannot work with is refused at once, without a session: the
// caller gets reason "config" and does not wait timeout_ms.
func TestDNSTunnelGetRefusesBadInputAtOnce(t *testing.T) {
	for _, tc := range []struct {
		name, config, url, headers, message string
	}{
		{"config", `{`, "https://example.com/api", "", "bad tunnel config"},
		{"headers", `{}`, "https://example.com/api", `["x"]`, "bad headers"},
		{"url", `{}`, "/api/v1/init/token", "", "bad url"},
	} {
		r := decodeDNSTunnelResult(t, DNSTunnelGet(tc.config, tc.url, tc.headers))
		if r.Status != "error" || r.Reason != "config" || r.Message != tc.message {
			t.Fatalf("%s: got %+v, want config error %q", tc.name, r, tc.message)
		}
	}
}

// The path /api/v1/init/{token} carries the one-time config token: a net/http
// error prints the whole URL, and the message goes to the log and to the user.
func TestDNSTunnelErrorsLoseTheURL(t *testing.T) {
	const token = "SECRET-INIT-TOKEN"
	err := withoutURL(&url.Error{Op: "Get", URL: "https://api.example/api/v1/init/" + token, Err: errors.New("EOF")})
	if strings.Contains(err.Error(), token) || err.Error() != "EOF" {
		t.Fatalf("URL survived: %v", err)
	}
	plain := errors.New("no session")
	if withoutURL(plain) != plain {
		t.Fatal("an error without a URL must pass as it is")
	}
}

// The reason survives the URL's removal: the kind is what the caller reads.
func TestDNSTunnelReasons(t *testing.T) {
	for err, want := range map[error]string{
		dnstun.ErrNotReady: "no_session",
		&url.Error{Op: "Get", URL: "https://x/", Err: dnstun.ErrNotReady}: "no_session",
		dnstun.ErrConfig:    "config",
		errors.New("reset"): "request",
	} {
		if got := dnstunReason(withoutURL(err)); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
}

// The MasterDnsVPN client's lines go into the journal without its prefix, and
// the built-in server and resolvers as stand-ins, as in the source.
func TestDNSTunnelLogLinesMaskTheBuiltinTunnel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnstun.log")
	SetLogFilePath(path)
	t.Cleanup(func() { SetLogFilePath("") })

	cfg, err := dnstun.WithBuiltin(dnstun.Config{})
	if err != nil || len(cfg.Domains) == 0 || len(cfg.Resolvers) == 0 {
		t.Fatal("built-in tunnel unreadable")
	}
	domain, resolver := cfg.Domains[0], cfg.Resolvers[0]
	line := "2026/12/03 02:42:59 [MasterDnsVPN Client] [INFO] Session init attempt with " +
		domain + " and resolver " + resolver + "\n"
	if n, err := (dnstunLogWriter{}).Write([]byte(line)); err != nil || n != len(line) {
		t.Fatalf("Write = %d, %v", n, err)
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	// Not printed: a failure here would print what the source masks.
	if strings.Contains(got, domain) || strings.Contains(got, resolver) {
		t.Fatal("built-in tunnel in the journal")
	}
	if !strings.Contains(got, "[DNS Tunnel] [INFO] Session init attempt with <tunnel> and resolver builtin#") {
		t.Fatal("line not rewritten")
	}
	if strings.Contains(got, "MasterDnsVPN") {
		t.Fatal("client prefix kept")
	}
}

// Any line of the proxy's that names the API's mirror — a lookup, a dial —
// names "<mirror>" instead, in any case.
func TestLogLinesMaskTheMirror(t *testing.T) {
	host, err := dnstun.BuiltinMirror()
	if err != nil {
		t.Fatal("no mirror built in")
	}
	path := filepath.Join(t.TempDir(), "mirror.log")
	SetLogFilePath(path)
	t.Cleanup(func() { SetLogFilePath("") })
	turnLog("[DNS] lookup %s failed, then %s", host, strings.ToUpper(host))
	b, _ := os.ReadFile(path)
	got := strings.ToLower(string(b))
	if strings.Contains(got, strings.ToLower(host)) {
		t.Fatal("the mirror's host in the journal")
	}
	if strings.Count(got, "<mirror>") != 2 {
		t.Fatal("the mirror's host not replaced")
	}
}

// TestLiveAPIThroughTheBuiltinDNSTunnel raises the real built-in tunnel from
// this machine and asks the API for a config with no session through it, as
// APIClient's last way does: the API itself answers 401. Only with
// DNSTUN_LIVE set, as pkg/dnstun's live tests; it needs no file, the tunnel
// is the built-in one, and it logs no value of it.
func TestLiveAPIThroughTheBuiltinDNSTunnel(t *testing.T) {
	if os.Getenv("DNSTUN_LIVE") == "" {
		t.Skip("DNSTUN_LIVE not set")
	}
	t.Cleanup(DNSTunnelClose)
	cfg, err := json.Marshal(dnstunConfigJSON{TicketFile: filepath.Join(t.TempDir(), dnstunTicketFileName), TimeoutMs: 60_000})
	if err != nil {
		t.Fatal(err)
	}
	r := decodeDNSTunnelResult(t, DNSTunnelGet(string(cfg), "https://key.shadowgate.online/api/v1/config",
		`{"Accept":"application/json","X-App-Version":"live-test"}`))
	t.Logf("status %s, HTTP %d over %s, %d bytes; reason %q", r.Status, r.Code, r.Transport, len(r.Body), r.Reason)
	if r.Status != "ok" || r.Code != 401 {
		t.Fatalf("want HTTP 401 from the API itself, got %s %d (%s)", r.Status, r.Code, r.Reason)
	}
}
