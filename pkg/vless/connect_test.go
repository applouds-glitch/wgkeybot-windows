package vless

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wgkeybot/windows/pkg/happrouting"
)

// fakeClock moves only when the attempts say so.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

// Android XrayConnectTest's probeLoop cases.
func TestProbeLoop(t *testing.T) {
	ctx := context.Background()
	up := func() bool { return true }

	clock := &fakeClock{t: time.Unix(0, 0)}
	calls := 0
	r := probeLoop(ctx, 20*time.Second, time.Millisecond, up, clock.now, func(_ context.Context, timeout time.Duration) (int, error) {
		calls++
		if timeout > ProbeAttemptTimeout {
			t.Errorf("attempt timeout %v", timeout)
		}
		clock.t = clock.t.Add(time.Second)
		if calls < 3 {
			return 0, errors.New("refused")
		}
		return 204, nil
	})
	if r.Outcome != ProbeOK || r.Code != 204 || r.After != 3*time.Second || calls != 3 {
		t.Errorf("ok after two failures: %+v, %d calls", r, calls)
	}

	clock = &fakeClock{t: time.Unix(0, 0)}
	r = probeLoop(ctx, 20*time.Second, time.Millisecond, up, clock.now, func(_ context.Context, timeout time.Duration) (int, error) {
		clock.t = clock.t.Add(timeout)
		return 500, nil
	})
	if r.Outcome != ProbeFailed || r.LastProblem != "HTTP 500 after 4 attempt(s)" {
		t.Errorf("failed: %+v", r)
	}

	// 3xx is an answer: the probe follows no redirect.
	r = probeLoop(ctx, time.Second, time.Millisecond, up, time.Now, func(context.Context, time.Duration) (int, error) { return 302, nil })
	if r.Outcome != ProbeOK {
		t.Errorf("302: %+v", r)
	}

	r = probeLoop(ctx, time.Second, time.Millisecond, func() bool { return false }, time.Now,
		func(context.Context, time.Duration) (int, error) { t.Fatal("asked"); return 0, nil })
	if r.Outcome != ProbeDown {
		t.Errorf("down: %+v", r)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	r = probeLoop(cancelled, time.Second, time.Millisecond, up, time.Now,
		func(context.Context, time.Duration) (int, error) { t.Fatal("asked"); return 0, nil })
	if r.Outcome != ProbeAborted {
		t.Errorf("aborted: %+v", r)
	}
}

func TestProbeRequest(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "https://elsewhere.invalid/", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	client := srv.Client()
	client.CheckRedirect = NoRedirects
	if r := Probe(context.Background(), client, srv.URL+"/generate_204", nil); r.Outcome != ProbeOK || r.Code != 204 {
		t.Errorf("204: %+v", r)
	}
	if r := Probe(context.Background(), client, srv.URL+"/moved", nil); r.Outcome != ProbeOK || r.Code != 302 {
		t.Errorf("redirect not followed: %+v", r)
	}
}

// hostRouter sends each request to the test server named for its host.
type hostRouter map[string]*httptest.Server

func (h hostRouter) RoundTrip(r *http.Request) (*http.Response, error) {
	srv, ok := h[r.URL.Hostname()]
	if !ok {
		return nil, context.DeadlineExceeded
	}
	r2 := r.Clone(r.Context())
	r2.URL.Scheme, r2.URL.Host = "https", strings.TrimPrefix(srv.URL, "https://")
	return srv.Client().Transport.RoundTrip(r2)
}

// Android DirectCheckTest: the verdicts, and the classes the answers get.
func TestDirectCheck(t *testing.T) {
	for _, c := range []struct {
		google, domestic string
		want             Verdict
	}{
		{"ok", "ok", VerdictServer}, {"ok", "timeout", VerdictServer},
		{"timeout", "ok", VerdictWhitelist}, {"HTTP 302", "ok", VerdictWhitelist},
		{"timeout", "timeout", VerdictOffline},
	} {
		if got := verdictOf(c.google, c.domestic); got != c.want {
			t.Errorf("%s/%s: %v, want %v", c.google, c.domestic, got, c.want)
		}
	}

	status := func(code int) *httptest.Server {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
		t.Cleanup(s.Close)
		return s
	}
	check := func(router hostRouter) DirectResult {
		return DirectCheck(context.Background(), &http.Client{Transport: router, CheckRedirect: NoRedirects})
	}
	// A whitelist: Google answers with the operator's redirect, VK with anything.
	r := check(hostRouter{"www.gstatic.com": status(302), "api.vk.ru": status(404)})
	if r.Google != "HTTP 302" || r.Domestic != "ok" || r.Verdict() != VerdictWhitelist {
		t.Errorf("whitelist: %+v", r)
	}
	r = check(hostRouter{"www.gstatic.com": status(204), "api.vk.ru": status(200)})
	if r.Verdict() != VerdictServer {
		t.Errorf("server: %+v", r)
	}
	r = check(hostRouter{})
	if r.Google != "timeout" || r.Verdict() != VerdictOffline {
		t.Errorf("offline: %+v", r)
	}
}

func TestPickServer(t *testing.T) {
	remarks := []string{"Austria", "Germany", "Germany"}
	for _, c := range []struct {
		stored string
		want   int
	}{{"", 0}, {"Germany", 1}, {"Gone", 0}, {"Austria", 0}} {
		if got := PickServer(remarks, c.stored); got != c.want {
			t.Errorf("%q: %d, want %d", c.stored, got, c.want)
		}
	}
	if PickServer(nil, "x") != 0 {
		t.Error("empty")
	}
	// Servers without a name: kept by their label, "Сервер N".
	unnamed := []string{"", "Germany", "  ", " Austria "}
	for _, c := range []struct {
		stored string
		want   int
		found  bool
	}{
		{"", 0, false},
		{"Сервер 1", 0, true},
		{"Сервер 3", 2, true},
		{"Сервер 2", 0, false}, // its server has a name
		{"Austria", 3, true},
		{" Austria ", 3, true}, // a remark kept before labels
		{"Сервер 9", 0, false},
	} {
		if got, found := FindServer(unnamed, c.stored); got != c.want || found != c.found {
			t.Errorf("unnamed %q: %d, %v; want %d, %v", c.stored, got, found, c.want, c.found)
		}
	}
	// A remark that reads like a label wins over the label.
	if got := PickServer([]string{"", "Сервер 1"}, "Сервер 1"); got != 1 {
		t.Errorf("remark over label: %d", got)
	}
	if !strings.Contains(NoTrafficMessage(), "20 с") {
		t.Errorf("no traffic: %q", NoTrafficMessage())
	}
}

// A geo file the profile names is downloaded at connect when missing, and
// lands where Xray loads it; DirectIp gives single addresses only.
func TestGeoForConnect(t *testing.T) {
	// A geosite.dat with one entry, code "ru".
	geosite := []byte{0x0A, 0x04, 0x0A, 0x02, 'r', 'u'}
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write(geosite)
	}))
	defer srv.Close()
	js := `{"Name":"Bypass","GlobalProxy":"true","DirectIp":["203.0.113.7","10.0.0.0/8","172.19.0.1"],` +
		`"DirectSites":["geosite:ru"],"Geositeurl":"` + srv.URL + `/geosite.dat","UseChunkFiles":"false"}`
	profile := happrouting.FromHeader("happ://routing/add/" + base64.StdEncoding.EncodeToString([]byte(js))).JSON()
	if profile == "" {
		t.Fatal("no profile")
	}
	dir := filepath.Join(t.TempDir(), "xray")
	store := &memStore{}
	var logs []string
	g := &GeoFiles{Dir: dir, State: store, Client: srv.Client(), Logf: func(f string, a ...any) { logs = append(logs, f) }}

	ready := g.ForConnect(context.Background(), profile, twoServers, "https://panel.example/sub/1", 5*time.Second)
	if ready.AssetDir != dir || strings.Join(ready.DirectCIDRs, ",") != "203.0.113.7/32" || ready.Skipped != 2 {
		t.Errorf("ready: %+v", ready)
	}
	if hits.Load() != 1 {
		t.Errorf("downloaded %d times", hits.Load())
	}
	if b, err := os.ReadFile(filepath.Join(dir, happrouting.GeoSite)); err != nil || len(b) != len(geosite) {
		t.Errorf("geosite.dat: %v, %d bytes", err, len(b))
	}
	if len(store.data) == 0 {
		t.Error("no state kept")
	}
	// The next connect finds it on disk and asks nothing.
	g.ForConnect(context.Background(), profile, twoServers, "https://panel.example/sub/1", 5*time.Second)
	if hits.Load() != 1 {
		t.Errorf("downloaded again: %d", hits.Load())
	}
	// Without a profile: just the directory.
	if r := g.ForConnect(context.Background(), "", twoServers, "", time.Second); r.AssetDir != dir || r.DirectCIDRs != nil {
		t.Errorf("no profile: %+v", r)
	}
	for _, l := range logs {
		if strings.Contains(l, srv.URL) || strings.Contains(l, "203.0.113.7") {
			t.Errorf("log line carries a secret: %q", l)
		}
	}
}

// Android's wgk_vless_switch_* strings, word for word.
func TestSwitchMessages(t *testing.T) {
	for got, want := range map[string]string{
		SwitchRefusedMessage("Austria"):  "Austria не запустился, вернулись на прежний сервер",
		SwitchNoAnswerMessage("Austria"): "Austria не ответил за 20 с, вернулись на прежний сервер",
		SwitchDownMessage:                "Сервер не запустился, VPN отключён",
		SwitchWaitMessage:                "Дождитесь подключения",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// Android's serverName: the remark trimmed, "Сервер N" (from 1) without one.
func TestServerLabel(t *testing.T) {
	for _, c := range []struct {
		remark string
		index  int
		want   string
	}{
		{"Austria", 0, "Austria"},
		{"  Нидерланды  ", 4, "Нидерланды"},
		{"", 0, "Сервер 1"},
		{" \t", 2, "Сервер 3"},
	} {
		if got := ServerLabel(c.remark, c.index); got != c.want {
			t.Errorf("%q #%d: %q, want %q", c.remark, c.index, got, c.want)
		}
	}
}
