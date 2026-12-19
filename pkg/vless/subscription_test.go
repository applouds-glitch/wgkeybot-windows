package vless

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A subscription of two servers, as the panel answers it.
const twoServers = `[{"remarks":"🇳🇱 Amsterdam","outbounds":[{"protocol":"freedom"}]},` +
	`{"remarks":"🇩🇪 Frankfurt","outbounds":[{"protocol":"freedom"}]}]`

// The stub a panel answers a request it did not accept with.
const stub = `[{"remarks":"App not supported","outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"0.0.0.0","port":1,"users":[{"id":"00000000-0000-0000-0000-000000000000"}]}]}}]}]`

// testDevice is what the requests say about the computer.
var testDevice = Device{ID: "0123456789abcdef", OSVersion: "10.0.26100", Model: "Test Laptop 13"}

// panel is a TLS server answering by handler, counting requests and keeping
// the last one's headers.
type panel struct {
	*httptest.Server
	hits atomic.Int32
	mu   sync.Mutex
	last http.Header
}

func newPanel(t *testing.T, h http.HandlerFunc) *panel {
	t.Helper()
	p := &panel{}
	p.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits.Add(1)
		p.mu.Lock()
		p.last = r.Header.Clone()
		p.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *panel) header() http.Header {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}

// fetcher asks p's server with its client (which trusts its certificate).
func fetcher(p *panel, logs *[]string) *Fetcher {
	f := &Fetcher{Client: p.Client(), Device: testDevice}
	if logs != nil {
		var mu sync.Mutex
		f.Logf = func(format string, args ...any) {
			mu.Lock()
			*logs = append(*logs, fmt.Sprintf(format, args...))
			mu.Unlock()
		}
	}
	return f
}

func serve(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}
}

func fetchErr(t *testing.T, err error) *FetchError {
	t.Helper()
	var fe *FetchError
	if !errors.As(err, &fe) {
		t.Fatalf("err = %v (%T), want a FetchError", err, err)
	}
	return fe
}

// The request presents itself as Happ does: its User-Agent, JSON, and the
// four device headers, Windows as the OS.
func TestRequestPresentsItselfAsHapp(t *testing.T) {
	p := newPanel(t, serve(twoServers))
	resp, remarks, err := fetcher(p, nil).fetchUsable(context.Background(), p.URL+"/sub/abc", Attempts, false)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Body != twoServers || strings.Join(remarks, "|") != "🇳🇱 Amsterdam|🇩🇪 Frankfurt" {
		t.Errorf("body %q, remarks %q", resp.Body, remarks)
	}
	h := p.header()
	for name, want := range map[string]string{
		"User-Agent": "Happ/4.8.0", "Accept": "application/json",
		"X-Hwid": "0123456789abcdef", "X-Device-Os": "Windows", "X-Ver-Os": "10.0.26100", "X-Device-Model": "Test Laptop 13",
	} {
		if got := h.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func TestDeviceHeaders(t *testing.T) {
	if h := deviceHeaders(Device{OSVersion: "10.0", Model: "M"}); h != nil {
		t.Errorf("headers without an id: %v", h)
	}
	got := deviceHeaders(Device{ID: " id1\r\n", OSVersion: "10.0\r\nx-evil: 1", Model: "Ноутбук"})
	want := [][2]string{{"x-hwid", "id1"}, {"x-device-os", "Windows"}, {"x-ver-os", "10.0x-evil: 1"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("headers = %v, want %v (CR, LF and non-ASCII dropped, an empty model left out)", got, want)
	}
}

// The panel's refusal is read from its headers before the status and the
// body; the limit wins.
func TestRefusalByHeaders(t *testing.T) {
	for _, c := range []struct {
		name         string
		status       int
		max, notSupp string
		want         Kind
	}{
		{"limit on a 200 with servers", 200, "true", "", DeviceLimit},
		{"limit wins", 403, " TRUE ", "true", DeviceLimit},
		{"no usable id", 200, "", "true", Refused},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newPanel(t, func(w http.ResponseWriter, _ *http.Request) {
				if c.max != "" {
					w.Header().Set("x-hwid-max-devices-reached", c.max)
				}
				if c.notSupp != "" {
					w.Header().Set("x-hwid-not-supported", c.notSupp)
				}
				w.WriteHeader(c.status)
				_, _ = io.WriteString(w, twoServers)
			})
			_, _, err := fetcher(p, nil).fetchUsable(context.Background(), p.URL, Attempts, false)
			if fe := fetchErr(t, err); fe.Kind != c.want || fe.Retryable {
				t.Errorf("error %+v, want %v", fe, c.want)
			}
			if p.hits.Load() != 1 {
				t.Errorf("asked %d times, want once", p.hits.Load())
			}
		})
	}
	if refusalByHeaders("false", "") != nil || refusalByHeaders("", "") != nil {
		t.Error("an answer without the headers is a refusal")
	}
}

func TestStubRefused(t *testing.T) {
	p := newPanel(t, serve(stub))
	_, _, err := fetcher(p, nil).fetchUsable(context.Background(), p.URL, Attempts, false)
	if fe := fetchErr(t, err); fe.Kind != Refused {
		t.Errorf("stub: %+v", fe)
	}
	// Several configs, one of them so named, are the provider's business.
	two := `[{"remarks":"App not supported","outbounds":[{"protocol":"freedom"}]},{"remarks":"B","outbounds":[{"protocol":"freedom"}]}]`
	if _, err := ListServers(two); err != nil {
		t.Errorf("a real subscription refused: %v", err)
	}
}

// Base64 links (what a panel answers another app), HTML and broken JSON are
// nothing Xray can run.
func TestUnusableBodies(t *testing.T) {
	links := base64.StdEncoding.EncodeToString([]byte("vless://uuid@host:443?security=reality#A\n"))
	for _, body := range []string{links, "<html>busy</html>", `[{"remarks":"A"`, "", "[]"} {
		if _, err := ListServers(body); err == nil || KindOf(err) != Unusable {
			t.Errorf("%q: err = %v, want Unusable", body, err)
		}
	}
}

// No answer and 5xx are asked again, up to the attempts; any other status is
// final.
func TestRetries(t *testing.T) {
	var fails atomic.Int32
	fails.Store(2)
	p := newPanel(t, func(w http.ResponseWriter, r *http.Request) {
		if fails.Add(-1) >= 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		serve(twoServers)(w, r)
	})
	var logs []string
	if _, _, err := fetcher(p, &logs).fetchUsable(context.Background(), p.URL, Attempts, false); err != nil {
		t.Fatalf("after two 503s: %v", err)
	}
	if p.hits.Load() != 3 {
		t.Errorf("asked %d times, want 3", p.hits.Load())
	}

	p.hits.Store(0)
	fails.Store(10)
	_, _, err := fetcher(p, nil).fetchUsable(context.Background(), p.URL, Attempts, false)
	if fe := fetchErr(t, err); fe.Kind != Unreachable || fe.Detail != "HTTP 503" || p.hits.Load() != 3 {
		t.Errorf("err %+v after %d requests", fe, p.hits.Load())
	}

	nf := newPanel(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	_, _, err = fetcher(nf, nil).fetchUsable(context.Background(), nf.URL, Attempts, false)
	if fe := fetchErr(t, err); fe.Kind != Unreachable || fe.Retryable || nf.hits.Load() != 1 {
		t.Errorf("404: %+v after %d requests", fe, nf.hits.Load())
	}
}

// A connection the panel drops is asked again.
func TestDroppedConnectionRetried(t *testing.T) {
	var drops atomic.Int32
	drops.Store(1)
	p := newPanel(t, func(w http.ResponseWriter, r *http.Request) {
		if drops.Add(-1) >= 0 {
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				c.Close()
			}
			return
		}
		serve(twoServers)(w, r)
	})
	if _, _, err := fetcher(p, nil).fetchUsable(context.Background(), p.URL, Attempts, false); err != nil {
		t.Fatalf("after a dropped connection: %v", err)
	}
	if p.hits.Load() != 2 {
		t.Errorf("asked %d times, want 2", p.hits.Load())
	}
}

func TestBodyCap(t *testing.T) {
	big := "[" + strings.Repeat(" ", MaxBodyBytes) + "]"
	p := newPanel(t, serve(big))
	_, _, err := fetcher(p, nil).fetchUsable(context.Background(), p.URL, Attempts, false)
	if fe := fetchErr(t, err); fe.Kind != Unusable || p.hits.Load() != 1 {
		t.Errorf("past the cap: %+v after %d requests", fe, p.hits.Load())
	}
}

// A body that stops coming is cut off once nothing came for the read
// timeout.
func TestReadCappedStall(t *testing.T) {
	pr, pw := io.Pipe()
	go func() { _, _ = pw.Write([]byte("[1,")) }()
	stalled := make(chan struct{})
	_, err := readCapped(pr, 100, func() {
		close(stalled)
		pw.CloseWithError(errReadTimeout)
	}, 50*time.Millisecond)
	if !errors.Is(err, errReadTimeout) {
		t.Errorf("err = %v", err)
	}
	select {
	case <-stalled:
	default:
		t.Error("the stall did not fire")
	}
}

// A redirect is followed only to https.
func TestRedirectOffHTTPS(t *testing.T) {
	p := newPanel(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/sub/secret", http.StatusFound)
	})
	_, _, err := fetcher(p, nil).fetchUsable(context.Background(), p.URL, Attempts, false)
	fe := fetchErr(t, err)
	if fe.Kind != Unreachable || !strings.Contains(fe.Detail, "redirect off https") || strings.Contains(fe.Detail, "secret") {
		t.Errorf("redirect: %+v", fe)
	}
}

// No error text carries the URL, its host or its path, whatever failed.
func TestErrorsNeverQuoteTheURL(t *testing.T) {
	const secret = "u7Hq2kSECRET"
	for _, u := range []string{
		"https://127.0.0.1:1/sub/" + secret,
		"https://" + secret + ".invalid/sub/" + secret,
		"http://example.com/sub/" + secret,
		"https://[::1/sub/" + secret,
	} {
		f := &Fetcher{Device: testDevice}
		_, _, err := f.fetchUsable(context.Background(), u, 1, false)
		if err == nil {
			t.Fatalf("%s: no error", u)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "example.com") {
			t.Errorf("error quotes the URL: %q", err)
		}
	}
}

// A cancelled request is not asked again.
func TestCancelledNotRetried(t *testing.T) {
	p := newPanel(t, func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	_, _, err := fetcher(p, nil).fetchUsable(ctx, p.URL, Attempts, false)
	if err == nil || p.hits.Load() != 1 {
		t.Errorf("err %v after %d requests", err, p.hits.Load())
	}
}

func TestMessages(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range []Kind{Unreachable, Refused, Unusable, DeviceLimit} {
		m := Message(k)
		if m == "" || seen[m] {
			t.Errorf("%v: text %q is empty or shared", k, m)
		}
		seen[m] = true
	}
	if !fallsBackToCopy(Unreachable) || !fallsBackToCopy(Unusable) || !fallsBackToCopy(Refused) || fallsBackToCopy(DeviceLimit) {
		t.Error("only the device limit is not answered with the saved copy")
	}
}

func TestUsableModel(t *testing.T) {
	for v, want := range map[string]string{
		" ThinkPad X1 Carbon Gen 9 ": "ThinkPad X1 Carbon Gen 9", "Surface Laptop 5": "Surface Laptop 5",
		"System Product Name": "", "To Be Filled By O.E.M.": "", "Default string": "", "": "",
	} {
		if got := UsableModel(v); got != want {
			t.Errorf("%q → %q, want %q", v, got, want)
		}
	}
}

func TestIsSubscriptionURL(t *testing.T) {
	for s, want := range map[string]bool{
		"https://sub.example/s/abc": true, " HTTPS://sub.example/x ": true,
		"http://sub.example/s": false, "https://": false, "sub.example/s": false, "": false, "null": false,
	} {
		if got := IsSubscriptionURL(s); got != want {
			t.Errorf("%q: %v, want %v", s, got, want)
		}
	}
}
