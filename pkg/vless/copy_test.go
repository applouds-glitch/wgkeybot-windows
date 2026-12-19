package vless

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wgkeybot/windows/pkg/happrouting"
)

// memStore is the encrypted file in memory.
type memStore struct {
	mu    sync.Mutex
	data  []byte
	saves int
	fail  bool
}

func (m *memStore) Load() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.data, nil
}

func (m *memStore) Save(b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return errors.New("disk full")
	}
	m.data = append([]byte(nil), b...)
	m.saves++
	return nil
}

// routingHeader is a Happ routing profile as the panel sends it.
func routingHeader(name string) string {
	js := `{"Name":"` + name + `","GlobalProxy":"true","DirectIp":["203.0.113.7"],"DirectSites":["geosite:category-ru"]}`
	return "happ://routing/add/" + base64.StdEncoding.EncodeToString([]byte(js))
}

func subs(store Store, f *Fetcher, logs *[]string, now *time.Time) *Subscriptions {
	s := &Subscriptions{Store: store, Fetcher: f}
	if now != nil {
		s.Now = func() time.Time { return *now }
	}
	if logs != nil {
		var mu sync.Mutex
		s.Logf = func(format string, args ...any) {
			mu.Lock()
			*logs = append(*logs, fmt.Sprintf(format, args...))
			mu.Unlock()
		}
	}
	return s
}

// A fresh answer is kept, with its routing profile and spare address; when
// the panel does not answer, the copy stands in — not after the device limit,
// and not when the caller asked for a fresh one only.
func TestObtainKeepsAndFallsBack(t *testing.T) {
	var mode atomic.Value
	mode.Store("ok")
	var spareURL string
	p := newPanel(t, func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case "ok":
			w.Header().Set(HeaderRouting, routingHeader("Bypass RU"))
			w.Header().Set(HeaderFallback, spareURL+"#opts")
			serve(twoServers)(w, r)
		case "down":
			w.WriteHeader(http.StatusBadGateway)
		case "limit":
			w.Header().Set("x-hwid-max-devices-reached", "true")
			w.WriteHeader(http.StatusForbidden)
		}
	})
	spareURL = "https://spare.invalid/sub/1"
	url := p.URL + "/sub/abc"
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	store := &memStore{}
	var logs []string
	s := subs(store, fetcher(p, &logs), &logs, &now)

	got, err := s.Obtain(context.Background(), url, true)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Fresh || got.Body != twoServers || len(got.Remarks) != 2 || !got.FetchedAt.Equal(now) {
		t.Errorf("fresh: %+v", got)
	}
	if prof := happrouting.FromJSON(got.Profile); prof == nil || prof.Name != "Bypass RU" {
		t.Errorf("profile = %q", got.Profile)
	}
	c, ok := decodeCopy(store.data, URLKey(url))
	if !ok || c.Fallback != spareURL || c.Routing != got.Profile || c.FetchedAt != now.UnixMilli() {
		t.Errorf("copy = %+v", c)
	}
	if strings.Contains(string(store.data), url) {
		t.Error("the copy keeps the URL itself")
	}
	if at, ok := s.SavedAt(url); !ok || !at.Equal(now) {
		t.Errorf("SavedAt = %v, %v", at, ok)
	}

	mode.Store("down")
	later := now.Add(3 * time.Hour)
	now = later
	if _, err := s.Obtain(context.Background(), url, false); err == nil || KindOf(err) != Unreachable {
		t.Errorf("fresh only, panel down: err = %v", err)
	}
	got, err = s.Obtain(context.Background(), url, true)
	if err != nil {
		t.Fatalf("panel down, copy saved: %v", err)
	}
	if got.Fresh || got.Body != twoServers || got.FetchedAt.Equal(later) || got.Profile == "" {
		t.Errorf("from the copy: %+v", got)
	}

	mode.Store("limit")
	if _, err := s.Obtain(context.Background(), url, true); KindOf(err) != DeviceLimit {
		t.Errorf("device limit: err = %v, want DeviceLimit and no copy", err)
	}

	// The copy belongs to its URL: another one has none.
	mode.Store("down")
	if _, err := s.Obtain(context.Background(), p.URL+"/sub/other", true); err == nil {
		t.Error("another URL ran on this URL's copy")
	}
	if _, ok := s.Saved(p.URL + "/sub/other"); ok {
		t.Error("Saved of another URL")
	}
	if sv, ok := s.Saved(url); !ok || sv.Body != twoServers || len(sv.Remarks) != 2 {
		t.Errorf("Saved = %+v, %v", sv, ok)
	}

	for _, l := range logs {
		if strings.Contains(l, url) || strings.Contains(l, "/sub/") || strings.Contains(l, "spare.invalid") ||
			strings.Contains(l, testDevice.ID) || strings.Contains(l, "Amsterdam") || strings.Contains(l, "203.0.113.7") {
			t.Errorf("log line carries a secret: %q", l)
		}
	}
}

// The panel's own address failing sends the request to its spare one, which
// keeps the profile and itself when it says nothing; a refusal does not.
func TestObtainSpareAddress(t *testing.T) {
	primary := newPanel(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	spare := newPanel(t, serve(twoServers))
	// Both servers' certificates: one client trusting either.
	client := primary.Client()
	client.Transport.(*http.Transport).TLSClientConfig.RootCAs.AddCert(spare.Certificate())

	url := primary.URL + "/sub/abc"
	store := &memStore{data: encodeCopy(savedCopy{URL: URLKey(url), FetchedAt: 1, Body: twoServers,
		Routing: happrouting.FromHeader(routingHeader("Kept")).JSON(), Fallback: spare.URL + "/s"})}
	s := subs(store, &Fetcher{Client: client, Device: testDevice}, nil, nil)
	got, err := s.Obtain(context.Background(), url, true)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Fresh || primary.hits.Load() != int32(Attempts) || spare.hits.Load() != 1 {
		t.Errorf("fresh %v after %d + %d requests", got.Fresh, primary.hits.Load(), spare.hits.Load())
	}
	c, _ := decodeCopy(store.data, URLKey(url))
	if c.Fallback != spare.URL+"/s" || happrouting.FromJSON(c.Routing) == nil {
		t.Errorf("the spare's silent answer dropped what was kept: %+v", c)
	}

	// A refusal from the panel itself is not asked of the spare.
	refusing := newPanel(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("x-hwid-not-supported", "true")
		w.WriteHeader(http.StatusForbidden)
	})
	client2 := refusing.Client()
	client2.Transport.(*http.Transport).TLSClientConfig.RootCAs.AddCert(spare.Certificate())
	spare.hits.Store(0)
	url2 := refusing.URL + "/sub/x"
	store2 := &memStore{data: encodeCopy(savedCopy{URL: URLKey(url2), FetchedAt: 1, Body: twoServers, Fallback: spare.URL + "/s"})}
	if _, err := subs(store2, &Fetcher{Client: client2, Device: testDevice}, nil, nil).Obtain(context.Background(), url2, false); KindOf(err) != Refused {
		t.Errorf("refusal: err = %v", err)
	}
	if spare.hits.Load() != 0 {
		t.Error("a refusal went to the spare address")
	}
}

// Reading the saved copy does not wait for a fetch under way.
func TestSavedDoesNotWaitForAFetch(t *testing.T) {
	release := make(chan struct{})
	p := newPanel(t, func(w http.ResponseWriter, r *http.Request) {
		<-release
		serve(twoServers)(w, r)
	})
	defer close(release)
	url := p.URL + "/sub/abc"
	store := &memStore{data: encodeCopy(savedCopy{URL: URLKey(url), FetchedAt: 1, Body: twoServers})}
	s := subs(store, fetcher(p, nil), nil, nil)
	go func() { _, _ = s.Obtain(context.Background(), url, false) }()
	for p.hits.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	done := make(chan bool)
	go func() {
		_, ok := s.Saved(url)
		_, ok2 := s.SavedAt(url)
		done <- ok && ok2
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Error("no saved copy")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Saved waited for the fetch")
	}
}

// A copy that cannot be saved does not fail the fetch.
func TestObtainSaveFailure(t *testing.T) {
	p := newPanel(t, serve(twoServers))
	if got, err := subs(&memStore{fail: true}, fetcher(p, nil), nil, nil).Obtain(context.Background(), p.URL, true); err != nil || !got.Fresh {
		t.Errorf("got %+v, err %v", got, err)
	}
}

func TestDecodeCopy(t *testing.T) {
	key := URLKey("https://a.example/s")
	good := encodeCopy(savedCopy{URL: key, FetchedAt: 5, Body: "b"})
	if _, ok := decodeCopy(good, key); !ok {
		t.Error("a good copy refused")
	}
	for _, b := range [][]byte{good[:len(good)-2], []byte("{}"), encodeCopy(savedCopy{URL: key}), encodeCopy(savedCopy{URL: "x", Body: "b"})} {
		if _, ok := decodeCopy(b, key); ok {
			t.Errorf("%s taken as a copy", b)
		}
	}
	// Android's own copy format reads the same (fields, Unix ms).
	android := `{"url":"` + key + `","fetched_at":1765630000000,"body":"[]","routing":"{}","fallback":"https://s.example/x"}`
	c, ok := decodeCopy([]byte(android), key)
	if !ok || c.FetchedAt != 1765630000000 || c.Fallback != "https://s.example/x" {
		t.Errorf("Android's format: %+v", c)
	}
}

// An answer that is JSON but nothing Xray can run — the panel's error page
// with HTTP 200, outbounds that are none — leaves the good copy as it was and
// is asked of the spare address (Android 903c7d64, iOS 27d7d83).
func TestObtainErrorPageKeepsTheCopy(t *testing.T) {
	for _, page := range []string{
		`{"error":"maintenance"}`,
		`[{"error":"maintenance"},{"outbounds":[]}]`,
		`[{"remarks":"x","outbounds":["not an outbound"]}]`,
	} {
		p := newPanel(t, serve(page))
		spare := newPanel(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
		client := p.Client()
		client.Transport.(*http.Transport).TLSClientConfig.RootCAs.AddCert(spare.Certificate())
		url := p.URL + "/sub/abc"
		good := encodeCopy(savedCopy{URL: URLKey(url), FetchedAt: 1, Body: twoServers, Fallback: spare.URL + "/s"})
		store := &memStore{data: good}
		s := subs(store, &Fetcher{Client: client, Device: testDevice}, nil, nil)

		if _, err := s.Obtain(context.Background(), url, false); err == nil {
			t.Errorf("%s: taken as a subscription", page)
		}
		got, err := s.Obtain(context.Background(), url, true)
		if err != nil || got.Fresh || got.Body != twoServers {
			t.Errorf("%s: got %+v, err %v; want the saved copy", page, got, err)
		}
		if store.saves != 0 || string(store.data) != string(good) {
			t.Errorf("%s: replaced the good copy", page)
		}
		if spare.hits.Load() == 0 {
			t.Errorf("%s: the spare address was not asked", page)
		}
	}
}

// An error page an earlier version saved as the copy is no copy to connect
// on: the panel is asked, and its answer takes the place.
func TestObtainReplacesASavedErrorPage(t *testing.T) {
	p := newPanel(t, serve(twoServers))
	url := p.URL + "/sub/abc"
	store := &memStore{data: encodeCopy(savedCopy{URL: URLKey(url), FetchedAt: 1, Body: `{"error":"maintenance"}`})}
	s := subs(store, fetcher(p, nil), nil, nil)
	if got, ok := s.Saved(url); ok {
		t.Errorf("the saved error page is a copy to connect on: %+v", got)
	}
	if _, err := s.Obtain(context.Background(), url, true); err != nil {
		t.Fatal(err)
	}
	if got, ok := s.Saved(url); !ok || len(got.Remarks) != 2 {
		t.Errorf("after a fetch: %+v, %v", got, ok)
	}
}
