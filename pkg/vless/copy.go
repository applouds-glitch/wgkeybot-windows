package vless

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/wgkeybot/windows/pkg/happrouting"
)

// Store keeps the last good copy, encrypted (winbridge: DPAPI, a file in the
// app's folder). It is one slot: the copy of the current subscription URL.
type Store interface {
	// Load is what Save wrote last; nil and no error when nothing is kept.
	Load() ([]byte, error)
	// Save replaces it.
	Save([]byte) error
}

// savedCopy is the last good body as kept (Android's encodeCache): for the
// URL it was fetched from, by its hash (URLKey), with the routing profile
// that came with it (pkg/happrouting's JSON) and the panel's spare address.
type savedCopy struct {
	URL       string `json:"url"`
	FetchedAt int64  `json:"fetched_at"` // Unix ms
	Body      string `json:"body"`
	Routing   string `json:"routing,omitempty"`
	Fallback  string `json:"fallback,omitempty"`
}

// URLKey says which URL a copy belongs to without keeping the URL next to it:
// SHA-256 in hex.
func URLKey(rawURL string) string {
	sum := sha256.Sum256([]byte(rawURL))
	return hex.EncodeToString(sum[:])
}

func encodeCopy(c savedCopy) []byte {
	b, _ := json.Marshal(c)
	return b
}

// decodeCopy is the copy in b if it belongs to urlKey: a copy of another URL
// (the API handed out a new one) is no copy of this subscription, and its
// spare address goes with it.
func decodeCopy(b []byte, urlKey string) (savedCopy, bool) {
	var c savedCopy
	if json.Unmarshal(b, &c) != nil || c.URL != urlKey || c.Body == "" {
		return savedCopy{}, false
	}
	return c, true
}

// Obtained is a body known good, the servers in it and the routing profile
// that came with it.
type Obtained struct {
	Body    string
	Remarks []string
	// FetchedAt: when the panel gave this body.
	FetchedAt time.Time
	// Fresh: fetched now; false: the saved copy.
	Fresh bool
	// Profile is the Happ routing profile kept with it (happrouting JSON),
	// "" when the panel sends none.
	Profile string
}

// Subscriptions fetches the subscription and keeps its last good copy.
type Subscriptions struct {
	Store   Store
	Fetcher *Fetcher
	// SpareOverride stands in for the panel's fallback-url (a bench).
	SpareOverride string
	// Now is the clock; nil: time.Now.
	Now func() time.Time
	// Logf takes the log lines (counts and classes only); nil: none.
	Logf func(format string, args ...any)

	// mu serialises Obtain: a background refresh and a connect's fetch must
	// not both decide what the next copy keeps from the one before. Saved
	// and SavedAt do not take it: a connect on the saved copy does not wait
	// for a fetch under way (the Store replaces its copy whole).
	mu sync.Mutex
}

func (s *Subscriptions) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Subscriptions) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// read is the saved copy for urlKey; an unreadable one is none.
func (s *Subscriptions) read(urlKey string) (savedCopy, bool) {
	b, err := s.Store.Load()
	if err != nil {
		s.logf("VLESS subscription: the saved copy is unreadable: %T", err)
		return savedCopy{}, false
	}
	if len(b) == 0 {
		return savedCopy{}, false
	}
	return decodeCopy(b, urlKey)
}

// Obtain is the subscription at rawURL: fetched now if the panel answers
// (and kept as the last good copy), the saved copy otherwise when orCached
// (not after the device limit). A FetchError when neither gives one.
func (s *Subscriptions) Obtain(ctx context.Context, rawURL string, orCached bool) (Obtained, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := URLKey(rawURL)
	saved, hasSaved := s.read(key)

	spareURL := s.SpareOverride
	if spareURL == "" && hasSaved {
		spareURL = saved.Fallback
	}
	var spare func() (fetched, error)
	if spareURL != "" {
		spare = func() (fetched, error) { return s.fetchUsable(ctx, spareURL, SpareAttempts, true) }
	}
	got, fromSpare, err := fetchWithSpare(ctx,
		func() (fetched, error) { return s.fetchUsable(ctx, rawURL, Attempts, false) },
		spare,
		func(fe *FetchError) {
			s.logf("VLESS subscription: nothing usable from the panel's address (%s); trying the spare address", fe.Detail)
		})
	if err == nil {
		now := s.now()
		// After ListServers: a body that is no subscription changes nothing,
		// the profile and the spare address kept with the copy included.
		routing := happrouting.AfterFetch(got.resp.Routing, saved.Routing, fromSpare)
		spareAfter := fallbackAfterFetch(got.resp.Fallback, saved.Fallback, rawURL, fromSpare)
		next := savedCopy{URL: key, FetchedAt: now.UnixMilli(), Body: got.resp.Body,
			Routing: routing.ProfileJSON, Fallback: spareAfter.address}
		if serr := s.Store.Save(encodeCopy(next)); serr != nil {
			s.logf("VLESS subscription: the copy was not saved: %T", serr)
		}
		from := ""
		if fromSpare {
			from = " from the spare address"
		}
		s.logf("VLESS subscription: fetched%s, %d chars, %d server(s); %s; %s",
			from, len(got.resp.Body), len(got.remarks), happrouting.Describe(routing), spareAfter.describe())
		return Obtained{Body: got.resp.Body, Remarks: got.remarks, FetchedAt: time.UnixMilli(next.FetchedAt),
			Fresh: true, Profile: routing.ProfileJSON}, nil
	}

	var fe *FetchError
	if !errors.As(err, &fe) {
		fe = &FetchError{Kind: Unreachable, Detail: errClass(err)}
		err = fe
	}
	if !orCached {
		return Obtained{}, err
	}
	if !fallsBackToCopy(fe.Kind) {
		s.logf("VLESS subscription: no fresh copy (%s); the saved one is not used after that", fe.Detail)
		return Obtained{}, err
	}
	if !hasSaved {
		s.logf("VLESS subscription: no fresh copy (%s) and none saved", fe.Detail)
		return Obtained{}, err
	}
	remarks, lerr := ListServers(saved.Body)
	if lerr != nil {
		s.logf("VLESS subscription: no fresh copy (%s), and the saved one is unusable (%s)", fe.Detail, lerr)
		return Obtained{}, err
	}
	at := time.UnixMilli(saved.FetchedAt)
	s.logf("VLESS subscription: no fresh copy (%s); using the saved one from %d min ago, %d server(s)",
		fe.Detail, int(s.now().Sub(at)/time.Minute), len(remarks))
	return Obtained{Body: saved.Body, Remarks: remarks, FetchedAt: at, Profile: saved.Routing}, nil
}

// fetched is an answer and the servers in it.
type fetched struct {
	resp    Response
	remarks []string
}

func (s *Subscriptions) fetchUsable(ctx context.Context, rawURL string, attempts int, spare bool) (fetched, error) {
	resp, remarks, err := s.Fetcher.fetchUsable(ctx, rawURL, attempts, spare)
	return fetched{resp, remarks}, err
}

// Saved is the saved copy for rawURL whole, body included, when there is a
// usable one: what a connect runs on at once (Decide). No network.
func (s *Subscriptions) Saved(rawURL string) (Obtained, bool) {
	c, ok := s.read(URLKey(rawURL))
	if !ok {
		return Obtained{}, false
	}
	remarks, err := ListServers(c.Body)
	if err != nil {
		return Obtained{}, false
	}
	return Obtained{Body: c.Body, Remarks: remarks, FetchedAt: time.UnixMilli(c.FetchedAt), Profile: c.Routing}, true
}

// SavedAt is when the saved copy for rawURL was fetched; false without one.
func (s *Subscriptions) SavedAt(rawURL string) (time.Time, bool) {
	c, ok := s.read(URLKey(rawURL))
	if !ok {
		return time.Time{}, false
	}
	return time.UnixMilli(c.FetchedAt), true
}

// CopyID says which saved copy a connect ran on: the URL's hash and when it
// was fetched, hashed again (Android XrayConnect.copyId), so the record of
// the last connect (Proof) says nothing of the URL.
func CopyID(rawURL string, fetchedAt time.Time) string {
	sum := sha256.Sum256([]byte(URLKey(rawURL) + "\n" + strconv.FormatInt(fetchedAt.UnixMilli(), 10)))
	return hex.EncodeToString(sum[:])
}
