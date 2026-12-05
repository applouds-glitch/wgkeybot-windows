/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Port of Android's turn_creds_store_test.go for the one kind Windows keeps:
// our server's credentials, under the app session's key, in the host's store
// (DPAPI in winbridge) — here one in memory.

const (
	credsLinkA = "AbCdEfGhIjKlMnOp" // join hashes, as StartProxy reduces the links to
	credsLinkB = "QrStUvWxYz012345"
	credsToken = "tok-of-the-app-session"
)

var credsRelays = []string{"95.163.34.168:3478", "90.156.234.252:3478"}

// credsAccount is the key the test's app session keeps its credentials under.
var credsAccount = serverCredsKey(credsToken)

// memCredsStore is the host's store, in memory: what Save last stored, or the
// errors it is told to give.
type memCredsStore struct {
	mu      sync.Mutex
	data    []byte
	loadErr error
	saveErr error
	saves   int
}

func (s *memCredsStore) Load() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return nil, s.loadErr
	}
	return append([]byte(nil), s.data...), nil
}

func (s *memCredsStore) Save(data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saves++
	if s.saveErr != nil {
		return s.saveErr
	}
	s.data = append([]byte(nil), data...)
	if data == nil {
		s.data = nil
	}
	return nil
}

func (s *memCredsStore) put(data []byte) {
	s.mu.Lock()
	s.data = append([]byte(nil), data...)
	s.mu.Unlock()
}

func (s *memCredsStore) raw() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.data...)
}

// file is what the store holds, read as the file it is; the zero file when it
// holds nothing.
func (s *memCredsStore) file(t *testing.T) serverCredsFile {
	t.Helper()
	var f serverCredsFile
	raw := s.raw()
	if len(raw) == 0 {
		return f
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// withServerCredsStore gives the test a store of its own, no slots, an empty
// allocation book and our server as the credential source under the test's
// app session.
func withServerCredsStore(t *testing.T) *memCredsStore {
	t.Helper()
	resetAllocationBook(t)
	prevPer := streamsPerCredValue()
	t.Cleanup(func() { setStreamsPerCred(prevPer) })
	prevSrc := credsSource.Load()
	t.Cleanup(func() { credsSource.Store(prevSrc) })
	applyCredsSource(CredsSource{Server: true, Token: credsToken})
	forgetServerCreds()
	t.Cleanup(forgetServerCreds)
	store := &memCredsStore{}
	SetServerCredsStore(store)
	t.Cleanup(func() { SetServerCredsStore(nil) })
	return store
}

// forgetServerCreds is the process dying: the slots and their mirror are gone,
// and the identities it dropped with them; the store is not.
func forgetServerCreds() {
	credentialsStore.mu.Lock()
	credentialsStore.caches = make(map[int]*StreamCredentialsCache)
	credentialsStore.mu.Unlock()
	serverCredsOnDisk.mu.Lock()
	serverCredsOnDisk.account = ""
	serverCredsOnDisk.slots = map[int]TurnCredentials{}
	serverCredsOnDisk.mu.Unlock()
	droppedCreds.Lock()
	droppedCreds.users = map[string]bool{}
	droppedCreds.Unlock()
}

// startServerCreds is a proxy start for links on our server's credentials: as
// in StartProxy, the session is named and the store read before any fetch.
func startServerCreds(links []string, now time.Time) {
	beginServerCredsStore(credsAccount)
	loadServerCreds(links, credsAccount, nil, now)
}

// restartServerCreds is the process dying and the next one starting a proxy
// for links.
func restartServerCreds(links []string, now time.Time) {
	forgetServerCreds()
	startServerCreds(links, now)
}

// stampedUser is a VK-style username whose expiry stamp lies until ahead.
func stampedUser(until time.Time, id string) string {
	return strconv.FormatInt(until.Unix(), 10) + ":" + id
}

// serverCreds stands in for our server: user, its relays, good for life.
func serverCreds(user string, life time.Duration) fetchFunc {
	return func(context.Context, string) (string, string, []string, int, error) {
		return user, "pass-" + user, credsRelays, int(life.Seconds()), nil
	}
}

// noFetch (vk_account_test.go) fails the test if a worker goes to the source.

func fetchGroup(t *testing.T, group int, link string, fn fetchFunc) (string, string, []string) {
	t.Helper()
	user, pass, addrs, err := getCredsCached(context.Background(), link, group*streamsPerCredValue(), fn)
	if err != nil {
		t.Fatal(err)
	}
	return user, pass, addrs
}

// The owner's case of 2026-12-05: every restart of the program spent one of
// the few credentials a day the server gives. After a restart the groups take
// theirs from the store — the same user, password and relays, no request — and
// the credential is taken as one with ghosts: its relays crowded, allocations
// counted as accepted on it.
func TestServerCredsSurviveARestart(t *testing.T) {
	withServerCredsStore(t)
	now := time.Now()
	userA := stampedUser(now.Add(8*time.Hour), "a")
	userB := stampedUser(now.Add(8*time.Hour), "b")
	links := []string{credsLinkA, credsLinkB}
	startServerCreds(links, now)
	fetchGroup(t, 0, credsLinkA, serverCreds(userA, 8*time.Hour))
	fetchGroup(t, 1, credsLinkB, serverCreds(userB, 8*time.Hour))

	// Within quotaFreshCredWindow of the fetch: without the book's mark the
	// credential would read as fresh and untouched.
	at := now.Add(30 * time.Second)
	restartServerCreds(links, at)
	for group, want := range []string{userA, userB} {
		user, pass, addrs := fetchGroup(t, group, links[group], noFetch(t))
		if user != want || pass != "pass-"+want || strings.Join(addrs, ",") != strings.Join(credsRelays, ",") {
			t.Fatalf("group %d after the restart: %s %s %v, want %s", group, user, pass, addrs, want)
		}
		for _, relay := range credsRelays {
			if ghosts(want, relay, at) < orphanSteerAt {
				t.Fatalf("group %d: %s is not crowded after the restart", group, relay)
			}
		}
		if credFreshAndUntouched(group, want, at) {
			t.Fatalf("group %d: a credential from disk reads as fresh and untouched — a 486 on it would trip the breaker", group)
		}
	}
	// The deadlines come back as they were, not restarted: due 25 minutes
	// before the end the server stated, and that end.
	c := getStreamCache(0).creds
	if left := c.ExpiresAt.Sub(at); left > 8*time.Hour-credsRefreshAhead || left < 7*time.Hour {
		t.Fatalf("the credential's due time did not come back: %v left", left)
	}
	if left := c.ValidUntil.Sub(at); left > 8*time.Hour || left < 8*time.Hour-time.Minute {
		t.Fatalf("the credential's end did not come back: %v left", left)
	}
}

// A credential that has expired in the store is not read back; nor one past
// the end the server stated, whatever expiry the entry carries.
func TestServerCredsExpiredAreNotLoaded(t *testing.T) {
	store := withServerCredsStore(t)
	now := time.Now()
	user := stampedUser(now.Add(2*time.Hour), "a")
	startServerCreds([]string{credsLinkA}, now)
	fetchGroup(t, 0, credsLinkA, serverCreds(user, 2*time.Hour))

	late := now.Add(2 * time.Hour)
	restartServerCreds([]string{credsLinkA}, late)
	if got, _, _ := fetchGroup(t, 0, credsLinkA, serverCreds("fresh", time.Hour)); got != "fresh" {
		t.Fatalf("an expired credential was read back: %s", got)
	}

	// The entry says the slot lives for hours; the server's end says it is over.
	f := store.file(t)
	f.Slots[0].User = "plain"
	f.Slots[0].ExpiresMs = late.Add(5 * time.Hour).UnixMilli()
	f.Slots[0].ValidMs = late.Add(-time.Minute).UnixMilli()
	raw, _ := json.Marshal(f)
	store.put(raw)
	restartServerCreds([]string{credsLinkA}, late)
	if got, _, _ := fetchGroup(t, 0, credsLinkA, serverCreds("fresh2", time.Hour)); got != "fresh2" {
		t.Fatalf("a credential past its stated end was read back: %s", got)
	}
}

// A slot's credential is for one link: a start with another link in that slot
// fetches its own. The slot of a link that did not change is still served.
func TestServerCredsForAnotherLinkAreNotLoaded(t *testing.T) {
	withServerCredsStore(t)
	now := time.Now()
	userA := stampedUser(now.Add(8*time.Hour), "a")
	userB := stampedUser(now.Add(8*time.Hour), "b")
	startServerCreds([]string{credsLinkA, credsLinkB}, now)
	fetchGroup(t, 0, credsLinkA, serverCreds(userA, 8*time.Hour))
	fetchGroup(t, 1, credsLinkB, serverCreds(userB, 8*time.Hour))

	at := now.Add(time.Minute)
	restartServerCreds([]string{credsLinkB, credsLinkB}, at)
	if got, _, _ := fetchGroup(t, 0, credsLinkB, serverCreds("fresh", time.Hour)); got != "fresh" {
		t.Fatalf("link A's credential served link B: %s", got)
	}
	if got, _, _ := fetchGroup(t, 1, credsLinkB, noFetch(t)); got != userB {
		t.Fatalf("link B's slot was not served from the store: %s", got)
	}
}

// What this process knows is as new as the store or newer — the store may
// have missed a write — so a slot that serves its link keeps its credential;
// one that cannot takes the store's.
func TestServerCredsLoadKeepsThisProcessCreds(t *testing.T) {
	store := withServerCredsStore(t)
	now := time.Now()
	old := stampedUser(now.Add(8*time.Hour), "old")
	startServerCreds([]string{credsLinkA}, now)
	fetchGroup(t, 0, credsLinkA, serverCreds(old, 8*time.Hour))
	stale := store.raw()
	fresh := stampedUser(now.Add(8*time.Hour), "new")
	invalidateGroupCreds(0)
	fetchGroup(t, 0, credsLinkA, serverCreds(fresh, 8*time.Hour))
	store.put(stale)

	startServerCreds([]string{credsLinkA}, now)
	if got, _, _ := fetchGroup(t, 0, credsLinkA, noFetch(t)); got != fresh {
		t.Fatalf("a stale store replaced this process's credential: %s", got)
	}
	if n := ghosts(fresh, credsRelays[0], now); n != 0 {
		t.Fatalf("this process's own credential got %d ghosts from the store", n)
	}

	// Force-expired, the slot takes what the store offers.
	invalidateGroupCreds(0)
	store.put(stale)
	startServerCreds([]string{credsLinkA}, now)
	if got, _, _ := fetchGroup(t, 0, credsLinkA, noFetch(t)); got != old {
		t.Fatalf("an expired slot did not take the store's credential: %s", got)
	}
}

// The store follows the slot: a credential the relays refused (486, 401) is
// rotated out of it with the slot, and its replacement written in — so a
// process that dies between the rotation and the next fetch does not start on
// the refused one. A drop (another session or source, a transport rebuilt on
// new credentials) clears the store as well, and the dropped identity is not
// taken back from a store that missed it.
func TestServerCredsOnDiskFollowTheSlot(t *testing.T) {
	store := withServerCredsStore(t)
	now := time.Now()
	rejected := stampedUser(now.Add(8*time.Hour), "rejected")
	startServerCreds([]string{credsLinkA}, now)
	fetchGroup(t, 0, credsLinkA, serverCreds(rejected, 8*time.Hour))
	refreshGroupCreds(0, rejected)
	if f := store.file(t); len(f.Slots) != 0 {
		t.Fatalf("the refused credential is still on disk: %+v", f.Slots)
	}
	restartServerCreds([]string{credsLinkA}, now)
	replacement := stampedUser(now.Add(8*time.Hour), "replacement")
	if got, _, _ := fetchGroup(t, 0, credsLinkA, serverCreds(replacement, 8*time.Hour)); got != replacement {
		t.Fatalf("the refused credential came back: %s", got)
	}
	restartServerCreds([]string{credsLinkA}, now)
	if got, _, _ := fetchGroup(t, 0, credsLinkA, noFetch(t)); got != replacement {
		t.Fatalf("the replacement was not written: %s", got)
	}

	kept := store.raw()
	invalidateAllCaches()
	if len(store.raw()) != 0 {
		t.Fatalf("dropped credentials are still on disk: %s", store.raw())
	}
	// A store whose removal did not happen: the drop was for that identity.
	store.put(kept)
	startServerCreds([]string{credsLinkA}, now)
	if got, _, _ := fetchGroup(t, 0, credsLinkA, serverCreds("after-drop", time.Hour)); got != "after-drop" {
		t.Fatalf("a dropped credential came back from disk: %s", got)
	}
}

// A fetch still running on a slot when the slots are dropped writes nothing:
// its credential belongs to the identity the drop was for.
func TestAFetchFinishingAfterTheDropWritesNothing(t *testing.T) {
	store := withServerCredsStore(t)
	now := time.Now()
	startServerCreds([]string{credsLinkA}, now)
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		getCredsCached(context.Background(), credsLinkA, 0, func(context.Context, string) (string, string, []string, int, error) {
			close(entered)
			<-release
			return "late", "p", credsRelays, 7200, nil
		})
	}()
	<-entered
	invalidateAllCaches()
	close(release)
	<-done
	if raw := store.raw(); len(raw) != 0 {
		t.Fatalf("a fetch that finished after the drop wrote %s", raw)
	}
}

// Whatever the store holds, the start goes on, and the next fetch writes it
// over for the process after.
func TestServerCredsIgnoreCorruptContent(t *testing.T) {
	for name, content := range map[string]string{
		"garbage":        "\x00\x01not json",
		"truncated":      `{"v":1,"account":"` + credsAccount + `","slots":[{"slot":0,"link":"abc","user":"u","pass":"p","relays":["1.2.3.4:3478"],"fetched_ms":`,
		"an array":       `[]`,
		"null":           `null`,
		"slots not list": `{"v":1,"account":"` + credsAccount + `","slots":{"slot":0}}`,
		"other version":  `{"v":2,"account":"` + credsAccount + `","slots":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			store := withServerCredsStore(t)
			store.put([]byte(content))
			now := time.Now()
			startServerCreds([]string{credsLinkA}, now)
			user := stampedUser(now.Add(8*time.Hour), "a")
			if got, _, _ := fetchGroup(t, 0, credsLinkA, serverCreds(user, 8*time.Hour)); got != user {
				t.Fatalf("fetched %s after corrupt content", got)
			}
			restartServerCreds([]string{credsLinkA}, now.Add(time.Minute))
			if got, _, _ := fetchGroup(t, 0, credsLinkA, noFetch(t)); got != user {
				t.Fatalf("the fetch after corrupt content did not reach the next process: %s", got)
			}
		})
	}
}

// A store that can be neither read nor written costs the memory of earlier
// processes and nothing else: the fetch still serves the group.
func TestServerCredsWithoutAUsableStore(t *testing.T) {
	store := withServerCredsStore(t)
	store.loadErr = errors.New("DPAPI: the key is gone")
	store.saveErr = errors.New("access denied")
	now := time.Now()
	startServerCreds([]string{credsLinkA}, now)
	user := stampedUser(now.Add(8*time.Hour), "a")
	if got, _, _ := fetchGroup(t, 0, credsLinkA, serverCreds(user, 8*time.Hour)); got != user {
		t.Fatalf("fetched %s without a usable store", got)
	}
	if got, _, _ := fetchGroup(t, 0, credsLinkA, noFetch(t)); got != user {
		t.Fatalf("the slot did not keep its credential: %s", got)
	}
}

// One bad entry does not cost the good ones beside it; of two entries for one
// slot the first is kept.
func TestServerCredsSkipBadEntries(t *testing.T) {
	store := withServerCredsStore(t)
	now := time.Now()
	good := stampedUser(now.Add(8*time.Hour), "good")
	first := stampedUser(now.Add(8*time.Hour), "first")
	entry := func(slot int, user string) serverCredsFileSlot {
		return serverCredsFileSlot{
			Slot: slot, Link: linkDigest(credsLinkA), User: user, Pass: "p", Relays: credsRelays,
			FetchedMs: now.Add(-time.Minute).UnixMilli(), ExpiresMs: now.Add(7 * time.Hour).UnixMilli(),
			ValidMs: now.Add(8 * time.Hour).UnixMilli(),
		}
	}
	noPass, noRelays, badRelay, noLink, noUser, negative, notFetched, hostRelay := entry(1, "x"), entry(2, "x"), entry(3, "x"), entry(4, "x"), entry(5, ""), entry(-1, "x"), entry(6, "x"), entry(8, "x")
	noPass.Pass = ""
	noRelays.Relays = nil
	badRelay.Relays = []string{"95.163.34.168:3478", "not a relay"}
	noLink.Link = ""
	notFetched.FetchedMs = 0
	hostRelay.Relays = []string{"relay.example:3478"}
	f := serverCredsFile{Version: serverCredsFileVersion, Account: credsAccount, Slots: []serverCredsFileSlot{
		entry(0, good), noPass, noRelays, badRelay, noLink, noUser, negative, notFetched,
		entry(7, first), entry(7, "second"), hostRelay,
	}}
	raw, _ := json.Marshal(f)
	store.put(raw)
	slots, err := decodeServerCreds(raw, credsAccount, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(slots) != 2 || slots[0].Username != good || slots[7].Username != first {
		t.Fatalf("decoded %+v, want slot 0 %s and slot 7 %s only", slots, good, first)
	}
	links := make([]string, 9)
	for i := range links {
		links[i] = credsLinkA
	}
	startServerCreds(links, now)
	if got, _, _ := fetchGroup(t, 0, credsLinkA, noFetch(t)); got != good {
		t.Fatalf("the good entry was not read: %s", got)
	}
	if got, _, _ := fetchGroup(t, 3, credsLinkA, serverCreds("fetched", time.Hour)); got != "fetched" {
		t.Fatalf("an entry with a bad relay was read: %s", got)
	}
}

// A wall clock that stood ahead at the write would stretch the credential: the
// expiry read back is cut to what a fresh fetch would set, to the stamp in the
// username and to the end the server stated; a fetch time in the future reads
// as now.
func TestServerCredsClockMovedBack(t *testing.T) {
	now := time.Now().Truncate(time.Second) // the stamp has whole seconds
	stamped := stampedUser(now.Add(3*time.Hour), "stamped")
	entry := func(user string) serverCredsFileSlot {
		return serverCredsFileSlot{
			Slot: 0, Link: linkDigest(credsLinkA), User: user, Pass: "p", Relays: credsRelays,
			FetchedMs: now.Add(time.Hour).UnixMilli(), ExpiresMs: now.Add(30 * time.Hour).UnixMilli(),
		}
	}
	c, ok := storedSlotCreds(entry(stamped), now)
	if !ok {
		t.Fatal("a stamped credential with hours to live was not read")
	}
	if want := now.Add(3*time.Hour - credentialExpiryBuffer); !c.ExpiresAt.Equal(want) {
		t.Fatalf("expiry %v, want the username's stamp less the buffer, %v", c.ExpiresAt, want)
	}
	if !c.FetchedAt.Equal(now) {
		t.Fatalf("a fetch time in the future came back as %v", c.FetchedAt)
	}
	c, ok = storedSlotCreds(entry("plain-user"), now)
	if !ok {
		t.Fatal("an unstamped credential was not read")
	}
	if want := now.Add(time.Duration(defaultCycleSecs) * time.Second); !c.ExpiresAt.Equal(want) {
		t.Fatalf("expiry %v, want the cycle cap %v", c.ExpiresAt, want)
	}
	ended := entry("plain-user")
	ended.ValidMs = now.Add(time.Hour).UnixMilli()
	if c, ok = storedSlotCreds(ended, now); !ok || !c.ExpiresAt.Equal(now.Add(time.Hour)) || !c.ValidUntil.Equal(now.Add(time.Hour)) {
		t.Fatalf("expiry %v, end %v; want both at the end the server stated", c.ExpiresAt, c.ValidUntil)
	}
}

// The merge rule on its own.
func TestAdoptStoredCreds(t *testing.T) {
	withServerCredsStore(t)
	now := time.Now()
	live := func(link string) TurnCredentials {
		return TurnCredentials{Username: "u", Link: link, ExpiresAt: now.Add(time.Hour)}
	}
	expired := func(link string) TurnCredentials {
		return TurnCredentials{Username: "u", Link: link, ExpiresAt: now.Add(-time.Second)}
	}
	disk := live(linkDigest(credsLinkA))
	cases := []struct {
		name      string
		mem, disk TurnCredentials
		want      bool
	}{
		{"empty slot", TurnCredentials{}, disk, true},
		{"expired slot", expired(credsLinkA), disk, true},
		{"slot of another link", live(credsLinkB), disk, true},
		{"slot that serves", live(credsLinkA), disk, false},
		{"store for another link", TurnCredentials{}, live(linkDigest(credsLinkB)), false},
		{"store expired", TurnCredentials{}, expired(linkDigest(credsLinkA)), false},
		{"store holds the link itself", TurnCredentials{}, live(credsLinkA), false},
	}
	for _, c := range cases {
		if got := adoptStoredCreds(c.mem, c.disk, credsLinkA, now); got != c.want {
			t.Errorf("%s: adopt %v, want %v", c.name, got, c.want)
		}
	}
	noteDroppedCreds([]string{"u"})
	if adoptStoredCreds(TurnCredentials{}, disk, credsLinkA, now) {
		t.Error("a dropped identity was taken back")
	}
}

// The link is on disk as a digest only: the join hash is the invite token. Nor
// is the app session's token there, only its key.
func TestServerCredsOnDiskHoldNoLinkNorToken(t *testing.T) {
	store := withServerCredsStore(t)
	now := time.Now()
	startServerCreds([]string{credsLinkA}, now)
	user := stampedUser(now.Add(8*time.Hour), "a")
	fetchGroup(t, 0, credsLinkA, serverCreds(user, 8*time.Hour))
	raw := string(store.raw())
	if strings.Contains(raw, credsLinkA) || strings.Contains(raw, credsToken) {
		t.Fatal("the link or the session's token is on disk")
	}
	if !strings.Contains(raw, linkDigest(credsLinkA)) {
		t.Fatal("the link's digest is not on disk")
	}
	if linkDigest(credsLinkA) == linkDigest(credsLinkB) || len(linkDigest(credsLinkA)) != 16 {
		t.Fatalf("digests %s %s", linkDigest(credsLinkA), linkDigest(credsLinkB))
	}
	f := store.file(t)
	if f.Account != credsAccount || len(f.Slots) != 1 || f.Slots[0].User != user || f.Slots[0].Pass != "pass-"+user || f.Slots[0].ValidMs == 0 {
		t.Fatalf("store holds %+v", f)
	}
}

// A credential serves only the app session that fetched it: a store written
// under another session — another import, another device's token — is not
// read back, and the first fetch writes it over.
func TestServerCredsOfAnotherSessionAreNotRead(t *testing.T) {
	store := withServerCredsStore(t)
	now := time.Now()
	theirs := stampedUser(now.Add(8*time.Hour), "theirs")
	other := serverCredsKey("another session")
	beginServerCredsStore(other)
	loadServerCreds([]string{credsLinkA}, other, nil, now)
	fetchGroup(t, 0, credsLinkA, serverCreds(theirs, 8*time.Hour))
	if f := store.file(t); f.Account != other {
		t.Fatalf("store of %q", f.Account)
	}

	restartServerCreds([]string{credsLinkA}, now)
	ours := stampedUser(now.Add(8*time.Hour), "ours")
	if got, _, _ := fetchGroup(t, 0, credsLinkA, serverCreds(ours, 8*time.Hour)); got != ours {
		t.Fatalf("another session's credential was read: %s", got)
	}
	if f := store.file(t); f.Account != credsAccount || len(f.Slots) != 1 || f.Slots[0].User != ours {
		t.Fatalf("store after our fetch: %+v", f)
	}
}

// VK's credentials stay in memory (Windows, 2026-10-24): a start on them
// writes nothing, and does not read our server's either.
func TestVKCredsAreNeverWritten(t *testing.T) {
	store := withServerCredsStore(t)
	now := time.Now()
	startServerCreds([]string{credsLinkA}, now)
	server := stampedUser(now.Add(8*time.Hour), "server")
	fetchGroup(t, 0, credsLinkA, serverCreds(server, 8*time.Hour))
	before := store.raw()

	forgetServerCreds()
	applyCredsSource(CredsSource{})
	beginServerCredsStore("")
	loadServerCreds([]string{credsLinkA}, "", nil, now)
	vk := stampedUser(now.Add(6*time.Hour), "vk")
	if got, _, _ := fetchGroup(t, 0, credsLinkA, serverCreds(vk, 0)); got != vk {
		t.Fatalf("a VK start was served %s", got)
	}
	if string(store.raw()) != string(before) {
		t.Fatalf("a VK start wrote the store: %s", store.raw())
	}
}

// Through StartProxy's own call: a start under another source or app session
// than the one before it in this process drops the slots and the store; the
// first start of a process is no change, and reads the store.
func TestASwitchOfSourceDropsTheStore(t *testing.T) {
	store := withServerCredsStore(t)
	withStartSignIn(t)
	now := time.Now()
	user := stampedUser(now.Add(8*time.Hour), "a")
	startServerCreds([]string{credsLinkA}, now)
	fetchGroup(t, 0, credsLinkA, serverCreds(user, 8*time.Hour))

	// The next process, its first start on the same session: read back.
	forgetServerCreds()
	dropCredsOfAnotherSignIn(credsAccount)
	startServerCreds([]string{credsLinkA}, now)
	if got, _, _ := fetchGroup(t, 0, credsLinkA, noFetch(t)); got != user {
		t.Fatalf("first start of a process: %s", got)
	}
	if wasDropped(TurnCredentials{Username: user}) {
		t.Fatal("the first start dropped the credential of its own session")
	}

	// A start on VK in this process: the store goes.
	dropCredsOfAnotherSignIn(vkAccountKey(""))
	if len(store.raw()) != 0 {
		t.Fatalf("a switch to VK left our server's credentials on disk: %s", store.raw())
	}
	// Back to our server: fetched anew, not taken back.
	dropCredsOfAnotherSignIn(credsAccount)
	startServerCreds([]string{credsLinkA}, now)
	if got, _, _ := fetchGroup(t, 0, credsLinkA, serverCreds("anew", time.Hour)); got != "anew" {
		t.Fatalf("back on our server, served %s", got)
	}
}
