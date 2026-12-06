/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Our server's credentials on disk (credentials.go). The tray process dies
// between sessions — quit, an update, the machine restarted — and the
// credential our server handed out does not expire for it.
//
// WHY. The server gives a device about ten credentials in 24 hours, then 429
// "daily limit" (the bot's turn_quota.py); before this every restart of the
// program spent one, and a day of restarts left the user with "our server is
// not giving out access" (the owner's decision, 2026-12-05). So the slots
// holding our server's credentials are kept on disk, written whenever such a
// slot changes and read at every proxy start, as Android's turn_creds.json
// keeps them (turn_creds_store.go, ec43ebfb's valid_ms).
//
// ONLY THE SERVER'S — and, since VK Teams went first (vk_teams.go, Android
// 11bfdca7), the guests' that come before them in that mode: a guest's
// credential is good for 8 hours, and a restart that dropped it would register
// another guest. VK-account credentials stay in memory, as decided for Windows
// on 2026-10-24 (dropCredsOfAnotherSignIn): the tray lives for weeks, and a
// trip to VK costs no allowance. Nothing is written while a start takes its
// credentials from VK. Each entry says whose it is (Origin, cred_origin.go):
// our server's keeps its own relays, a guest's gets the config's extras.
//
// WHAT. One entry per slot (credential group): user, password, the relays,
// when it was fetched, when the slot expires (is due for a successor) and the
// end the server stated, in wall-clock milliseconds, and the link it was
// fetched for — as a digest (linkDigest), never the invite token itself.
//
// SESSION. A credential serves only the app session it was fetched under: the
// file names that session by serverCredsKey (a digest of the access token,
// never the token), and a file of another session — another import, another
// device's token — is not read back. A start under another source or session
// than the start before it in this process drops every slot first
// (dropCredsOfAnotherSignIn), the file included.
//
// MERGE. What this process already knows wins over the file: an entry is taken
// only into a slot that cannot serve its link now, and only if the entry can.
// Expired entries are left out both ways; a credential the relays refused
// expires with its slot (refreshGroupCreds), and one this process dropped
// (invalidateAllCaches) is not taken back (droppedCreds).
//
// GHOSTS. A process killed with its streams up leaves their allocations on the
// relays, still counting against the account's quota for the allocation
// lifetime, and the next process cannot know how many: a credential read back
// is taken as one with ghosts on its relays (noteCredsFromEarlierProcess), so
// that a 486 there is read as our own quota (server_creds_quota.go) and does
// not cost another credential.
//
// SECRET. The credential is good for hours of relay allocations under one of
// our server's VK accounts. pkg/proxy hands the store the file's whole content
// and never logs it; winbridge seals it with DPAPI in %APPDATA%\WgKeyBot
// (ServerCredsStore), and a content that will not seal is not written.
//
// Nothing in the store can stop a start. Missing, unreadable or of another
// session, it costs one fetch per group and nothing else, and the next fetch
// writes it over.

// ServerCredsStore keeps our server's credentials between processes, sealed.
// winbridge's seals them with DPAPI in the app's folder.
type ServerCredsStore interface {
	// Load returns what Save last stored; nil and no error when nothing is.
	Load() ([]byte, error)
	// Save stores data in place of what was there; nil removes it.
	Save(data []byte) error
}

type serverCredsStoreBox struct{ ServerCredsStore }

var serverCredsStore atomic.Pointer[serverCredsStoreBox]

// SetServerCredsStore names where our server's credentials outlive the
// process; nil keeps them in memory only. The host calls it once at startup,
// before any proxy start.
func SetServerCredsStore(s ServerCredsStore) {
	if s == nil {
		serverCredsStore.Store(nil)
		return
	}
	serverCredsStore.Store(&serverCredsStoreBox{s})
}

func serverCredsStoreOf() ServerCredsStore {
	if b := serverCredsStore.Load(); b != nil {
		return b.ServerCredsStore
	}
	return nil
}

const serverCredsFileVersion = 1

type serverCredsFile struct {
	Version int `json:"v"`
	// Account is serverCredsKey of the app session the slots were fetched
	// under.
	Account string                `json:"account"`
	Slots   []serverCredsFileSlot `json:"slots"`
}

type serverCredsFileSlot struct {
	Slot      int      `json:"slot"`
	Link      string   `json:"link"` // linkDigest of the group's link, never the link
	User      string   `json:"user"`
	Pass      string   `json:"pass"`
	Relays    []string `json:"relays"`
	FetchedMs int64    `json:"fetched_ms"` // Unix milliseconds
	ExpiresMs int64    `json:"expires_ms"`
	// ValidMs is TurnCredentials.ValidUntil, the end our server stated.
	ValidMs int64 `json:"valid_ms,omitempty"`
	// Origin is TurnCredentials.Origin (cred_origin.go): "teams" or "server".
	// A file written before it existed holds our server's credentials only
	// (decodeServerCreds).
	Origin string `json:"origin,omitempty"`
}

// serverCredsMirror is the persisted view of the credential slots: what each
// slot holds, kept in step by the functions of credentials.go that change a
// slot (noteSlotCreds, under that slot's lock), and the session of the running
// start, which StartProxy names before any fetch can run
// (beginServerCredsStore). The file is written from here, so the writer never
// takes a slot's lock — getCredsCached holds its own across the write.
type serverCredsMirror struct {
	mu sync.Mutex
	// account is the running start's key — serverCredsKey of its session,
	// behind teamsCredsKeyPrefix in the VK Teams mode; "" while the start takes
	// VK's credentials, which are not kept.
	account string
	slots   map[int]TurnCredentials
}

var serverCredsOnDisk = serverCredsMirror{slots: map[int]TurnCredentials{}}

// serverCredsSaving runs one write at a time, each with a snapshot taken inside
// it, so the last write is also the newest.
var serverCredsSaving sync.Mutex

// beginServerCredsStore names the running start's session: account is its key
// (serverCredsKey, teamsCredsKeyPrefix before it in the VK Teams mode), or ""
// for a start on VK's credentials.
func beginServerCredsStore(account string) {
	serverCredsOnDisk.mu.Lock()
	serverCredsOnDisk.account = account
	serverCredsOnDisk.mu.Unlock()
}

// noteSlotCreds records what cache, slot's, holds now — if the start keeps
// its credentials and cache has not been dropped since (invalidateAllCaches):
// a fetch that finishes after the drop writes nothing. Called under the slot's
// lock, so the mirror changes in the order the slots do; never takes
// credentialsStore.mu, which ActiveTURNAddrs holds while it takes slot locks.
func noteSlotCreds(slot int, cache *StreamCredentialsCache, c TurnCredentials) {
	if cache.dropped.Load() {
		return
	}
	c.ServerAddrs = append([]string(nil), c.ServerAddrs...)
	serverCredsOnDisk.mu.Lock()
	if serverCredsOnDisk.account != "" {
		serverCredsOnDisk.slots[slot] = c
	}
	serverCredsOnDisk.mu.Unlock()
}

func (m *serverCredsMirror) snapshot() (account string, slots map[int]TurnCredentials) {
	m.mu.Lock()
	defer m.mu.Unlock()
	slots = make(map[int]TurnCredentials, len(m.slots))
	for k, v := range m.slots {
		slots[k] = v
	}
	return m.account, slots
}

// saveServerCreds writes every slot's credential that has not expired, for the
// running start's session; nothing while the start is on VK's credentials.
func saveServerCreds(now time.Time) {
	store := serverCredsStoreOf()
	if store == nil {
		return
	}
	serverCredsSaving.Lock()
	defer serverCredsSaving.Unlock()
	account, slots := serverCredsOnDisk.snapshot()
	if account == "" {
		return
	}
	data, err := encodeServerCreds(account, slots, now)
	if err == nil {
		err = store.Save(data)
	}
	if err != nil {
		turnLog("[Auth] our server's creds not saved: %v", err)
	}
}

// clearServerCredsOnDisk forgets every slot and removes the file, whatever the
// running start's source: the drop is for those identities (invalidateAllCaches).
func clearServerCredsOnDisk() {
	serverCredsOnDisk.mu.Lock()
	serverCredsOnDisk.slots = map[int]TurnCredentials{}
	serverCredsOnDisk.mu.Unlock()
	store := serverCredsStoreOf()
	if store == nil {
		return
	}
	serverCredsSaving.Lock()
	defer serverCredsSaving.Unlock()
	if err := store.Save(nil); err != nil {
		turnLog("[Auth] our server's creds on disk not removed: %v", err)
	}
}

// serverCredsUsersOnDisk is every username the file holds, whatever session
// it was written under: what a drop names (invalidateAllCaches).
func serverCredsUsersOnDisk() []string {
	store := serverCredsStoreOf()
	if store == nil {
		return nil
	}
	raw, err := store.Load()
	if err != nil || len(raw) == 0 {
		return nil
	}
	var f serverCredsFile
	if json.Unmarshal(raw, &f) != nil {
		return nil
	}
	var users []string
	for _, e := range f.Slots {
		users = append(users, e.User)
	}
	return users
}

// loadServerCreds takes in the credentials an earlier process left, at a proxy
// start on our server's credentials or VK Teams', into the slots of links —
// group i's link is links[i] — that cannot serve their link themselves.
// account is the start's key (beginServerCredsStore); extraRelays the relays
// the config adds to every link's own, which a guest's credential gets and our
// server's never does (startExtraRelays, runWorker).
func loadServerCreds(links []string, account string, extraRelays []string, now time.Time) {
	store := serverCredsStoreOf()
	if store == nil || account == "" {
		return
	}
	raw, err := store.Load()
	if err != nil {
		turnLog("[Auth] our server's creds of earlier processes ignored: %v", err)
		return
	}
	if len(raw) == 0 {
		return
	}
	disk, err := decodeServerCreds(raw, account, now)
	if err != nil {
		turnLog("[Auth] our server's creds of earlier processes ignored: %v", err)
		return
	}
	perCred := streamsPerCredValue()
	for slot, link := range links {
		entry, ok := disk[slot]
		if !ok {
			continue
		}
		cache := getStreamCache(slot * perCred)
		cache.mutex.Lock()
		adopt := adoptStoredCreds(cache.creds, entry, link, now)
		if adopt {
			noteCredOrigin(entry.Username, entry.Origin)
			cache.creds = entry
			cache.creds.Link = link
			noteSlotCreds(slot, cache, cache.creds)
		}
		mem := cache.creds
		cache.mutex.Unlock()

		if !adopt {
			// Only the reasons that explain the "cache miss" to follow; a slot
			// this process already serves is not news.
			if !credsServe(mem, link, now) {
				turnLog("[Auth] Group %d: creds %s on disk not used — %s", slot, credsTag(entry.Username), storedCredsMissReason(entry, link, now))
			}
			continue
		}
		relays := entry.ServerAddrs
		if entry.Origin != credOriginServer {
			relays = withExtraRelays(relays, WorkerGroupConfig{ExtraRelays: extraRelays})
		}
		noteCredsFromEarlierProcess(entry.Username, relays, now)
		whose := "our server's"
		if entry.Origin == credOriginTeams {
			whose = "a VK Teams guest's"
		}
		// A guest's credential states no end of its own: the stamp in its
		// username is all there is, as with VK's.
		goodFor := ""
		if !entry.ValidUntil.IsZero() {
			goodFor = fmt.Sprintf(", good for %v", entry.ValidUntil.Sub(now).Round(time.Second))
		}
		turnLog("[Auth] Group %d: %s creds %s loaded from disk, %v left%s, %d relay(s) crowded for %v",
			slot, whose, credsTag(entry.Username), entry.ExpiresAt.Sub(now).Round(time.Second),
			goodFor, len(relays), orphanedAllocationLifetime)
	}
}

// credsServe reports whether c can serve link at now: fetched for it and not
// expired — the cache hit of getCredsCached.
func credsServe(c TurnCredentials, link string, now time.Time) bool {
	return c.Username != "" && c.Link == link && now.Before(c.ExpiresAt)
}

// adoptStoredCreds reports whether disk — a slot's entry read from the file,
// its Link a digest — is to take the place of mem, what the slot holds now, for
// link at now. What this process knows wins: it is as new as the file or newer,
// so the file only matters for a slot that cannot serve the link itself. Nor
// is an entry under a username this process has dropped taken (wasDropped):
// the drop was for that identity.
func adoptStoredCreds(mem, disk TurnCredentials, link string, now time.Time) bool {
	return !credsServe(mem, link, now) && credsServe(disk, linkDigest(link), now) && !wasDropped(disk)
}

// storedCredsMissReason says, for the log, why an entry of the file could not
// serve link.
func storedCredsMissReason(disk TurnCredentials, link string, now time.Time) string {
	if wasDropped(disk) {
		return "dropped by this process"
	}
	if disk.Link != linkDigest(link) {
		return "fetched for another link"
	}
	return fmt.Sprintf("expired %v ago", now.Sub(disk.ExpiresAt).Round(time.Second))
}

// linkDigest is what the file holds in place of a group's link: the first 16
// hex digits of a salted SHA-256 of it. One-way, so the invite token is not on
// disk; enough to tell one link from another.
func linkDigest(link string) string {
	sum := sha256.Sum256([]byte("wgkeybot turn creds link\x00" + link))
	return hex.EncodeToString(sum[:8])
}

// decodeServerCreds reads the file's entries that can still serve at now, by
// slot, with Link the digest the file holds. A file of another version, or of
// another session with entries in it, is nothing; a bad entry costs only
// itself; of two entries for one slot the first is kept.
func decodeServerCreds(raw []byte, account string, now time.Time) (map[int]TurnCredentials, error) {
	var f serverCredsFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("unreadable: %w", err)
	}
	if f.Version != serverCredsFileVersion {
		return nil, fmt.Errorf("version %d, not %d", f.Version, serverCredsFileVersion)
	}
	if f.Account != account && len(f.Slots) > 0 {
		return nil, fmt.Errorf("credentials of another app session")
	}
	slots := make(map[int]TurnCredentials, len(f.Slots))
	for _, e := range f.Slots {
		c, ok := storedSlotCreds(e, now)
		if !ok {
			continue
		}
		if c.Origin == credOriginVK {
			c.Origin = credOriginServer // a file from before "origin": our server's only
		}
		if _, dup := slots[e.Slot]; dup {
			continue
		}
		slots[e.Slot] = c
	}
	return slots, nil
}

// storedSlotCreds turns one entry into the credential it holds, or reports
// that it holds none worth having: a field missing, a relay that is not an
// address and port, or an expiry already past.
//
// The expiry is read back no further off than a fresh fetch would set it
// (defaultCycleSecs), no further than the stamp in the username less
// credentialExpiryBuffer, and never past the end the server stated: a wall
// clock that stood ahead at the write would otherwise stretch the credential
// past what the server gave it, and a 401 on every attempt until the slot is
// force-expired is the costly mistake here.
func storedSlotCreds(e serverCredsFileSlot, now time.Time) (TurnCredentials, bool) {
	if e.Slot < 0 || e.Link == "" || e.User == "" || e.Pass == "" || len(e.Relays) == 0 || e.FetchedMs <= 0 {
		return TurnCredentials{}, false
	}
	relays := make([]string, 0, len(e.Relays))
	for _, r := range e.Relays {
		if host, _, err := net.SplitHostPort(r); err != nil || net.ParseIP(host) == nil {
			return TurnCredentials{}, false
		}
		relays = append(relays, r)
	}
	expires := time.UnixMilli(e.ExpiresMs)
	if cap := now.Add(time.Duration(defaultCycleSecs) * time.Second); expires.After(cap) {
		expires = cap
	}
	if until, ok := credentialExpiryFromUsername(e.User); ok {
		if stamped := until.Add(-credentialExpiryBuffer); expires.After(stamped) {
			expires = stamped
		}
	}
	var valid time.Time
	if e.ValidMs > 0 {
		valid = time.UnixMilli(e.ValidMs)
		if expires.After(valid) {
			expires = valid
		}
	}
	if !expires.After(now) {
		return TurnCredentials{}, false
	}
	fetched := time.UnixMilli(e.FetchedMs)
	if fetched.After(now) {
		fetched = now
	}
	return TurnCredentials{
		Username:    e.User,
		Password:    e.Pass,
		ServerAddrs: relays,
		ExpiresAt:   expires,
		ValidUntil:  valid,
		FetchedAt:   fetched,
		Link:        e.Link,
		Origin:      e.Origin,
	}, true
}

// validMs is ValidUntil as the file holds it: 0, left out, for none.
func validMs(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// encodeServerCreds writes the slots that hold a credential not expired at
// now, each link as its digest; nil — remove the file — when none does.
func encodeServerCreds(account string, slots map[int]TurnCredentials, now time.Time) ([]byte, error) {
	f := serverCredsFile{Version: serverCredsFileVersion, Account: account}
	for slot, c := range slots {
		if c.Username == "" || !now.Before(c.ExpiresAt) {
			continue
		}
		f.Slots = append(f.Slots, serverCredsFileSlot{
			Slot:      slot,
			Link:      linkDigest(c.Link),
			User:      c.Username,
			Pass:      c.Password,
			Relays:    append([]string{}, c.ServerAddrs...),
			FetchedMs: c.FetchedAt.UnixMilli(),
			ExpiresMs: c.ExpiresAt.UnixMilli(),
			ValidMs:   validMs(c.ValidUntil),
			Origin:    c.Origin,
		})
	}
	if len(f.Slots) == 0 {
		return nil, nil
	}
	sort.Slice(f.Slots, func(i, j int) bool { return f.Slots[i].Slot < f.Slots[j].Slot })
	return json.Marshal(f)
}

// droppedCreds is every TURN username this process has dropped
// (invalidateAllCaches). A credential the file still holds under one of them
// is not taken back (adoptStoredCreds): a write that failed leaves the old file
// in place, and a fetch that wrote just after the drop puts it back. Process
// memory, as the drop itself is (Android turn_creds_store.go, Codex review
// 23.10).
var droppedCreds = struct {
	sync.Mutex
	users map[string]bool
}{users: map[string]bool{}}

// wasDropped reports whether c is an identity this process has dropped.
func wasDropped(c TurnCredentials) bool {
	if c.Username == "" {
		return false
	}
	droppedCreds.Lock()
	defer droppedCreds.Unlock()
	return droppedCreds.users[c.Username]
}

// noteDroppedCreds names users as dropped.
func noteDroppedCreds(users []string) {
	droppedCreds.Lock()
	defer droppedCreds.Unlock()
	for _, u := range users {
		if u != "" {
			droppedCreds.users[u] = true
		}
	}
}
