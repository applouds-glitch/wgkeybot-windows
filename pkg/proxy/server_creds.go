/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// Credentials from our server: the user's other way onto VK's relays besides a
// VK account of their own (vk_account.go). The bot's GET /api/v1/turn-creds
// checks the subscription of the app's session and hands out a credential the
// server minted from one of its own VK accounts (turn-mintd); this machine
// never talks to VK for it. The user picks one or the other in the tray
// («Доступ к звонкам VK»), which says which in every start's config
// (Config.CredsSource). Since 2026-12-06 our server is also the reserve of the
// default, a VK Teams guest (vk_teams.go): asked when Teams gives nothing.
//
// One credential per fetch, never shared: VK lets a TURN username hold about
// ten allocations (486 past them, turn-mintd's README), and one device's
// streams take eight to ten. And few a day: the server gives a device about
// ten in 24 hours, then 429 "daily limit" (the bot's turn_quota.py). So a
// credential is kept on disk (server_creds_store.go), and a 486 our own
// allocations explain does not replace it (server_creds_quota.go).
//
// Port of Android ec43ebfb, f6542aab, the server parts of 27766611 and
// 96161dda, by way of iOS 6573b8f and d68a90f. Windows:
//
//   - The way to the API is the app's own chain (APIClient, api_route.go),
//     winbridge's transports: the API's address, its mirror, the DNS tunnel —
//     no second chain here. Through our tunnel needs no stack of its own (iOS
//     did): in VPN mode a plain dial goes into wintun, in SOCKS mode the
//     tunnel's netstack dials (getServerCreds).
//   - The source is a field of the start's config, as on iOS, not a bridge
//     call; with it comes the APIClient.

// CredsSource says where a start's credentials come from: Config.CredsSource.
// The zero value is VK — as the signed-in account (Config.VKAccount).
type CredsSource struct {
	// Mode is the credential mode: CredsModeTeams — a VK Teams guest first, our
	// server its reserve (vk_teams.go, Android 11bfdca7) — or CredsModeServer,
	// our server alone; anything else is VK. Empty reads Server, as the field
	// was before there was a mode.
	Mode string
	// Server: credentials from our server alone (Mode empty).
	Server bool
	// Token is the app's session with our server (settings.json's
	// access_token_dpapi, under DPAPI): the Bearer of the request. Never
	// logged.
	Token string
	// AppVersion goes in X-App-Version, as the app's own requests carry it.
	AppVersion string
	// API is the way to our API (winbridge's transports); nil: none, and every
	// fetch finds the server unreachable.
	API *APIClient
}

// AsVKAccount reports whether c sends the start to VK as the signed-in account:
// neither VK Teams nor our server.
func (c CredsSource) AsVKAccount() bool {
	mode := strings.TrimSpace(c.Mode)
	return mode != CredsModeTeams && mode != CredsModeServer && !(mode == "" && c.Server)
}

// The credential modes (CredsSource.Mode). VK Teams is the default since
// 2026-12-06 (vk_teams.go): a guest first, our server behind it, never the VK
// account (the user's call). The other two are the user's own decision in the
// tray and go alone.
const (
	CredsModeTeams  = "teams"  // VK Teams first, then our server
	CredsModeServer = "server" // our server only

	credsModeVK     = "vk" // the signed-in VK account (vk_account.go)
	credsModeServer = CredsModeServer
	credsModeTeams  = CredsModeTeams
)

// credsSourceState is the source of the running start (mode), with the app's
// session token, version and the way to the API for our server.
type credsSourceState struct {
	mode       string
	token      string
	appVersion string
	api        *APIClient
}

var credsSource atomic.Pointer[credsSourceState]

// applyCredsSource names the credential mode of the next start, from its
// config. StartProxy calls it every start, as it sets the VK account, so a
// change of source applies at the next connect.
func applyCredsSource(c CredsSource) {
	mode := strings.TrimSpace(c.Mode)
	if mode == "" && c.Server {
		mode = credsModeServer
	}
	if mode != credsModeServer && mode != credsModeTeams {
		credsSource.Store(&credsSourceState{mode: credsModeVK})
		return
	}
	credsSource.Store(&credsSourceState{
		mode:       mode,
		token:      strings.TrimSpace(c.Token),
		appVersion: strings.TrimSpace(c.AppVersion),
		api:        c.API,
	})
}

// setCredsSource is applyCredsSource as Android's wgSetCredsSource takes it:
// "teams" or "server" with the app's access token and version (our server is
// the Teams mode's reserve), anything else for VK.
func setCredsSource(source, token, appVersion string) {
	applyCredsSource(CredsSource{Mode: strings.TrimSpace(source), Token: token, AppVersion: appVersion})
}

// credsSourceMode is the mode the app named, VK without a word from it.
func credsSourceMode() string {
	if s := credsSource.Load(); s != nil {
		return s.mode
	}
	return credsModeVK
}

// serverCredsSource is the app's session for our server when this start may
// take credentials from it: the server chosen, or VK Teams, whose reserve it
// is. ok false otherwise.
func serverCredsSource() (credsSourceState, bool) {
	s := credsSource.Load()
	if s == nil || (s.mode != credsModeServer && s.mode != credsModeTeams) {
		return credsSourceState{}, false
	}
	return *s, true
}

// serverCredsKey is the key of the server's credentials under one app session
// (server_creds_store.go, dropCredsOfAnotherSignIn): never a VK sign-in's
// (vkAccountKey), so switching sources drops what the other fetched, and never
// the token itself.
func serverCredsKey(token string) string {
	sum := sha256.Sum256([]byte("wgkeybot server creds\x00" + token))
	return serverCredsKeyPrefix + hex.EncodeToString(sum[:8])
}

// serverCredsKeyPrefix starts every serverCredsKey; teamsCredsKeyPrefix comes
// before it in the VK Teams mode (StartProxy), so a change of mode drops what
// the other fetched.
const (
	serverCredsKeyPrefix = "server:"
	teamsCredsKeyPrefix  = "teams+"
)

// serverCredsPath is the credentials' path on either address of the API
// (api_route.go).
const serverCredsPath = "/api/v1/turn-creds"

// errServerCredsUnauthorized: the server will not serve this session — 401, a
// session it does not know or a subscription that ran out. Another stream
// count or a retry asks the same; the start ends (startServerCredsUnauthorized),
// and mid-session the workers give up (isTerminalCredError).
var errServerCredsUnauthorized = errors.New("SERVER_CREDS_UNAUTHORIZED")

// errServerCredsUnavailable: no credential this time — the server could not be
// reached directly, at the mirror or through the DNS tunnel, its mint has none
// ready (503), it throttles or the device's day is spent (429 "too many
// requests", "daily limit"), or the admin stopped it for this client (403
// "turn disabled"). A worker retries later; a slot keeps serving a credential
// it holds through it (keepCredsOnFailure); a start in which every group got
// this ends at once (startServerCredsUnavailable).
var errServerCredsUnavailable = errors.New("SERVER_CREDS_UNAVAILABLE")

// errServerUnreachable marks an errServerCredsUnavailable that had no answer
// from the server at all, by any way tried: the network did not let us
// through, the server did not say it had nothing. A start in which every group
// got this ends with startServerUnreachable, whose text says so and points to
// another network or the user's own VK account. Android 27766611, from a
// user's log of 2026-12-04: on mobile data the API's address reset the
// connection within 30 ms and the DNS tunnel got through no resolver, while
// the server answered from elsewhere; the text said the server "is not
// granting access right now".
var errServerUnreachable = errors.New("SERVER_UNREACHABLE")

// fetchServerCreds is the fetchFunc of a start whose credentials come from our
// server. The link is not the server's business: the credential is the
// account's, good for any call (turn-mintd joins calls of its own).
//
// The way to the server depends on our tunnel (APIClient.getServerCreds). Down
// — a start, whose fetch comes before WireGuard — directly (the API's address
// and its mirror, in apiDirectWays' order), and through the DNS tunnel when
// neither gets an answer. Up — the renewal ahead of the credential's end, a
// rotation after a relay refused it — through the tunnel itself, then over
// the physical network, and never through the DNS tunnel (the user's rule,
// 2026-12-03). An answer from the server, whatever its status, is its word:
// no other way is asked after it.
func fetchServerCreds(ctx context.Context, _ string) (string, string, []string, int, error) {
	src, ok := serverCredsSource()
	if !ok || src.token == "" {
		return "", "", nil, 0, fmt.Errorf("%w: the app has no session", errServerCredsUnauthorized)
	}
	if src.api == nil {
		return "", "", nil, 0, fmt.Errorf("%w: %w: no way to our API", errServerCredsUnavailable, errServerUnreachable)
	}
	headers := map[string]string{
		"Accept":        "application/json",
		"Authorization": "Bearer " + src.token,
	}
	if src.appVersion != "" {
		headers["X-App-Version"] = src.appVersion
	}
	answer, err := src.api.getServerCreds(ctx, serverCredsPath, headers)
	if err != nil {
		if ctx.Err() != nil {
			return "", "", nil, 0, ctx.Err()
		}
		// Neither the URL nor the mirror's host: APIClient's errors carry
		// neither, and its log has every way's failure.
		return "", "", nil, 0, fmt.Errorf("%w: %w: %v", errServerCredsUnavailable, errServerUnreachable, err)
	}
	user, pass, addrs, life, err := parseServerCreds(answer.Status, answer.Body, time.Now())
	if err != nil {
		turnLog("[Server Creds] %s: %v", answer.Way, err)
		return "", "", nil, 0, err
	}
	noteCredOrigin(user, credOriginServer)
	turnLog("[Server Creds] credential %s from our server (%s), %d relay(s), good for %ds", credsTag(user), answer.Way, len(addrs), life)
	return user, pass, addrs, life, nil
}

// serverCredsResponse is the bot's answer (api_v1_turn_creds, main.py). The
// contract (2026-12-03): 200 with username, credential, servers and
// expires_at; otherwise {"error": …} — 401 "unauthorized" or "subscription
// expired", 403 "turn disabled", 429 "too many requests" or "daily limit",
// 503 "creds temporarily unavailable" ("no creds" in the contract's text).
type serverCredsResponse struct {
	Username   string   `json:"username"`
	Credential string   `json:"credential"`
	Servers    []string `json:"servers"` // "ip:port", without "turn:" or a query
	URLs       []string `json:"urls"`    // "turn:host:port?transport=…", should a server send those instead
	// ExpiresAt is when the credential ends, Unix seconds UTC; always ahead
	// when the server hands it out. The username carries the same stamp, but
	// the contract says to read this.
	ExpiresAt int64  `json:"expires_at"`
	TTL       int    `json:"ttl"` // seconds left: the bot's answer before expires_at
	Error     string `json:"error"`
}

// parseServerCreds reads the server's answer: the credential, its relays and
// how many seconds it has left by the device's clock at now — expires_at less
// now, else ttl. A device clock that stands past expires_at gets 0, no
// lifetime, as from VK: the slot then keeps the credential for
// credentialLifetime and the relays' refusal replaces it (credsDeadlines);
// refusing a credential the server calls good would leave a machine with a
// wrong clock with no tunnel at all. The errors name the status and the
// server's own error text, never the credential.
//
// A relay must be an IP address (iOS 6573b8f): every relay is dialled with its
// bypass route, which only an address can have (ensureBypass), and the
// server's answer names addresses.
func parseServerCreds(status int, body []byte, now time.Time) (string, string, []string, int, error) {
	var r serverCredsResponse
	jsonErr := json.Unmarshal(body, &r)
	switch {
	case status == http.StatusUnauthorized:
		return "", "", nil, 0, fmt.Errorf("%w: HTTP 401 %q", errServerCredsUnauthorized, r.Error)
	case status != http.StatusOK:
		// 503: the mint has nothing ready; 429: too many, or the day's spent;
		// 403: stopped for this client; 5xx: the server.
		return "", "", nil, 0, fmt.Errorf("%w: HTTP %d %q", errServerCredsUnavailable, status, r.Error)
	case jsonErr != nil:
		return "", "", nil, 0, fmt.Errorf("%w: unreadable answer", errServerCredsUnavailable)
	}
	addrs := slices.Clone(r.Servers)
	if len(addrs) == 0 {
		for _, u := range r.URLs {
			addrs = append(addrs, strings.TrimPrefix(strings.TrimPrefix(strings.Split(u, "?")[0], "turn:"), "turns:"))
		}
	}
	for i := range addrs {
		addrs[i] = strings.TrimSpace(addrs[i])
	}
	addrs = slices.DeleteFunc(addrs, func(a string) bool {
		host, _, err := net.SplitHostPort(a)
		return err != nil || net.ParseIP(host) == nil
	})
	if r.Username == "" || r.Credential == "" || len(addrs) == 0 {
		return "", "", nil, 0, fmt.Errorf("%w: answer without a credential or relays", errServerCredsUnavailable)
	}
	life := r.TTL
	if r.ExpiresAt > 0 {
		life = max(int(r.ExpiresAt-now.Unix()), 0)
		if life == 0 {
			turnLog("[Server Creds] the credential ends %ds before this device's clock — the clock is off; lifetime unknown",
				now.Unix()-r.ExpiresAt)
		}
	}
	return r.Username, r.Credential, addrs, max(life, 0), nil
}

// serverCredsRenewTick is how often a session on our server's credentials looks
// for a slot due for a successor (renewServerCredsAhead). var: tests shrink it.
var serverCredsRenewTick = 30 * time.Second

// renewServerCredsAhead fetches, for every group, the successor of the
// credential our server gave it once that is due (credsDeadlines: 25 minutes
// before its expires_at), instead of when a stream next needs one. Streams hold
// their credential for hours, so the first to need a new one would otherwise be
// the group's streams together, as the relays refuse the old one at its end —
// with the server perhaps empty just then. The streams keep the credential they
// dialled with; the slot holds the successor for their next dial. A failure
// keeps the old one in the slot and retries with a backoff (keepCredsOnFailure).
// Runs until ctx, the session's, ends; fetch is the session's fetchFunc.
func renewServerCredsAhead(ctx context.Context, links []string, fetch fetchFunc) {
	t := time.NewTicker(serverCredsRenewTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		for groupID, link := range links {
			if ctx.Err() != nil {
				return
			}
			if credsDueAhead(groupID, link, time.Now()) {
				// Its outcome is in the log: getCredsCached says what it cached or
				// kept, fetchServerCreds why there was nothing.
				getCredsCached(ctx, link, groupID*streamsPerCredValue(), fetch)
			}
		}
	}
}

// credsDueAhead reports whether the group's slot holds a credential for link
// that is due for its successor and still good by the end its source stated. A
// slot with no credential, or one that ended, is its workers' business: they
// fetch on their next dial. A slot whose lock is taken is fetching already.
func credsDueAhead(groupID int, link string, now time.Time) bool {
	cache := getStreamCache(groupID * streamsPerCredValue())
	if !cache.mutex.TryRLock() {
		return false
	}
	defer cache.mutex.RUnlock()
	c := cache.creds
	return c.Username != "" && c.Link == link && !now.Before(c.ExpiresAt) && now.Before(c.ValidUntil)
}
