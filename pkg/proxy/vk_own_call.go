/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	neturl "net/url"
	"strconv"
	"time"

	tlsclient "github.com/kiper292/tls-client"
)

// vk_own_call.go — the signed-in VK user's own call. Once the user has signed
// in to VK, the tray starts a call as that user and joins its link instead of
// the config's links (winbridge/vkowncall.go, Manager.Connect).
//
// Why a call of one's own: since ~2026-08-03 VK ends a call started by hand in
// a browser the moment its creator leaves, so a link made by hand today dies at
// once, while a call started through the API (calls.start) lives on with nobody
// in it (anton48/vk-turn-proxy-ios VKCallsAPI.swift, its GitHub issue #69). And
// with a sign-in every join is made as the user anyway (vk_account.go): their
// own call keeps them off the links every other user of a config joins.
//
// anton48 gets the token for calls.start from VK's OAuth page (client_id
// 6287487, scope=calls), where the user taps "Continue as …". Here it is the web
// token the credential fetch already mints from the session cookies
// (act=web_token, the same VK web app 6287487), so no window of its own.
//
// One call per VK user: a sign-in again to the same account keeps the call it
// had (the tray hands back the one it keeps, with whose it is), another account
// gets its own.
//
// Port of Android libwg-go/vk_own_call.go (6491722d, 09d1cd83) without the JNI
// entry: the tray is Go, so EnsureOwnCall is a plain function, as iOS's
// pkg/proxy/vk_own_call.go is behind its bridge.

// OwnCall is the signed-in user's own VK call.
type OwnCall struct {
	// Link — the join link exactly as calls.start returned it. It admits
	// anyone into the call: never logged.
	Link string `json:"link,omitempty"`
	// User — vkUserKey of the VK user the call was started as.
	User string `json:"user,omitempty"`
}

// vkUserKey names a VK user for OwnCall.User: a one-way digest of the user id,
// "" for none. Enough to tell one account from another; the tray keeps no VK
// user id of its own.
func vkUserKey(uid int64) string {
	if uid <= 0 {
		return ""
	}
	sum := sha256.Sum256([]byte("wgkeybot vk user\x00" + strconv.FormatInt(uid, 10)))
	return hex.EncodeToString(sum[:8])
}

// ensureOwnCallVia returns the own call of the user signed in with cookie:
// known, when it is that user's call, or a new one (created == true).
func ensureOwnCallVia(ctx context.Context, cookie string, known OwnCall, client tlsclient.HttpClient, profile Profile) (call OwnCall, created bool, err error) {
	if cookie == "" {
		return OwnCall{}, false, vkAccountRejectedf("no VK session")
	}
	api := vkAccountAPI{ctx: ctx, cookie: cookie, client: client, profile: profile}

	token, uid, err := api.webToken("own call web_token")
	if err != nil {
		return OwnCall{}, false, err
	}
	user := vkUserKey(uid)
	if user != "" && known.User == user && joinHash(known.Link) != "" {
		turnLog("[VK Own call] kept: the call this VK user already has")
		return known, false, nil
	}

	resp, err := api.post("own call calls.start", "https://api."+vkAccountHost+"/method/calls.start",
		neturl.Values{"v": {vkAccountAPIVersion}}, token)
	if err != nil {
		return OwnCall{}, false, err
	}
	if apiErr := vkAccountAPIError("own call calls.start", resp); apiErr != nil {
		return OwnCall{}, false, apiErr
	}
	link, _ := extractVKCallsStr(resp, "response", "join_link")
	if joinHash(link) == "" {
		return OwnCall{}, false, fmt.Errorf("own call calls.start: no join_link in the answer")
	}
	// The link lets anyone into the call: not in the log.
	turnLog("[VK Own call] created (user id %s)", map[bool]string{true: "set", false: "missing"}[user != ""])
	return OwnCall{Link: link, User: user}, true, nil
}

// ownCallTimeout bounds EnsureOwnCall: two VK requests, each on the client's
// own 20 s, and a connect may wait for them.
var ownCallTimeout = 45 * time.Second

// EnsureOwnCall returns the own call of the user signed in with the VK session
// cookie — known, the one the tray keeps, when it is that user's, otherwise a
// new one (created) — made as the browser the user signed in with
// (vkAccountIdentity of userAgent), as the credential fetch's requests are.
// Blocks for up to ownCallTimeout or until ctx ends. Like CheckVKLink it may
// run with the tunnel up or down: every dial asks for its bypass route
// (vkDialCounting), so with the VPN up the trip leaves by the physical network.
// The error names VK's refusal (errVKAccountRejected, errVKAccountBanned) and
// carries neither the session nor the token.
func EnsureOwnCall(ctx context.Context, cookie, userAgent string, known OwnCall) (call OwnCall, created bool, err error) {
	client, profile, major, err := newVKAccountClient(vkDialCounting, userAgent)
	if err == nil && client == nil {
		turnLog("[VK Own call] identity: no sign-in browser named — the session's serves")
		client, profile, _, err = newVKAPIClient()
	} else if err == nil {
		turnLog("[VK Own call] identity: the sign-in browser, Chrome/%d (ClientHello + UA #%s)", major, vkUserAgentTag(profile.UserAgent))
	}
	if err != nil {
		return OwnCall{}, false, err
	}
	defer client.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(ctx, ownCallTimeout)
	defer cancel()
	call, created, err = ensureOwnCallVia(ctx, cookie, known, client, profile)
	if err != nil {
		turnLog("[VK Own call] failed: %v", err)
	}
	return call, created, err
}
