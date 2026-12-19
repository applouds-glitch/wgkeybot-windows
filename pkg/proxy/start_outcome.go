/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */
package proxy

import (
	"sync/atomic"
	"time"
)

// What a start that ran out of time tells the caller.
//
// The plain -1 after the startup timeout says nothing about why, and the tray
// answered it with "TURN proxy failed (status -1)". Android field log 12.10
// (Xiaomi, Tele2): the user had no internet at all, the cached credentials had
// expired, and every VK address reset the connection before a byte came back.
// About ten taps over 2.5 hours, each 60-70s, none of which could help — and
// the screen never said what was wrong.
//
// startVKUnreachable is that case named: no credential reached this start, and
// not one VK connection carried a byte back while it ran. Then nothing VK said
// stood between us and credentials; the network in between did — no internet
// behind the gateway, a captive portal not yet passed, or a filter in front of
// VK. One byte back (a TLS hello, an error page, a captcha) is VK answering,
// and the start keeps the plain -1: a refusal VK gave has its own paths.
//
// Port of Android ead7f1bc, with the iOS port's evidence for WaitReady.
const startVKUnreachable int32 = -5

// startRelaysCarryNothing is the case TCP to the relays is for, named (Windows
// only): the start had its credentials, a relay granted it an allocation, and
// not one stream carried a round trip through its relay before the window
// closed. Over UDP that is what the network of relay_transport.go does — the
// answers to Allocate and CreatePermission come back, nothing the relay
// forwards down ever arrives — and the tray says TCP may get through, which
// is the user's to choose: Windows cannot see the operator behind a phone's
// hotspot. It is also what a server that does not answer through the relays
// looks like, so it says what was seen, not why. Not a start that asked for a
// captcha or slept: the 30s it is given ran out on the user or on the sleep,
// and an allocation granted before says nothing about the path after (Codex
// review of the Windows port, 2026-10-23).
const startRelaysCarryNothing int32 = -6

// vkConnsHeard counts VK API connections that carried at least one byte back
// (heardConn). Only ever compared with a snapshot taken at the start of the
// attempt, so its absolute value means nothing.
var vkConnsHeard atomic.Uint64

// startEvidence is what the running start has had from VK so far: whether any
// credential reached it, and the count of VK connections heard when it began.
// Published for WaitReadyContext (vkUnreachableSoFar), whose own 90s deadline
// can come before StartProxy gives its code: StartProxy waits for every
// group's credential first, and over a network that lets the SYN through and
// says nothing after it, each VK connection takes the TLS guard's 15s
// (vk_dial.go) and the fetches can outlast that deadline (codex review of the
// iOS port, 2026-10-22).
type startEvidence struct {
	heardAt   uint64
	began     time.Time
	creds     atomic.Bool
	allocated atomic.Bool // a relay granted this start an allocation
	captcha   atomic.Bool // the start asked for a captcha
	// fromServer: the start takes its credentials from our server
	// (server_creds.go), and VK's silence is not the question.
	fromServer bool
}

var currentStart atomic.Pointer[startEvidence]

// beginStartEvidence starts the evidence of a proxy start.
func beginStartEvidence() *startEvidence { return beginStartEvidenceFrom(false) }

// beginStartEvidenceFrom starts the evidence of a proxy start whose credentials
// come from our server (fromServer) or from VK.
func beginStartEvidenceFrom(fromServer bool) *startEvidence {
	e := &startEvidence{heardAt: vkConnsHeard.Load(), began: time.Now(), fromServer: fromServer}
	currentStart.Store(e)
	return e
}

// vkHeard reports whether VK sent a byte back since the start began.
func (e *startEvidence) vkHeard() bool { return vkConnsHeard.Load() != e.heardAt }

// noteAllocated books an allocation a relay granted to the start e — the one
// the dial belongs to, not the one running now: a dial of a stopped proxy can
// still be answered after the next one has begun (Codex review of the Windows
// port, 2026-10-23). A nil e is no start.
func (e *startEvidence) noteAllocated() {
	if e != nil {
		e.allocated.Store(true)
	}
}

// noteStartCaptcha books a captcha asked for during the running start: captcha
// requests are the process's, one at a time.
func noteStartCaptcha() {
	if e := currentStart.Load(); e != nil {
		e.captcha.Store(true)
	}
}

// relaysCarriedNothing reports whether what the start's window held is the
// relays answering and carrying nothing: an allocation granted, with no captcha
// asked for and no sleep inside the window to have used it up.
func (e *startEvidence) relaysCarriedNothing() bool {
	return e.allocated.Load() && !e.captcha.Load() && !hostFrozeSince(e.began)
}

// vkUnreachableSoFar reports whether the running start has had no credential
// and not a byte back from VK: what its own timeout would call
// startVKUnreachable.
func vkUnreachableSoFar() bool {
	e := currentStart.Load()
	return e != nil && !e.fromServer && startTimeoutCode(e.creds.Load(), e.vkHeard(), e.relaysCarriedNothing(), false) == startVKUnreachable
}

// serverCredsMissingSoFar reports whether the running start takes its
// credentials from our server and has had none yet: VK is not asked at all, so
// its silence says nothing (iOS «2026-12-03 (69)»).
func serverCredsMissingSoFar() bool {
	e := currentStart.Load()
	return e != nil && e.fromServer && !e.creds.Load()
}

// timeoutCode is startTimeoutCode for this start: one on our server's
// credentials that got none is about the server, not VK.
func (e *startEvidence) timeoutCode() int32 {
	if e.fromServer && !e.creds.Load() {
		return startServerCredsUnavailable
	}
	return startTimeoutCode(e.creds.Load(), e.vkHeard(), e.relaysCarriedNothing(), peerSilentNow())
}

// startTimeoutCode is the code for a start whose window closed without a
// stream proving its data plane; carriedNothing is relaysCarriedNothing,
// peerSilent whether the server was found silent behind relays that answered
// (peerSilentNow) at that moment — the more particular of the two, so it wins.
func startTimeoutCode(credsObtained, vkHeard, carriedNothing, peerSilent bool) int32 {
	switch {
	case !credsObtained && !vkHeard:
		return startVKUnreachable
	case credsObtained && peerSilent:
		return startPeerSilent
	case credsObtained && carriedNothing:
		return startRelaysCarryNothing
	}
	return -1
}

// startVKAccountRejected: VK no longer accepts the signed-in VK session the
// tray handed the proxy (errVKAccountRejected). The tray forgets it and asks
// the user to sign in again; another attempt would ask VK the same. Android
// 529dfad4 calls it -6, the code this port gave startRelaysCarryNothing, so
// here it is -7 (the iOS port's choice too).
const startVKAccountRejected int32 = -7

// startVKAccountBanned: VK says the signed-in account is deleted or banned
// (errVKAccountBanned). Like -7, except the tray asks for another account.
const startVKAccountBanned int32 = -8

// startServerCredsUnauthorized: the user takes credentials from our server
// (server_creds.go), and it will not serve the app's session — unknown, or its
// subscription ran out (errServerCredsUnauthorized). No retry asks otherwise.
// Android ec43ebfb calls it -8, the code this port gave startVKAccountBanned,
// so here it is -9 (the codes after the account's, as on iOS).
const startServerCredsUnauthorized int32 = -9

// startServerCredsUnavailable: credentials from our server, and it gave none to
// any group: nothing ready to hand out, or a throttle (errServerCredsUnavailable)
// — or the start's window closed without a credential at all. The tray says so
// instead of "VK does not answer". Android's -9.
const startServerCredsUnavailable int32 = -10

// startServerUnreachable: credentials from our server, and no group got an
// answer from it at all, directly, at the mirror or through the DNS tunnel
// (errServerUnreachable): this network does not let us through. Unlike -10 the
// text names another network or the user's own VK account, not "later".
// Android 27766611's -10.
const startServerUnreachable int32 = -11

// startPeerSilent: the relays answered — took our Allocates and granted the
// server permission — and the server behind them did not, through any of them
// (peer_silence.go's verdict, still standing when the start's window closed).
// What berlin and berlin2 gave every client from 2026-12-04 19:24 UTC: Russian
// networks stopped carrying anything to those two addresses, and the start
// ended as relays that carry nothing (-6). No stream count, transport or
// credential reaches a server that nothing reaches, but the bot can move the
// user to another one: the tray fetches the config ahead of its schedule on
// this code (winbridge IsServerSilent). Over UDP it looks the same as the
// network TCP to the relays is for, so the tray still says what -6 says when no
// new config comes. Android f0cda74b calls it -11, the code this port gave
// startServerUnreachable, and -12, -13 are the reserve mode's (dns_mode.go):
// here it is -14, as on iOS.
const startPeerSilent int32 = -14

// startLocalPortBusy: WireGuard's local port (#@wgt:LocalPort, 127.0.0.1:0 —
// any free one — without it) could not be bound, so the start never reached
// VK. Another app holds it, most likely another VK-TURN client of the same
// lineage whose proxy keeps the port after its VPN went away. The start
// returned the plain -1 before, which says nothing: the tray could not tell
// the user what to close. Android 10e51a86 calls it -12, which here is the
// reserve mode's (dns_mode.go), as -14 is startPeerSilent: here it is -15. The
// reserve mode's transport, which binds the same port, answers it too.
const startLocalPortBusy int32 = -15
