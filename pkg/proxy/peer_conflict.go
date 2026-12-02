/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

// peerConflict tells, from WireGuard's own handshake lines, that the config is
// in use on another device at the same time.
//
// One WireGuard key, one device: the server sends a peer's traffic to wherever
// the last authenticated packet came from. With the same config up on two
// phones each one's handshake takes the session from the other, and each sees
// what the Pixel's journal showed on 2026-11-14 02:31-02:40 (the user had
// connected a second phone): "Retrying handshake because we stopped hearing
// back after 15 seconds", the response back within a quarter of a second, and
// fifteen to thirty seconds later the same again — seventeen times in nine
// minutes, while the relays, the streams and their echoes were healthy and no
// rule of ours saw anything wrong. The other phone, for its part, started its
// proxy five times over (berlin3's log, the same relay layout).
//
// The mark is a retry for silence that the server answers at once, again and
// again. A path that is down answers no handshake ("did not complete after 5
// seconds"), and one lost packet is one retry: on a healthy tunnel an answered
// retry for silence is rare — two in a day in that same journal. So
// peerConflictRetries of them inside peerConflictWindow is the conflict, and a
// peerConflictWindow without one is its end.
//
// Read off the device's log (wgLogThinner, which every WireGuard line passes),
// because wireguard-go has no event for it; keyed on the format strings, so an
// upstream rewording leaves the watch silent, never wrong
// (TestWGLogFormatsExistInVendoredWireGuard pins them to the module).
//
// That mark alone is also what loss looks like on a tunnel that is nearly idle
// (a user's complaint, 2026-12-01: the notice came now and then, and the
// server's endpoint for the key never moved between two sessions). One packet
// sent into a relay that has just gone dark, before the dispatcher doubts its
// streams, or the server's keepalive dealt to a stream whose downlink has gone
// deaf, and nothing else crosses for 15 s; the retry goes out through a live
// stream and is answered at once. A VK link that dies takes its four streams
// with it, so three of those inside three minutes need no second device.
//
// A second device leaves a mark that loss cannot: the server seals what it
// sends for the device that handshook last. Once the other device has, the
// server's current keypair is that device's; ours, the one before it, still
// opens what we send, so our packets turn the endpoint back to us, and what the
// server sends next reaches us under a receiver index this device never
// assigned — which wireguard-go drops without a word. The relay layer sees every
// handshake message our WireGuard sends (the uplink read loop, noteUplink) and
// every transport message that comes down, before wireguard-go does
// (observeDownlink, noteReceiver), so it can tell an index of ours from a
// foreign one. While it watches, the conflict is the answered retries AND a
// foreign index inside the same window; the retries without one are said in
// the log as loss and raise nothing. With no relay layer in the path (no
// handshake of ours ever seen there) the retries alone decide, as before
// (Android 235881b1).
//
// Windows: the watch is the Tunnel's (startDevice), and lives with the
// WireGuard device — through transport restarts, which leave the device up —
// and the tray reads it through TunnelStats.PeerConflict. Our own breaks of the
// path are excused: a transport restart (the watchdog's, or the tray's switch
// UDP↔TCP) and a wake from sleep each end in one retry for silence answered as
// soon as the path is back, which is the very mark; three of them within
// peerConflictWindow are rare, but a notice that blames another device for
// them is wrong. So for peerConflictExcuse after either, an answered retry is
// not counted (excuse) — after a sleep the host did not report too: Ethernet
// or Modern Standby keep the gateway through it, and no Wake comes; the WGH1
// reporter's clock sees it all the same (hostFrozeSince; Fable review,
// 2026-11-19).
type peerConflict struct {
	mu sync.Mutex
	// retryAt is when a retry for silence was sent and not yet answered; zero
	// if none is pending.
	retryAt time.Time
	// answered is when each answered retry for silence was answered, the last
	// peerConflictWindow of them.
	answered []time.Time
	// since is when the conflict was found; zero while there is none.
	since time.Time
	// excusedTill: an answered retry before it is our own break of the path,
	// not another device's (excuse).
	excusedTill time.Time
	// froze reports whether the host may have slept since a moment
	// (hostFrozeSince); a seam for the tests.
	froze func(since time.Time) bool
	// lossSaid is when the answered retries were last said in the log as loss
	// (no foreign index with them); once a peerConflictWindow at most.
	lossSaid time.Time
	logf     func(format string, args ...any)

	// own is the sender index of every handshake message our WireGuard sent —
	// initiation, or response to the server's — with when it was sent, oldest
	// first; none older than peerConflictOwnKeep after the next one comes,
	// but for the newest peerConflictOwnMin.
	own []ownIndex
	// firstOwn is when the first of them was seen; zero while none has been,
	// and then no relay layer is watching the indices.
	firstOwn time.Time
	// ownLast is the receiver index last found to be ours, plus 1<<32 (zero:
	// none yet). Every transport message coming down asks; most are sealed
	// under the current keypair, and this answers them without mu.
	ownLast atomic.Uint64
	// foreignLast is when a transport message under an index not ours last
	// came down, past peerConflictForeignGrace; foreignN is how many came in
	// the run of them that ended there, none further apart than
	// peerConflictWindow.
	foreignLast time.Time
	foreignN    int
}

type ownIndex struct {
	index uint32
	at    time.Time
}

const (
	wgFormatRetrySilence     = "%s - Retrying handshake because we stopped hearing back after %d seconds"
	wgFormatHandshakeTimeout = "%s - Handshake did not complete after %d seconds, retrying (try %d)"
	wgFormatHandshakeGiveUp  = "%s - Handshake did not complete after %d attempts, giving up"
	wgFormatResponse         = "%v - Received handshake response"

	// peerConflictOwnMax bounds own: a path down for long sends an initiation
	// every 5 s, each under a new index.
	peerConflictOwnMax = 512
	// peerConflictOwnMin is how many of the newest indices are kept whatever
	// their age (noteUplink): the current keypair's, the one before it, and
	// the initiations sent since.
	peerConflictOwnMin = 4
)

// Vars so that a test can shrink them; nothing else writes them.
var (
	peerConflictRetries = 3
	peerConflictWindow  = 3 * time.Minute
	// A response this soon after the retry answers it. Measured: 0.11-0.45 s
	// through the relays; a handshake that takes longer is retried by WireGuard
	// itself at 5 s.
	peerConflictAnswerWithin = 2 * time.Second
	// peerConflictExcuse is how long after a break of our own an answered
	// retry is not counted: WireGuard retries 15 s into the silence, and a
	// restarted transport is up in seconds to tens of seconds.
	peerConflictExcuse = time.Minute
	// peerConflictOwnKeep is how long an index of ours is remembered. The
	// server never sends under a keypair older than device.RejectAfterTime,
	// and each was born of one of our handshake messages, sent before it; the
	// rest is margin.
	peerConflictOwnKeep = 10 * time.Minute
	// peerConflictForeignGrace: for this long after our first handshake
	// message the server may still send under the keypair of the device that
	// came before ours — the same app's last run, or the Tunnel the tray
	// replaced, whose indices were never seen by this watch — so a foreign
	// index is not counted. That keypair was born before our first message and
	// the server sends under none older than device.RejectAfterTime.
	peerConflictForeignGrace = device.RejectAfterTime
)

// activePeerConflict is the watch of the Tunnel whose WireGuard device is up
// (startDevice); nil while none is. The relay layer has no Tunnel to ask — its
// read loops are the process's — so it reaches the watch here. Atomic: the
// downlink asks it for every transport message.
//
// Not ported from Android 235881b1: sleepProof, the windows read off the wall
// clock. Android's monotonic clock stands while the phone sleeps, and three
// retries over 35 minutes of a dozing phone read as one minute. Go's clock on
// Windows counts the sleep (runKeepalive sees a thaw by it), so the monotonic
// reading already is the server's time, and the wall clock would only add the
// jumps of a clock being set.
var activePeerConflict atomic.Pointer[peerConflict]

func newPeerConflict(logf func(string, ...any)) *peerConflict {
	return &peerConflict{logf: logf, froze: hostFrozeSince}
}

// note is the device log's call for every line, before it is formatted.
func (c *peerConflict) note(format string, now time.Time) {
	if c == nil {
		return
	}
	switch format {
	case wgFormatRetrySilence, wgFormatResponse, wgFormatHandshakeTimeout, wgFormatHandshakeGiveUp:
	default:
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch format {
	case wgFormatRetrySilence:
		c.retryAt = now
	case wgFormatHandshakeTimeout, wgFormatHandshakeGiveUp:
		// The retry was not answered: a path that is down, not another device.
		c.retryAt = time.Time{}
	case wgFormatResponse:
		if !c.retryAt.IsZero() && now.Sub(c.retryAt) <= peerConflictAnswerWithin && !c.excusedLocked(now) {
			c.answered = append(c.answered, now)
			c.pruneLocked(now)
			c.judgeLocked(now)
		}
		c.retryAt = time.Time{}
	}
}

// judgeLocked finds the conflict when the marks for it are in: the answered
// retries, and while the relay layer watches the indices, a foreign one
// inside the same window.
func (c *peerConflict) judgeLocked(now time.Time) {
	if !c.since.IsZero() || len(c.answered) < peerConflictRetries {
		return
	}
	if !c.firstOwn.IsZero() {
		if c.foreignLast.IsZero() || now.Sub(c.foreignLast) > peerConflictWindow {
			if c.lossSaid.IsZero() || now.Sub(c.lossSaid) > peerConflictWindow {
				c.lossSaid = now
				if c.logf != nil {
					c.logf("[WG] the server answered %d handshakes in %v at once after a silence, but sent nothing sealed for a key this device never made — packets lost on the way, not another device",
						len(c.answered), now.Sub(c.answered[0]).Round(time.Second))
				}
			}
			return
		}
	}
	c.since = now
	if c.logf == nil {
		return
	}
	if c.firstOwn.IsZero() {
		c.logf("[WG] the server answered %d handshakes in %v at once and went quiet again each time within seconds — the config looks to be in use on another device too: one key, one device",
			len(c.answered), now.Sub(c.answered[0]).Round(time.Second))
		return
	}
	c.logf("[WG] the server answered %d handshakes in %v at once and went quiet again each time within seconds, and %d packets came sealed for a key this device never made — the config is in use on another device too: one key, one device",
		len(c.answered), now.Sub(c.answered[0]).Round(time.Second), c.foreignN)
}

func (c *peerConflict) pruneLocked(now time.Time) {
	i := 0
	for i < len(c.answered) && now.Sub(c.answered[i]) > peerConflictWindow {
		i++
	}
	c.answered = c.answered[i:]
}

// wgOwnIndex is the sender index of a handshake message our WireGuard sends:
// an initiation (type 1, 148 bytes) or a response (type 2, 92 bytes). It is the
// receiver index the server puts on what it sends under the keypair that
// message starts.
func wgOwnIndex(pkt []byte) (uint32, bool) {
	switch {
	case len(pkt) == 148 && pkt[0] == 1, len(pkt) == 92 && pkt[0] == 2:
	default:
		return 0, false
	}
	if pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(pkt[4:8]), true
}

// noteUplink is the uplink read loop's call for every datagram our WireGuard
// sends; only handshake messages are kept.
func (c *peerConflict) noteUplink(pkt []byte, now time.Time) {
	if c == nil {
		return
	}
	index, ok := wgOwnIndex(pkt)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.firstOwn.IsZero() {
		c.firstOwn = now
	}
	// The newest peerConflictOwnMin stay whatever their age (from the iOS
	// port's audit, 2026-12-01). The ages here count the host's sleep (Go's
	// clock on Windows runs through it), so the initiation sent on waking from
	// a long one would drop the index of the keypair that was current when
	// the host slept — and what the server sent under it then may still be in
	// a socket's buffer, to be read after that initiation and taken for
	// another device's.
	i := 0
	for i < len(c.own) && (len(c.own)-i >= peerConflictOwnMax ||
		(now.Sub(c.own[i].at) > peerConflictOwnKeep && len(c.own)-i >= peerConflictOwnMin)) {
		i++
	}
	c.own = append(c.own[i:], ownIndex{index, now})
}

// noteReceiver is the downlink's call for every transport message: receiver is
// the index the server sealed it for.
func (c *peerConflict) noteReceiver(receiver uint32, now time.Time) {
	if c == nil || c.ownLast.Load() == uint64(receiver)|1<<32 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.firstOwn.IsZero() {
		return // nothing to tell an index of ours by
	}
	for i := len(c.own) - 1; i >= 0; i-- {
		if c.own[i].index == receiver {
			c.ownLast.Store(uint64(receiver) | 1<<32)
			return
		}
	}
	if now.Sub(c.firstOwn) < peerConflictForeignGrace {
		return
	}
	if c.foreignLast.IsZero() || now.Sub(c.foreignLast) > peerConflictWindow {
		c.foreignN = 0
	}
	c.foreignN++
	c.foreignLast = now
	// Retries older than the window are no mark of this one: only a stats read
	// clears them otherwise, and nothing may read them for minutes.
	c.pruneLocked(now)
	c.judgeLocked(now)
}

// seconds is how long the conflict has lasted at now, 0 if there is none. A
// conflict ends when no answered retry for silence has come for
// peerConflictWindow.
func (c *peerConflict) seconds(now time.Time) int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(now)
	if c.since.IsZero() {
		return 0
	}
	if len(c.answered) == 0 {
		if c.logf != nil {
			c.logf("[WG] no handshake taken over for %v — the conflict with another device is over (it lasted %v)",
				peerConflictWindow, now.Sub(c.since).Round(time.Second))
		}
		c.since = time.Time{}
		return 0
	}
	return max(1, int(now.Sub(c.since)/time.Second))
}

// excusedLocked reports whether an answered retry at now is a break of our own:
// within peerConflictExcuse of a restart or a wake (excuse), or of a sleep the
// host did not report.
func (c *peerConflict) excusedLocked(now time.Time) bool {
	return now.Before(c.excusedTill) || (c.froze != nil && c.froze(now.Add(-peerConflictExcuse)))
}

// excuse marks a break of the path of our own at now — a transport restart, a
// wake from sleep: the retries for silence answered within peerConflictExcuse
// after it are not counted.
func (c *peerConflict) excuse(now time.Time) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if till := now.Add(peerConflictExcuse); till.After(c.excusedTill) {
		c.excusedTill = till
	}
	c.retryAt = time.Time{}
}

// setActivePeerConflict installs the watch of the device coming up.
func setActivePeerConflict(c *peerConflict) { activePeerConflict.Store(c) }

// clearActivePeerConflict removes c when its device goes down — c only: the
// next Tunnel's device may already be up with a watch of its own.
func clearActivePeerConflict(c *peerConflict) { activePeerConflict.CompareAndSwap(c, nil) }

// peerConflictNoteUplink hands the active watch a datagram our WireGuard sends.
func peerConflictNoteUplink(pkt []byte, now time.Time) {
	if len(pkt) == 148 || len(pkt) == 92 {
		activePeerConflict.Load().noteUplink(pkt, now)
	}
}

// peerConflictNoteReceiver hands the active watch the receiver index of a
// transport message that came down.
func peerConflictNoteReceiver(receiver uint32, now time.Time) {
	activePeerConflict.Load().noteReceiver(receiver, now)
}
