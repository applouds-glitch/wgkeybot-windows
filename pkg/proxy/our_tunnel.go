/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import "sync/atomic"

// Whether our own WireGuard tunnel is up: for a request that is to go through
// the tunnel rather than past it.
//
// Our server's credentials are fetched while the tunnel is up — the renewal
// ahead of their end, a rotation after a relay refused one, a transport rebuilt
// under the live tunnel — and at a start, before WireGuard. The user's rule
// (Android f6542aab, 2026-12-03): with the tunnel up, never the DNS tunnel;
// such a request goes through the tunnel itself, which reaches our API under a
// whitelist as long as the relays carry, then over the physical network
// (server_creds.go). Before WireGuard is up a start's fetch is free to take the
// DNS tunnel: nothing of ours is routed yet.
//
// Port of Android our_tunnel.go (noteTunnelUp from wgTurnOn/wgTurnOff).
// Windows: the Tunnel whose device is up, set by startDevice once the device
// is, and cleared by that Tunnel's own Stop — not by a Tunnel stopped after
// another came up (Connect starting the proxy again on a new own call). The
// app's own requests (the config) keep the tray's wider rule — up, being
// raised or taken down (APIOurTunnel.Up) — for their DNS tunnel; they are no
// start of ours.
var ourWireGuard atomic.Pointer[Tunnel]

// noteOurWireGuard records that t's WireGuard device is up.
func noteOurWireGuard(t *Tunnel) {
	if ourWireGuard.Swap(t) != t {
		turnLog("[TUNNEL] WireGuard up")
	}
}

// forgetOurWireGuard records that t's WireGuard is gone, if it was the one up.
func forgetOurWireGuard(t *Tunnel) {
	if ourWireGuard.CompareAndSwap(t, nil) {
		turnLog("[TUNNEL] WireGuard down")
	}
}

// ourTunnelAttached reports whether our WireGuard is up in this process. var:
// tests replace it.
var ourTunnelAttached = func() bool { return ourWireGuard.Load() != nil }
