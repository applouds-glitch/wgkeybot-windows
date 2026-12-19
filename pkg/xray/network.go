/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xray

import (
	"fmt"
	"sync"
	"time"
)

// network is the physical network as tnlXraySetNetwork last named it — the
// Xray counterpart of tnlSetNetwork, which belongs to a TURN tunnel handle
// that an Xray session does not have. It survives Stop: the next Start in the
// same process binds to the same interface until told otherwise.
var network struct {
	sync.Mutex
	id      int64     // identity of the network (PathObserver); 0 = none
	ifindex int       // its interface (NWInterface.index); 0 = none
	leftAt  time.Time // when a network was last lost or left
	dnsGen  uint64    // moves with every change of the resolver list
	// The last network that was not "none": what the sockets alive now were
	// dialed on. 0 until the first one.
	lastID      int64
	lastIfindex int
}

// SetNetwork records the physical network: id is the identity PathObserver
// computes (0 = no network), ifindex the index of its interface, to which
// every outgoing socket of Xray is bound. On Windows the caller (winbridge,
// once it connects VLESS) is to pass the physical default route (its gateway
// and interface make the identity) before Start and on every change its
// NetworkWatcher reports; the interface binds the runtime's own resolver
// sockets (physicalControl), while Xray's tun inbound binds Xray's sockets
// itself. Call on every change of identity,
// before Start too; safe at any time.
//
// What was learned about the server's addresses on one network is not carried
// to the next (networkEpoch).
//
// When a network comes that is not the last one there was (id or ifindex
// differ from the last non-zero pair, "none" in between or not), every socket
// Xray's system dialer handed out on the old one is closed (closeStale), and
// a dial still in flight from before is closed when it completes
// (resettingDialer), so that Xray dials again at once, on the new interface.
// Measured on an iPhone on 2026-12-13, two runs, when they were left to fail
// on their own: Wi-Fi off → "none" → cellular 100–170 ms later, and the
// downlink stayed near zero for 20–27 s — the XHTTP HTTP/2 connection that
// carries every proxied stream stayed bound to the interface that went away,
// and Xray kept opening streams on it until its keepalive gave up. Back from
// cellular to Wi-Fi there was no stall (cellular stays up), but the old
// connections presumably went on over cellular; they are closed now too.
//
// Nothing is closed:
//   - on "none" (id 0): there is nothing to dial again on, and the network
//     may come back;
//   - on the first network of the process: nothing was dialed before it
//     (dialerControl refuses every socket while no interface is named);
//   - when the same id and ifindex come back after "none": the identity is
//     the interface's kind, name and addresses, so the sockets' interface
//     (IP_BOUND_IF holds the index, and the index is the same) and their
//     source address are the same again — a Wi-Fi that blinked. Their TCP
//     connections are still valid and resume with the next retransmission;
//     one the stack did drop fails with an error at once, not after a
//     timeout, and Xray dials again by itself. The TURN path treats the same
//     blink the same way (PathObserver: no re-creation).
//
// A different ifindex under the same id (the interface was torn down and
// created again under the same name) is a new network: the old index names
// no interface any more. All of this runs outside an instance too (before
// Start, after Stop); without an instance there is just nothing, or only
// conns Xray has closed already, to close. Sockets Xray opens without its
// system dialer are not covered: localdns's queries (bound by dialerControl,
// short-lived), a "quic+local" name server (quic-go's own socket), the xicmp
// mask (raw ICMP sockets) and listeners — none of them in a config from
// Prepare but localdns.
func SetNetwork(id int64, ifindex int) {
	if id == 0 {
		ifindex = 0
	}
	network.Lock()
	changed := id != network.id
	if changed && network.id != 0 {
		network.leftAt = time.Now()
	}
	network.id = id
	network.ifindex = ifindex
	var sweep uint64
	back := false
	if id != 0 {
		if network.lastID != 0 {
			if id != network.lastID || ifindex != network.lastIfindex {
				// After the interface is recorded, under the same lock: a dial
				// that sees the new generation binds to the new interface.
				sweep = nextGenLocked()
			} else {
				back = changed
			}
		}
		network.lastID, network.lastIfindex = id, ifindex
	}
	network.Unlock()
	if sweep != 0 {
		closed := closeStale(sweep)
		if active.Load() || closed > 0 {
			logInfo("network changed: interface %d, closed %d connection(s)", ifindex, closed)
		}
		return
	}
	if changed && active.Load() {
		if back {
			logInfo("network changed: interface %d, the same network back, connections kept", ifindex)
		} else {
			logInfo("network changed: interface %d", ifindex)
		}
	}
}

func physicalIfindex() int {
	network.Lock()
	defer network.Unlock()
	return network.ifindex
}

// networkEpoch moves with every network event and resolver list change.
func networkEpoch() string {
	network.Lock()
	defer network.Unlock()
	return fmt.Sprintf("%d/%d/%d", network.id, network.leftAt.UnixNano(), network.dnsGen)
}
