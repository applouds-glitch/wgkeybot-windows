/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xray

// Closing Xray's outgoing sockets when the physical network changes
// (SetNetwork). Every socket Xray dials is bound to the interface of the
// network it was dialed on (dialerControl); once that network is left, the
// socket can never carry another byte, yet Xray keeps using it — above all the
// one long-lived XHTTP connection that carries every proxied stream — until a
// keepalive or a read timeout gives up on it. Closing it makes Xray dial again
// at once, on the new interface.
//
// What is covered: every conn Xray's default system dialer hands out — TCP
// (*net.TCPConn) and UDP (the *net.UDPConn inside the *net.PacketConnWrapper),
// whoever asked for it: outbounds, XHTTP over HTTP/2 and HTTP/3, hysteria,
// wireguard, the "+local" TCP and DoH name servers. What is not: sockets Xray
// opens without its system dialer (localdns's queries, DNS over QUIC, the
// xicmp mask, listeners); see SetNetwork.
//
// The same sweep runs after a long freeze of the process (freeze.go).

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"weak"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// errNetworkChanged is what resettingDialer returns for a socket whose dial
// began on the network that was left and ended after the sweep: it is closed,
// not handed out.
var errNetworkChanged = errors.New("the physical network changed while dialing")

// connGen moves at every sweep, always through nextGenLocked, under
// network's lock (in SetNetwork after the new interface is recorded). A dial
// reads it before its socket is bound, so a dial that reads the new value
// binds to the new interface.
var connGen atomic.Uint64

// nextGenLocked moves connGen and returns the new generation, which the
// caller then passes to closeStale once it has let go of network's lock. The
// caller holds network's lock: SetNetwork, so that the move comes after the
// new interface is recorded, and the freeze sweep (freeze.go), so that its
// "has nothing moved since?" check and its move are one step against
// SetNetwork's. The move alone is what refuses a dial still in flight from
// before (registerConn); Xray dials again.
func nextGenLocked() uint64 {
	return connGen.Add(1)
}

// conns are the live sockets the system dialer handed out, by weak pointer
// (they keep nothing alive), each with the generation its dial began in. An
// entry goes when its conn is collected (runtime.AddCleanup) or swept; a
// closed conn Xray still references stays until Xray lets go of it, so the
// registry is never larger than the conn objects Xray itself holds.
//
// UDP is held by the *net.UDPConn inside the wrapper: XHTTP/H3, hysteria and
// FinalMask unwrap it and drop the wrapper, which would leave the entry dead
// while the socket lives on.
var conns struct {
	sync.Mutex
	tcp map[weak.Pointer[net.TCPConn]]uint64
	udp map[weak.Pointer[net.UDPConn]]uint64
}

// resetStats are MemStats' net_resets and reset_closed: the sweeps of a
// network change and of a long freeze (freeze.go) together.
var resetStats struct {
	sweeps, closed atomic.Int64
}

// resettingDialer sits innermost, right in front of Xray's default system
// dialer (installHooks): it returns exactly the conn the inner dialer
// returned — the same value, never a wrapper (see dialStats for why) — and
// records it for the sweep.
type resettingDialer struct {
	inner internet.SystemDialer
}

func (d resettingDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	gen := connGen.Load()
	conn, err := d.inner.Dial(ctx, src, dest, sockopt)
	if err != nil {
		return conn, err
	}
	if !registerConn(conn, gen) {
		_ = conn.Close()
		return nil, errNetworkChanged
	}
	return conn, nil
}

func (d resettingDialer) DestIpAddress() net.IP { return d.inner.DestIpAddress() }

// registerConn records conn as dialed in generation gen. It reports false,
// recording nothing, when a sweep ran since gen: the socket is bound to the
// interface that was left and the sweep has already passed it by. The check
// and the insert are one step under conns' lock, and a sweep takes that lock
// only after moving connGen, so no conn of an old generation escapes both.
func registerConn(conn net.Conn, gen uint64) bool {
	var tcp *net.TCPConn
	var udp *net.UDPConn
	switch c := conn.(type) {
	case *net.TCPConn:
		tcp = c
	case *xnet.PacketConnWrapper:
		udp, _ = c.PacketConn.(*net.UDPConn)
	}
	conns.Lock()
	if connGen.Load() != gen {
		conns.Unlock()
		return false
	}
	switch {
	case tcp != nil:
		if conns.tcp == nil {
			conns.tcp = make(map[weak.Pointer[net.TCPConn]]uint64)
		}
		key := weak.Make(tcp)
		conns.tcp[key] = gen
		conns.Unlock()
		runtime.AddCleanup(tcp, forgetTCP, key)
	case udp != nil:
		if conns.udp == nil {
			conns.udp = make(map[weak.Pointer[net.UDPConn]]uint64)
		}
		key := weak.Make(udp)
		conns.udp[key] = gen
		conns.Unlock()
		runtime.AddCleanup(udp, forgetUDP, key)
	default:
		// Not a shape Xray's default dialer returns: let out, not followed.
		conns.Unlock()
	}
	return true
}

func forgetTCP(key weak.Pointer[net.TCPConn]) {
	conns.Lock()
	delete(conns.tcp, key)
	conns.Unlock()
}

func forgetUDP(key weak.Pointer[net.UDPConn]) {
	conns.Lock()
	delete(conns.udp, key)
	conns.Unlock()
}

// trackedConns is how many entries the registry holds (MemStats).
func trackedConns() int {
	conns.Lock()
	defer conns.Unlock()
	return len(conns.tcp) + len(conns.udp)
}

// closeStale closes every recorded conn dialed before generation gen and
// forgets it; conns of gen and later (dialed on the new network) stay. The
// conns are collected under the lock and closed outside it; Close is safe
// against Xray using the conn at the same moment, and a Read or Write blocked
// on it returns. It returns how many it closed — a conn Xray had closed
// already is forgotten but not counted.
func closeStale(gen uint64) int {
	var tcps []*net.TCPConn
	var udps []*net.UDPConn
	conns.Lock()
	for key, g := range conns.tcp {
		if g >= gen {
			continue
		}
		delete(conns.tcp, key)
		if c := key.Value(); c != nil {
			tcps = append(tcps, c)
		}
	}
	for key, g := range conns.udp {
		if g >= gen {
			continue
		}
		delete(conns.udp, key)
		if c := key.Value(); c != nil {
			udps = append(udps, c)
		}
	}
	conns.Unlock()
	closed := 0
	for _, c := range tcps {
		if c.Close() == nil {
			closed++
		}
	}
	for _, c := range udps {
		if c.Close() == nil {
			closed++
		}
	}
	resetStats.sweeps.Add(1)
	resetStats.closed.Add(int64(closed))
	return closed
}
