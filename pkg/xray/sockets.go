/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xray

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

var errNotRunning = errors.New("no Xray instance is running; refusing a socket")

// errNoInterface: the VPN mode's resolver socket has no physical interface to
// be bound to (SetNetwork named none); left unbound it would go into the TUN.
var errNoInterface = errors.New("no physical interface to bind the socket to")

// requireBind is the start option BindPhysical: the VPN mode.
var requireBind atomic.Bool

// bindFD binds one of the runtime's own sockets to the physical interface
// (IP_UNICAST_IF, bind_windows.go). A var so that a host test can make it
// refuse.
var bindFD = func(fd uintptr, network string, ifindex int) error {
	return bindToInterface(fd, network, ifindex)
}

// dialerControl is registered with internet.RegisterDialerController. It runs
// only for sockets Xray itself opens — its system dialer
// (transport/internet/system_dialer.go) and its local DNS client
// (features/dns/localdns) are the only readers of internet.Controllers —
// never for the TURN, DNS-tunnel or API sockets of pkg/proxy, which dial with
// their own net.Dialer.
//
// Windows-side: it binds nothing. In the VPN mode the tun inbound registers
// a controller of its own at start (proxy/tun/handler.go, with
// autoSystemRoutingTable) that binds each of these sockets to the interface
// of the physical default route and follows that route as it changes, which
// is what Android's protect and iOS's IP_BOUND_IF do; in the SOCKS mode there
// is no TUN to loop into. What stays of iOS's controller is the refusal while
// no instance runs.
func dialerControl(network, address string, c syscall.RawConn) error {
	if !active.Load() {
		return errNotRunning
	}
	return nil
}

// physicalControl binds the runtime's own resolver sockets (DoH, the
// network's DNS: extension_dns.go) to the interface SetNetwork named,
// without the instance check — a resolution started by Start may run a moment
// before the instance is marked active. With no interface named it refuses in
// the VPN mode (requireBind) and leaves the socket to the system's routes in
// the SOCKS mode.
func physicalControl(network, address string, c syscall.RawConn) error {
	ifindex := physicalIfindex()
	if ifindex == 0 {
		if requireBind.Load() {
			return errNoInterface
		}
		return nil
	}
	var berr error
	if err := c.Control(func(fd uintptr) { berr = bindFD(fd, network, ifindex) }); err != nil {
		return err
	}
	return berr
}

// systemDialer stands in front of Xray's default system dialer to resolve a
// domain destination itself. Left to Xray, a domain goes to Go's default
// resolver, which on iOS is the system's (mDNSResponder) — and the system's
// DNS while our tunnel is up is the tunnel's: the query enters the utun, Xray
// routes it, and if it goes out through the proxy whose server name is the
// very name being resolved, nothing ever answers. This dialer resolves over
// sockets bound to the physical interface instead (extension_dns.go) and hands
// the default dialer an address, so internet.Controllers (dialerControl) still
// run on every socket.
//
// Xray reaches it only for a domain it did not resolve itself: an outbound
// with a domainStrategy, or a sniffed destination under routing's
// domainStrategy, comes here as an IP already.
type systemDialer struct {
	inner internet.SystemDialer
}

func (d systemDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	if dest.Address == nil || !dest.Address.Family().IsDomain() {
		return d.inner.Dial(ctx, src, dest, sockopt)
	}
	if host := dest.Address.Domain(); servers.Has(host) {
		return d.dialServer(ctx, src, dest, sockopt, host)
	}
	ips, err := lookupDestination(ctx, dest.Address.Domain())
	if err != nil {
		return nil, err
	}
	// UDP "dials" never fail, so only the first address is ever tried for it;
	// for TCP a few, IPv4 first, in case the network has no IPv6 route.
	tries := 1
	if dest.Network == xnet.Network_TCP {
		tries = min(len(ips), 4)
	}
	var lastErr error
	for _, ip := range ips[:tries] {
		d2 := dest
		d2.Address = xnet.IPAddress(ip.AsSlice())
		conn, err := d.inner.Dial(ctx, src, d2, sockopt)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (d systemDialer) DestIpAddress() net.IP { return d.inner.DestIpAddress() }

// serverAttemptTimeout bounds one connect to one of the server's addresses
// while others are left to try: a whitelist drops the SYN of an address it
// does not list, and Xray's own dial budget would go to that one alone.
var serverAttemptTimeout = 5 * time.Second

// dialServer dials one of the server's own names (servers): DoH first, the
// network's DNS when DoH gives nothing, the address that answered last tried
// first. The name only picks the address; Xray keeps it for the TLS server
// name and the XHTTP host, so nothing about the connection changes but where
// the SYN goes.
func (d systemDialer) dialServer(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig, host string) (net.Conn, error) {
	ips, source, fresh, err := servers.Resolve(ctx, host)
	if err != nil {
		// Neither the name nor the resolvers' answers: the error names neither.
		logError("server address: %v", err)
		return nil, err
	}
	if fresh {
		// Once per answer, not per dial; counts only — the journal keeps
		// neither the server's name nor its addresses.
		logInfo("server address: %d from %s (server names via %s)", len(ips), source, serverMode().String())
	}
	tries := 1
	if dest.Network == xnet.Network_TCP {
		tries = min(len(ips), 4)
	}
	var lastErr error
	for i, ip := range ips[:tries] {
		d2 := dest
		d2.Address = xnet.IPAddress(ip.AsSlice())
		attempt, cancel := ctx, context.CancelFunc(func() {})
		if i < tries-1 {
			attempt, cancel = context.WithTimeout(ctx, serverAttemptTimeout)
		}
		conn, err := d.inner.Dial(attempt, src, d2, sockopt)
		cancel()
		if err == nil {
			servers.Good(host, ip)
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
		if errors.Is(err, errNetworkChanged) {
			// Not the address's fault: the network changed under the dial.
			// The next address is dialed on the new network.
			continue
		}
		servers.Bad(host, ip)
	}
	return nil, lastErr
}
