/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xray

// THE RUNTIME'S OWN DNS — everything of it the Xray runtime does is in this
// file (named as in the iOS port, where it runs inside the extension), and the rest of the package reaches it through two names only:
//
//   - servers: the server's own names (xrayserver.Book): DoH first, the
//     physical network's DNS when DoH gives nothing (Android 2026-12-12).
//   - lookupDestination: any other domain Xray dials directly (routing's
//     direct rules, sniffed destinations), over the network's DNS.
//
// Both run only on sockets of their own (physicalControl): in the VPN mode
// bound to the physical interface, so that neither asks through the TUN it
// is resolving for, never through the system resolver of the process, whose
// DNS while the tunnel is up is the TUN's.

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wgkeybot/windows/pkg/xrayserver"
)

// servers knows the running config's server names and their addresses
// (xrayserver.Book): Reset at every start and stop.
var servers = xrayserver.New(dohLookup, systemLookup, networkEpoch)

// serverModeV is the start option server_dns, for the log line.
var serverModeV atomic.Int32

func serverMode() xrayserver.Mode { return xrayserver.Mode(serverModeV.Load()) }

// ── DoH ──────────────────────────────────────────────────────────────────────

// dohServer is one DoH resolver, asked by address with its certificate's name.
type dohServer struct {
	IP, Name string
}

// dohServers are the DoH servers of Android's TURN resolver list (Yandex's
// first: it answers under the operators' whitelists, 2026-11).
var dohServers = []dohServer{
	{IP: "77.88.8.8", Name: "common.dot.dns.yandex.net"},
	{IP: "8.8.8.8", Name: "dns.google"},
}

var (
	// dohTimeout bounds one DoH resolution of a server name, both servers
	// included (Android xrayDoHTimeout).
	dohTimeout = 4 * time.Second
	// dohRequestTimeout bounds one server's answer (Android dohTimeout).
	dohRequestTimeout = 2 * time.Second
	// dnsHedgeDelay is how long one server keeps the query to itself before
	// the next one joins in (Android dnsHedgeDelay).
	dnsHedgeDelay = 400 * time.Millisecond
)

var errDoH = errors.New("DoH gave no address")

// dohLookup asks the DoH servers, each next one joining after dnsHedgeDelay or
// as soon as one before it failed; the first answer wins.
func dohLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, dohTimeout)
	defer cancel()
	type answer struct {
		ips []netip.Addr
		err error
	}
	answers := make(chan answer, len(dohServers))
	started, pending := 0, 0
	start := func() {
		s := dohServers[started]
		started++
		pending++
		go func() {
			ips, err := dohQuery(ctx, host, net.JoinHostPort(s.IP, "443"), &tls.Config{ServerName: s.Name})
			answers <- answer{ips, err}
		}()
	}
	start()
	hedge := time.NewTimer(dnsHedgeDelay)
	defer hedge.Stop()
	for pending > 0 {
		select {
		case a := <-answers:
			pending--
			if a.err == nil && len(a.ips) > 0 {
				return a.ips, nil
			}
			if started < len(dohServers) {
				start()
			}
		case <-hedge.C:
			if started < len(dohServers) {
				start()
				hedge.Reset(dnsHedgeDelay)
			}
		case <-ctx.Done():
			return nil, errDoH
		}
	}
	return nil, errDoH
}

// dohQuery is one RFC 8484 POST for the A records of host to the server at
// addr, over a socket bound to the physical interface. A records only, as
// Android's resolveDoHWithServer: the server is dialled IPv4 first anyway.
// Errors never name the host (xrayserver.Lookup's contract).
func dohQuery(ctx context.Context, host, addr string, tlsConf *tls.Config) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, dohRequestTimeout)
	defer cancel()
	id := uint16(time.Now().UnixNano())
	query, err := buildQuery(host, id)
	if err != nil {
		return nil, errors.New("DoH: name not encodable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+"/dns-query", bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	if tlsConf.ServerName != "" {
		req.Host = tlsConf.ServerName
	}
	conf := tlsConf.Clone()
	conf.NextProtos = []string{"h2", "http/1.1"}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Control: physicalControl}
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig:   conf,
		ForceAttemptHTTP2: true,
	}
	client := &http.Client{Timeout: dohRequestTimeout, Transport: transport}
	// The client is per-request; without this the pooled TLS connection (and
	// its goroutines) would linger until the server hangs up.
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		// The URL in the error is the resolver's address, not the host.
		return nil, fmt.Errorf("DoH request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, errors.New("DoH: answer cut short")
	}
	return parseAnswer(body, id)
}

func buildQuery(host string, id uint16) ([]byte, error) {
	name, err := dnsmessage.NewName(dnsFQDN(host))
	if err != nil {
		return nil, err
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	return msg.Pack()
}

func dnsFQDN(host string) string {
	if host == "" || host[len(host)-1] != '.' {
		return host + "."
	}
	return host
}

// parseAnswer takes every A record of a response, in the server's order.
func parseAnswer(b []byte, id uint16) ([]netip.Addr, error) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil {
		return nil, errors.New("DoH: unreadable answer")
	}
	if !h.Response || h.ID != id {
		return nil, errors.New("DoH: not the answer to the query")
	}
	if h.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("DoH: rcode %d", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, errors.New("DoH: unreadable answer")
	}
	var out []netip.Addr
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, errors.New("DoH: unreadable answer")
		}
		if rh.Type != dnsmessage.TypeA || rh.Class != dnsmessage.ClassINET {
			if err := p.SkipAnswer(); err != nil {
				return nil, errors.New("DoH: unreadable answer")
			}
			continue
		}
		a, err := p.AResource()
		if err != nil {
			return nil, errors.New("DoH: unreadable answer")
		}
		out = append(out, netip.AddrFrom4(a.A))
	}
	if len(out) == 0 {
		return nil, errDoH
	}
	return out, nil
}

// ── the physical network's DNS ───────────────────────────────────────────────

// systemLookup is lookupDestination (the physical network's own DNS servers):
// the fallback for a server name DoH gave nothing for.
func systemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return lookupDestination(ctx, host)
}

// lookupTimeout bounds one name resolution of systemDialer.
var lookupTimeout = 10 * time.Second

// resolver is Go's own resolver (not the system's, see systemDialer) over
// sockets bound to the physical interface, to the network's DNS servers.
var resolver = &net.Resolver{PreferGo: true, Dial: resolverDial}

// errLookup is what a failed resolution returns: Go's DNSError names the
// host, and for a direct destination that is a site the user opened, which
// Xray would print in its log.
var errLookup = errors.New("cannot resolve the destination's name over the physical network")

func lookupDestination(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	addrs, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		var dnsErr *net.DNSError
		switch {
		case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
			return nil, fmt.Errorf("%w: no such name", errLookup)
		case errors.As(err, &dnsErr) && dnsErr.IsTimeout:
			return nil, fmt.Errorf("%w: timed out", errLookup)
		}
		return nil, errLookup
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	slices.SortStableFunc(addrs, func(a, b netip.Addr) int {
		switch {
		case a.Is4() && !b.Is4():
			return -1
		case !a.Is4() && b.Is4():
			return 1
		}
		return 0
	})
	return addrs, nil
}

// resolverSlots maps the server addresses Go's resolver asks for to our
// servers by the order it first asks for them. In the extension's sandbox
// /etc/resolv.conf may be unreadable or name the tunnel's resolvers; without
// it Go falls back to 127.0.0.1:53 then [::1]:53. Whatever it names becomes
// our first, second… server.
var resolverSlots struct {
	sync.Mutex
	order []string
}

func resolverSlot(address string) int {
	resolverSlots.Lock()
	defer resolverSlots.Unlock()
	if i := slices.Index(resolverSlots.order, address); i >= 0 {
		return i
	}
	if len(resolverSlots.order) < 16 {
		resolverSlots.order = append(resolverSlots.order, address)
	}
	return len(resolverSlots.order) - 1
}

// publicDNS are the plain public servers of Android's TURN resolver list,
// asked after the network's own.
var publicDNS = []netip.AddrPort{
	netip.MustParseAddrPort("77.88.8.8:53"),
	netip.MustParseAddrPort("8.8.8.8:53"),
}

// systemDNS is the start option system_dns, parsed.
var systemDNS struct {
	sync.Mutex
	list []netip.AddrPort
}

// setSystemDNS takes the network's resolvers: "ip", "ip:port" or "[ip]:port";
// what does not parse is skipped. A changed list moves networkEpoch.
func setSystemDNS(list []string) {
	var parsed []netip.AddrPort
	for _, s := range list {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			ip, err2 := netip.ParseAddr(s)
			if err2 != nil {
				continue
			}
			ap = netip.AddrPortFrom(ip, 53)
		}
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if !slices.Contains(parsed, ap) {
			parsed = append(parsed, ap)
		}
	}
	systemDNS.Lock()
	changed := !slices.Equal(systemDNS.list, parsed)
	systemDNS.list = parsed
	systemDNS.Unlock()
	if changed {
		network.Lock()
		network.dnsGen++
		network.Unlock()
	}
}

// dnsServers are the plain DNS servers: the physical network's, then the
// public ones.
func dnsServers() []netip.AddrPort {
	systemDNS.Lock()
	out := slices.Clone(systemDNS.list)
	systemDNS.Unlock()
	for _, s := range publicDNS {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func resolverDial(ctx context.Context, network, address string) (net.Conn, error) {
	list := dnsServers()
	if len(list) == 0 {
		return nil, errors.New("no DNS server known for the physical network")
	}
	server := list[resolverSlot(address)%len(list)]
	d := net.Dialer{Timeout: 5 * time.Second, Control: physicalControl}
	return d.DialContext(ctx, network, server.String())
}
