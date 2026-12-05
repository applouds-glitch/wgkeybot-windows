/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/wgkeybot/windows/pkg/dnsgate"
	"github.com/wgkeybot/windows/pkg/dnstun"
	dnstunclient "github.com/wgkeybot/windows/pkg/dnstun/client"
)

// The reserve connection ("Резервный" in the tray): WireGuard through the DNS
// tunnel instead of VK's relays, for a network that lets nothing through but
// its own resolvers. It is for staying in touch, not for speed: a DNS query
// carries about 125 bytes up and an answer 500 down.
//
//	WireGuard ⇄ UDP 127.0.0.1:LocalPort ⇄ dnsTransport ⇄ stream through the DNS tunnel
//	  ⇄ dnstun-gate on the tunnel server's host ⇄ UDP ⇄ the config's TURN proxy server
//
// The tunnel carries TCP streams only, so the datagrams travel framed on one
// stream to the gate (package dnsgate), which sends them on to the TURN proxy
// server (#@wgt:IPPort) as a relay would: the WRAP'd session header first,
// then WireGuard (peer type "wireguard"; the server takes it on its usual
// port). Nothing of VK is involved: no credentials, no relays, no account.
//
// Both ends keep a flow window (dnsgate.FlowWindow): what does not fit is
// dropped, not queued, or a download would stand minutes of data between a
// messenger and its next message.
//
// One stream at a time, kept up by the run loop: a stream that fails or goes
// silent is replaced by a new session, and a move to another network replaces
// it at once. The WireGuard session above rides through a replacement: the
// session ID stays, and the server re-creates the stream under it.
//
// Port of Android dnstun_transport.go (27766611): the same loopback UDP between
// WireGuard and the transport as the TURN proxy's. Windows:
//
//   - The Tunnel starts and stops it (Config.DNSMode, dns_mode.go), not JNI;
//     its stream rebuild is Tunnel.RestartTransport, its state
//     Tunnel.DNSTransportStatus.
//   - The network is the host's word, not Android's networkSwitch: the
//     physical gateway gone and back (setNetworkAvailable) and a network
//     exchanged for another (Tunnel.OnNetworkChange). A host that has seen no
//     gateway since the start (PPPoE, a modem) is taken as on a network, as
//     the TURN gate takes it.
//   - No protect(): in VPN mode each resolver gets its bypass route before the
//     tunnel session is raised (resolversOutsideTunnel), and one the router
//     keeps inside is left out — the tunnel's own DNS server, whose queries
//     would ride the very tunnel they carry.
//   - The physical network's resolvers come from the host (Config.SystemDNS,
//     then Tunnel.SetSystemDNS on a network change), never the process's: in
//     VPN mode that is the tunnel's DNS.

// Vars, not consts: tests shrink them.
var (
	// dnsRaiseTimeout bounds one attempt at a tunnel session: about 17 s when
	// no resolver carries it (noValidRounds), up to 82 s seen on a lone slow
	// hotspot resolver (2026-12-03).
	dnsRaiseTimeout = 120 * time.Second
	// dnsHelloTimeout bounds the gate's answer to the hello, two crossings of
	// the tunnel and a connect from the server's side.
	dnsHelloTimeout = 60 * time.Second
	// dnsProbeAfter: a stream that heard nothing for this long sends the
	// session header and a STUN keepalive, which the TURN proxy server echoes
	// — the only traffic of an idle tunnel, and what keeps the server's stream
	// (3 × 60 s idle) and the gate's (180 s) alive. Not more often: every
	// packet wakes the tunnel client's 100 ms polling for 8 s.
	dnsProbeAfter = 45 * time.Second
	// dnsHoldInitiation: how long WireGuard's handshake initiation, read while
	// no stream is up, waits for the next one. WireGuard sends its first at the
	// connect, while the DNS tunnel is still being raised, and the next only 5 s
	// later (REKEY_TIMEOUT): on the phone (2026-12-05) the stream was up 1.1 s
	// after the start and the handshake came at 5.4 s, on the second
	// initiation. Not longer than those 5 s: by then WireGuard has sent a newer
	// one, and that is the one kept.
	dnsHoldInitiation = 5 * time.Second
	// dnsDeadAfter: a stream that heard nothing, the gate's ACKs and the
	// probes' echoes included, for this long is replaced.
	dnsDeadAfter = 120 * time.Second
	// dnsAnnounceEvery re-sends the session header under traffic too, so a
	// restarted server takes the stream back within this.
	dnsAnnounceEvery = 60 * time.Second
	dnsTick          = 5 * time.Second
	// dnsBackoffMax caps the wait between failed sessions.
	dnsBackoffMin = time.Second
	dnsBackoffMax = 30 * time.Second
	// dnsStatsEvery is how often a live stream logs its counters.
	dnsStatsEvery = 5 * time.Minute
)

// gateDialer opens a stream to the gate, with what releases the tunnel under
// it and a word for the log (the transport that won the race). The real one is
// dnstunGateDialer; tests dial a gate on loopback.
type gateDialer func(ctx context.Context) (conn net.Conn, release func(), desc string, err error)

type dnsTransportConfig struct {
	// ListenAddr is WireGuard's endpoint, 127.0.0.1:<port> (port 0: the OS
	// picks one, as for the TURN proxy's listener).
	ListenAddr string
	// Peer is the config's TURN proxy server (#@wgt:IPPort).
	Peer    string
	WrapKey string
	// Transport is how the queries reach the resolvers: "udp", "tcp", or
	// "auto"/"" for both at once (dnstun.Raise).
	Transport string
	// Resolvers are the physical network's, ahead of the built-in ones.
	Resolvers []string
}

type dnsTransport struct {
	local     *net.UDPConn
	peer      string
	wrapKey   []byte
	wrapTx    *wrapTxState
	sessionHS []byte
	dial      gateDialer

	wg        atomic.Pointer[net.UDPAddr] // WireGuard's socket, from its first datagram
	cur       atomic.Pointer[gateSession]
	resolvers atomic.Pointer[[]string] // the physical network's, for the next session
	// network is the physical network the next stream goes out on: 0 for none,
	// otherwise a number that changes with every network (setNetworkAvailable,
	// networkMoved).
	network atomic.Int64
	netGen  atomic.Int64
	ctx     context.Context
	cancel  context.CancelFunc
	netKick chan struct{}
	restart chan struct{}
	done    chan struct{}

	noSession atomic.Uint64                // datagrams from WireGuard with no stream to take them
	held      atomic.Pointer[heldDatagram] // its latest handshake initiation among them

	mu        sync.Mutex
	state     string
	since     time.Time
	lastErr   string
	desc      string
	sessions  int
	upBytes   uint64
	downBytes uint64
}

// States, as DNSTransportStatus reports them.
const (
	dnsStateRaising        = "raising"         // a tunnel session is being raised
	dnsStateUp             = "up"              // a stream to the gate carries the datagrams
	dnsStateWaitingNetwork = "waiting_network" // no physical network
	dnsStateBackoff        = "backoff"         // the last session failed; the next starts soon
)

var (
	errGateSilent   = errors.New("nothing heard on the stream")
	errNetworkMoved = errors.New("the network changed")
	errRestartAsked = errors.New("restart asked for")
)

func newDNSTransport(cfg dnsTransportConfig, dial gateDialer) (*dnsTransport, error) {
	peer, err := netip.ParseAddrPort(strings.TrimSpace(cfg.Peer))
	if err != nil {
		return nil, errors.New("the config's TURN proxy server is not IP:port")
	}
	key, err := decodeWrapKey(true, cfg.WrapKey)
	if err != nil || key == nil {
		return nil, errors.New("the config has no WRAP key")
	}
	listen, err := net.ResolveUDPAddr("udp", cfg.ListenAddr)
	if err != nil || listen.IP == nil || !listen.IP.IsLoopback() {
		return nil, fmt.Errorf("listen address %q is not on loopback", cfg.ListenAddr)
	}
	pc, err := net.ListenUDP("udp", listen)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	hs := make([]byte, 17)
	rand.Read(hs[:16])
	ctx, cancel := context.WithCancel(context.Background())
	t := &dnsTransport{
		local:     pc,
		peer:      peer.String(),
		wrapKey:   key,
		wrapTx:    newWrapTxState(),
		sessionHS: hs, // stream 0: every new stream takes the old one's place
		dial:      dial,
		ctx:       ctx,
		cancel:    cancel,
		netKick:   make(chan struct{}, 1),
		restart:   make(chan struct{}, 1),
		done:      make(chan struct{}),
	}
	t.setResolvers(cfg.Resolvers)
	t.network.Store(t.netGen.Add(1))
	return t, nil
}

// addr is WireGuard's endpoint: the loopback address the transport listens on.
func (t *dnsTransport) addr() string { return t.local.LocalAddr().String() }

func (t *dnsTransport) start() {
	go t.uplink()
	go t.run()
}

func (t *dnsTransport) stop() {
	t.cancel()
	t.local.Close()
	select {
	case <-t.done:
	case <-time.After(5 * time.Second):
	}
}

func (t *dnsTransport) setState(state, errText string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.state != state {
		t.state, t.since = state, time.Now()
	}
	if errText != "" {
		t.lastErr = errText
	}
}

func kick(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// physicalNetworkHandle is the network the next stream goes out on, 0 for none.
func (t *dnsTransport) physicalNetworkHandle() int64 { return t.network.Load() }

// setNetworkAvailable is the host's word that the physical gateway went away
// or came back: no network parks the transport, its return starts the next
// stream at once, on a network of its own.
func (t *dnsTransport) setNetworkAvailable(available bool) {
	if available {
		if t.network.CompareAndSwap(0, t.netGen.Add(1)) {
			kick(t.netKick)
		}
		return
	}
	if t.network.Swap(0) != 0 {
		kick(t.netKick)
	}
}

// networkMoved is the host's word that the physical network was exchanged for
// another: the stream on the old one is replaced at once.
func (t *dnsTransport) networkMoved() {
	for {
		cur := t.network.Load()
		if cur == 0 {
			return // the network's return starts the next stream
		}
		if t.network.CompareAndSwap(cur, t.netGen.Add(1)) {
			kick(t.netKick)
			return
		}
	}
}

// setResolvers takes the physical network's resolvers for the next session.
func (t *dnsTransport) setResolvers(servers []string) {
	s := append([]string(nil), servers...)
	t.resolvers.Store(&s)
}

func (t *dnsTransport) systemResolvers() []string {
	if p := t.resolvers.Load(); p != nil {
		return *p
	}
	return nil
}

// run keeps one stream to the gate up until the transport stops.
func (t *dnsTransport) run() {
	defer close(t.done)
	backoff := dnsBackoffMin
	for t.ctx.Err() == nil {
		handle := t.physicalNetworkHandle()
		if handle == 0 {
			t.setState(dnsStateWaitingNetwork, "")
			turnLog("[DNS TRANSPORT] no physical network — waiting for one")
			select {
			case <-t.ctx.Done():
				return
			case <-t.netKick:
			}
			continue
		}

		sctx, scancel := context.WithCancelCause(t.ctx)
		go func() {
			for {
				select {
				case <-sctx.Done():
					return
				case <-t.restart:
					scancel(errRestartAsked)
					return
				case <-t.netKick:
					if h := t.physicalNetworkHandle(); h != handle {
						scancel(fmt.Errorf("%w (%d → %d)", errNetworkMoved, handle, h))
						return
					}
				}
			}
		}()
		started := time.Now()
		err := t.session(sctx)
		if cause := context.Cause(sctx); cause != nil && !errors.Is(cause, context.Canceled) {
			err = cause
		}
		scancel(nil)
		if t.ctx.Err() != nil {
			return
		}
		if time.Since(started) > 2*time.Minute {
			backoff = dnsBackoffMin
		}
		// A new network, or the watchdog's word: the next session goes at once.
		if errors.Is(err, errNetworkMoved) || errors.Is(err, errRestartAsked) {
			turnLog("[DNS TRANSPORT] stream ended after %s: %v", time.Since(started).Round(time.Second), err)
			backoff = dnsBackoffMin
			continue
		}
		// The tunnel client's errors may name a resolver: the built-in ones
		// are masked in the source, and the journal goes to support.
		why := dnstun.RedactBuiltin(err.Error())
		t.setState(dnsStateBackoff, why)
		turnLog("[DNS TRANSPORT] stream ended after %s: %s — next in %s",
			time.Since(started).Round(time.Second), why, backoff)
		select {
		case <-t.ctx.Done():
			return
		case <-t.netKick: // a new network is worth trying at once
		case <-t.restart:
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, dnsBackoffMax)
	}
}

// session raises a stream to the gate and carries the datagrams on it until
// it fails or ctx ends.
func (t *dnsTransport) session(ctx context.Context) error {
	t.setState(dnsStateRaising, "")
	conn, release, desc, err := t.dial(ctx)
	if err != nil {
		return err
	}
	defer release()
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	conn.SetDeadline(time.Now().Add(dnsHelloTimeout))
	hello, err := dnsgate.AppendHello(nil, t.peer)
	if err != nil {
		return err
	}
	if _, err := conn.Write(hello); err != nil {
		return fmt.Errorf("hello: %w", err)
	}
	var status [1]byte
	if _, err := io.ReadFull(conn, status[:]); err != nil {
		return fmt.Errorf("no answer from the gate: %w", err)
	}
	switch status[0] {
	case dnsgate.StatusOK:
	case dnsgate.StatusRefused:
		return errors.New("the gate refused the config's TURN proxy server")
	case dnsgate.StatusUnreachable:
		return errors.New("the gate cannot reach the config's TURN proxy server")
	default:
		return fmt.Errorf("the gate answered %d", status[0])
	}
	conn.SetDeadline(time.Time{})

	s := &gateSession{conn: conn, writeTimeout: dnsHelloTimeout}
	now := time.Now()
	s.lastRx.Store(now.UnixNano())
	t.mu.Lock()
	t.sessions++
	t.desc = desc
	t.mu.Unlock()
	t.cur.Store(s)
	defer t.cur.CompareAndSwap(s, nil)
	t.setState(dnsStateUp, "")
	turnLog("[DNS TRANSPORT] stream up over %s: datagrams go through the DNS tunnel now", desc)

	// The session header twice, as the relays' burst does: the first one may
	// be dropped by a full window no more than any other datagram.
	for range 2 {
		if err := t.sendWrapped(s, t.sessionHS); err != nil {
			return err
		}
	}
	// Then the handshake WireGuard tried while there was no stream.
	t.sendHeld(s)

	sctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); cancel(t.downlink(s)) }()
	go func() { defer wg.Done(); s.acks.Run(sctx, s) }()
	go func() { defer wg.Done(); cancel(t.keepalive(sctx, s)) }()
	<-sctx.Done()
	conn.Close()
	wg.Wait()

	window, _, dropped := s.up.State(time.Now())
	t.mu.Lock()
	t.upBytes += s.upBytes.Load()
	t.downBytes += s.downBytes.Load()
	t.mu.Unlock()
	turnLog("[DNS TRANSPORT] stream over %s ended: up %d datagrams, %d B (%d dropped by the window of %d B); down %d datagrams, %d B",
		desc, s.upCount.Load(), s.upBytes.Load(), dropped, window, s.downCount.Load(), s.downBytes.Load())
	return context.Cause(sctx)
}

// heldDatagram is a handshake initiation from WireGuard that found no stream.
type heldDatagram struct {
	data []byte
	at   time.Time
}

// isWGInitiation: a WireGuard handshake initiation (type 1, 148 bytes).
func isWGInitiation(pkt []byte) bool {
	return len(pkt) == 148 && pkt[0] == 1 && pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 0
}

// sendHeld sends the initiation WireGuard tried while there was no stream, if
// it is recent enough to be the one WireGuard waits an answer for.
func (t *dnsTransport) sendHeld(s *gateSession) {
	h := t.held.Swap(nil)
	if h == nil || time.Since(h.at) > dnsHoldInitiation {
		return
	}
	wire, err := wrapPacket(t.wrapKey, h.data, t.wrapTx)
	if err != nil || !s.up.Admit(len(wire), time.Now()) {
		return
	}
	if s.WriteFrame(dnsgate.FrameData, wire) == nil {
		s.upCount.Add(1)
		s.upBytes.Add(uint64(len(h.data)))
	}
}

// sendWrapped sends one datagram of the transport's own (header, probe) on s.
func (t *dnsTransport) sendWrapped(s *gateSession, payload []byte) error {
	wire, err := wrapPacket(t.wrapKey, payload, t.wrapTx)
	if err != nil {
		return err
	}
	if !s.up.Admit(len(wire), time.Now()) {
		return nil
	}
	return s.WriteFrame(dnsgate.FrameData, wire)
}

// uplink takes WireGuard's datagrams to the stream in use, for the life of the
// transport: streams come and go under it.
func (t *dnsTransport) uplink() {
	buf := make([]byte, dnsgate.MaxFramePayload)
	wire := make([]byte, dnsgate.MaxFramePayload+wrapMaxOverhead)
	for {
		n, from, err := t.local.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || t.ctx.Err() != nil {
				return
			}
			continue
		}
		if prev := t.wg.Load(); prev == nil || !prev.IP.Equal(from.IP) || prev.Port != from.Port {
			t.wg.Store(from)
		}
		s := t.cur.Load()
		if s == nil {
			t.noSession.Add(1)
			if !isWGInitiation(buf[:n]) {
				continue // data waits for the handshake in WireGuard itself
			}
			t.held.Store(&heldDatagram{data: append([]byte(nil), buf[:n]...), at: time.Now()})
			// A stream that came up between the two loads has sent what was
			// held before this one: this one goes now.
			if s = t.cur.Load(); s != nil {
				t.sendHeld(s)
			}
			continue
		}
		m, err := wrapPacketInto(wire, t.wrapKey, buf[:n], t.wrapTx)
		if err != nil || !s.up.Admit(m, time.Now()) {
			continue
		}
		if err := s.WriteFrame(dnsgate.FrameData, wire[:m]); err != nil {
			// The session's reader fails on the closed stream and ends it.
			s.conn.Close()
			continue
		}
		s.upCount.Add(1)
		s.upBytes.Add(uint64(n))
	}
}

// downlink hands the server's datagrams to WireGuard and the gate's ACKs to
// the window.
func (t *dnsTransport) downlink(s *gateSession) error {
	br := bufio.NewReaderSize(s.conn, 64<<10)
	buf := make([]byte, dnsgate.MaxFramePayload)
	plain := make([]byte, dnsgate.MaxFramePayload)
	for {
		typ, p, err := dnsgate.ReadFrame(br, buf)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return errors.New("the gate closed the stream")
			}
			return err
		}
		now := time.Now()
		s.lastRx.Store(now.UnixNano())
		switch typ {
		case dnsgate.FrameData:
			s.acks.Received(len(p))
			n, err := unwrapPacket(t.wrapKey, p, plain)
			if err != nil || n == 0 {
				continue // a cover packet, or not one of ours
			}
			if isStunKeepalive(plain[:n]) {
				continue // a probe's echo: heard, and that is all it is for
			}
			if wg := t.wg.Load(); wg != nil {
				t.local.WriteToUDP(plain[:n], wg)
			}
			s.downCount.Add(1)
			s.downBytes.Add(uint64(n))
		case dnsgate.FrameAck:
			total, err := dnsgate.ParseAck(p)
			if err != nil {
				return err
			}
			s.up.Ack(total, now)
		}
	}
}

// keepalive probes a quiet stream and gives up on a silent one.
func (t *dnsTransport) keepalive(ctx context.Context, s *gateSession) error {
	tick := time.NewTicker(dnsTick)
	defer tick.Stop()
	var lastProbe time.Time
	lastAnnounce, lastStats := time.Now(), time.Now()
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-tick.C:
		}
		now := time.Now()
		silent := now.Sub(time.Unix(0, s.lastRx.Load()))
		if silent >= dnsDeadAfter {
			return fmt.Errorf("%w for %s", errGateSilent, silent.Round(time.Second))
		}
		if silent >= dnsProbeAfter && now.Sub(lastProbe) >= dnsProbeAfter {
			lastProbe, lastAnnounce = now, now
			if err := t.sendWrapped(s, t.sessionHS); err != nil {
				return err
			}
			if err := t.sendWrapped(s, stunBindingIndication); err != nil {
				return err
			}
		} else if now.Sub(lastAnnounce) >= dnsAnnounceEvery {
			lastAnnounce = now
			if err := t.sendWrapped(s, t.sessionHS); err != nil {
				return err
			}
		}
		if now.Sub(lastStats) >= dnsStatsEvery {
			lastStats = now
			window, inFlight, dropped := s.up.State(now)
			turnLog("[DNS TRANSPORT] up %d B (%d dropped, window %d B, %d B in flight), down %d B",
				s.upBytes.Load(), dropped, window, inFlight, s.downBytes.Load())
		}
	}
}

// gateSession is one stream to the gate.
type gateSession struct {
	conn         net.Conn
	writeTimeout time.Duration
	wmu          sync.Mutex
	wbuf         []byte
	up           dnsgate.FlowWindow
	acks         dnsgate.AckSender
	lastRx       atomic.Int64

	upCount, upBytes, downCount, downBytes atomic.Uint64
}

func (s *gateSession) WriteFrame(typ byte, payload []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.wbuf = dnsgate.AppendFrame(s.wbuf[:0], typ, payload)
	s.conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
	_, err := s.conn.Write(s.wbuf)
	return err
}

// ── the real tunnel ───────────────────────────────────────────────────────────

// dnstunGateDialer raises a DNS tunnel session through the current network's
// resolvers (then the built-in ones) and opens a stream through it to the
// built-in tunnel's gate.
func dnstunGateDialer(transport string, resolvers func() []string) gateDialer {
	return func(ctx context.Context) (net.Conn, func(), string, error) {
		gate, err := dnstun.BuiltinGate()
		if err != nil {
			return nil, nil, "", err
		}
		cfg, err := dnstun.WithBuiltin(dnstun.Config{Resolvers: resolvers(), Transport: transport})
		if err != nil {
			return nil, nil, "", err
		}
		var inside int
		cfg.Resolvers, inside = resolversOutsideTunnel(cfg.Resolvers)
		if len(cfg.Resolvers) == 0 {
			return nil, nil, "", fmt.Errorf("no resolver reachable outside the tunnel (%d kept inside)", inside)
		}
		start := time.Now()
		if inside > 0 {
			turnLog("[DNS TRANSPORT] raising the DNS tunnel through %d resolver(s), %d left out: the VPN keeps them inside", len(cfg.Resolvers), inside)
		} else {
			turnLog("[DNS TRANSPORT] raising the DNS tunnel through %d resolver(s)", len(cfg.Resolvers))
		}
		h, won, err := dnstun.Raise(ctx, cfg, dnsRaiseTimeout)
		if err != nil {
			return nil, nil, "", fmt.Errorf("no DNS tunnel session in %s: %w", time.Since(start).Round(time.Second), err)
		}
		turnLog("[DNS TRANSPORT] DNS tunnel session over %s in %s", won, time.Since(start).Round(100*time.Millisecond))
		c, err := h.DialSOCKS(ctx, gate)
		if err != nil {
			h.Stop()
			return nil, nil, "", fmt.Errorf("stream to the gate: %w", err)
		}
		return c, h.Stop, "DNS over " + strings.ToUpper(won), nil
	}
}

// resolversOutsideTunnel keeps the resolvers the tunnel's queries can reach
// over the physical network (Windows, bypass.go): in VPN mode each gets its
// bypass route first, before the client's sockets send to it — its RX/TX
// sockets are unconnected (client.listenUDPProtected), so no hook on them
// would see a resolver's address. One the router keeps inside the tunnel, or
// an entry that is no address, is left out: its queries would ride the
// tunnel they carry. Without a router (SOCKS mode, or no tunnel of ours) every
// one stays. inside counts those left out; the log names none of them, the
// built-in ones being masked in the source.
func resolversOutsideTunnel(resolvers []string) (kept []string, inside int) {
	bypassMu.RLock()
	routed := bypassRouter != nil
	bypassMu.RUnlock()
	if !routed {
		return resolvers, 0
	}
	for _, r := range resolvers {
		if err := ensureResolverBypass(r); err != nil {
			inside++
			continue
		}
		kept = append(kept, r)
	}
	return kept, inside
}

// ensureResolverBypass is ensureBypass for a resolver entry ("IP" or
// "IP:port", client_resolvers.txt's forms; a CIDR has no single route).
func ensureResolverBypass(r string) error {
	r = strings.TrimSpace(r)
	if a, err := netip.ParseAddr(r); err == nil {
		return ensureBypass(a.Unmap().String())
	}
	if ap, err := netip.ParseAddrPort(r); err == nil {
		return ensureBypass(ap.Addr().Unmap().String())
	}
	return fmt.Errorf("%w: not a resolver address", errBypassRoute)
}

// The DNS tunnel client's hook on its upstream sockets (dnstunclient
// .SocketControl, Android's protect()): a socket connected to a resolver —
// a query transport, a DNS-over-TCP connection — gets the resolver's bypass
// route before it connects, or does not connect at all if the router keeps
// the address inside the tunnel. resolversOutsideTunnel has routed the list
// already; this is for a socket it could not foresee. The unconnected RX/TX
// sockets bind 0.0.0.0:0 and pass. Without a router it does nothing.
func init() { dnstunclient.SocketControl = bypassSocketControl }

func bypassSocketControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.IsUnspecified() || ip.IsLoopback() {
		return nil
	}
	return ensureBypass(ip.Unmap().String())
}

// ── the one transport of the process ──────────────────────────────────────────

var dnsTransportMu sync.Mutex
var activeDNSTransport *dnsTransport

func currentDNSTransport() *dnsTransport {
	dnsTransportMu.Lock()
	defer dnsTransportMu.Unlock()
	return activeDNSTransport
}

// dnsTransportNetworkAvailable is setNetworkAvailable's word to the running
// transport, on the host's transitions only.
func dnsTransportNetworkAvailable(available bool) {
	if t := currentDNSTransport(); t != nil {
		t.setNetworkAvailable(available)
	}
}

// Start codes of startDNSTransport, as Android's wgDnsTransportStart has them.
const (
	dnsStartOK        = 0
	dnsStartBadConfig = -1
	dnsStartListen    = -2
	dnsStartNoGate    = -3
)

// startDNSTransport starts the transport cfg describes, the process's one: a
// transport still running is stopped first. It returns once WireGuard's port
// is bound; the stream comes up behind it.
func startDNSTransport(cfg dnsTransportConfig, dial gateDialer) (*dnsTransport, int) {
	var t *dnsTransport
	if dial == nil {
		if _, err := dnstun.BuiltinGate(); err != nil {
			turnLog("[DNS TRANSPORT] %v", err)
			return nil, dnsStartNoGate
		}
		dial = dnstunGateDialer(cfg.Transport, func() []string { return t.systemResolvers() })
	}
	stopDNSTransport()
	t, err := newDNSTransport(cfg, dial)
	if err != nil {
		turnLog("[DNS TRANSPORT] not started: %v", err)
		if strings.HasPrefix(err.Error(), "listen:") {
			return nil, dnsStartListen
		}
		return nil, dnsStartBadConfig
	}
	dnsTransportMu.Lock()
	activeDNSTransport = t
	dnsTransportMu.Unlock()
	t.start()
	turnLog("[DNS TRANSPORT] started on %s: %d resolver(s) of the network, then the built-in ones", t.addr(), len(cfg.Resolvers))
	return t, dnsStartOK
}

// stopDNSTransport stops the process's transport, if one runs.
func stopDNSTransport() {
	if t := currentDNSTransport(); t != nil {
		t.shutdown()
	}
}

// shutdown stops t and forgets it as the process's transport, if it still is:
// a tunnel stopping late must not take down its successor's.
func (t *dnsTransport) shutdown() {
	dnsTransportMu.Lock()
	if activeDNSTransport == t {
		activeDNSTransport = nil
	}
	dnsTransportMu.Unlock()
	if t.ctx.Err() == nil {
		t.stop()
		turnLog("[DNS TRANSPORT] stopped")
	}
}

// DNSTransportStatus is the reserve connection's state (Android
// wgDnsTransportStatus).
type DNSTransportStatus struct {
	State     string        `json:"state,omitempty"` // raising, up, waiting_network, backoff
	Since     time.Duration `json:"since,omitempty"` // how long in State
	Via       string        `json:"via,omitempty"`   // "DNS over UDP" / "DNS over TCP"
	LastError string        `json:"last_error,omitempty"`
	Sessions  int           `json:"sessions"`
	UpBytes   uint64        `json:"up_bytes"`
	DownBytes uint64        `json:"down_bytes"`
	// NoStream counts WireGuard's datagrams that found no stream.
	NoStream uint64 `json:"no_stream,omitempty"`
}

// Up reports whether a stream to the gate carries the datagrams now.
func (s DNSTransportStatus) Up() bool { return s.State == dnsStateUp }

func (t *dnsTransport) status() DNSTransportStatus {
	t.mu.Lock()
	st := DNSTransportStatus{
		State: t.state, Since: time.Since(t.since),
		Via: t.desc, LastError: t.lastErr, Sessions: t.sessions,
		UpBytes: t.upBytes, DownBytes: t.downBytes,
	}
	t.mu.Unlock()
	if s := t.cur.Load(); s != nil {
		st.UpBytes += s.upBytes.Load()
		st.DownBytes += s.downBytes.Load()
	}
	st.NoStream = t.noSession.Load()
	return st
}
