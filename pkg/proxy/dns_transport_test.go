/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wgkeybot/windows/pkg/dnsgate"
)

// Port of Android dnstun_transport_test.go (27766611), with the iOS port's
// tests of the reserve mode's phases (dns_mode.go) and Windows' own: the
// network from the host's word, the resolvers kept outside the VPN.

var dnsTestKey = bytes.Repeat([]byte{0x5A}, wrapKeyLen)

// serverUnwrap opens a datagram the app sent, as the TURN proxy server does.
func serverUnwrap(t *testing.T, wire []byte) []byte {
	t.Helper()
	if len(wire) < wrapHdrLen+wrapPadLen {
		t.Errorf("a datagram of %d bytes", len(wire))
		return nil
	}
	counter, _ := readHeader(wire[:wrapHdrLen])
	ssrc := binary.BigEndian.Uint32(wire[8:12])
	plain := append([]byte(nil), wire[wrapHdrLen:]...)
	xorKeystream(cipherFromHeader(wire), dnsTestKey, counter, ssrc, wrapDirClient, plain)
	pad := int(binary.BigEndian.Uint16(plain[len(plain)-wrapPadLen:]))
	return plain[:len(plain)-wrapPadLen-pad]
}

// fakeTurnProxy is the TURN proxy server: it hands what it opens to got,
// echoes STUN keepalives as the real one does, and answers to the last
// address it heard from.
type fakeTurnProxy struct {
	conn *net.UDPConn
	got  chan []byte
	last atomic.Pointer[net.UDPAddr]
	echo atomic.Bool
	tx   *wrapTxState
}

func startFakeTurnProxy(t *testing.T) *fakeTurnProxy {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	p := &fakeTurnProxy{conn: c, got: make(chan []byte, 64), tx: newWrapTxState()}
	p.echo.Store(true)
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p.last.Store(from)
			plain := serverUnwrap(t, buf[:n])
			if isStunKeepalive(plain) {
				if p.echo.Load() {
					c.WriteToUDP(serverWrap(dnsTestKey, plain, p.tx), from)
				}
				continue
			}
			select {
			case p.got <- plain:
			default:
			}
		}
	}()
	return p
}

func (p *fakeTurnProxy) next(t *testing.T) []byte {
	t.Helper()
	select {
	case b := <-p.got:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("nothing reached the TURN proxy server")
		return nil
	}
}

// nothingMore fails if anything reaches the server within a short while.
func (p *fakeTurnProxy) nothingMore(t *testing.T) {
	t.Helper()
	select {
	case b := <-p.got:
		t.Fatalf("the server got %x as well", b)
	case <-time.After(300 * time.Millisecond):
	}
}

// startTestGate is a real gate on loopback that may send to loopback.
func startTestGate(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	g := &dnsgate.Gate{
		Policy:       dnsgate.TargetPolicy{Ports: []dnsgate.PortRange{{Lo: 1, Hi: 65535}}, AnyAddress: true},
		Log:          log.New(io.Discard, "", 0),
		MaxConns:     8,
		HelloTimeout: 5 * time.Second,
		IdleTimeout:  30 * time.Second,
		WriteTimeout: 5 * time.Second,
	}
	go g.Serve(l)
	return l.Addr().String()
}

// countingDialer dials addr straight, standing in for the DNS tunnel.
func countingDialer(addr string, dials *atomic.Int32) gateDialer {
	return func(ctx context.Context) (net.Conn, func(), string, error) {
		dials.Add(1)
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", addr)
		return c, func() {}, "test", err
	}
}

// startTestTransport runs the transport for a WireGuard socket on loopback
// and returns the transport and that socket.
func startTestTransport(t *testing.T, peer string, dial gateDialer) (*dnsTransport, *net.UDPConn) {
	t.Helper()
	tr, code := startDNSTransport(dnsTransportConfig{
		ListenAddr: "127.0.0.1:0", Peer: peer, WrapKey: hex.EncodeToString(dnsTestKey),
	}, dial)
	if code != dnsStartOK {
		t.Fatalf("start: %d", code)
	}
	t.Cleanup(tr.shutdown)
	wg, err := net.DialUDP("udp", nil, tr.local.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wg.Close() })
	return tr, wg
}

func waitDNSState(t *testing.T, tr *dnsTransport, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if tr.status().State == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the transport never got to %q: %+v", want, tr.status())
}

func waitDials(t *testing.T, dials *atomic.Int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for dials.Load() < want && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := dials.Load(); got != want {
		t.Fatalf("%d streams, want %d", got, want)
	}
}

func TestDNSTransportCarriesWireGuardBothWays(t *testing.T) {
	server := startFakeTurnProxy(t)
	var dials atomic.Int32
	tr, wg := startTestTransport(t, server.conn.LocalAddr().String(), countingDialer(startTestGate(t), &dials))
	waitDNSState(t, tr, dnsStateUp)

	// The session header comes first, as through a relay: 16 bytes of session
	// ID and stream 0.
	hs := server.next(t)
	if len(hs) != 17 || hs[16] != 0 {
		t.Fatalf("first datagram %x, want the 17-byte session header", hs)
	}
	if again := server.next(t); !bytes.Equal(again, hs) {
		t.Fatalf("second datagram %x, want the header again", again)
	}

	handshake := append([]byte{1, 0, 0, 0}, bytes.Repeat([]byte{9}, 144)...)
	wg.Write(handshake)
	if got := server.next(t); !bytes.Equal(got, handshake) {
		t.Fatalf("the server got %x", got)
	}

	reply := append([]byte{2, 0, 0, 0}, bytes.Repeat([]byte{7}, 88)...)
	server.conn.WriteToUDP(serverWrap(dnsTestKey, reply, server.tx), server.last.Load())
	buf := make([]byte, 2048)
	wg.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := wg.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], reply) {
		t.Fatalf("WireGuard got %x, %v", buf[:n], err)
	}
	if dials.Load() != 1 {
		t.Errorf("%d streams for one session", dials.Load())
	}
	if st := tr.status(); !st.Up() || st.Sessions != 1 || st.UpBytes == 0 || st.DownBytes != uint64(len(reply)) {
		t.Errorf("status %+v", st)
	}
}

// silentGate answers the hello and then neither reads nor writes: a tunnel
// that went dark under the stream.
func silentGate(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := dnsgate.ReadHello(c); err == nil {
					c.Write([]byte{dnsgate.StatusOK})
				}
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return l.Addr().String()
}

func shrinkDNSTimers(t *testing.T) {
	t.Helper()
	probe, dead, tick, bmin := dnsProbeAfter, dnsDeadAfter, dnsTick, dnsBackoffMin
	dnsProbeAfter, dnsDeadAfter, dnsTick, dnsBackoffMin = 100*time.Millisecond, 400*time.Millisecond, 20*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { dnsProbeAfter, dnsDeadAfter, dnsTick, dnsBackoffMin = probe, dead, tick, bmin })
}

func TestDNSTransportReplacesASilentStream(t *testing.T) {
	shrinkDNSTimers(t)
	var dials atomic.Int32
	startTestTransport(t, "192.0.2.1:56000", countingDialer(silentGate(t), &dials))
	deadline := time.Now().Add(5 * time.Second)
	for dials.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if dials.Load() < 3 {
		t.Fatalf("%d streams: a silent one was not replaced", dials.Load())
	}
}

func TestDNSTransportKeepsAQuietStreamThatAnswersItsProbes(t *testing.T) {
	shrinkDNSTimers(t)
	server := startFakeTurnProxy(t)
	var dials atomic.Int32
	tr, _ := startTestTransport(t, server.conn.LocalAddr().String(), countingDialer(startTestGate(t), &dials))
	waitDNSState(t, tr, dnsStateUp)
	time.Sleep(10 * dnsDeadAfter / 4) // two and a half dead windows of no WireGuard traffic
	if dials.Load() != 1 {
		t.Errorf("%d streams: a quiet stream whose probes are answered was replaced", dials.Load())
	}
}

// Windows: the host says when the network went, came back, or was exchanged
// for another (dns_transport.go).
func TestDNSTransportMovesToANewNetworkAtOnce(t *testing.T) {
	server := startFakeTurnProxy(t)
	var dials atomic.Int32
	tr, _ := startTestTransport(t, server.conn.LocalAddr().String(), countingDialer(startTestGate(t), &dials))
	waitDNSState(t, tr, dnsStateUp)

	tr.networkMoved()
	waitDials(t, &dials, 2)
	waitDNSState(t, tr, dnsStateUp)

	// No network: the stream goes, and the transport waits for one.
	tr.setNetworkAvailable(false)
	waitDNSState(t, tr, dnsStateWaitingNetwork)
	tr.networkMoved() // no network to move from: nothing to do
	tr.setNetworkAvailable(false)
	time.Sleep(50 * time.Millisecond)
	if dials.Load() != 2 {
		t.Fatalf("%d streams with no network", dials.Load())
	}
	tr.setNetworkAvailable(true)
	waitDNSState(t, tr, dnsStateUp)
	if dials.Load() != 3 {
		t.Errorf("%d streams after the network came back, want 3", dials.Load())
	}
	// The same network reported again is no move.
	tr.setNetworkAvailable(true)
	time.Sleep(100 * time.Millisecond)
	if dials.Load() != 3 {
		t.Errorf("%d streams after the network was reported again, want 3", dials.Load())
	}
}

// The host's gateway gone and back reaches the running transport through the
// TURN gate's signal, on its transitions only.
func TestDNSTransportHearsTheHostsNetworkSignal(t *testing.T) {
	t.Cleanup(resetNetworkAvailabilityForTest)
	server := startFakeTurnProxy(t)
	var dials atomic.Int32
	tr, _ := startTestTransport(t, server.conn.LocalAddr().String(), countingDialer(startTestGate(t), &dials))
	waitDNSState(t, tr, dnsStateUp)
	SetNetworkAvailable(true) // no transition
	time.Sleep(50 * time.Millisecond)
	if dials.Load() != 1 {
		t.Fatalf("%d streams after a repeated report", dials.Load())
	}
	SetNetworkAvailable(false)
	waitDNSState(t, tr, dnsStateWaitingNetwork)
	SetNetworkAvailable(true)
	waitDNSState(t, tr, dnsStateUp)
	if dials.Load() != 2 {
		t.Errorf("%d streams after the gateway came back, want 2", dials.Load())
	}
}

func TestDNSTransportRefusesAConfigItCannotUse(t *testing.T) {
	dial := func(context.Context) (net.Conn, func(), string, error) { panic("dialled") }
	key := hex.EncodeToString(dnsTestKey)
	for _, cfg := range []dnsTransportConfig{
		{ListenAddr: "127.0.0.1:0", Peer: "192.0.2.1:56000"},                      // no WRAP key
		{ListenAddr: "127.0.0.1:0", Peer: "turn.example.org:56000", WrapKey: key}, // not IP:port
		{ListenAddr: "0.0.0.0:0", Peer: "192.0.2.1:56000", WrapKey: key},          // not loopback
		{ListenAddr: "", Peer: "192.0.2.1:56000", WrapKey: key},
	} {
		if tr, code := startDNSTransport(cfg, dial); code != dnsStartBadConfig {
			t.Errorf("%+v: code %d", cfg, code)
			if tr != nil {
				tr.shutdown()
			}
		}
	}
	// WireGuard's port taken: its own code.
	busy, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if tr, code := startDNSTransport(dnsTransportConfig{ListenAddr: busy.LocalAddr().String(), Peer: "192.0.2.1:56000", WrapKey: key}, dial); code != dnsStartListen {
		t.Errorf("a taken port: code %d", code)
		if tr != nil {
			tr.shutdown()
		}
	}
}

// heldDialer dials addr once release is closed: a DNS tunnel still being
// raised when WireGuard sends its first handshake.
func heldDialer(addr string, release <-chan struct{}) gateDialer {
	return func(ctx context.Context) (net.Conn, func(), string, error) {
		select {
		case <-release:
		case <-ctx.Done():
			return nil, nil, "", ctx.Err()
		}
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", addr)
		return c, func() {}, "test", err
	}
}

func TestDNSTransportSendsTheHandshakeTriedBeforeTheStream(t *testing.T) {
	server := startFakeTurnProxy(t)
	release := make(chan struct{})
	tr, wg := startTestTransport(t, server.conn.LocalAddr().String(), heldDialer(startTestGate(t), release))

	initiation := append([]byte{1, 0, 0, 0}, bytes.Repeat([]byte{9}, 144)...)
	data := append([]byte{4, 0, 0, 0}, bytes.Repeat([]byte{5}, 44)...)
	wg.Write(initiation)
	wg.Write(data) // WireGuard holds its data until the handshake: not kept here
	time.Sleep(100 * time.Millisecond)
	close(release)
	waitDNSState(t, tr, dnsStateUp)

	hs := server.next(t)
	if again := server.next(t); len(hs) != 17 || !bytes.Equal(again, hs) {
		t.Fatalf("got %x, %x, want the session header twice", hs, again)
	}
	if got := server.next(t); !bytes.Equal(got, initiation) {
		t.Fatalf("the server got %x, want the initiation tried before the stream", got)
	}
	server.nothingMore(t)
}

func TestDNSTransportDropsAHandshakeWireGuardHasGivenUp(t *testing.T) {
	old := dnsHoldInitiation
	dnsHoldInitiation = 50 * time.Millisecond
	t.Cleanup(func() { dnsHoldInitiation = old })
	server := startFakeTurnProxy(t)
	release := make(chan struct{})
	tr, wg := startTestTransport(t, server.conn.LocalAddr().String(), heldDialer(startTestGate(t), release))

	wg.Write(append([]byte{1, 0, 0, 0}, bytes.Repeat([]byte{9}, 144)...))
	time.Sleep(200 * time.Millisecond) // WireGuard has sent a newer one by now
	close(release)
	waitDNSState(t, tr, dnsStateUp)
	server.next(t)
	server.next(t)
	server.nothingMore(t)
}

// ── Windows: the resolvers stay outside the VPN ───────────────────────────────

// refusingRouter routes every address but those it keeps inside the tunnel.
type refusingRouter struct {
	mu     sync.Mutex
	seen   []string
	inside map[string]bool
}

func (r *refusingRouter) EnsureBypassRoute(ip string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, ip)
	if r.inside[ip] {
		return errors.New("is the tunnel's DNS server, kept inside the tunnel")
	}
	return nil
}

func (r *refusingRouter) routes() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.seen...)
}

func TestDNSTransportResolversGetTheirRoutesOrAreLeftOut(t *testing.T) {
	list := []string{"192.0.2.53", "198.51.100.53:5353", "203.0.113.53", "192.0.2.0/30", "[2001:db8::53]:53"}
	if kept, inside := resolversOutsideTunnel(list); !slices.Equal(kept, list) || inside != 0 {
		t.Fatalf("without a router (SOCKS mode): kept %v, %d inside", kept, inside)
	}

	r := &refusingRouter{inside: map[string]bool{"203.0.113.53": true}}
	SetBypassRouter(r)
	t.Cleanup(func() { ClearBypassRouter(r) })
	kept, inside := resolversOutsideTunnel(list)
	if want := []string{"192.0.2.53", "198.51.100.53:5353", "[2001:db8::53]:53"}; !slices.Equal(kept, want) || inside != 2 {
		t.Fatalf("kept %v (%d inside), want %v: the tunnel's DNS and a range left out", kept, inside, want)
	}
	if want := []string{"192.0.2.53", "198.51.100.53", "203.0.113.53", "2001:db8::53"}; !slices.Equal(r.routes(), want) {
		t.Errorf("routes asked for %v, want %v", r.routes(), want)
	}
}

func TestDNSTransportSocketHookRoutesConnectedSocketsOnly(t *testing.T) {
	r := &refusingRouter{inside: map[string]bool{"203.0.113.53": true}}
	SetBypassRouter(r)
	t.Cleanup(func() { ClearBypassRouter(r) })
	if err := bypassSocketControl("udp4", "198.51.100.53:53", nil); err != nil {
		t.Fatalf("a resolver socket: %v", err)
	}
	if err := bypassSocketControl("tcp4", "203.0.113.53:53", nil); !errors.Is(err, errBypassRoute) {
		t.Fatalf("a socket to the tunnel's DNS: %v, want a refusal", err)
	}
	for _, local := range []string{"0.0.0.0:0", "[::]:0", "127.0.0.1:5353", "not an address"} {
		if err := bypassSocketControl("udp", local, nil); err != nil {
			t.Errorf("%q: %v", local, err)
		}
	}
	if want := []string{"198.51.100.53", "203.0.113.53"}; !slices.Equal(r.routes(), want) {
		t.Errorf("routes asked for %v, want %v", r.routes(), want)
	}
}

// The dialer's resolvers are the network's of the moment (SetSystemDNS), ahead
// of the built-in ones, read at each session.
func TestDNSTransportTakesTheNetworksResolversAtEachSession(t *testing.T) {
	tr, code := startDNSTransport(dnsTransportConfig{
		ListenAddr: "127.0.0.1:0", Peer: "192.0.2.1:56000", WrapKey: hex.EncodeToString(dnsTestKey),
		Resolvers: []string{"192.0.2.53"},
	}, func(ctx context.Context) (net.Conn, func(), string, error) {
		<-ctx.Done()
		return nil, nil, "", ctx.Err()
	})
	if code != dnsStartOK {
		t.Fatalf("start: %d", code)
	}
	t.Cleanup(tr.shutdown)
	if got := tr.systemResolvers(); !slices.Equal(got, []string{"192.0.2.53"}) {
		t.Fatalf("resolvers %v", got)
	}
	tr.setResolvers([]string{"198.51.100.53"})
	if got := tr.systemResolvers(); !slices.Equal(got, []string{"198.51.100.53"}) {
		t.Fatalf("resolvers after a new network %v", got)
	}
}

// ── the reserve mode in the tunnel's phases (dns_mode.go) ─────────────────────

func withDNSModeDialer(t *testing.T, dial gateDialer) {
	t.Helper()
	prev := dnsModeDialer
	dnsModeDialer = dial
	t.Cleanup(func() { dnsModeDialer = prev })
}

func dnsModeTestTunnel(t *testing.T, peer, key string) *Tunnel {
	t.Helper()
	tun, err := NewTunnel(Config{DNSMode: true, PeerAddr: peer, WrapKey: key, SystemDNS: []string{"192.0.2.53"}})
	if err != nil {
		t.Fatalf("NewTunnel without a VK link in the reserve mode: %v", err)
	}
	return tun
}

func TestDNSModeBootstrapWaitsForTheGate(t *testing.T) {
	server := startFakeTurnProxy(t)
	var dials atomic.Int32
	withDNSModeDialer(t, countingDialer(startTestGate(t), &dials))
	tun := dnsModeTestTunnel(t, server.conn.LocalAddr().String(), hex.EncodeToString(dnsTestKey))
	tun.StartBootstrap()
	if got := tun.WaitReadyContext(context.Background(), time.Second); got != ReadyStatusOK {
		t.Fatalf("WaitReady = %v", got)
	}
	// WireGuard's endpoint is the transport's port, the OS's pick for :0.
	addr, err := net.ResolveUDPAddr("udp", tun.ListenAddr())
	if err != nil || addr.Port == 0 || !addr.IP.IsLoopback() {
		t.Fatalf("ListenAddr %q", tun.ListenAddr())
	}
	wg, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer wg.Close()
	server.next(t)
	server.next(t)
	handshake := append([]byte{1, 0, 0, 0}, bytes.Repeat([]byte{9}, 144)...)
	wg.Write(handshake)
	if got := server.next(t); !bytes.Equal(got, handshake) {
		t.Fatalf("the server got %x through the tunnel's port", got)
	}

	if st, ok := tun.DNSTransportStatus(); !ok || !st.Up() || st.Sessions != 1 {
		t.Errorf("status %+v, %v", st, ok)
	}
	if tun.PathSilence() != 0 || tun.TurnFatalReason() != "" || tun.PendingCaptchaURL() != "" ||
		tun.ActiveTURNAddrs() != nil || tun.AuthBypassIPs(context.Background()) != nil {
		t.Error("a TURN answer from the reserve mode")
	}
	if got, started := tun.WaitStartedContext(context.Background(), time.Second); got != ReadyStatusOK || !started {
		t.Errorf("WaitStarted = %v, %v", got, started)
	}

	// The watchdog's rebuild: a new stream at once, and not again too soon.
	if err := tun.RestartTransport(true); err != nil {
		t.Fatal(err)
	}
	waitDials(t, &dials, 2)
	if err := tun.RestartTransport(false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if dials.Load() != 2 {
		t.Errorf("%d streams: a second rebuild within %v went through", dials.Load(), dnsRestartEvery)
	}
	// A new network: at once, whatever the pacing.
	tun.SetSystemDNS([]string{"198.51.100.53"})
	tun.OnNetworkChange()
	waitDials(t, &dials, 3)
	tr := tun.dnsModeTransport()
	if got := tr.systemResolvers(); !slices.Equal(got, []string{"198.51.100.53"}) {
		t.Errorf("resolvers of the new network %v", got)
	}
	// No relays to switch the transport of: no restart.
	if changed, err := tun.SetRelayOverTCP(!tun.RelaysOverTCP()); changed || err != nil {
		t.Errorf("SetRelayOverTCP in the reserve mode: %v, %v", changed, err)
	}

	tun.Stop()
	if tr.ctx.Err() == nil || currentDNSTransport() != nil {
		t.Error("the transport outlived the tunnel")
	}
	if err := tun.RestartTransport(false); err == nil {
		t.Error("a stopped tunnel restarted its transport")
	}
}

func TestDNSModeBootstrapWithoutAGateInTime(t *testing.T) {
	prev := dnsModeReadyTimeout
	dnsModeReadyTimeout = 300 * time.Millisecond
	t.Cleanup(func() { dnsModeReadyTimeout = prev })
	withDNSModeDialer(t, func(ctx context.Context) (net.Conn, func(), string, error) {
		<-ctx.Done()
		return nil, nil, "", ctx.Err()
	})
	tun := dnsModeTestTunnel(t, "192.0.2.1:56000", hex.EncodeToString(dnsTestKey))
	tun.StartBootstrap()
	// The caller's shorter wait is stretched to the bootstrap's own answer.
	if got := tun.WaitReadyContext(context.Background(), time.Millisecond); got != ReadyStatusDNSNoStream {
		t.Fatalf("WaitReady = %v, want ReadyStatusDNSNoStream", got)
	}
	tun.Stop()
}

func TestDNSModeBootstrapWithAConfigItCannotUse(t *testing.T) {
	withDNSModeDialer(t, func(context.Context) (net.Conn, func(), string, error) { panic("dialled") })
	tun := dnsModeTestTunnel(t, "192.0.2.1:56000", "")
	tun.StartBootstrap()
	if got := tun.WaitReadyContext(context.Background(), 5*time.Second); got != ReadyStatusDNSModeNotStarted {
		t.Fatalf("WaitReady = %v, want ReadyStatusDNSModeNotStarted", got)
	}
	tun.Stop()
}

func TestDNSModeStopWhileRaising(t *testing.T) {
	withDNSModeDialer(t, func(ctx context.Context) (net.Conn, func(), string, error) {
		<-ctx.Done()
		return nil, nil, "", ctx.Err()
	})
	tun := dnsModeTestTunnel(t, "192.0.2.1:56000", hex.EncodeToString(dnsTestKey))
	tun.StartBootstrap()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	if got := tun.WaitReadyContext(ctx, 5*time.Second); got != ReadyStatusError || ctx.Err() == nil {
		t.Fatalf("WaitReady = %v on a cancelled connect", got)
	}
	tun.Stop()
	deadline := time.Now().Add(3 * time.Second)
	for currentDNSTransport() != nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if currentDNSTransport() != nil {
		t.Fatal("the transport outlived a tunnel stopped while raising it")
	}
}

// A tunnel stopping late does not take its successor's transport down.
func TestDNSModeStopLeavesTheNextTunnelsTransport(t *testing.T) {
	server := startFakeTurnProxy(t)
	var dials atomic.Int32
	withDNSModeDialer(t, countingDialer(startTestGate(t), &dials))
	key := hex.EncodeToString(dnsTestKey)
	first := dnsModeTestTunnel(t, server.conn.LocalAddr().String(), key)
	first.StartBootstrap()
	if got := first.WaitReadyContext(context.Background(), 5*time.Second); got != ReadyStatusOK {
		t.Fatalf("first: %v", got)
	}
	second := dnsModeTestTunnel(t, server.conn.LocalAddr().String(), key)
	second.StartBootstrap()
	if got := second.WaitReadyContext(context.Background(), 5*time.Second); got != ReadyStatusOK {
		t.Fatalf("second: %v", got)
	}
	first.Stop()
	if tr := currentDNSTransport(); tr == nil || tr != second.dnsModeTransport() || tr.ctx.Err() != nil {
		t.Fatal("the first tunnel's stop took the second one's transport")
	}
	second.Stop()
}
