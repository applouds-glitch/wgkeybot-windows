/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"context"
	"errors"
	"sync"
	"time"
)

// The reserve (DNS) mode as the tunnel's phases see it (Config.DNSMode): the
// transport of dns_transport.go in place of the TURN proxy, on the same
// loopback port WireGuard sends to. Android starts it from Kotlin
// (TurnProxyManager.startDnsForTunnel) and judges it by the first handshake
// within 90 s; here it fits the phases, as in the iOS port (dns_mode.go):
//
//   - StartBootstrap starts the transport and waits for its first stream to the
//     gate — before WireGuard and the VPN routes, as the proxy's first stream
//     is waited for — for dnsModeReadyTimeout. None by then:
//     ReadyStatusDNSNoStream (Android wgk_dns_failed_no_session); a config the
//     transport cannot use: ReadyStatusDNSModeNotStarted (wgk_dns_failed_start).
//   - AttachWireGuard/AttachWireGuardNetstack are the TURN path's: WireGuard's
//     endpoint is ListenAddr, the transport's port.
//   - RestartTransport replaces the stream with a new tunnel session (Android's
//     handshake watchdog: wgDnsTransportRestart), not more often than
//     dnsRestartEvery; OnNetworkChange replaces it at once.
//   - What is TURN's answers for no transport here: no relays to fall silent
//     (PathSilence 0), no TURN verdict, no captcha, no VK addresses to route.

// ReadyStatus of the reserve (DNS) mode. 9..11 belong to the standard mode's
// sources of credentials.
const (
	// ReadyStatusDNSNoStream: the reserve mode got no stream to the gate
	// within dnsModeReadyTimeout — the network does not carry the DNS tunnel
	// to our server. Not terminal: another network may.
	ReadyStatusDNSNoStream ReadyStatus = 12
	// ReadyStatusDNSModeNotStarted: the reserve mode cannot start — the config
	// does not offer it (no #@wgt:IPPort as IP:port, no WRAP key) or the build
	// has no gate. Terminal. WireGuard's port taken is ReadyStatusLocalPortBusy.
	ReadyStatusDNSModeNotStarted ReadyStatus = 13
)

// Start codes of the reserve mode's bootstrap, StartProxy's numbering: -12 and
// -13 as ReadyStatus 12 and 13.
const (
	startDNSNoStream       int32 = -12
	startDNSModeNotStarted int32 = -13
)

// dnsModeReadyTimeout bounds the start: Android waits 90 s for the first
// handshake in this mode (HANDSHAKE_TIMEOUT_DNS_MS) — seconds through the
// built-in resolvers, up to 82 s through a lone slow one (2026-12-03). A var:
// tests shrink it.
var dnsModeReadyTimeout = 90 * time.Second

// dnsRestartEvery is the least time between two new streams the watchdog asks
// for (RestartTransport): a tunnel session takes seconds to come up, and up to
// a minute and a half on a slow resolver (the iOS health monitor's pacing).
var dnsRestartEvery = 150 * time.Second

// dnsModeDialer is the transport's way to the gate; nil — the real one through
// the DNS tunnel. Tests put a gate on loopback here.
var dnsModeDialer gateDialer

// dnsModeState is the reserve mode's part of a Tunnel.
type dnsModeState struct {
	mu        sync.Mutex
	transport *dnsTransport
	// stopped: Stop has run, and a transport started after it goes at once.
	stopped     bool
	lastRestart time.Time
}

// DNSMode reports whether the tunnel runs in the reserve (DNS) mode.
func (t *Tunnel) DNSMode() bool { return t.cfg.DNSMode }

func (t *Tunnel) dnsModeTransport() *dnsTransport {
	t.dns.mu.Lock()
	defer t.dns.mu.Unlock()
	return t.dns.transport
}

// startDNSGeneration is StartBootstrap in the reserve mode (under lifeMu): one
// generation for the tunnel's life, its result the first stream's.
func (t *Tunnel) startDNSGeneration() {
	ctx, cancel := context.WithCancel(context.Background())
	b := &bootState{ctx: ctx, cancel: cancel, ready: make(chan struct{})}
	t.mu.Lock()
	t.boot = b
	t.mu.Unlock()
	go func() {
		b.result = t.raiseDNSMode(ctx)
		close(b.ready)
	}()
}

// raiseDNSMode starts the transport and waits for its first stream to the
// gate. 0, or a start code.
func (t *Tunnel) raiseDNSMode(ctx context.Context) int32 {
	turnLog("[DNS MODE] WireGuard through the DNS tunnel to %s — no VK, no relays, no credentials", t.cfg.PeerAddr)
	tr, code := startDNSTransport(dnsTransportConfig{
		ListenAddr: t.ListenAddr(),
		Peer:       t.cfg.PeerAddr,
		WrapKey:    t.cfg.WrapKey,
		Transport:  "auto",
		Resolvers:  t.cfg.SystemDNS,
	}, dnsModeDialer)
	if code == dnsStartListen {
		return startLocalPortBusy
	}
	if code != dnsStartOK {
		return startDNSModeNotStarted
	}
	t.dns.mu.Lock()
	if t.dns.stopped {
		t.dns.mu.Unlock()
		tr.shutdown()
		return -1
	}
	t.dns.transport = tr
	t.dns.mu.Unlock()
	t.publishListenAddr(tr.addr())

	began := time.Now()
	deadline := time.NewTimer(dnsModeReadyTimeout)
	defer deadline.Stop()
	poll := time.NewTicker(100 * time.Millisecond)
	defer poll.Stop()
	for {
		if tr.cur.Load() != nil {
			turnLog("[DNS MODE] first stream to the gate in %s", time.Since(began).Round(100*time.Millisecond))
			return 0
		}
		select {
		case <-ctx.Done():
			turnLog("[DNS MODE] stopped while raising the transport")
			return -1
		case <-deadline.C:
			st := tr.status()
			turnLog("[DNS MODE] no stream to the gate in %s (state %s, last error: %s)",
				time.Since(began).Round(time.Second), st.State, st.LastError)
			return startDNSNoStream
		case <-poll.C:
		}
	}
}

// dnsModeReadyStatus is the bootstrap's start code as a ReadyStatus.
func dnsModeReadyStatus(code int32) ReadyStatus {
	switch code {
	case 0:
		return ReadyStatusOK
	case startDNSNoStream:
		return ReadyStatusDNSNoStream
	case startDNSModeNotStarted:
		return ReadyStatusDNSModeNotStarted
	case startLocalPortBusy:
		return ReadyStatusLocalPortBusy
	}
	return ReadyStatusError
}

// waitDNSMode is WaitReadyContext in the reserve mode: no captcha and no TURN
// verdict to look for. The bootstrap gives its answer by dnsModeReadyTimeout,
// so a shorter timeout of the caller's is stretched to it: the answer then
// comes with the bootstrap's own line on why.
func (t *Tunnel) waitDNSMode(ctx context.Context, timeout time.Duration) ReadyStatus {
	t.mu.RLock()
	b := t.boot
	t.mu.RUnlock()
	if b == nil {
		return ReadyStatusError
	}
	timer := time.NewTimer(max(timeout, dnsModeReadyTimeout+5*time.Second))
	defer timer.Stop()
	select {
	case <-b.ready:
		return dnsModeReadyStatus(b.result)
	case <-timer.C:
		return ReadyStatusDNSNoStream
	case <-ctx.Done():
		return ReadyStatusError
	}
}

// dnsModeStarted is WaitStartedContext in the reserve mode: a restart is a new
// stream asked of the running transport, which raises it behind the call.
func (t *Tunnel) dnsModeStarted() (ReadyStatus, bool) {
	if t.dnsModeTransport() == nil {
		return ReadyStatusError, true
	}
	return ReadyStatusOK, true
}

// restartDNSTransportLocked is RestartTransport in the reserve mode (under
// lifeMu): a new tunnel session for the stream — no credentials or relays to
// renew here — unless one was asked for less than dnsRestartEvery ago.
func (t *Tunnel) restartDNSTransportLocked() error {
	if t.stopped {
		return errors.New("tunnel is stopped")
	}
	t.dns.mu.Lock()
	tr := t.dns.transport
	now := time.Now()
	since := now.Sub(t.dns.lastRestart)
	due := t.dns.lastRestart.IsZero() || since >= dnsRestartEvery
	if tr != nil && due {
		t.dns.lastRestart = now
	}
	t.dns.mu.Unlock()
	if tr == nil {
		return errors.New("the reserve mode has no transport")
	}
	if !due {
		turnLog("[DNS MODE] a new stream was asked for %s ago — not again before %s",
			since.Round(time.Second), dnsRestartEvery)
		return nil
	}
	// A handshake retried and answered once the new stream is up is our own
	// break, not another device (peer_conflict.go).
	t.excusePeerConflict()
	turnLog("[DNS TRANSPORT] restart asked for: a new DNS tunnel session")
	kick(tr.restart)
	return nil
}

// dnsModeNetworkMoved is OnNetworkChange in the reserve mode: the stream on
// the old network is replaced at once (the TURN proxy's state is not ours).
func (t *Tunnel) dnsModeNetworkMoved() {
	tr := t.dnsModeTransport()
	if tr == nil {
		return
	}
	turnLog("[DNS MODE] the network changed — a new stream on the new one")
	t.excusePeerConflict()
	tr.networkMoved()
}

// SetSystemDNS hands the reserve mode the physical network's resolvers for its
// next tunnel session (the host's, read off the physical interface: in VPN
// mode the process's own resolver is the tunnel's). Nothing outside the
// reserve mode, and nothing for an empty list: the last network's stay.
func (t *Tunnel) SetSystemDNS(servers []string) {
	if !t.cfg.DNSMode || len(servers) == 0 {
		return
	}
	if tr := t.dnsModeTransport(); tr != nil {
		tr.setResolvers(servers)
	}
}

// DNSTransportStatus is the reserve mode's transport as it stands; false
// outside the reserve mode or before the transport runs.
func (t *Tunnel) DNSTransportStatus() (DNSTransportStatus, bool) {
	if !t.cfg.DNSMode {
		return DNSTransportStatus{}, false
	}
	tr := t.dnsModeTransport()
	if tr == nil {
		return DNSTransportStatus{}, false
	}
	return tr.status(), true
}

// stopDNSMode is Stop's word to the transport, before the device closes.
func (t *Tunnel) stopDNSMode() {
	t.dns.mu.Lock()
	t.dns.stopped = true
	tr := t.dns.transport
	t.dns.transport = nil
	t.dns.mu.Unlock()
	if tr != nil {
		tr.shutdown()
	}
}
