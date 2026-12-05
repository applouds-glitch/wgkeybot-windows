/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"testing"
)

type recordingRouter struct {
	mu   sync.Mutex
	seen []string
	fail error
}

func (r *recordingRouter) EnsureBypassRoute(ip string) error {
	r.mu.Lock()
	r.seen = append(r.seen, ip)
	r.mu.Unlock()
	return r.fail
}

func (r *recordingRouter) routes() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.seen...)
}

// The route is asked for before the socket is opened, with the bare address:
// the router installs host routes, and a name would be nothing to route.
func TestDialOutsideTunnelRoutesEveryAddressBeforeDialing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	r := &recordingRouter{}
	SetBypassRouter(r)
	t.Cleanup(func() { ClearBypassRouter(r) })

	conn, err := DialOutsideTunnel(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	conn.Close()
	if got := r.routes(); len(got) != 1 || got[0] != "127.0.0.1" {
		t.Fatalf("router asked for %v, want the dialled address once", got)
	}
	if err := ensureBypass("relay.example:3478"); err != nil || len(r.routes()) != 1 {
		t.Fatalf("a name was routed or refused: %v %v", err, r.routes())
	}
}

// A route the host cannot install means the dial must not go into the tunnel.
func TestDialOutsideTunnelStopsWhenTheRouteFails(t *testing.T) {
	boom := errors.New("route table busy")
	r := &recordingRouter{fail: boom}
	SetBypassRouter(r)
	t.Cleanup(func() { ClearBypassRouter(r) })

	if _, err := DialOutsideTunnel(context.Background(), "tcp", "127.0.0.1:9"); !errors.Is(err, boom) {
		t.Fatalf("dial went ahead: %v", err)
	}
}

// Without a router (SOCKS mode) the dials are plain; and a Manager clearing
// the router removes only its own.
func TestBypassRouterOwnership(t *testing.T) {
	first, second := &recordingRouter{}, &recordingRouter{}
	SetBypassRouter(first)
	SetBypassRouter(second)
	ClearBypassRouter(first)
	if err := ensureBypass("198.51.100.1:443"); err != nil || len(second.routes()) != 1 || len(first.routes()) != 0 {
		t.Fatalf("the successor's router was taken with the predecessor: %v %v %v", err, first.routes(), second.routes())
	}
	ClearBypassRouter(second)
	if err := ensureBypass("198.51.100.2:443"); err != nil || len(second.routes()) != 1 {
		t.Fatalf("a cleared router was still consulted: %v %v", err, second.routes())
	}
}

// interfaceRouter is a recordingRouter that names the physical interface.
type interfaceRouter struct {
	recordingRouter
	index uint32
}

func (r *interfaceRouter) PhysicalInterfaceIndex() (uint32, bool) { return r.index, r.index != 0 }

// bindRecorder replaces bindSocketToInterface for a test and records what the
// dials asked for; fail is what the bind returns.
type bindRecorder struct {
	mu    sync.Mutex
	binds []string
	fail  error
}

func recordBinds(t *testing.T) *bindRecorder {
	t.Helper()
	b := &bindRecorder{}
	prev := bindSocketToInterface
	bindSocketToInterface = func(_ syscall.RawConn, network string, index uint32) error {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.binds = append(b.binds, fmt.Sprintf("%s@%d", network, index))
		return b.fail
	}
	t.Cleanup(func() { bindSocketToInterface = prev })
	return b
}

func (b *bindRecorder) seen() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.binds...)
}

func helloListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hello"))
			c.Close()
		}
	}()
	return ln
}

// Our API past our tunnel (DialIPOutsideTunnel): with our VPN routes up the
// socket itself is bound to the physical interface and no route is asked for
// — a /32 would take every other application's traffic to that address past
// the VPN until the disconnect, and the mirror's CDN address serves many
// sites. A name is refused rather than looked up, and nothing is VK's: no byte
// heard from VK.
func TestDialIPOutsideTunnelBindsTheSocketAndLeavesNoRoute(t *testing.T) {
	ln := helloListener(t)
	binds := recordBinds(t)
	r := &interfaceRouter{index: 7}
	SetBypassRouter(r)
	t.Cleanup(func() { ClearBypassRouter(r) })

	heard := vkConnsHeard.Load()
	conn, err := DialIPOutsideTunnel(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	buf := make([]byte, 5)
	conn.Read(buf)
	conn.Close()
	if string(buf) != "hello" {
		t.Fatalf("read %q", buf)
	}
	if got := binds.seen(); len(got) != 1 || got[0] != "tcp4@7" {
		t.Fatalf("binds %v, want the socket bound to interface 7 once", got)
	}
	if got := r.routes(); len(got) != 0 {
		t.Fatalf("router asked for routes %v: none must be left behind", got)
	}
	if vkConnsHeard.Load() != heard {
		t.Error("our API's answer counted as VK heard")
	}
	if _, err := DialIPOutsideTunnel(context.Background(), "tcp", "api.example:443"); err == nil || len(binds.seen()) != 1 {
		t.Fatalf("a name was dialled: %v %v", err, binds.seen())
	}

	// A bind that fails stops the dial: unbound, the socket would go into the
	// tunnel instead.
	binds.mu.Lock()
	binds.fail = errors.New("setsockopt refused")
	binds.mu.Unlock()
	if _, err := DialIPOutsideTunnel(context.Background(), "tcp", ln.Addr().String()); !errors.Is(err, errBypassRoute) {
		t.Fatalf("dial went ahead unbound: %v", err)
	}
}

// Without the physical interface's name the dial is refused, not routed: a
// router that cannot bind, or one with no physical interface known now.
func TestDialIPOutsideTunnelRefusesWithoutAnInterface(t *testing.T) {
	ln := helloListener(t)
	binds := recordBinds(t)
	for _, tc := range []struct {
		name string
		r    BypassRouter
	}{
		{"router without interfaces", &recordingRouter{}},
		{"no physical interface now", &interfaceRouter{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetBypassRouter(tc.r)
			defer ClearBypassRouter(tc.r)
			if _, err := DialIPOutsideTunnel(context.Background(), "tcp", ln.Addr().String()); !errors.Is(err, errBypassRoute) {
				t.Fatalf("dial went ahead: %v", err)
			}
		})
	}
	if got := binds.seen(); len(got) != 0 {
		t.Fatalf("binds %v", got)
	}
}

// With no router — SOCKS mode, or our tunnel down — a plain socket leaves
// over the physical network anyway: nothing is bound.
func TestDialIPOutsideTunnelWithoutRouterIsPlain(t *testing.T) {
	ln := helloListener(t)
	binds := recordBinds(t)
	conn, err := DialIPOutsideTunnel(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	conn.Close()
	if got := binds.seen(); len(got) != 0 {
		t.Fatalf("binds %v without a router", got)
	}
}

func TestIsIPv6Network(t *testing.T) {
	for network, want := range map[string]bool{"tcp4": false, "tcp6": true, "udp4": false, "udp6": true, "tcp": false} {
		if got := isIPv6Network(network); got != want {
			t.Errorf("isIPv6Network(%q) = %v", network, got)
		}
	}
}
