/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xray

import (
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

var errBindRefused = errors.New("bind refused (test)")

// withBind makes the bind hook answer ok (or refuse) and marks an instance as
// running (or not) for the length of a test.
func withBind(t *testing.T, running, ok bool) {
	t.Helper()
	prevBind, prevActive := bindFD, active.Load()
	bindFD = func(uintptr, string, int) error {
		if ok {
			return nil
		}
		return errBindRefused
	}
	active.Store(running)
	t.Cleanup(func() {
		bindFD = prevBind
		active.Store(prevActive)
	})
}

func listenTCP(t *testing.T) string {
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
			c.Close()
		}
	}()
	return l.Addr().String()
}

// Xray's own socket goes through while an instance runs and is refused when
// none does. Its binding is the tun inbound's (Windows): this controller
// binds nothing, so a refusing bind does not matter to it.
func TestDialerControl(t *testing.T) {
	addr := listenTCP(t)
	cases := []struct {
		name          string
		running, ok   bool
		wantErr       error
		wantConnected bool
	}{
		{"running", true, true, nil, true},
		{"running, bind would refuse", true, false, nil, true},
		{"no instance", false, true, errNotRunning, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withBind(t, tc.running, tc.ok)
			d := net.Dialer{Control: dialerControl}
			c, err := d.Dial("tcp", addr)
			if tc.wantConnected {
				if err != nil {
					t.Fatalf("dial: %v", err)
				}
				c.Close()
				return
			}
			if err == nil {
				c.Close()
				t.Fatal("dial went through")
			}
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// The runtime's own resolver sockets are bound to the interface SetNetwork
// named; with none, the VPN mode refuses them (they would go into the TUN)
// and the SOCKS mode leaves them to the system's routes.
func TestPhysicalControl(t *testing.T) {
	addr := listenTCP(t)
	t.Cleanup(func() { SetNetwork(0, 0); requireBind.Store(false) })
	var boundTo int
	prev := bindFD
	bindFD = func(_ uintptr, _ string, ifindex int) error { boundTo = ifindex; return nil }
	t.Cleanup(func() { bindFD = prev })
	dial := func() error {
		c, err := (&net.Dialer{Control: physicalControl}).Dial("tcp", addr)
		if err == nil {
			c.Close()
		}
		return err
	}

	SetNetwork(7, 12)
	requireBind.Store(true)
	if err := dial(); err != nil || boundTo != 12 {
		t.Errorf("named interface: err %v, bound to %d", err, boundTo)
	}
	SetNetwork(0, 0)
	boundTo = 0
	if err := dial(); !errors.Is(err, errNoInterface) {
		t.Errorf("VPN mode without an interface: err = %v, want errNoInterface", err)
	}
	requireBind.Store(false)
	if err := dial(); err != nil || boundTo != 0 {
		t.Errorf("SOCKS mode without an interface: err %v, bound to %d", err, boundTo)
	}
	bindFD = func(uintptr, string, int) error { return errBindRefused }
	SetNetwork(8, 13)
	if err := dial(); !errors.Is(err, errBindRefused) {
		t.Errorf("refused bind: err = %v", err)
	}
}

// A refused start says why in the status without quoting the config, and
// leaves no socket let out and no freeze detector behind.
func TestStartRefusals(t *testing.T) {
	const secret = "b831381d-6324-4d53-ad4f-8cda48b30811"
	cases := []struct {
		name, config string
		want         int
		wantErr      string
	}{
		{"not json", `{"outbounds":[` + secret, StartConfigRejected, "not valid JSON"},
		{"no local inbound", `{"inbounds":[{"tag":"h","protocol":"http","port":1}],"outbounds":[{"protocol":"freedom"}]}`, StartConfigRejected, "no tun or socks inbound"},
		{"xray refuses", `{"inbounds":[{"tag":"t","protocol":"tun"}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a.example","port":443,"users":[{"id":"` + secret + `x"}]}]}}]}`, StartConfigRejected, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Start(tc.config, StartOptions{}); got != tc.want {
				t.Fatalf("Start = %d, want %d", got, tc.want)
			}
			st := Status()
			if st.Running || st.LastError == "" || !strings.Contains(st.LastError, tc.wantErr) {
				t.Errorf("status = %+v", st)
			}
			if strings.Contains(st.LastError, secret) || strings.Contains(st.LastError, "8cda48b30811") {
				t.Errorf("last_error quotes the config: %q", st.LastError)
			}
			if active.Load() {
				t.Error("sockets still let out after a refused start")
			}
			if freezeRunning() {
				t.Error("the freeze detector runs after a refused start")
			}
			if Running() {
				t.Error("an instance is left after a refused start")
			}
		})
	}
}

// The SOCKS mode end to end on the host: Xray starts behind its loopback
// listener, a CONNECT through it reaches a local server by the direct
// outbound, the counters move, and Stop closes the listener.
func TestStartSocksDirect(t *testing.T) {
	echo := listenEcho(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksAddr := l.Addr().String()
	l.Close()
	config := `{"inbounds":[{"tag":"socks","protocol":"socks","listen":"127.0.0.1","port":` + portOf(t, socksAddr) +
		`,"settings":{"auth":"noauth","udp":true}}],"outbounds":[{"tag":"direct","protocol":"freedom"}],` +
		`"stats":{},"policy":{"system":{"statsInboundUplink":true,"statsInboundDownlink":true}}}`
	if got := Start(config, StartOptions{LogLevel: "error"}); got != StartOK {
		t.Fatalf("Start = %d: %s", got, Status().LastError)
	}
	t.Cleanup(Stop)
	if got := Start(config, StartOptions{}); got != StartAlreadyRunning {
		t.Errorf("second Start = %d, want %d", got, StartAlreadyRunning)
	}

	c, err := net.DialTimeout("tcp", socksAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	host, port, _ := net.SplitHostPort(echo)
	ip := net.ParseIP(host).To4()
	var p [2]byte
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	p[0], p[1] = byte(n>>8), byte(n)
	req := append([]byte{5, 1, 0}, []byte{5, 1, 0, 1}...)
	req = append(req, ip...)
	req = append(req, p[:]...)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2+10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("socks reply: %v", err)
	}
	if reply[0] != 5 || reply[1] != 0 || reply[3] != 0 {
		t.Fatalf("socks reply = %v", reply)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo = %q, %v", got, err)
	}

	st := Status()
	if !st.Running || st.Since.IsZero() || st.Up == 0 || st.Down == 0 {
		t.Errorf("status = %+v", st)
	}
	c.Close()
	// What XHTTP leaves behind: a socket of the stopped instance that nobody
	// closes (splithttp's process-wide map).
	left, err := net.Dial("tcp", listenTCPHold(t))
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	if !registerConn(left, connGen.Load()) {
		t.Fatal("the socket was not recorded")
	}
	Stop()
	if Running() || Status().Running {
		t.Error("still running after Stop")
	}
	if !isClosed(t, left) {
		t.Error("a socket dialed before Stop is still open after it")
	}
	if c2, err := net.DialTimeout("tcp", socksAddr, time.Second); err == nil {
		c2.Close()
		t.Error("the SOCKS listener is still open after Stop")
	}
}

func TestStatusIdle(t *testing.T) {
	st := Status()
	if st.Running || !st.Since.IsZero() || st.Version == "" {
		t.Errorf("status = %+v", st)
	}
	Stop() // idempotent with nothing running
}

// listenEcho is a loopback TCP server that writes back what it reads.
func listenEcho(t *testing.T) string {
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
				buf := make([]byte, 512)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					if _, err := c.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	return l.Addr().String()
}

func portOf(t *testing.T, addr string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// The journal gets Xray's lines through the sink, with the prefix, redacted.
func TestLoggerSinkRedacts(t *testing.T) {
	var got []string
	SetLogger(func(line string) { got = append(got, line) })
	t.Cleanup(func() { SetLogger(nil) })
	logInfo("user %s", "b831381d-6324-4d53-ad4f-8cda48b30811")
	if len(got) != 1 || !strings.HasPrefix(got[0], "[XRAY] ") || strings.Contains(got[0], "8cda48b30811") {
		t.Errorf("lines = %q", got)
	}
}

func TestSetSystemDNS(t *testing.T) {
	t.Cleanup(func() { setSystemDNS(nil) })
	before := networkEpoch()
	setSystemDNS([]string{"192.168.1.1", "[fe80::1]:5353", "bogus", "192.168.1.1:53"})
	got := dnsServers()
	want := []string{"192.168.1.1:53", "[fe80::1]:5353", "77.88.8.8:53", "8.8.8.8:53"}
	if len(got) != len(want) {
		t.Fatalf("servers = %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("servers[%d] = %v, want %v", i, got[i], want[i])
		}
	}
	if networkEpoch() == before {
		t.Error("a new resolver list did not move the epoch")
	}
}

func TestSetNetworkMovesEpoch(t *testing.T) {
	t.Cleanup(func() { SetNetwork(0, 0) })
	SetNetwork(11, 3)
	e1 := networkEpoch()
	if physicalIfindex() != 3 {
		t.Errorf("ifindex = %d", physicalIfindex())
	}
	SetNetwork(11, 3)
	if networkEpoch() != e1 {
		t.Error("the same network moved the epoch")
	}
	SetNetwork(12, 4)
	if networkEpoch() == e1 {
		t.Error("another network kept the epoch")
	}
	SetNetwork(0, 4)
	if physicalIfindex() != 0 {
		t.Error("no network kept an interface")
	}
}
