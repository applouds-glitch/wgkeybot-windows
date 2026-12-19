package proxy

import (
	"context"
	"encoding/hex"
	"net"
	"testing"
	"time"
)

// takenPort holds a loopback UDP port for the test, as another VPN client's
// proxy would.
func takenPort(t *testing.T) string {
	t.Helper()
	busy, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { busy.Close() })
	return busy.LocalAddr().String()
}

// WireGuard's local port taken by another app: the start says so with its own
// code (Android 10e51a86) instead of the plain -1, before VK is asked.
func TestStartProxyLocalPortBusy(t *testing.T) {
	addr := takenPort(t)
	// No disk, no sign-in, and the proxy state as it was (stream_census_test).
	withServerCredsStore(t)
	withStartSignIn(t)
	turnMutex.Lock()
	prevCancel, prevListener := currentTurnCancel, currentListener
	currentTurnCancel, currentListener = nil, nil
	turnMutex.Unlock()
	t.Cleanup(func() {
		turnMutex.Lock()
		if currentTurnCancel != nil {
			currentTurnCancel()
		}
		currentTurnCancel, currentListener = prevCancel, prevListener
		turnMutex.Unlock()
	})
	src := *credsSource.Load()
	code := StartProxy(StartProxyParams{
		PeerAddr:       "127.0.0.1:51820",
		VKLink:         "https://vk.com/call/join/" + credsLinkA,
		Mode:           "nodtls",
		StreamNum:      1,
		ListenAddr:     addr,
		PeerType:       "VK",
		StreamsPerCred: 1,
		CredsSource:    CredsSource{Server: true, Token: src.token, AppVersion: src.appVersion, API: src.api},
	})
	if code != startLocalPortBusy {
		t.Fatalf("StartProxy on a taken port = %d, want %d", code, startLocalPortBusy)
	}
	if got := (&bootState{result: code}).status(); got != ReadyStatusLocalPortBusy {
		t.Errorf("status %v, want ReadyStatusLocalPortBusy", got)
	}
}

// The reserve mode's transport binds the same port: the same answer, not "the
// reserve mode cannot start" (terminal) — the app may let the port go.
func TestDNSModeLocalPortBusy(t *testing.T) {
	withDNSModeDialer(t, func(context.Context) (net.Conn, func(), string, error) { panic("dialled") })
	tun, err := NewTunnel(Config{DNSMode: true, PeerAddr: "192.0.2.1:56000", WrapKey: hex.EncodeToString(dnsTestKey),
		ListenAddr: takenPort(t), SystemDNS: []string{"192.0.2.53"}})
	if err != nil {
		t.Fatal(err)
	}
	tun.StartBootstrap()
	if got := tun.WaitReadyContext(context.Background(), 5*time.Second); got != ReadyStatusLocalPortBusy {
		t.Fatalf("WaitReady = %v, want ReadyStatusLocalPortBusy", got)
	}
	tun.Stop()
	if got := dnsModeReadyStatus(startLocalPortBusy); got != ReadyStatusLocalPortBusy {
		t.Errorf("dnsModeReadyStatus = %v", got)
	}
}
