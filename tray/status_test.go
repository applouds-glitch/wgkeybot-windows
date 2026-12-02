//go:build windows

package tray

import (
	"testing"
	"time"

	"github.com/wgkeybot/windows/pkg/subscription"
	"github.com/wgkeybot/windows/winbridge"
)

func TestClassifyLink(t *testing.T) {
	now := time.Now()
	fresh := now.Add(-10 * time.Second)
	for name, c := range map[string]struct {
		st   winbridge.TunnelStats
		want linkState
	}{
		"healthy":         {winbridge.TunnelStats{Connected: true, LastHandshake: fresh}, linkUp},
		"no handshake":    {winbridge.TunnelStats{Connected: true}, linkWaiting},
		"another device":  {winbridge.TunnelStats{Connected: true, LastHandshake: fresh, PeerConflict: time.Minute}, linkOtherDevice},
		"relays silent":   {winbridge.TunnelStats{Connected: true, LastHandshake: fresh, PathSilent: time.Minute}, linkRelaysSilent},
		"stale handshake": {winbridge.TunnelStats{Connected: true, LastHandshake: now.Add(-4 * time.Minute)}, linkRecovering},
	} {
		if got := classifyLink(c.st, now); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// The coral icon: for every state that needs a look, for a wait past the first
// half-minute, and for a subscription over — not for a healthy tunnel nor for
// the wait right after connecting.
func TestLinkTroubled(t *testing.T) {
	now := time.Now()
	healthy := winbridge.TunnelStats{Connected: true, LastHandshake: now.Add(-10 * time.Second)}
	waiting := winbridge.TunnelStats{Connected: true}
	if linkTroubled(healthy, now.Add(-time.Hour), "", now) {
		t.Error("a healthy tunnel is troubled")
	}
	if linkTroubled(waiting, now.Add(-5*time.Second), "", now) {
		t.Error("the first seconds' wait for a handshake is troubled")
	}
	if !linkTroubled(waiting, now.Add(-time.Minute), "", now) {
		t.Error("a minute with no handshake is not troubled")
	}
	silent := healthy
	silent.PathSilent = time.Minute
	if !linkTroubled(silent, now.Add(-time.Hour), "", now) {
		t.Error("silent relays are not troubled")
	}
	if !linkTroubled(healthy, now.Add(-time.Hour), subscription.Expired, now) {
		t.Error("a subscription over is not troubled")
	}
	if linkTroubled(healthy, now.Add(-time.Hour), now.Add(48*time.Hour).UTC().Format(time.RFC3339), now) {
		t.Error("a subscription paid ahead is troubled")
	}
}

func TestMenuStatusText(t *testing.T) {
	now := time.Now()
	a := &App{}
	if got := a.menuStatusText(now); got != "Отключено" {
		t.Errorf("idle: %q", got)
	}
	a.connecting = true
	if got := a.menuStatusText(now); got != "Подключение…" {
		t.Errorf("connecting: %q", got)
	}
	a.connecting = false
	a.manager = winbridge.NewManager(&winbridge.TunnelConfig{})
	a.connectedAt = now.Add(-(2*time.Hour + 14*time.Minute))
	a.stats = winbridge.TunnelStats{Connected: true, LastHandshake: now.Add(-10 * time.Second)}
	if got := a.menuStatusText(now); got != "Подключено · 2ч14м" {
		t.Errorf("up: %q", got)
	}
	a.stats.PathSilent = time.Minute
	if got := a.menuStatusText(now); got != "Релеи не отвечают" {
		t.Errorf("relays silent: %q", got)
	}
	a.disconnecting = true
	if got := a.menuStatusText(now); got != "Отключение…" {
		t.Errorf("disconnecting: %q", got)
	}
}
