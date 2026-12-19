//go:build windows

package tray

import (
	"testing"
	"time"

	"github.com/wgkeybot/windows/winbridge"
)

// The server the menu marks: the running one while VLESS is up; otherwise
// the chosen one if the list has it, else the first — what a connect picks.
func TestCurrentServer(t *testing.T) {
	servers := []string{"Austria", "Germany"}
	for _, c := range []struct {
		name string
		view vlessMenuView
		list []string
		want string
	}{
		{"live", vlessMenuView{live: true, running: "Germany", chosen: "Austria"}, servers, "Germany"},
		{"chosen", vlessMenuView{chosen: "Germany"}, servers, "Germany"},
		{"chosen gone", vlessMenuView{chosen: "Poland"}, servers, "Austria"},
		{"none chosen", vlessMenuView{}, servers, "Austria"},
		{"no list", vlessMenuView{chosen: "Austria"}, nil, ""},
		{"live, no list", vlessMenuView{live: true, running: "Austria"}, nil, "Austria"},
		{"unnamed, none chosen", vlessMenuView{}, []string{"", "Germany"}, "Сервер 1"},
		{"unnamed, chosen", vlessMenuView{chosen: "Сервер 3"}, []string{"Austria", "", " "}, "Сервер 3"},
		{"remark before labels", vlessMenuView{chosen: " Germany "}, []string{"Austria", " Germany "}, "Germany"},
	} {
		if got := currentServer(c.view, c.list); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	for _, c := range []struct {
		current        string
		known, loading bool
		want           string
	}{
		{"Austria", true, true, "Сервер: Austria"},
		{"", false, true, "Сервер: Загрузка…"},
		{"", false, false, "Сервер: Не загружен"},
	} {
		if got := serverMenuTitle(c.current, c.known, c.loading); got != c.want {
			t.Errorf("%+v: %q, want %q", c, got, c.want)
		}
	}
}

// A VLESS session: switching servers is no trouble; Xray gone is recovery,
// not "waiting for WireGuard".
func TestClassifyLinkVLESS(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name string
		st   winbridge.TunnelStats
		want linkState
	}{
		{"up", winbridge.TunnelStats{Connected: true, VLESS: true, LastHandshake: now}, linkUp},
		{"switching", winbridge.TunnelStats{Connected: true, VLESS: true, VLESSSwitching: true}, linkSwitching},
		{"Xray gone", winbridge.TunnelStats{Connected: true, VLESS: true}, linkRecovering},
	} {
		if got := classifyLink(c.st, now); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if linkTroubled(winbridge.TunnelStats{Connected: true, VLESS: true, VLESSSwitching: true}, now.Add(-time.Hour), "", now) {
		t.Error("a server switch shows trouble")
	}
	if linkSwitching.label() != "Смена сервера…" {
		t.Errorf("label %q", linkSwitching.label())
	}
	if got := clipRunes("Нидерланды — Амстердам 2", 10); got != "Нидерланд…" {
		t.Errorf("clip: %q", got)
	}
	if got := clipRunes("Austria", 24); got != "Austria" {
		t.Errorf("clip short: %q", got)
	}
}

// The window's picker shows what the tray's submenus do: nothing without a
// subscription, the servers under VLESS, and locks while a tunnel is up.
func TestVLESSPicker(t *testing.T) {
	a := &App{}
	if p := a.dashboardSnapshot().picker; p.offered {
		t.Fatalf("picker offered without a subscription: %+v", p)
	}
	a.settings.VLESSSubscription = "sealed"
	a.settings.Protocol = winbridge.ProtocolWhitelists
	if p := a.dashboardSnapshot().picker; !p.offered || p.vless || p.wayLocked || len(p.servers) != 0 {
		t.Fatalf("whitelists: %+v", p)
	}
	a.settings.Protocol = winbridge.ProtocolVLESS
	if p := a.dashboardSnapshot().picker; !p.vless || p.placeholder != serverUnknown {
		t.Fatalf("VLESS without a list: %+v", p)
	}
	a.vlessMenu.loading.Store(true)
	if p := a.dashboardSnapshot().picker; !p.loading || p.placeholder != serverLoading {
		t.Fatalf("VLESS, the list loading: %+v", p)
	}
	a.vlessMenu.loading.Store(false)
	a.vlessMenu.servers = []string{"Austria", "", "Germany", "Germany"}
	a.settings.VLESSServer = "Germany"
	p := a.dashboardSnapshot().picker
	if len(p.servers) != 4 || p.servers[1] != "Сервер 2" || p.current != 2 || p.serverLocked || p.wayLocked {
		t.Fatalf("VLESS with a list: %+v", p)
	}
	a.connecting = true
	if p := a.dashboardSnapshot().picker; !p.wayLocked || !p.serverLocked {
		t.Fatalf("connecting: %+v", p)
	}
	a.connecting = false
	a.manager, a.liveVLESS = winbridge.NewManager(&winbridge.TunnelConfig{}), true
	a.stats = winbridge.TunnelStats{Connected: true, VLESS: true, VLESSServer: "Austria"}
	if p := a.dashboardSnapshot().picker; !p.wayLocked || p.serverLocked || p.current != 0 {
		t.Fatalf("VLESS up: the way is locked, the server is not, and the running one is marked: %+v", p)
	}
}
