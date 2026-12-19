//go:build windows

package tray

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/wgkeybot/windows/pkg/subscription"
	"github.com/wgkeybot/windows/winbridge"
)

func TestDashboardConfigAndTraffic(t *testing.T) {
	cfg := &winbridge.TunnelConfig{Endpoint: "vpn.example:51820", Address: []string{"10.0.0.2/32"},
		DNS: []string{"1.1.1.1"}, MTU: 1280, AllowedIPs: []string{"0.0.0.0/0"},
		PrivateKey: "PRIVATE-SECRET", PresharedKey: "PRESHARED-SECRET"}
	a := &App{savedConfig: cfg, settings: winbridge.AppSettings{Mode: winbridge.ModeSOCKS,
		SocksPort: 2080, AccessToken: "TOKEN-SECRET"}}
	s := a.dashboardSnapshot()
	if !s.canConnect || s.canDisconnect || !strings.Contains(s.hint, "127.0.0.1:2080") {
		t.Fatalf("unexpected disconnected controls: %+v", s)
	}
	for _, want := range []string{"vpn.example:51820", "10.0.0.2/32", "1.1.1.1", "1280", "0.0.0.0/0"} {
		if !strings.Contains(s.config, want) {
			t.Errorf("config missing %q", want)
		}
	}
	for _, secret := range []string{cfg.PrivateKey, cfg.PresharedKey, a.settings.AccessToken} {
		if strings.Contains(s.config+s.configNote+s.hint, secret) {
			t.Error("secret exposed in dashboard text")
		}
	}
	a.manager = winbridge.NewManager(cfg)
	a.cfg = cfg
	a.cancel = func() {}
	a.activeConfigHash, a.settings.LastConfigHash = "old", "new"
	a.stats = winbridge.TunnelStats{Connected: true, RxBytes: 2 << 20, TxBytes: 1 << 20, LastHandshake: time.Now()}
	a.connectedAt = time.Now().Add(-2 * time.Minute)
	s = a.dashboardSnapshot()
	if s.canConnect || !s.canDisconnect || s.status != "Подключено" || s.total != "3.0 МБ" {
		t.Fatalf("unexpected connected state: %+v", s)
	}
	if s.switching {
		t.Error("the mode is locked on a live tunnel: it switches with a reconnect")
	}
	if !strings.Contains(s.configNote, "обновление") {
		t.Error("pending config update not indicated")
	}
	a.stats.PeerConflict = 30 * time.Second
	if s := a.dashboardSnapshot(); s.status != winbridge.PeerConflictTitle || s.hint != winbridge.PeerConflictText {
		t.Fatalf("a config up on another device: status %q, hint %q", s.status, s.hint)
	}
	a.stats.PeerConflict = 0
	if strings.Contains(s.configNote, "DNS") {
		t.Errorf("a DNS leak told of with the filters in place: %q", s.configNote)
	}
	a.stats.Unfiltered = true
	if s := a.dashboardSnapshot(); !strings.Contains(s.configNote, "DNS идёт и мимо VPN") {
		t.Errorf("Windows refused the DNS filters, and the window does not say so: %q", s.configNote)
	}
	a.stats.Unfiltered = false
	a.settings.SubscriptionExpiresAt = time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	if s := a.dashboardSnapshot(); !strings.Contains(s.config, "Подписка до ") {
		t.Errorf("subscription date missing: %q", s.config)
	}
	a.settings.SubscriptionExpiresAt = subscription.Expired
	if s := a.dashboardSnapshot(); !strings.Contains(s.config, "Подписка истекла") {
		t.Errorf("expired subscription not said: %q", s.config)
	}
	if s := a.dashboardSnapshot(); !strings.Contains(s.config, "Доступ к VK: гость VK Teams") {
		t.Errorf("default VK Teams access missing: %q", s.config)
	}
	a.settings.VKAccess = winbridge.VKAccessAccount
	if s := a.dashboardSnapshot(); !strings.Contains(s.config, "Нет входа в VK") {
		t.Errorf("no VK sign-in not said: %q", s.config)
	}
	a.settings.VKAccount = "dpapi-blob" // окно его не расшифровывает и не показывает
	if s := a.dashboardSnapshot(); !strings.Contains(s.config, "Вход в VK выполнен") || strings.Contains(s.config, "dpapi-blob") {
		t.Errorf("VK sign-in: %q", s.config)
	}
	// С нашим сервером вход не нужен, и строка — о сервере.
	a.settings.VKAccess = winbridge.VKAccessServer
	if s := a.dashboardSnapshot(); !strings.Contains(s.config, "Доступ к VK: наш сервер") || strings.Contains(s.config, "Вход в VK") {
		t.Errorf("VK access through our server: %q", s.config)
	}
	a.settings.VKAccess = winbridge.VKAccessUnset
	a.stats.LastHandshake = time.Time{}
	if got := a.dashboardSnapshot().status; got != "Ожидание ответа WireGuard…" {
		t.Fatal(got)
	}
	a.stats.LastHandshake = time.Now().Add(-4 * time.Minute)
	if got := a.dashboardSnapshot().status; got != "Восстановление связи…" {
		t.Fatal(got)
	}
	a.manager, a.cancel = nil, nil
	s = a.dashboardSnapshot()
	if s.status != "Отключено" || s.total != "3.0 МБ" || !strings.Contains(s.session, "последнего") {
		t.Fatalf("final counters not retained: %+v", s)
	}
}

func TestDashboardBusyAndMissingConfig(t *testing.T) {
	a := &App{configError: "Импортируйте токен"}
	if s := a.dashboardSnapshot(); s.canConnect || s.config != a.configError {
		t.Fatal(s)
	}
	a.savedConfig = &winbridge.TunnelConfig{}
	a.connecting = true
	if s := a.dashboardSnapshot(); !s.busy || s.canConnect || s.status != "Подключение…" {
		t.Fatal(s)
	}
	a.connecting = false
	a.disconnecting = true
	if s := a.dashboardSnapshot(); !s.busy || s.canConnect || s.status != "Отключение…" || !s.switching {
		t.Fatal(s)
	}
	a.disconnecting = false
	a.refreshing.Store(true)
	if s := a.dashboardSnapshot(); s.canConnect || !s.refreshing {
		t.Fatal(s)
	}
}

// The window's one main button: what can be done with the connection now.
func TestDashboardAction(t *testing.T) {
	a := &App{}
	if s := a.dashboardSnapshot(); s.action != actionImport || s.hint != noConfigHint {
		t.Fatalf("no config: %+v", s)
	}
	a.savedConfig = &winbridge.TunnelConfig{}
	if s := a.dashboardSnapshot(); s.action != actionConnect || s.actionLabel != "Подключить" || s.hint == noConfigHint {
		t.Fatalf("idle: %+v", s)
	}
	a.refreshing.Store(true)
	if s := a.dashboardSnapshot(); s.action != actionNone {
		t.Fatalf("a refresh under way: %+v", s)
	}
	a.refreshing.Store(false)
	a.connecting = true
	if s := a.dashboardSnapshot(); s.action != actionNone {
		t.Fatalf("connecting, nothing to cancel yet: %+v", s)
	}
	a.cancel = func() {}
	if s := a.dashboardSnapshot(); s.action != actionCancel {
		t.Fatalf("connecting: %+v", s)
	}
	a.connecting = false
	if s := a.dashboardSnapshot(); s.action != actionCancel || s.status != "Переподключение…" {
		t.Fatalf("waiting to reconnect: %+v", s)
	}
	a.manager = winbridge.NewManager(a.savedConfig)
	if s := a.dashboardSnapshot(); s.action != actionDisconnect {
		t.Fatalf("up: %+v", s)
	}
	a.disconnecting = true
	if s := a.dashboardSnapshot(); s.action != actionNone || s.actionLabel != "Отключение…" {
		t.Fatalf("disconnecting: %+v", s)
	}
	a.disconnecting, a.manager, a.cancel = false, nil, nil
	a.settings.Mode, a.settings.SocksPort = winbridge.ModeSOCKS, 2080
	if s := a.dashboardSnapshot(); s.socksAddr != "127.0.0.1:2080" {
		t.Fatalf("SOCKS address: %q", s.socksAddr)
	}
}

func TestCancelledStatusWatcherReturnsImmediately(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { (&App{}).watchStatus(ctx, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled watcher is still polling")
	}
}
