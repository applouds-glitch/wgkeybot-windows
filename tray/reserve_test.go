//go:build windows

package tray

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/wgkeybot/windows/pkg/connmode"
	"github.com/wgkeybot/windows/pkg/proxy"
	"github.com/wgkeybot/windows/winbridge"
)

// reserveConfig — конфиг с резервным режимом: peer type wireguard, WRAP-ключ
// и IPPort (адреса — документационные, ключ — заглушка).
func reserveConfig() *winbridge.TunnelConfig {
	return &winbridge.TunnelConfig{Endpoint: "192.0.2.10:51820", Address: []string{"10.0.0.2/32"},
		DNS: []string{"192.0.2.53"}, MTU: 1280, AllowedIPs: []string{"0.0.0.0/0"},
		TURN: proxy.Config{PeerType: "wireguard", WrapKey: "test-wrap-key", PeerAddr: "192.0.2.10:51820",
			VKLink: "https://vk.example/call", UseUDP: true}}
}

// settingsInTempDir уводит settings.json теста во временный каталог:
// SaveSettings пишет в %APPDATA%\WgKeyBot.
func settingsInTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	return filepath.Join(dir, "WgKeyBot", "settings.json")
}

func TestConnectionModeOfferedOnlyWhereTheConfigHasIt(t *testing.T) {
	cfg := reserveConfig()
	if !winbridge.OffersReserve(cfg) {
		t.Fatal("a wireguard peer with a WRAP key and IPPort offers the reserve mode")
	}
	dns := winbridge.ApplyConnectionMode(cfg, connmode.DNS)
	if !winbridge.ReserveInEffect(dns) || winbridge.ReserveInEffect(cfg) {
		t.Fatal("the mode goes on a copy: the saved config stays as it is")
	}
	if got := winbridge.ApplyConnectionMode(cfg, connmode.Standard); got != cfg {
		t.Error("the standard mode leaves the config as it is")
	}
	if got := winbridge.ApplyConnectionMode(dns, connmode.Standard); winbridge.ReserveInEffect(got) {
		t.Error("choosing the standard mode back takes the reserve one off")
	}
	for name, change := range map[string]func(c *winbridge.TunnelConfig){
		"no WRAP key":          func(c *winbridge.TunnelConfig) { c.TURN.WrapKey = " " },
		"no IPPort":            func(c *winbridge.TunnelConfig) { c.TURN.PeerAddr = "" },
		"another peer":         func(c *winbridge.TunnelConfig) { c.TURN.PeerType = "proxy_v2" },
		"no peer type":         func(c *winbridge.TunnelConfig) { c.TURN.PeerType = "" },
		"no peer type, no key": func(c *winbridge.TunnelConfig) { c.TURN.PeerType, c.TURN.WrapKey = "", "" },
	} {
		c := reserveConfig()
		change(c)
		if winbridge.OffersReserve(c) {
			t.Errorf("%s: the reserve mode is not offered", name)
		}
		if got := winbridge.ApplyConnectionMode(c, connmode.DNS); winbridge.ReserveInEffect(got) || got != c {
			t.Errorf("%s: a stored choice the config does not offer does not apply", name)
		}
		if got := winbridge.ModeInEffect(connmode.DNS, c); got != connmode.Standard {
			t.Errorf("%s: mode in effect %q", name, got)
		}
	}
	if winbridge.OffersReserve(nil) || winbridge.ApplyConnectionMode(nil, connmode.DNS) != nil {
		t.Error("no config, nothing to offer")
	}
}

func TestConnectionModeMenuFollowsTheConfig(t *testing.T) {
	a := &App{settings: winbridge.AppSettings{ConnectionMode: connmode.DNS}}
	// Импорта ещё не было: неизвестный конфиг — со всеми режимами (Android).
	if offered, mode := a.connectionModeView(); !offered || mode != connmode.DNS {
		t.Fatalf("no config: offered %v, mode %q", offered, mode)
	}
	a.savedConfig = reserveConfig()
	if offered, mode := a.connectionModeView(); !offered || mode != connmode.DNS {
		t.Fatalf("saved config with the mode: offered %v, mode %q", offered, mode)
	}
	plain := reserveConfig()
	plain.TURN.WrapKey = ""
	a.savedConfig = plain
	if offered, mode := a.connectionModeView(); offered || mode != connmode.Standard {
		t.Fatalf("saved config without the mode: offered %v, mode %q", offered, mode)
	}
	// Поднятое подключение решает за сохранённый конфиг.
	a.manager, a.cfg = winbridge.NewManager(reserveConfig()), reserveConfig()
	if offered, mode := a.connectionModeView(); !offered || mode != connmode.DNS {
		t.Fatalf("live config with the mode: offered %v, mode %q", offered, mode)
	}
	a.refreshConnectionModeMenu() // меню ещё не построено: ничего не делает
}

func TestReserveOfferedAfterBothTransportsFailedOnThisNetwork(t *testing.T) {
	now := time.Now()
	const here, there = "gw-a/if-1", "gw-b/if-2"
	failed := func(network string, ago time.Duration) *connmode.Failure {
		return &connmode.Failure{At: now.Add(-ago), Network: network}
	}
	a := &App{savedConfig: reserveConfig()}
	offer := func(reason connmode.Reason, fs connmode.Failures, network string) connmode.Reason {
		a.settings.DNSOffer = fs
		return a.reserveOfferFor(reason, network, now)
	}
	udp := connmode.Failures{UDP: failed(here, time.Minute)}
	both := udp.With(true, failed(here, 2*time.Minute))
	cases := []struct {
		name    string
		reason  connmode.Reason
		fs      connmode.Failures
		network string
		want    connmode.Reason
	}{
		{"UDP only: the tray offers TCP first", connmode.RelaysUnanswered, udp, here, connmode.NoReason},
		{"UDP and TCP here", connmode.RelaysUnanswered, both, here, connmode.RelaysUnanswered},
		{"TCP on another network", connmode.RelaysUnanswered,
			udp.With(true, failed(there, time.Minute)), here, connmode.NoReason},
		{"both, but on another network", connmode.RelaysUnanswered, both, there, connmode.NoReason},
		{"no network now", connmode.RelaysUnanswered, both, "", connmode.NoReason},
		{"UDP older than the window", connmode.RelaysUnanswered,
			both.With(false, failed(here, connmode.Window+time.Minute)), here, connmode.NoReason},
		{"VK does not answer here", connmode.VKUnreachable, connmode.Failures{}, here, connmode.VKUnreachable},
		{"VK does not answer, no network", connmode.VKUnreachable, connmode.Failures{}, "", connmode.VKUnreachable},
		{"another failure", connmode.NoReason, both, here, connmode.NoReason},
	}
	for _, c := range cases {
		if got := offer(c.reason, c.fs, c.network); got != c.want {
			t.Errorf("%s: offer %v, want %v", c.name, got, c.want)
		}
	}

	// Не тот конфиг: резервного режима у него нет.
	plain := reserveConfig()
	plain.TURN.PeerType = "proxy_v2"
	a.savedConfig = plain
	if got := offer(connmode.VKUnreachable, both, here); got != connmode.NoReason {
		t.Errorf("a config without the mode: offer %v", got)
	}
	// Отказал сам резервный режим: его и не предлагать.
	a.savedConfig = reserveConfig()
	a.cfg = winbridge.ApplyConnectionMode(reserveConfig(), connmode.DNS)
	if got := offer(connmode.VKUnreachable, both, here); got != connmode.NoReason {
		t.Errorf("the reserve mode failed: offer %v", got)
	}
	// Отказ, о котором резервный режим ничего не знает.
	a.cfg = nil
	if got := a.reserveOffer(errors.New("порт занят"), here, now); got != connmode.NoReason {
		t.Errorf("an unrelated error: offer %v", got)
	}
}

func TestReserveOfferText(t *testing.T) {
	err := errors.New("релеи VK ничего не провели")
	relays := reserveOfferText(err, connmode.RelaysUnanswered)
	vk := reserveOfferText(err, connmode.VKUnreachable)
	for name, text := range map[string]string{"relays": relays, "vk": vk} {
		if !strings.HasPrefix(text, err.Error()) || !strings.Contains(text, connmode.OfferBody) ||
			!strings.HasSuffix(text, connmode.OfferConfirm) {
			t.Errorf("%s: %q", name, text)
		}
		if !strings.Contains(text, "«Режим подключения»") {
			t.Errorf("%s: the way back to the standard mode is not said: %q", name, text)
		}
	}
	if !strings.Contains(relays, connmode.OfferRelays) || strings.Contains(vk, connmode.OfferRelays) {
		t.Errorf("why the relays: %q / %q", relays, vk)
	}
}

func TestReserveFailuresAreBookedAndCleared(t *testing.T) {
	path := settingsInTempDir(t)
	cfg := reserveConfig() // UDP до релеев
	mgr := winbridge.NewManager(cfg)
	a := &App{manager: mgr, cfg: cfg}

	a.bookRelaysFailure(false, "gw-a/if-1")
	if f := a.settings.DNSOffer.UDP; f == nil || f.Network != "gw-a/if-1" || time.Since(f.At) > time.Minute {
		t.Fatalf("UDP failure: %+v", f)
	}
	if a.settings.DNSOffer.TCP != nil {
		t.Fatal("a UDP failure is not a TCP one")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the failure is not kept between connects: %v", err)
	}
	if got := winbridge.LoadSettings().DNSOffer.UDP; got == nil || got.Network != "gw-a/if-1" {
		t.Fatalf("settings.json gives back %+v", got)
	}

	// Сторож снимает подключение через релеи по TCP: провал TCP.
	overTCP := reserveConfig()
	overTCP.TURN.UseUDP = false
	a.noteWatchdogTearDown(winbridge.NewManager(overTCP), overTCP)
	if a.settings.DNSOffer.TCP == nil {
		t.Fatal("the watchdog's tear-down is a failure of its transport")
	}
	// Резервный режим релеев не трогает: его провалы не в счёт.
	a.settings.DNSOffer = connmode.Failures{}
	dns := winbridge.ApplyConnectionMode(reserveConfig(), connmode.DNS)
	a.noteWatchdogTearDown(winbridge.NewManager(dns), dns)
	a.noteWatchdogTearDown(mgr, nil)
	if a.settings.DNSOffer.UDP != nil || a.settings.DNSOffer.TCP != nil {
		t.Fatalf("booked: %+v", a.settings.DNSOffer)
	}

	// Рукопожатие через релеи стирает провал своего транспорта, и только его.
	a.settings.DNSOffer = connmode.Failures{UDP: &connmode.Failure{At: time.Now(), Network: "gw-a/if-1"},
		TCP: &connmode.Failure{At: time.Now(), Network: "gw-a/if-1"}}
	a.noteHandshake(mgr, winbridge.TunnelStats{Connected: true})
	if a.settings.DNSOffer.UDP == nil {
		t.Fatal("no handshake yet: nothing to clear")
	}
	// Switching connection modes creates a new manager. Book the reserve mode
	// handshake on its own manager before switching back to the relay.
	dnsManager := winbridge.NewManager(dns)
	a.manager, a.cfg = dnsManager, dns
	a.noteHandshake(dnsManager, winbridge.TunnelStats{Connected: true, LastHandshake: time.Now(), ReserveMode: true})
	if a.settings.DNSOffer.UDP == nil {
		t.Fatal("a handshake through the reserve mode says nothing about the relays")
	}
	a.manager, a.cfg = mgr, cfg
	a.noteHandshake(mgr, winbridge.TunnelStats{Connected: true, LastHandshake: time.Now()})
	if a.settings.DNSOffer.UDP != nil || a.settings.DNSOffer.TCP == nil {
		t.Fatalf("after a handshake over UDP: %+v", a.settings.DNSOffer)
	}
	// Одно на подключение: второе рукопожатие того же подключения не в счёт.
	a.settings.DNSOffer.UDP = &connmode.Failure{At: time.Now(), Network: "gw-a/if-1"}
	a.noteHandshake(mgr, winbridge.TunnelStats{Connected: true, LastHandshake: time.Now()})
	if a.settings.DNSOffer.UDP == nil {
		t.Fatal("the same connect's handshake is counted once")
	}
	// Чужое подключение (уже снятое) ничего не стирает.
	a.noteHandshake(winbridge.NewManager(cfg), winbridge.TunnelStats{Connected: true, LastHandshake: time.Now()})
	if a.settings.DNSOffer.UDP == nil {
		t.Fatal("a handshake of a connect that is not the current one")
	}
}

func TestReserveModeChoiceIsSaved(t *testing.T) {
	settingsInTempDir(t)
	a := &App{savedConfig: reserveConfig()}
	a.setConnectionMode(connmode.DNS)
	if got := winbridge.LoadSettings().ConnectionMode; got != connmode.DNS {
		t.Fatalf("saved mode %q", got)
	}
	a.reconnectInMode() // не подключено: переподключать нечего
	a.setConnectionMode(connmode.Standard)
	if got := winbridge.LoadSettings().ConnectionMode; got != connmode.Standard {
		t.Fatalf("saved mode %q", got)
	}
}

func TestDashboardShowsTheReserveMode(t *testing.T) {
	a := &App{savedConfig: reserveConfig(), settings: winbridge.AppSettings{Mode: winbridge.ModeVPN}}
	if s := a.dashboardSnapshot(); strings.Contains(s.configNote, "резервный") {
		t.Fatalf("the standard mode is not named: %q", s.configNote)
	}
	a.settings.ConnectionMode = connmode.DNS
	s := a.dashboardSnapshot()
	if !strings.Contains(s.configNote, "резервный режим") {
		t.Fatalf("the next connect goes in the reserve mode: %q", s.configNote)
	}
	if s.hint == reserveHint {
		t.Fatal("not connected: the hint is about VPN/SOCKS")
	}
	plain := reserveConfig()
	plain.TURN.WrapKey = ""
	a.savedConfig = plain
	if s := a.dashboardSnapshot(); strings.Contains(s.configNote, "резервный") {
		t.Fatalf("a config without the mode connects in the standard one: %q", s.configNote)
	}

	a.savedConfig = reserveConfig()
	a.cfg = winbridge.ApplyConnectionMode(reserveConfig(), connmode.DNS)
	a.manager = winbridge.NewManager(a.cfg)
	a.cancel = func() {}
	a.connectedAt = time.Now().Add(-time.Minute)
	a.stats = winbridge.TunnelStats{Connected: true, LastHandshake: time.Now(), ReserveMode: true,
		DNSStream: proxy.DNSTransportStatus{State: "up", Sessions: 1}}
	s = a.dashboardSnapshot()
	if s.status != "Подключено" || s.hint != reserveHint || !strings.Contains(s.configNote, "резервный режим") {
		t.Fatalf("connected in the reserve mode: status %q, hint %q, note %q", s.status, s.hint, s.configNote)
	}
	a.stats.DNSStream.State = "backoff"
	if s := a.dashboardSnapshot(); s.hint != reserveRaising {
		t.Fatalf("the stream is being raised again: hint %q", s.hint)
	}
	a.stats.DNSStream.State = "up"
	a.stats.PeerConflict = 30 * time.Second
	if s := a.dashboardSnapshot(); s.hint != winbridge.PeerConflictText {
		t.Fatalf("a hint that matters more stays: %q", s.hint)
	}
	a.stats.PeerConflict = 0

	// Поднято основным, а выбран уже резервный: окно говорит о том, что поднято.
	a.cfg = reserveConfig()
	a.manager = winbridge.NewManager(a.cfg)
	a.stats = winbridge.TunnelStats{Connected: true, LastHandshake: time.Now()}
	if s := a.dashboardSnapshot(); strings.Contains(s.configNote, "резервный") || s.hint == reserveHint {
		t.Fatalf("live standard connect: note %q, hint %q", s.configNote, s.hint)
	}
}

func TestTooltipNamesTheReserveMode(t *testing.T) {
	st := winbridge.TunnelStats{Connected: true, LastHandshake: time.Now(), RxBytes: 999 << 20, TxBytes: 999 << 20}
	vpn := winbridge.AppSettings{Mode: winbridge.ModeVPN}
	if got := buildTooltip(time.Minute, st, vpn); strings.Contains(got, "резервный") {
		t.Fatalf("standard mode: %q", got)
	}
	st.ReserveMode = true
	if got := buildTooltip(time.Minute, st, vpn); !strings.HasPrefix(got, "Защита включена · резервный режим\n") {
		t.Fatalf("reserve mode: %q", got)
	}
	// Подсказка иконки — не длиннее 127 знаков UTF-16 (NOTIFYICONDATA.szTip).
	socks := winbridge.AppSettings{Mode: winbridge.ModeSOCKS, SocksPort: 65535}
	for _, s := range []winbridge.TunnelStats{st, {Connected: true, ReserveMode: true,
		LastHandshake: time.Now().Add(-10 * time.Minute), RxBytes: 999 << 30, TxBytes: 999 << 30}} {
		got := buildTooltip(99*time.Hour, s, socks)
		if !strings.Contains(got, "резервный режим") {
			t.Errorf("reserve mode not said: %q", got)
		}
		if n := len(utf16.Encode([]rune(got))); n > 127 {
			t.Errorf("tooltip of %d UTF-16 units: %q", n, got)
		}
	}
}
