//go:build windows

package tray

import (
	"log"
	"sync/atomic"
	"time"

	"github.com/getlantern/systray"
	"github.com/wgkeybot/windows/pkg/connmode"
	"github.com/wgkeybot/windows/winbridge"
)

// Режим подключения в трее: «Основной» или «Резервный» (порт Android
// 27766611: ConnectionMode в настройках, DnsOffer на главном экране; iOS
// d68a90f). Резервный — WireGuard через DNS-туннель, без VK
// (winbridge/reserve.go). Подменю есть, только когда у конфига есть резервный
// режим; выбор хранится в settings.json и накладывается на копию конфига при
// каждом подключении (winbridge.ApplyConnectionMode), переподключение сторожа
// включительно.
//
// Предложение (connmode DnsOffer): провал подключения через релеи
// запоминается по транспорту с сетью на 30 минут. После провала по UDP трей,
// как и раньше, предлагает TCP; когда в этой сети не прошли оба — или VK в ней
// не отвечает вовсе — «Включить резервный режим?». Рукопожатие подключения
// через релеи стирает провал своего транспорта.

const reserveMenuTitle = "Режим подключения"

// reserveHint — подсказка окна состояния, пока подключение идёт резервным
// режимом; reserveRaising — пока его поток через DNS поднимается заново.
const (
	reserveHint    = "Резервный режим: через DNS, без VK. Скорости хватит только на сообщения, без видео."
	reserveRaising = "Резервный режим: поток через DNS-туннель поднимается заново…"
)

// reserveState — пункты меню режима и чьё первое рукопожатие уже учтено.
type reserveState struct {
	mParent   *systray.MenuItem
	mStandard *systray.MenuItem
	mDNS      *systray.MenuItem
	// handshakeOf — подключение, чьё первое рукопожатие уже стёрло провал
	// своего транспорта (noteHandshake): одно на подключение.
	handshakeOf atomic.Pointer[winbridge.Manager]
}

// addConnectionModeMenu строит подменю «Режим подключения» (зовётся из
// OnReady, на своём месте в меню).
func (a *App) addConnectionModeMenu() {
	r := &a.reserve
	r.mParent = systray.AddMenuItem(reserveMenuTitle,
		connmode.StandardName+": через релеи VK; "+connmode.DNSName+": через DNS, без VK")
	r.mStandard = r.mParent.AddSubMenuItemCheckbox(connmode.StandardName, connmode.StandardDesc, true)
	r.mDNS = r.mParent.AddSubMenuItemCheckbox(connmode.DNSName, connmode.DNSDesc, false)
	go func() {
		for {
			select {
			case <-r.mStandard.ClickedCh:
				go a.doSetConnectionMode(connmode.Standard)
			case <-r.mDNS.ClickedCh:
				go a.doSetConnectionMode(connmode.DNS)
			}
		}
	}()
	a.refreshConnectionModeMenu()
}

// connectionModeView — что показывает подменю: есть ли у конфига резервный
// режим и какой режим отмечен. Конфиг — того подключения, что поднято, а без
// него — сохранённый; без конфига вовсе (импорта ещё не было) резервный
// показан, как у Android: неизвестный конфиг — со всеми режимами. Под a.mu.
func (a *App) connectionModeView() (offered bool, mode connmode.Mode) {
	cfg := a.cfg
	if a.manager == nil || cfg == nil {
		cfg = a.savedConfig
	}
	if cfg == nil {
		return true, a.settings.ConnectionMode
	}
	return winbridge.OffersReserve(cfg), winbridge.ModeInEffect(a.settings.ConnectionMode, cfg)
}

// refreshConnectionModeMenu прячет подменю у конфига без резервного режима и
// отмечает выбранный режим.
func (a *App) refreshConnectionModeMenu() {
	r := &a.reserve
	if r.mParent == nil {
		return // меню ещё не построено
	}
	a.mu.Lock()
	offered, mode := a.connectionModeView()
	a.mu.Unlock()
	if !offered {
		r.mParent.Hide()
		return
	}
	r.mParent.Show()
	if mode == connmode.DNS {
		r.mDNS.Check()
		r.mStandard.Uncheck()
	} else {
		r.mStandard.Check()
		r.mDNS.Uncheck()
	}
}

// doSetConnectionMode — выбор в подменю. Резервный — после вопроса с его
// ценой (Android пишет её под пунктом настроек). Поднятый туннель
// переподключается в выбранном режиме, как при смене VPN/SOCKS; идущее
// подключение или отключение выбор не принимает.
func (a *App) doSetConnectionMode(mode connmode.Mode) {
	a.mu.Lock()
	busy := a.connecting || a.disconnecting
	same := a.settings.ConnectionMode == mode
	a.mu.Unlock()
	switch {
	case same:
		a.refreshConnectionModeMenu()
		return
	case busy:
		a.refreshConnectionModeMenu()
		ShowInfo(reserveMenuTitle, "Дождитесь конца подключения или отключения и выберите режим снова.")
		return
	}
	if mode == connmode.DNS && !AskYesNo(reserveMenuTitle,
		connmode.DNSName+": "+connmode.DNSDesc+".\n\nВключить резервный режим?") {
		a.refreshConnectionModeMenu()
		return
	}
	a.setConnectionMode(mode)
	a.reconnectInMode()
}

// setConnectionMode сохраняет выбор режима и обновляет меню.
func (a *App) setConnectionMode(mode connmode.Mode) {
	a.mu.Lock()
	a.settings.ConnectionMode = mode
	winbridge.SaveSettings(a.settings)
	a.mu.Unlock()
	log.Printf("[Tray] connection mode: %s", mode)
	a.refreshConnectionModeMenu()
}

// reconnectInMode переподключает поднятый туннель, если он идёт не тем
// режимом, что выбран сейчас.
func (a *App) reconnectInMode() {
	a.mu.Lock()
	live := a.manager != nil && a.cfg != nil && !a.connecting && !a.disconnecting
	stale := live && winbridge.ReserveInEffect(a.cfg) !=
		(winbridge.ModeInEffect(a.settings.ConnectionMode, a.cfg) == connmode.DNS)
	mode := winbridge.ModeInEffect(a.settings.ConnectionMode, a.cfg)
	a.mu.Unlock()
	if !stale {
		return
	}
	go Notify(reserveMenuTitle, "Переключаемся на режим «"+mode.Name()+"»…", niifInfo)
	a.teardown()
	a.doConnect()
}

// noteConnectFailure запоминает провал подключения через релеи по его
// транспорту и сети (connmode DnsOffer). Резервный режим релеев не трогает —
// его провалы не в счёт. Зовётся до объяснения ошибки: оно и решает, что
// предложить.
func (a *App) noteConnectFailure(mgr *winbridge.Manager, cfg *winbridge.TunnelConfig, err error) {
	overTCP, ok := winbridge.RelaysUnansweredOver(err)
	if !ok || winbridge.ReserveInEffect(cfg) {
		return
	}
	a.bookRelaysFailure(overTCP, mgr.NetworkID())
}

// noteWatchdogTearDown — сторож снимает подключение через релеи, у которого
// минуты нет рукопожатия и перезапуски не помогли: провал его транспорта, как
// у подключения (Android WatchdogCourse TEAR_DOWN).
func (a *App) noteWatchdogTearDown(mgr *winbridge.Manager, cfg *winbridge.TunnelConfig) {
	if cfg == nil || winbridge.ReserveInEffect(cfg) {
		return
	}
	a.bookRelaysFailure(winbridge.RelaysOverTCP(cfg), mgr.NetworkID())
}

func (a *App) bookRelaysFailure(overTCP bool, network string) {
	a.mu.Lock()
	a.settings.DNSOffer = a.settings.DNSOffer.With(overTCP, &connmode.Failure{At: time.Now(), Network: network})
	winbridge.SaveSettings(a.settings)
	a.mu.Unlock()
	name := "UDP"
	if overTCP {
		name = "TCP"
	}
	log.Printf("[Tray] the relays got nothing through over %s — booked for the reserve mode's offer", name)
}

// noteHandshake: первое рукопожатие подключения mgr через релеи — его
// транспорт здесь прошёл, и его провал, если был, — история (Android
// DnsOffer.noteSuccess).
//
// Первое рукопожатие WireGuard — и повод скачать подписку VLESS без копии:
// запрос идёт через туннель, мимо белого списка (Android 503ec9ab).
func (a *App) noteHandshake(mgr *winbridge.Manager, st winbridge.TunnelStats) {
	if st.LastHandshake.IsZero() || st.VLESS || a.reserve.handshakeOf.Swap(mgr) == mgr {
		return
	}
	winbridge.FetchVLESSIfMissing(a.settingsSnapshot().VLESSSubscriptionURL(), "WireGuard connected")
	if st.ReserveMode {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.manager != mgr || a.cfg == nil {
		return
	}
	overTCP := winbridge.RelaysOverTCP(a.cfg)
	f := a.settings.DNSOffer
	if (overTCP && f.TCP == nil) || (!overTCP && f.UDP == nil) {
		return
	}
	a.settings.DNSOffer = f.With(overTCP, nil)
	winbridge.SaveSettings(a.settings)
}

// reserveOffer — предложить ли резервный режим после отказа err, и почему.
// Конфиг — того подключения, что не прошло, а без него — сохранённый.
func (a *App) reserveOffer(err error, network string, now time.Time) connmode.Reason {
	return a.reserveOfferFor(winbridge.ReserveOfferReason(err), network, now)
}

// reserveOfferFor — то же по причине отказа (winbridge.ReserveOfferReason).
func (a *App) reserveOfferFor(reason connmode.Reason, network string, now time.Time) connmode.Reason {
	if reason == connmode.NoReason {
		return reason
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	cfg := a.cfg
	if cfg == nil {
		cfg = a.savedConfig
	}
	failed := connmode.Standard
	if winbridge.ReserveInEffect(cfg) {
		failed = connmode.DNS
	}
	if !connmode.ShouldOffer(reason, a.settings.DNSOffer, network, now, winbridge.OffersReserve(cfg), failed) {
		return connmode.NoReason
	}
	return reason
}

// reserveOfferText — вопрос о резервном режиме после отказа err: что
// случилось, почему резервный, чего он стоит (Android wgk_dns_offer_*).
func reserveOfferText(err error, reason connmode.Reason) string {
	text := err.Error() + "\n\n"
	if reason == connmode.RelaysUnanswered {
		// «VK не отвечает» текст отказа говорит и так.
		text += connmode.OfferRelays + " "
	}
	return text + connmode.OfferBody + "\n\n" + connmode.OfferConfirm
}

// offerReserveMode предлагает резервный режим после отказа err, если он здесь
// поможет (connmode.ShouldOffer): «Да» включает его и подключает. false —
// предлагать нечего, и ошибку объясняет explainConnectError.
func (a *App) offerReserveMode(err error) bool {
	reason := a.reserveOffer(err, winbridge.CurrentNetworkID(), time.Now())
	if reason == connmode.NoReason {
		return false
	}
	log.Printf("[Tray] offering the reserve mode after: %v", err)
	if AskYesNo(connmode.OfferTitle, reserveOfferText(err, reason)) {
		a.setConnectionMode(connmode.DNS)
		a.doConnect()
	}
	return true
}

// reserveDashboard дописывает режим в окно состояния: заметка у конфига —
// когда подключение идёт (или пойдёт) резервным, подсказка — пока оно поднято
// и ни о чём важнее подсказка не говорит (modeHint — её слова о VPN/SOCKS).
// Под a.mu.
func (a *App) reserveDashboard(s *dashboardSnapshot, modeHint string) {
	reserve := winbridge.ReserveInEffect(a.cfg)
	if a.manager == nil || a.cfg == nil {
		_, mode := a.connectionModeView()
		reserve = a.savedConfig != nil && mode == connmode.DNS
	}
	if !reserve {
		return
	}
	s.configNote += " · резервный режим"
	if a.manager == nil || !a.stats.Connected || s.hint != modeHint {
		return
	}
	s.hint = reserveHint
	if a.stats.ReserveMode && !a.stats.DNSStream.Up() {
		s.hint = reserveRaising
	}
}
