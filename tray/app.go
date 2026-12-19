//go:build windows

package tray

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/systray"
	"github.com/wgkeybot/windows/assets"
	"github.com/wgkeybot/windows/pkg/autorefresh"
	"github.com/wgkeybot/windows/pkg/subscription"
	"github.com/wgkeybot/windows/winbridge"
)

// Version отображается в пункте «О программе».
// Значение подставляется при сборке через -ldflags "-X .../tray.Version=...".
var Version = "dev"

// App manages the system tray icon and tunnel lifecycle.
type App struct {
	mu      sync.Mutex
	manager *winbridge.Manager
	cfg     *winbridge.TunnelConfig
	cancel  context.CancelFunc
	// liveCtx — контекст подключения a.manager: его отменяет cancel. Смена
	// сервера VLESS (vless.go) идёт под ним, и «Отключить» её прерывает.
	liveCtx context.Context
	debug   bool

	settings winbridge.AppSettings

	connectedAt      time.Time
	stats            winbridge.TunnelStats
	savedConfig      *winbridge.TunnelConfig
	configError      string
	activeConfigHash string
	// expertActive — текущее подключение поднято с переопределениями режима
	// эксперта (a.cfg — уже наложенная копия, см. winbridge.ApplyExpert).
	expertActive bool
	// iconTroubled — в трее сейчас иконка «подключено, есть проблема»
	// (linkTroubled), а не зелёная галочка.
	iconTroubled bool
	dashboard    atomic.Uintptr
	// expertWindow — открытое окно режима эксперта (0 — закрыто); expertOpening
	// держится, пока окно создаётся и живёт, чтобы второй клик не открыл второе.
	expertWindow  atomic.Uintptr
	expertOpening atomic.Bool
	// relaySwitchMu — по одному переключению транспорта до релеев за раз
	// (switchRelayTransport).
	relaySwitchMu sync.Mutex
	// modeSwitchMu — по одной смене режима поднятого туннеля за раз
	// (switchMode); liveMode — режим, в котором поднят a.manager.
	modeSwitchMu sync.Mutex
	liveMode     winbridge.Mode
	// liveVLESS — a.manager подключается или подключён по VLESS
	// (winbridge/vless_tunnel.go): ему конфиг WireGuard и релеи ни к чему.
	liveVLESS     bool
	linkCheck     linkCheckState
	exiting       atomic.Bool
	actions       chan func()
	disconnecting bool
	blinkMu       sync.Mutex

	// mStatus и mSubscription — неактивные строки в начале меню: что с
	// подключением и до какого числа подписка (refreshMenuStatusLocked).
	// menuStatus и menuSubscription — что в них написано сейчас, чтобы не
	// трогать меню на каждом опросе.
	mStatus          *systray.MenuItem
	mSubscription    *systray.MenuItem
	menuStatus       string
	menuSubscription string

	mOpen *systray.MenuItem

	mConnect    *systray.MenuItem
	mDisconnect *systray.MenuItem
	mImport     *systray.MenuItem
	mUpdate     *systray.MenuItem
	mVKAccount  *systray.MenuItem
	mAutoConn   *systray.MenuItem
	mAutoRefr   *systray.MenuItem
	mModeVPN    *systray.MenuItem
	mModeSOCKS  *systray.MenuItem
	mRelayUDP   *systray.MenuItem
	mRelayTCP   *systray.MenuItem
	mExpert     *systray.MenuItem
	mLog        *systray.MenuItem // nil when not in debug mode
	mCheckUpd   *systray.MenuItem
	mAbout      *systray.MenuItem
	mQuit       *systray.MenuItem

	stopBlink      func() // stops connecting blink animation, nil when not blinking
	solvingCaptcha atomic.Bool
	// switchingServer — идёт смена сервера VLESS (vless.go): по одной за раз.
	switchingServer atomic.Bool
	// vlessMenu — подменю «Способ подключения» и «Сервер» (vless_menu.go).
	vlessMenu  vlessMenu
	connecting bool // true while doConnect is in progress, prevents double-connect

	// refreshing — идёт запрос конфига (ручной или фоновый); второй параллельный
	// не запускается. nextAutoRefresh — unix-время, раньше которого фоновое
	// обновление не пробует снова: после неудачи, чтобы не долбить control plane
	// каждые 5 секунд опроса статуса.
	refreshing      atomic.Bool
	nextAutoRefresh atomic.Int64
	// silentServerRefreshAt — когда (UnixNano) последний раз запрашивали конфиг
	// после молчавшего сервера (silent_server.go); 0 — ни разу.
	silentServerRefreshAt atomic.Int64
	// newVersionTried — эта версия уже пробовала получить конфиг в этом
	// процессе (autorefresh.NewVersion): одна попытка за запуск — запрос без
	// ответа идёт до минуты. newVersionRetry — та попытка не удалась мимо
	// туннеля: повторить через него, когда он поднимется (maybeAutoRefresh).
	newVersionTried atomic.Bool
	newVersionRetry atomic.Bool
	// checkingUpdate — идёт проверка версии на GitHub (update_windows.go).
	checkingUpdate atomic.Bool
	// vkSigningIn — открыто окно входа в VK (vkaccount.go): второе не открывается.
	vkSigningIn atomic.Bool
	// mVKAccessTeams, mVKAccessAccount и mVKAccessServer — подменю «Доступ к
	// звонкам VK» (vkaccess.go).
	mVKAccessTeams   *systray.MenuItem
	mVKAccessAccount *systray.MenuItem
	mVKAccessServer  *systray.MenuItem

	// reserve — подменю «Режим подключения» (Основной/Резервный) и учёт
	// провалов для предложения резервного режима (reserve.go).
	reserve reserveState
}

// autoRefreshRetry — пауза после неудачной фоновой попытки. Как часто фоновое
// обновление ходит за конфигом — autorefresh.Interval: как на Android, раз в
// 12 часов, только через поднятый туннель.
const autoRefreshRetry = 30 * time.Minute

// New creates the tray App. Pass debug=true to enable log file and log menu item.
func New(debug bool) *App {
	winbridge.AppVersion = Version
	winbridge.InitProxyState()
	a := &App{
		debug:    debug,
		settings: winbridge.LoadSettings(),
		actions:  make(chan func(), 32),
	}
	// Запросы к API спрашивают, что с нашим туннелем: при нём — никакого
	// DNS-туннеля, а в режиме SOCKS — сначала через сам туннель.
	winbridge.SetOurTunnelState(a.ourTunnel)
	return a
}

// ourTunnel — наш туннель для запросов к API (winbridge.SetOurTunnelState).
// Поднятый Manager отдаётся, только пока его не поднимают и не снимают:
// Connect держит его замок всё время подъёма. Режим — того подключения, что
// поднято или снимается, а пока его нет — выбранный.
func (a *App) ourTunnel() winbridge.OurTunnel {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := winbridge.OurTunnel{
		Busy: a.manager != nil || a.connecting || a.disconnecting,
		Mode: a.settings.Mode,
	}
	if a.manager != nil || a.disconnecting {
		st.Mode = a.liveMode
	}
	if a.manager != nil && !a.connecting && !a.disconnecting {
		st.Live = a.manager
	}
	return st
}

// OnReady is called by systray when the tray is initialized.
func (a *App) OnReady() {
	if a.debug {
		winbridge.InitLogging()
	}

	systray.SetIcon(assets.IconDisconnected())
	systray.SetTooltip("Отключено")

	a.mStatus = systray.AddMenuItem("Отключено", "Состояние подключения")
	a.mStatus.Disable()
	a.menuStatus = "Отключено"
	a.mSubscription = systray.AddMenuItem("", "Срок подписки, как его выдал сервер")
	a.mSubscription.Disable()
	a.mSubscription.Hide()
	systray.AddSeparator()
	a.mOpen = systray.AddMenuItem("Открыть WgKeyBot", "Состояние, конфиг и трафик")
	systray.AddSeparator()
	a.mConnect = systray.AddMenuItem("Подключить", "Подключиться с сохранённым конфигом")
	a.mDisconnect = systray.AddMenuItem("Отключить", "Остановить VPN туннель")
	a.mDisconnect.Disable()
	a.addVLESSMenu()
	systray.AddSeparator()
	a.mImport = systray.AddMenuItem("Импорт токена...", "Получить конфиг по токену")
	a.mUpdate = systray.AddMenuItem("Обновить конфиг", "Перезагрузить конфиг по сохранённому токену")
	mVKAccess := systray.AddMenuItem(vkAccessTitle, "Откуда приложение получает доступ к звонкам VK")
	a.mVKAccessTeams = mVKAccess.AddSubMenuItemCheckbox(vkAccessMenuTeams, vkAccessMenuTeamsTT, false)
	a.mVKAccessAccount = mVKAccess.AddSubMenuItemCheckbox(vkAccessMenuAccount, vkAccessMenuAccountTT, false)
	a.mVKAccessServer = mVKAccess.AddSubMenuItemCheckbox(vkAccessMenuServer, vkAccessMenuServerTT, false)
	a.mVKAccount = systray.AddMenuItem(vkMenuSignIn, vkMenuSignInHint)
	a.mAutoConn = systray.AddMenuItem("Подключаться при запуске", "Автоматически поднимать VPN при старте")
	if a.settings.AutoConnect {
		a.mAutoConn.Check()
	}
	a.mAutoRefr = systray.AddMenuItem("Обновлять конфиг автоматически", "Раз в 12 часов проверять конфиг через поднятый туннель")
	if !a.settings.AutoRefreshDisabled {
		a.mAutoRefr.Check()
	}
	systray.AddSeparator()
	mMode := systray.AddMenuItem("Режим", "Выбор режима работы")
	a.mModeVPN = mMode.AddSubMenuItemCheckbox("VPN", "Весь трафик через туннель (нужны права администратора)", a.settings.Mode == winbridge.ModeVPN)
	a.mModeSOCKS = mMode.AddSubMenuItemCheckbox(
		fmt.Sprintf("SOCKS прокси (127.0.0.1:%d)", a.settings.SocksPort),
		"Локальный SOCKS5-прокси без захвата системы",
		a.settings.Mode == winbridge.ModeSOCKS,
	)
	mRelay := systray.AddMenuItem("Транспорт до релеев", "Как туннель ходит до TURN-релеев VK")
	a.mRelayUDP = mRelay.AddSubMenuItemCheckbox("UDP", "Обычно: так быстрее", false)
	a.mRelayTCP = mRelay.AddSubMenuItemCheckbox("TCP (Ростелеком)",
		"Если по UDP подключение не поднимается (например, на раздаче с мобильного Ростелекома)", false)
	a.addConnectionModeMenu()
	a.mExpert = systray.AddMenuItem("Режим эксперта...", "Свои MTU, DNS и ссылки VK поверх конфига бота")
	systray.AddSeparator()
	a.mCheckUpd = systray.AddMenuItem("Проверить обновление", "Узнать, есть ли новая версия на GitHub")
	a.mAbout = systray.AddMenuItem("О программе", "")
	if a.debug {
		systray.AddSeparator()
		a.mLog = systray.AddMenuItem("Открыть лог", "Открыть wgkeybot.log в блокноте")
	}
	systray.AddSeparator()
	a.mQuit = systray.AddMenuItem("Выход", "Закрыть WgKeyBot")

	a.loadConfigInfo()
	a.refreshRelayChecks()
	a.refreshVKAccountItem()
	a.refreshMenuStatus()
	go a.runDashboard()
	go a.eventLoop()

	// Автоподключение (vkaccess.go).
	go a.launch()
	go a.refreshForNewVersion()
}

// OnExit is called by systray on exit — clean up the tunnel.
func (a *App) OnExit() {
	a.exiting.Store(true)
	if hwnd := a.dashboard.Load(); hwnd != 0 {
		pPostMessage.Call(hwnd, wmDispose, 0, 0)
	}
	a.cancelBlink()
	a.mu.Lock()
	mgr := a.manager
	cancel := a.cancel
	a.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if mgr != nil {
		mgr.Disconnect()
	}
}

func (a *App) eventLoop() {
	var logCh <-chan struct{}
	if a.mLog != nil {
		logCh = a.mLog.ClickedCh
	}

	for {
		select {
		case action := <-a.actions:
			action()
		case <-a.mOpen.ClickedCh:
			if hwnd := a.dashboard.Load(); hwnd != 0 {
				pPostMessage.Call(hwnd, wmShowDashboard, 0, 0)
			}
		case <-a.mConnect.ClickedCh:
			go a.doConnect()
		case <-a.mDisconnect.ClickedCh:
			go a.doDisconnect()
		case <-a.mImport.ClickedCh:
			go a.doImport()
		case <-a.mUpdate.ClickedCh:
			go a.doUpdate()
		case <-a.mVKAccount.ClickedCh:
			go a.doVKAccount()
		case <-a.mVKAccessTeams.ClickedCh:
			go a.doSetVKAccess(winbridge.VKAccessTeams)
		case <-a.mVKAccessAccount.ClickedCh:
			go a.doSetVKAccess(winbridge.VKAccessAccount)
		case <-a.mVKAccessServer.ClickedCh:
			go a.doSetVKAccess(winbridge.VKAccessServer)
		case <-a.mAutoConn.ClickedCh:
			a.doAutoConnectToggle()
		case <-a.mAutoRefr.ClickedCh:
			a.doAutoRefreshToggle()
		case <-a.mModeVPN.ClickedCh:
			a.doSetMode(winbridge.ModeVPN)
		case <-a.mModeSOCKS.ClickedCh:
			a.doSetMode(winbridge.ModeSOCKS)
		case <-a.mRelayUDP.ClickedCh:
			a.doSetRelayTransport(winbridge.RelayTransportUDP)
		case <-a.mRelayTCP.ClickedCh:
			a.doSetRelayTransport(winbridge.RelayTransportTCP)
		case <-a.mExpert.ClickedCh:
			a.openExpert()
		case <-a.mCheckUpd.ClickedCh:
			go a.doCheckUpdate()
		case <-a.mAbout.ClickedCh:
			ShowInfo("О программе",
				fmt.Sprintf("WgKeyBot v%s\n\nWireGuard VPN клиент\nс TURN/DTLS прокси\n\n© 2026 WgKeyBot", Version))
		case <-logCh:
			go OpenFile(winbridge.LogPath)
		case <-a.mQuit.ClickedCh:
			systray.Quit()
			return
		}
	}
}

// ── Actions ────────────────────────────────────────────────────────────────────

func (a *App) doAutoConnectToggle() {
	a.mu.Lock()
	a.settings.AutoConnect = !a.settings.AutoConnect
	winbridge.SaveSettings(a.settings)
	enabled := a.settings.AutoConnect
	a.mu.Unlock()
	if enabled {
		a.mAutoConn.Check()
	} else {
		a.mAutoConn.Uncheck()
	}
}

func (a *App) doAutoRefreshToggle() {
	a.mu.Lock()
	a.settings.AutoRefreshDisabled = !a.settings.AutoRefreshDisabled
	winbridge.SaveSettings(a.settings)
	disabled := a.settings.AutoRefreshDisabled
	a.mu.Unlock()
	if disabled {
		a.mAutoRefr.Uncheck()
	} else {
		a.mAutoRefr.Check()
	}
}

// doSetMode запоминает режим. Поднятый туннель переподключается в нём сразу
// (switchMode) — раньше трей просил сначала отключиться; подключение или
// отключение, которое ещё идёт, выбор не принимает: неясно, к какому из
// режимов оно придёт.
func (a *App) doSetMode(mode winbridge.Mode) {
	a.mu.Lock()
	busy := a.connecting || a.disconnecting
	live := a.manager != nil
	if !busy {
		a.settings.Mode = mode
		winbridge.SaveSettings(a.settings)
	}
	a.mu.Unlock()
	a.refreshModeChecks()
	switch {
	case busy:
		go ShowInfo("Смена режима", "Дождитесь конца подключения или отключения и выберите режим снова.")
	case live:
		go a.switchMode()
	}
}

// switchMode переподключает поднятый туннель в режиме, выбранном сейчас, если
// он поднят в другом. Смены идут по одной, и каждая применяет выбор на момент
// применения: два быстрых клика иначе переподключали бы дважды, и последним мог
// примениться не последний выбор (как switchRelayTransport).
func (a *App) switchMode() {
	a.modeSwitchMu.Lock()
	defer a.modeSwitchMu.Unlock()
	a.mu.Lock()
	mode := a.settings.Mode
	stale := a.manager != nil && !a.connecting && !a.disconnecting && a.liveMode != mode
	a.mu.Unlock()
	if !stale {
		return
	}
	name := "VPN"
	if mode == winbridge.ModeSOCKS {
		name = "SOCKS-прокси"
	}
	log.Printf("[Tray] mode switched to %s on a live tunnel: reconnecting", mode)
	go Notify("Режим", "Переключаемся на "+name+"…", niifInfo)
	a.teardown()
	a.doConnect()
}

// doSetRelayTransport запоминает выбор транспорта до релеев. Поднятый туннель
// переходит на него сразу — TURN-транспорт перезапускается под живым WireGuard
// (winbridge.Manager.SetRelayTransport), — а подключение, которое ещё идёт,
// возьмёт его в следующий раз.
func (a *App) doSetRelayTransport(t winbridge.RelayTransport) {
	a.mu.Lock()
	a.settings.RelayTransport = t
	winbridge.SaveSettings(a.settings)
	mgr := a.manager
	live := mgr != nil && a.cfg != nil && !a.connecting && !a.disconnecting
	busy := !live && (mgr != nil || a.connecting || a.disconnecting)
	if live {
		a.cfg = winbridge.ApplyRelayTransport(a.cfg, t)
	}
	a.mu.Unlock()
	a.refreshRelayChecks()
	switch {
	case live:
		go a.switchRelayTransport(mgr)
	case busy:
		go ShowInfo("Транспорт до релеев", "Применится при следующем подключении.")
	}
}

// switchRelayTransport переводит поднятый туннель mgr на транспорт до релеев,
// выбранный сейчас (a.cfg). Переключения идут по одному, и каждое применяет
// выбор на момент применения: два быстрых клика иначе гнали две горутины, и
// последним мог примениться не последний выбор (ревью Codex порта на Windows,
// 2026-10-23). О результате говорит только переключение, которое что-то
// поменяло, пока mgr — текущее подключение и выбор с тех пор не сменился: если
// новый транспорт так и не поднимется, туннель погасит сторож, а
// переподключится он уже с этим выбором.
func (a *App) switchRelayTransport(mgr *winbridge.Manager) {
	a.relaySwitchMu.Lock()
	defer a.relaySwitchMu.Unlock()
	a.mu.Lock()
	current := a.manager == mgr
	overTCP := winbridge.RelaysOverTCP(a.cfg)
	a.mu.Unlock()
	if !current {
		return
	}
	name := "UDP"
	if overTCP {
		name = "TCP"
	}
	changed, err := mgr.SetRelayTransport(context.Background(), overTCP)
	a.mu.Lock()
	current = a.manager == mgr && winbridge.RelaysOverTCP(a.cfg) == overTCP
	a.mu.Unlock()
	switch {
	case !current || !changed:
	case err != nil:
		log.Printf("[Tray] relay transport %s: %v", name, err)
		go Notify("VPN", "Транспорт до релеев "+name+" не поднялся: "+err.Error(), niifWarning)
	default:
		go Notify("VPN", "До релеев теперь по "+name, niifInfo)
	}
}

// refreshRelayChecks отмечает транспорт до релеев, которым пойдёт (или идёт)
// туннель: выбранный в трее, а без выбора — из конфига.
func (a *App) refreshRelayChecks() {
	a.mu.Lock()
	tcp := a.settings.RelayTransport == winbridge.RelayTransportTCP
	if a.settings.RelayTransport == winbridge.RelayTransportAsConfigured {
		cfg := a.cfg
		if a.manager == nil || cfg == nil {
			cfg = a.savedConfig
		}
		tcp = winbridge.RelaysOverTCP(cfg)
	}
	a.mu.Unlock()
	if tcp {
		a.mRelayTCP.Check()
		a.mRelayUDP.Uncheck()
	} else {
		a.mRelayUDP.Check()
		a.mRelayTCP.Uncheck()
	}
}

func (a *App) settingsSnapshot() winbridge.AppSettings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settings
}

func (a *App) refreshModeChecks() {
	if a.settingsSnapshot().Mode == winbridge.ModeSOCKS {
		a.mModeSOCKS.Check()
		a.mModeVPN.Uncheck()
	} else {
		a.mModeVPN.Check()
		a.mModeSOCKS.Uncheck()
	}
}

func (a *App) doAutoConnect() { a.connect(true) }

func (a *App) doConnect() { a.connect(false) }

func (a *App) connect(automatic bool) {
	a.mu.Lock()
	if a.manager != nil || a.connecting || a.disconnecting || a.exiting.Load() {
		a.mu.Unlock()
		return
	}
	a.connecting = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.connecting = false
		a.refreshMenuStatusLocked()
		a.mu.Unlock()
	}()

	confPath, err := a.resolveConfig()
	if err != nil {
		log.Printf("[Tray] config resolve error: %v", err)
		if !automatic {
			go a.offerImport("Конфиг не найден", "Конфига ещё нет: его даёт бот.")
		}
		return
	}
	if confPath == "" {
		return
	}

	cfg, err := winbridge.ParseEncryptedConfig(confPath)
	if err != nil {
		if !automatic {
			go ShowError("Ошибка конфига", err.Error())
		}
		return
	}

	settings := a.settingsSnapshot()
	// Режим эксперта — на копию: watchdog переподключится с ней же, а
	// сохранённый конфиг и его хеш остаются такими, какими их выдал бот.
	cfg, expertOn := winbridge.ApplyExpert(cfg, settings.ExpertSettings())
	// И транспорт до релеев, выбранный в трее, — на ту же копию.
	cfg = winbridge.ApplyRelayTransport(cfg, settings.RelayTransport)
	// И режим подключения: резервный — без VK (reserve.go).
	cfg = winbridge.ApplyConnectionMode(cfg, settings.ConnectionMode)
	// И вход в VK: креды TURN — от имени аккаунта, пока VK не пускает анонимно.
	cfg = winbridge.ApplyVKAccount(cfg, settings)
	mgr := winbridge.NewManager(cfg)
	mgr.SetMode(settings.Mode, settings.SocksPort)
	// И свой звонок VK того, кто вошёл, — если своих ссылок режима эксперта нет.
	mgr.UseVKOwnCall(vkOwnCalls{a}, settings)
	// По VLESS, если есть подписка и не выбраны «Белые списки».
	vlessPlan := winbridge.VLESSPlanOf(settings)
	mgr.UseVLESS(vlessPlan)
	ctx, cancel := context.WithCancel(context.Background())

	a.mu.Lock()
	if a.exiting.Load() {
		a.mu.Unlock()
		cancel()
		return
	}
	a.manager = mgr
	a.liveMode = settings.Mode
	a.liveVLESS = vlessPlan != nil
	a.cfg = cfg
	a.expertActive = expertOn
	a.activeConfigHash = a.settings.LastConfigHash
	a.cancel = cancel
	a.liveCtx = ctx
	a.mu.Unlock()

	a.setConnecting()

	if err := mgr.Connect(ctx); err != nil {
		log.Printf("[Tray] connect error: %v", err)
		a.mu.Lock()
		a.manager = nil
		a.cancel = nil
		a.mu.Unlock()
		cancel()
		a.setDisconnected()
		a.noteVKRefusal(err, cfg.TURN.VKAccount)
		a.noteConnectFailure(mgr, cfg, err)
		// Сервер молчал за отвечавшими релеями: сперва новый конфиг от бота
		// (silent_server.go), а провал — если его нет.
		if winbridge.IsServerSilent(err) && a.refreshAfterSilentServer(err, automatic) {
			return
		}
		// Вход в VK предлагается и автоподключению при запуске: без него оно
		// не поднимется никогда, а пользователь не узнал бы почему. Как и свой
		// аккаунт VK, когда не дал доступа наш сервер.
		if (!automatic || winbridge.NeedsVKSignIn(err) || winbridge.ServerCredsFailed(err)) && !errors.Is(err, context.Canceled) {
			go a.explainConnectError(err)
		}
		return
	}

	if !a.setConnected(mgr) {
		return
	}
	go a.watchStatus(ctx, mgr)
	mgr.StartWatchdog(ctx,
		func() { go a.doWatchdogReconnect() },
		func(reason string) { go a.doTurnFatal(mgr, reason) })
}

// Попытки реконнекта watchdog'а. Сеть, вернувшаяся после сна или смены
// Wi-Fi, часто ещё какое-то время не везёт (DHCP, captive portal, DNS), и одна
// неудачная попытка оставляла приложение отключённым до ручного подключения.
const watchdogReconnectAttempts = 3

// watchdogReconnectBackoff — пауза перед второй и третьей попыткой.
var watchdogReconnectBackoff = [...]time.Duration{10 * time.Second, 30 * time.Second}

// doWatchdogReconnect вызывается watchdog'ом когда WG handshake умер.
// Отключает текущий туннель и переподключается с тем же конфигом: ждёт
// физический шлюз, если он у упавшего подключения был, и повторяет попытку,
// если отказ не терминальный (winbridge.IsTerminalConnectError).
func (a *App) doWatchdogReconnect() {
	a.mu.Lock()
	cfg := a.cfg
	mode := a.settings.Mode
	socksPort := a.settings.SocksPort
	old := a.manager
	if a.connecting || a.disconnecting || old == nil || cfg == nil || a.exiting.Load() {
		a.mu.Unlock()
		return
	}
	a.connecting = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.connecting = false
		a.refreshMenuStatusLocked()
		a.mu.Unlock()
	}()

	// Шлюз ждём, только если он был: на аплинке без next-hop (SOCKS поверх
	// PPPoE) его не будет никогда.
	hadGateway := old.HadGateway()
	if !old.VLESS() {
		a.noteWatchdogTearDown(old, cfg)
	}

	log.Printf("[Tray] Watchdog triggered reconnect")
	a.teardown()

	// Остаёмся в "connecting" состоянии — кнопка "Отключить" остаётся активной.
	a.setConnecting()
	go Notify("WgKeyBot", "Соединение потеряно, переподключение...", niifWarning)

	// Паузы и ожидание сети прерываемы: waitCancel лежит в a.cancel, и
	// doDisconnect отменяет его через teardown().
	waitCtx, waitCancel := context.WithCancel(context.Background())
	defer waitCancel()
	a.mu.Lock()
	a.cancel = waitCancel
	a.mu.Unlock()

	delay := 3 * time.Second
	for attempt := 1; ; attempt++ {
		if !sleepCtx(waitCtx, delay) || (hadGateway && !waitForGateway(waitCtx)) {
			// Пользователь нажал "Отключить" — teardown уже почистил a.cancel.
			a.setDisconnected()
			return
		}

		// Вход в VK — тот, что сохранён сейчас: вышли или вошли после
		// подключения — действует с этого переподключения.
		settings := a.settingsSnapshot()
		attemptCfg := winbridge.ApplyVKAccount(cfg, settings)
		// И режим подключения — выбранный сейчас.
		attemptCfg = winbridge.ApplyConnectionMode(attemptCfg, settings.ConnectionMode)
		mgr := winbridge.NewManager(attemptCfg)
		mgr.SetMode(mode, socksPort)
		mgr.UseVKOwnCall(vkOwnCalls{a}, settings)
		// И способ — выбранный сейчас.
		vlessPlan := winbridge.VLESSPlanOf(settings)
		mgr.UseVLESS(vlessPlan)
		ctx, cancel := context.WithCancel(context.Background())

		a.mu.Lock()
		if waitCtx.Err() != nil {
			a.mu.Unlock()
			cancel()
			a.setDisconnected()
			return
		}
		a.manager = mgr
		a.liveMode = mode
		a.liveVLESS = vlessPlan != nil
		a.cfg = attemptCfg
		a.cancel = cancel
		a.liveCtx = ctx
		a.mu.Unlock()

		err := mgr.Connect(ctx)
		if err == nil {
			if !a.setConnected(mgr) {
				return
			}
			go a.watchStatus(ctx, mgr)
			mgr.StartWatchdog(ctx,
				func() { go a.doWatchdogReconnect() },
				func(reason string) { go a.doTurnFatal(mgr, reason) })
			return
		}
		log.Printf("[Tray] watchdog reconnect attempt %d/%d: %v", attempt, watchdogReconnectAttempts, err)

		terminal := winbridge.IsTerminalConnectError(err)
		retry := !terminal && !errors.Is(err, context.Canceled) && attempt < watchdogReconnectAttempts

		// Одной критической секцией: teardown() уже снял mgr, если пользователь
		// нажал "Отключить" во время попытки; иначе пауза перед следующей
		// попыткой должна стать отменяемой раньше, чем кто-то увидит a.cancel
		// пустым и решит, что отменять нечего.
		a.mu.Lock()
		stopped := a.manager != mgr
		if !stopped {
			a.manager = nil
			a.cancel = nil
			if retry {
				a.cancel = waitCancel
			}
		}
		a.mu.Unlock()
		cancel()

		if stopped || !retry {
			a.setDisconnected()
			a.noteVKRefusal(err, attemptCfg.TURN.VKAccount)
			if winbridge.NeedsVKSignIn(err) && !stopped {
				go a.offerVKSignIn("Не удалось переподключиться", err)
				return
			}
			// Наш сервер не дал доступа: свой аккаунт VK от него не зависит.
			if winbridge.ServerCredsFailed(err) && !stopped {
				go a.offerOwnVKAccount("Не удалось переподключиться", err)
				return
			}
			// «VK не отвечает» и «релеи не возят данные» не терминальные —
			// попытки шли, — но и молча отключаться после них нельзя: пользователь
			// должен знать, что дело в сети, и что TCP до релеев может помочь.
			// Как и отказ VLESS: сервер молчит или подписки нет — молча
			// отключаться нельзя.
			if (terminal || winbridge.IsVKUnreachable(err) || winbridge.IsRelaysCarryNothing(err) ||
				winbridge.IsReserveFailure(err) || winbridge.IsVLESSFailure(err) || winbridge.IsLocalPortBusy(err)) && !stopped {
				go Notify("VPN", "Не удалось переподключиться: "+err.Error(), niifError)
			}
			return
		}
		delay = watchdogReconnectBackoff[attempt-1]
	}
}

// sleepCtx ждёт d; false — если ctx отменили раньше.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// waitForGateway ждёт, пока в таблице маршрутов появится физический дефолтный
// шлюз; false — если ctx отменили раньше. Реконнект без шлюза падает (в
// VPN-режиме — уже на NewRouteManager), так что пробовать до этого незачем.
func waitForGateway(ctx context.Context) bool {
	const poll = 2 * time.Second
	logged := false
	for {
		if gw, _, err := winbridge.DefaultGateway(); err == nil && gw != "" {
			if logged {
				log.Printf("[Tray] Physical gateway is back: %s", gw)
			}
			return true
		}
		if !logged {
			log.Printf("[Tray] No physical gateway — waiting for the network before reconnecting")
			logged = true
		}
		if !sleepCtx(ctx, poll) {
			return false
		}
	}
}

// doTurnFatal вызывается, когда TURN-прокси сообщил, что все воркеры сдались:
// капча не решается, либо звонок умер уже после подключения. Реконнект здесь
// бессмысленен — он уедет в ту же стену, — поэтому просто отключаемся и
// показываем причину.
//
// mgr — тот Manager, чей watchdog вызвал этот колбэк (захвачен в замыкании на
// месте вызова StartWatchdog). Между стартом watchdog-горутины и её срабатыванием
// пользователь (или сам watchdog другим путём — doWatchdogReconnect) мог успеть
// создать новый Manager; в этом случае a.manager уже не mgr, и разрывать текущее
// (другое, возможно рабочее) соединение по устаревшему сигналу нельзя — no-op.
func (a *App) doTurnFatal(mgr *winbridge.Manager, reason string) {
	a.mu.Lock()
	current := a.manager
	a.mu.Unlock()
	if current != mgr {
		log.Printf("[Tray] TURN fatal from a stale manager, ignoring: %s", reason)
		return
	}

	log.Printf("[Tray] TURN fatal: %s", reason)
	err := winbridge.TurnFatalError(reason)
	if a.forgetEndedVKOwnCall(mgr, err) {
		// Не «обновите конфиг»: свою ссылку заменит следующее подключение.
		go Notify("VPN", "Соединение остановлено: "+winbridge.ErrOwnVKCallEnded.Error(), niifError)
		a.doDisconnect()
		return
	}
	a.mu.Lock()
	var used string
	if a.cfg != nil {
		used = a.cfg.TURN.VKAccount
	}
	a.mu.Unlock()
	a.noteVKRefusal(err, used)
	if winbridge.NeedsVKSignIn(err) {
		// VK перестал пускать посреди сессии: тот же вопрос, что при подключении.
		a.doDisconnect()
		go a.offerVKSignIn("Соединение остановлено", err)
		return
	}
	if winbridge.ServerCredsFailed(err) {
		// Наш сервер перестал выдавать доступ посреди сессии (подписка).
		a.doDisconnect()
		go a.offerOwnVKAccount("Соединение остановлено", err)
		return
	}
	go Notify("VPN", "Соединение остановлено: "+turnFatalMessage(reason), niifError)
	a.doDisconnect()
}

// turnFatalMessage переводит причину из turnFatalReason() (сырой err.Error()
// из pkg/proxy, часто на английском) в русский текст для баллуна — теми же
// формулировками, что Connect использует для тех же состояний
// (ReadyStatusAuthRequired/ReadyStatusCallUnavailable, winbridge/tunnel.go),
// чтобы пользователь не видел два разных объяснения одной и той же причины
// в зависимости от того, оборвалось соединение при подключении или посреди
// сессии.
func turnFatalMessage(reason string) string {
	switch err := winbridge.TurnFatalError(reason); {
	case winbridge.NeedsVKSignIn(err), winbridge.NeedsFreshConfig(err), winbridge.ServerCredsFailed(err):
		return err.Error()
	default:
		return "не удалось восстановить соединение: попробуйте переподключиться позже или обновите конфиг"
	}
}

func (a *App) doDisconnect() {
	if a.teardown() {
		a.setDisconnected()
	}
}

// teardown синхронно останавливает активный туннель, если он есть.
// Возвращает true, если была отменена любая активность (туннель или ожидающий
// reconnect), чтобы doDisconnect мог перейти в disconnected-состояние.
func (a *App) teardown() bool {
	a.mu.Lock()
	if a.disconnecting {
		a.mu.Unlock()
		return false
	}
	mgr, cancel := a.manager, a.cancel
	a.manager, a.cancel = nil, nil
	a.disconnecting = true
	a.refreshMenuStatusLocked()
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.disconnecting = false; a.refreshMenuStatusLocked(); a.mu.Unlock() }()
	if cancel != nil {
		cancel()
	}
	if mgr != nil {
		// Retain final counters after disconnection; the next connect resets them.
		st := mgr.Stats()
		mgr.Disconnect()
		a.mu.Lock()
		if st.Connected {
			a.stats = st
		}
		a.stats.Connected = false
		a.mu.Unlock()
	}
	return cancel != nil || mgr != nil
}

func (a *App) doImport() {
	if !a.refreshing.CompareAndSwap(false, true) {
		return
	}
	defer a.refreshing.Store(false)
	// Ссылка из бота, уже скопированная, подставляется сама: шаг с Ctrl+V
	// лишний (Android и iOS тоже читают буфер). Только ссылка нашего сервиса —
	// не любой текст, похожий на токен (connlink.PrefillCandidate).
	prompt, initial := "Вставьте токен из бота или ссылку с конфигом:", importPrefill()
	if initial != "" {
		prompt = "Ссылка из буфера обмена уже вставлена:"
	}
	raw, err := InputDialog("WgKeyBot Импорт", prompt, initial)
	if err != nil {
		log.Printf("[Tray] input dialog error: %v", err)
		return
	}
	if raw == "" {
		return
	}

	fetched, err := winbridge.PrepareImport(raw)
	if err != nil {
		var upg *winbridge.UpgradeRequiredError
		if errors.As(err, &upg) {
			go ShowError("Требуется обновление", upg.Error())
		} else {
			go ShowError("Ошибка импорта", err.Error())
		}
		return
	}

	data := fetched.Config
	if _, err := winbridge.SaveConfig(data); err != nil {
		go ShowError("Ошибка сохранения", err.Error())
		return
	}

	hash := winbridge.ConfigHash(data)
	a.mu.Lock()
	a.settings.AccessToken = fetched.AccessToken
	// Ссылка или сервер без срока — прежний срок к новой сессии не относится.
	a.settings.SubscriptionExpiresAt = fetched.SubscriptionExpiresAt
	// Так же и подписка VLESS: ссылка с конфигом внутри её не несёт, и
	// прежняя уходит до первого обновления конфига.
	if a.settings.SetVLESSSubscriptionURL(fetched.VLESSSubscriptionURL) {
		logVLESSSubscription(fetched.VLESSSubscriptionURL)
		go a.reloadVLESSServers()
	}
	winbridge.FetchVLESSIfMissing(fetched.VLESSSubscriptionURL, "config from the API")
	a.settings.LastConfigHash = hash
	a.noteFetchedLocked()
	winbridge.SaveSettings(a.settings)
	a.refreshMenuStatusLocked()
	a.mu.Unlock()
	a.loadConfigInfo()

	// Импорт при поднятом туннеле раньше только сохранял конфиг: туннель
	// работал на старом, пока его не переподключат вручную.
	if a.applyToLiveTunnel(hash, "Импорт", "Настройки подключения получены, переподключение...") {
		return
	}
	go Notify("Импорт", "Настройки подключения получены", niifInfo)
}

// doUpdate — пункт меню «Обновить конфиг». Подписку VLESS — тоже, тихо: её
// неудача уходит в журнал, известный список остаётся (Android 2eca9dac,
// iOS 37223b0).
func (a *App) doUpdate() {
	a.refreshConfig(true)
	winbridge.RefreshVLESSSubscription(a.settingsSnapshot().VLESSSubscriptionURL(), "the refresh button")
}

// refreshConfig запрашивает конфиг у control plane по сохранённому
// access_token. Ручной вызов (manual) применяет его сразу — с переподключением,
// если туннель поднят, — и отчитывается пользователю. Фоновый только
// сохраняет: живой туннель он не трогает, новый конфиг вступит в силу при
// следующем подключении. В обоих случаях конфиг, совпавший по SHA-256 с
// последним сохранённым, не пересохраняется — раньше ручное обновление рвало
// туннель даже ради того же самого конфига. Ручное при этом всё же
// переподключает туннель, поднятый на более старом конфиге: его могло
// сохранить, не применив, фоновое обновление. Возвращает, чем кончилось:
// «обновить и подключиться» (actionable.go) подключается только с новым
// конфигом.
func (a *App) refreshConfig(manual bool) refreshOutcome {
	if !a.refreshing.CompareAndSwap(false, true) {
		return refreshFailed
	}
	defer a.refreshing.Store(false)
	settings := a.settingsSnapshot()
	if settings.AccessToken == "" {
		if manual {
			go a.offerImport("Обновление конфига", "Сессия не найдена: конфиг ещё не импортирован.")
		}
		return refreshFailed
	}
	fetched, err := winbridge.FetchConfig(settings.AccessToken)
	if errors.Is(err, winbridge.ErrSubscriptionExpired) {
		// Сервер сказал прямо: подписка кончилась — окно состояния скажет
		// «Подписка истекла», пока следующее обновление не принесёт новый срок.
		// Только на этот ответ: прочие 401 о сроке ничего не говорят.
		a.setSubscription(subscription.Expired)
	}
	if err != nil {
		if !manual {
			log.Printf("[Tray] auto-refresh: fetch failed: %v", err)
			a.nextAutoRefresh.Store(time.Now().Add(autoRefreshRetry).Unix())
			return refreshFailed
		}
		go a.explainRefreshError(err)
		return refreshFailed
	}

	data := fetched.Config
	// Срок — при любом ответе с ним, и при совпавшем конфиге тоже: продление
	// подписки конфиг не меняет.
	if fetched.SubscriptionExpiresAt != "" {
		a.setSubscription(fetched.SubscriptionExpiresAt)
	}
	// Адрес подписки VLESS — тоже при любом ответе: каждый говорит о нём
	// заново, и ответ без него адрес убирает. Копии подписки ещё нет —
	// качается сейчас (Android 503ec9ab).
	a.setVLESSSubscription(fetched.VLESSSubscriptionURL)
	winbridge.FetchVLESSIfMissing(fetched.VLESSSubscriptionURL, "config from the API")
	hash := winbridge.ConfigHash(data)
	if hash == settings.LastConfigHash {
		a.mu.Lock()
		a.noteFetchedLocked()
		winbridge.SaveSettings(a.settings)
		a.mu.Unlock()
		if !manual {
			log.Printf("[Tray] auto-refresh: config unchanged")
			return refreshUnchanged
		}
		// Сохранённый конфиг совпал, но фоновое обновление могло сохранить его,
		// не применив: туннель тогда работает на старом. Ручное обновление
		// сравнивает с тем, на котором он поднят, — как и дашборд, который в
		// этот момент пишет «есть обновление».
		if a.applyToLiveTunnel(hash, "Обновление", "Конфиг обновлён, переподключение...") {
			return refreshUnchanged
		}
		go Notify("Обновление", "Конфиг актуален", niifInfo)
		return refreshUnchanged
	}

	if _, err := winbridge.SaveConfig(data); err != nil {
		if manual {
			go ShowError("Ошибка сохранения", err.Error())
		} else {
			log.Printf("[Tray] auto-refresh: save failed: %v", err)
		}
		return refreshFailed
	}
	a.mu.Lock()
	a.settings.LastConfigHash = hash
	a.noteFetchedLocked()
	winbridge.SaveSettings(a.settings)
	a.mu.Unlock()
	a.loadConfigInfo()

	if !manual {
		log.Printf("[Tray] auto-refresh: new config saved, applies on next connect")
		return refreshChanged
	}

	// Если VPN активен — переподключаемся на свежий конфиг.
	if a.applyToLiveTunnel(hash, "Обновление", "Конфиг обновлён, переподключение...") {
		return refreshChanged
	}
	go Notify("Обновление", "Конфиг обновлён", niifInfo)
	return refreshChanged
}

// noteFetchedLocked отмечает, что конфиг только что получен этой версией: от
// этого момента отсчитывается фоновое обновление (LastRefresh), и при
// следующем запуске она его сразу не запрашивает (ConfigFetchedByVersion,
// autorefresh.NewVersion). Под a.mu; сохраняет вызывающий.
func (a *App) noteFetchedLocked() {
	a.settings.LastRefresh = time.Now()
	a.settings.ConfigFetchedByVersion = Version
}

// setSubscription сохраняет срок подписки (pkg/subscription) в settings.json.
func (a *App) setSubscription(raw string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.settings.SubscriptionExpiresAt == raw {
		return
	}
	a.settings.SubscriptionExpiresAt = raw
	winbridge.SaveSettings(a.settings)
	a.refreshMenuStatusLocked()
}

// setVLESSSubscription сохраняет адрес подписки VLESS (winbridge/vless.go) из
// ответа API в settings.json, под DPAPI; "" — убирает.
func (a *App) setVLESSSubscription(url string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.settings.SetVLESSSubscriptionURL(url) {
		winbridge.SaveSettings(a.settings)
		logVLESSSubscription(url)
		// Другая подписка — другой список (Android 2eca9dac).
		go a.reloadVLESSServers()
	}
}

// logVLESSSubscription отмечает в журнале, что адрес подписки VLESS сменился, —
// без самого адреса: его путь называет пользователя.
func logVLESSSubscription(url string) {
	if url == "" {
		log.Printf("[Tray] VLESS subscription: none in the API's answer")
	} else {
		log.Printf("[Tray] VLESS subscription: address from the API saved")
	}
}

// applyToLiveTunnel переподключает поднятый туннель, если он работает не на
// конфиге с хешем hash, и сообщает об этом пользователю (title, note). Возвращает
// true, если переподключение было.
func (a *App) applyToLiveTunnel(hash, title, note string) bool {
	a.mu.Lock()
	// Подключению по VLESS конфиг WireGuard ни к чему: рвать его незачем.
	stale := a.manager != nil && !a.liveVLESS && a.activeConfigHash != hash
	a.mu.Unlock()
	if !stale {
		return false
	}
	go Notify(title, note, niifInfo)
	a.teardown()
	a.doConnect()
	return true
}

// maybeAutoRefresh запускает фоновое обновление конфига, когда с последнего
// прошло autorefresh.Interval. Только через поднятый туннель — есть рукопожатие:
// control plane снаружи туннеля может быть заблокирован, а без рукопожатия
// запрос ушёл бы в ещё не работающий туннель и отвалился бы по таймауту. В
// режиме VPN запрос и так идёт в wintun, в режиме SOCKS — через netstack
// туннеля (winbridge.SetOurTunnelState). Здесь же — повтор запроса новой
// версии, не прошедшего мимо туннеля (refreshForNewVersion). Вызывается из
// цикла опроса статуса, то есть только пока туннель поднят.
func (a *App) maybeAutoRefresh(st winbridge.TunnelStats) {
	settings := a.settingsSnapshot()
	if settings.AccessToken == "" || st.LastHandshake.IsZero() || a.refreshing.Load() {
		return
	}
	if a.newVersionRetry.CompareAndSwap(true, false) &&
		!settings.AutoRefreshDisabled && settings.ConfigFetchedByVersion != Version {
		log.Printf("[Tray] version %s: fetching the config again, through the tunnel", Version)
		go a.refreshConfig(false)
		return
	}
	now := time.Now()
	switch autorefresh.Of(autorefresh.Policy{
		Enabled:         !settings.AutoRefreshDisabled,
		FetchedBy:       settings.ConfigFetchedByVersion,
		Current:         Version,
		NewVersionTried: a.newVersionTried.Load(),
		SinceLast:       now.Sub(settings.LastRefresh),
		Connected:       true,
	}) {
	case autorefresh.NewVersion:
		// Автообновление включили уже после запуска: попытка этой версии —
		// сейчас, через туннель.
		if !a.newVersionTried.Swap(true) {
			log.Printf("[Tray] config not fetched by version %s yet: fetching it through the tunnel", Version)
			go a.refreshConfig(false)
		}
	case autorefresh.Now:
		if now.Unix() < a.nextAutoRefresh.Load() {
			return
		}
		// Ставится до запуска: пока запрос идёт, следующий тик не должен завести
		// второй, а после успеха отсчёт ведётся уже от LastRefresh.
		a.nextAutoRefresh.Store(now.Add(autoRefreshRetry).Unix())
		go a.refreshConfig(false)
	}
}

// refreshForNewVersion — первый запуск версии, которая конфиг ещё не получала
// (autorefresh.NewVersion): один фоновый запрос сразу, в любом состоянии
// туннеля. Сервер так сразу узнаёт новую версию (X-App-Version), а она
// работает с текущим конфигом сервера, не дожидаясь 12 часов и подключения
// (Android b2d1d329). Как всякое фоновое обновление: поднятый туннель не
// переподключается, ошибка не показывается. Не вышло мимо туннеля — повтор
// через него, когда он поднимется (maybeAutoRefresh); через туннель — при
// следующем запуске.
func (a *App) refreshForNewVersion() {
	settings := a.settingsSnapshot()
	if settings.AccessToken == "" {
		return
	}
	live := a.tunnelLive()
	due := autorefresh.Of(autorefresh.Policy{
		Enabled:         !settings.AutoRefreshDisabled,
		FetchedBy:       settings.ConfigFetchedByVersion,
		Current:         Version,
		NewVersionTried: a.newVersionTried.Load(),
		SinceLast:       time.Since(settings.LastRefresh),
		Connected:       live,
	})
	if due != autorefresh.NewVersion || a.newVersionTried.Swap(true) {
		return
	}
	log.Printf("[Tray] config not fetched by version %s yet: fetching it", Version)
	if a.refreshConfig(false) == refreshFailed && !live {
		a.newVersionRetry.Store(true)
	}
}

// tunnelLive — туннель поднят (не поднимается и не снимается): запрос к API
// идёт через него.
func (a *App) tunnelLive() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.manager != nil && !a.connecting && !a.disconnecting
}

// ── Status monitoring ──────────────────────────────────────────────────────────

// Each watcher belongs to one manager and exits on cancellation. The UI reads
// only the cached snapshot, so a slow UAPI/network operation cannot freeze it.
func (a *App) watchStatus(ctx context.Context, mgr *winbridge.Manager) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	networkTick := 0
	// conflictAlerted — уведомление о втором устройстве уже показано: одно на
	// конфликт, а не на каждый опрос; кончился конфликт — следующий скажется
	// снова.
	conflictAlerted := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if ctx.Err() != nil {
			return
		}
		st := mgr.Stats()
		a.mu.Lock()
		if a.manager != mgr || ctx.Err() != nil {
			a.mu.Unlock()
			return
		}
		a.stats = st
		connAt, settings := a.connectedAt, a.settings
		systray.SetTooltip(buildTooltip(time.Since(connAt), st, settings))
		// Под тем же замком, что и проверка a.manager выше: отключение,
		// пришедшее следом, поставит свою иконку уже после этой.
		if troubled := linkTroubled(st, connAt, settings.SubscriptionExpiresAt, time.Now()); troubled != a.iconTroubled {
			a.iconTroubled = troubled
			if troubled {
				systray.SetIcon(assets.IconTroubled())
			} else {
				systray.SetIcon(assets.IconConnected())
			}
		}
		a.refreshMenuStatusLocked()
		a.mu.Unlock()
		a.noteHandshake(mgr, st)
		switch {
		case st.OnAnotherDevice() && !conflictAlerted:
			conflictAlerted = true
			log.Printf("[Tray] the config looks to be up on another device too")
			go Notify(winbridge.PeerConflictTitle, winbridge.PeerConflictText, niifWarning)
		case !st.OnAnotherDevice() && conflictAlerted:
			conflictAlerted = false
		}
		a.maybeAutoRefresh(st)
		networkTick++
		if networkTick%5 != 0 {
			continue
		}
		if url := mgr.PendingCaptchaURL(); url != "" && !a.solvingCaptcha.Swap(true) {
			go func() {
				defer a.solvingCaptcha.Store(false)
				a.handleCaptcha(ctx, mgr, url)
			}()
		}
		mgr.CheckNetworkChange()
	}
}

// buildTooltip формирует понятную обычному пользователю подсказку для иконки.
func buildTooltip(uptime time.Duration, st winbridge.TunnelStats, settings winbridge.AppSettings) string {
	if !st.Connected {
		return "Отключено"
	}

	header := "Защита включена"
	if settings.Mode == winbridge.ModeSOCKS {
		header = fmt.Sprintf("SOCKS прокси 127.0.0.1:%d", settings.SocksPort)
	}
	// Если рукопожатия не было дольше 3 минут — связь с сервером потеряна. А
	// если сеть есть, но релеи по ней молчат, — так и сказать: туннель тут ни
	// при чём, ждём ответа релеев. Слова — те же, что в окне состояния и в
	// меню (classifyLink).
	switch state := classifyLink(st, time.Now()); state {
	case linkUp:
	case linkRelaysSilent:
		header = state.label() + ", ждём ответа"
	default:
		header = state.label()
	}

	if st.ReserveMode {
		header += " · резервный режим"
	}
	line2 := "В сети: " + formatDuration(uptime)
	if st.VLESS && st.VLESSServer != "" {
		// Подсказка Windows — до 127 символов: имя сервера короче.
		line2 = "VLESS: " + clipRunes(st.VLESSServer, 24) + " · " + line2
	}
	line3 := fmt.Sprintf("↓ %s  ↑ %s",
		humanBytes(st.RxBytes), humanBytes(st.TxBytes))

	return header + "\n" + line2 + "\n" + line3
}

// humanBytes форматирует размер в привычных пользователю единицах.
func humanBytes(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f ГБ", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f МБ", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f КБ", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d Б", b)
	}
}

func (a *App) handleCaptcha(ctx context.Context, mgr *winbridge.Manager, url string) {
	log.Printf("[Tray] Captcha required during operation")
	token, err := winbridge.SolveCaptchaProxy(ctx, url)
	if err != nil {
		log.Printf("[Tray] Captcha solve error: %v", err)
		return
	}
	mgr.SolveCaptcha(token)
}

// ── UI state ───────────────────────────────────────────────────────────────────

func (a *App) setConnecting() {
	a.mu.Lock()
	a.stats = winbridge.TunnelStats{}
	a.mu.Unlock()
	a.cancelBlink()
	systray.SetIcon(assets.IconConnecting())
	systray.SetTooltip("Подключение…")
	a.refreshMenuStatus()
	a.mConnect.Disable()
	a.mDisconnect.Enable()

	done := make(chan struct{})
	a.blinkMu.Lock()
	a.stopBlink = func() { close(done) }
	a.blinkMu.Unlock()
	go func() {
		ticker := time.NewTicker(600 * time.Millisecond)
		defer ticker.Stop()
		on := true
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if on {
					systray.SetIcon(assets.IconConnectingDim())
				} else {
					systray.SetIcon(assets.IconConnecting())
				}
				on = !on
			}
		}
	}()
}

func (a *App) setConnected(mgr *winbridge.Manager) bool {
	server := mgr.VLESSServer()
	defer func() { go a.refreshVLESSMenu() }()
	a.mu.Lock()
	if a.manager != mgr || a.exiting.Load() {
		a.mu.Unlock()
		return false
	}
	a.connectedAt = time.Now()
	a.stats = winbridge.TunnelStats{Connected: true, VLESS: server != "", VLESSServer: server}
	if server != "" {
		// Проба через сервер только что прошла.
		a.stats.LastHandshake = time.Now()
	}
	settings := a.settings
	defer a.mu.Unlock()
	a.cancelBlink()
	systray.SetIcon(assets.IconConnected())
	a.iconTroubled = false
	if settings.Mode == winbridge.ModeSOCKS {
		addr := fmt.Sprintf("127.0.0.1:%d", settings.SocksPort)
		systray.SetTooltip("SOCKS прокси " + addr)
		go Notify("SOCKS прокси", "Запущен на "+addr+vlessNote(server), niifInfo)
	} else {
		systray.SetTooltip("Защита включена")
		go Notify("VPN", "Подключено"+vlessNote(server), niifInfo)
	}
	a.mConnect.Disable()
	a.mDisconnect.Enable()
	a.refreshMenuStatusLocked()
	return true
}

func (a *App) setDisconnected() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.manager != nil {
		return
	}
	a.cancelBlink()
	systray.SetIcon(assets.IconDisconnected())
	systray.SetTooltip("Отключено")
	a.mConnect.Enable()
	a.mDisconnect.Disable()
	a.refreshMenuStatusLocked()
	go Notify("VPN", "Отключено", niifInfo)
	go a.refreshVLESSMenu()
}

// vlessNote — к уведомлению о подключении по VLESS: на каком сервере.
func vlessNote(server string) string {
	if server == "" {
		return ""
	}
	return " · VLESS, " + server
}

func (a *App) cancelBlink() {
	a.blinkMu.Lock()
	defer a.blinkMu.Unlock()
	if a.stopBlink != nil {
		a.stopBlink()
		a.stopBlink = nil
	}
}

// ── Config ─────────────────────────────────────────────────────────────────────

// resolveConfig возвращает путь к единственному конфигу. Выбора между
// несколькими конфигами нет — приложение хранит ровно один.
func (a *App) resolveConfig() (string, error) {
	path := winbridge.DefaultConfigPath()
	if _, err := os.Stat(path); err == nil {
		return path, nil
	}

	// Миграция: старые сборки хранили конфиг под именем по токену.
	// Если новый config.wgkbot ещё не создан, берём первый найденный.
	if configs, _ := winbridge.ListConfigs(); len(configs) > 0 {
		return configs[0], nil
	}

	return "", fmt.Errorf(
		"Конфиг не найден.\n\nИспользуйте «Импорт токена...» чтобы добавить конфиг.",
	)
}

func formatDuration(d time.Duration) string {
	m := int(d.Minutes())
	if m < 1 {
		return "<1м"
	}
	h := m / 60
	m = m % 60
	if h > 0 {
		return fmt.Sprintf("%dч%02dм", h, m)
	}
	return fmt.Sprintf("%dм", m)
}
