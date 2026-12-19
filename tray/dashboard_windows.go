//go:build windows

package tray

import (
	"fmt"
	"log"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/wgkeybot/windows/pkg/subscription"
	"github.com/wgkeybot/windows/winbridge"
)

const (
	idConnect = 100 + iota
	idDisconnect
	idVPN
	idSOCKS
	idImport
	idRefresh
	idAutoConnect
	idAutoRefresh
	idCheckUpdate
	idExpert
	idWhitelists
	idVLESS
	idServer
	idLoadServers
	idAction
	idCopySocks
)

// Главное окно, в единицах 96 dpi: высота без группы «Способ подключения»,
// место группы и на сколько с ней сдвинуто всё, что ниже. С группой окно —
// 674: на экране высотой 768 оно помещается вместе с заголовком.
const (
	dashboardWidth  = 660
	dashboardHeight = 586
	pickerTop       = 164
	pickerHeight    = 76
	pickerShift     = pickerHeight + 12
)

// dashAction — что сейчас делает главная кнопка окна. Она одна: «Подключить»
// и «Отключить» никогда не нужны разом, а без конфига подключать нечего.
type dashAction int

const (
	actionNone       dashAction = iota // ждать: кнопка неактивна
	actionImport                       // конфига нет: импорт токена
	actionConnect                      // подключить
	actionCancel                       // отменить идущее подключение или ожидание
	actionDisconnect                   // отключить
)

// Подсказка под состоянием, когда подключать нечего.
const noConfigHint = "Конфига ещё нет. Импортируйте токен из бота, чтобы подключиться."

// Stats are sampled off the window's message thread. Config keys and tokens
// are never included in display text.
type dashboardSnapshot struct {
	status, hint, config, configNote, received, sent, total, session string
	busy, canConnect, canDisconnect, refreshing, checkingUpdate      bool
	// switching — подключение или отключение идёт: режим сейчас не сменить.
	switching bool
	// trafficTitle — заголовок блока трафика: WireGuard или VLESS.
	trafficTitle string
	// tone — цвет строки состояния: серый без туннеля, янтарный в пути,
	// зелёный на связи, коралловый, когда нужен взгляд пользователя.
	tone tone
	// action и actionLabel — главная кнопка окна.
	action      dashAction
	actionLabel string
	// socksAddr — адрес локального прокси в режиме SOCKS5, иначе "".
	socksAddr string
	// serversInSlot — на месте сведений о конфиге окно показывает список
	// серверов VLESS (vlessDashboardLocked).
	serversInSlot bool
	// picker — группа «Способ подключения» (vless_menu.go).
	picker   vlessPicker
	settings winbridge.AppSettings
}

func (a *App) loadConfigInfo() {
	path, err := a.resolveConfig()
	var cfg *winbridge.TunnelConfig
	if err == nil {
		cfg, err = winbridge.ParseEncryptedConfig(path)
	}
	a.mu.Lock()
	a.savedConfig = cfg
	a.configError = ""
	if err != nil {
		a.configError = "Конфиг недоступен. Импортируйте токен для подключения."
	}
	a.mu.Unlock()
	// У нового конфига резервного режима может не быть — или он появился.
	a.refreshConnectionModeMenu()
}

func (a *App) dashboardSnapshot() dashboardSnapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := dashboardSnapshot{settings: a.settings, busy: a.manager != nil || a.connecting || a.disconnecting,
		canDisconnect: a.cancel != nil, refreshing: a.refreshing.Load(), checkingUpdate: a.checkingUpdate.Load()}
	s.canConnect = !s.busy && !s.refreshing && a.savedConfig != nil
	s.switching = a.connecting || a.disconnecting
	s.status, s.tone = "Отключено", toneDim
	s.hint = "VPN направляет системный трафик по маршрутам конфига."
	if a.settings.Mode == winbridge.ModeSOCKS {
		s.hint = fmt.Sprintf("SOCKS5 · 127.0.0.1:%d · настройте прокси в нужном приложении.", a.settings.SocksPort)
	}
	modeHint := s.hint
	s.session = "Трафик текущего соединения · сброс при подключении"
	if a.disconnecting {
		s.status, s.tone = "Отключение…", toneAmber
	} else if a.connecting {
		s.status, s.tone = "Подключение…", toneAmber
	} else if a.manager != nil && a.stats.Connected {
		s.status, s.tone = "Подключено", toneAmber
		switch state := classifyLink(a.stats, time.Now()); state {
		case linkUp:
			s.tone = toneGreen
		case linkOtherDevice:
			s.tone = toneCoral
			s.status = state.label()
			s.hint = winbridge.PeerConflictText
		case linkRelaysSilent:
			// Сеть есть, а релеи по ней молчат: виновата сеть до релеев, не
			// туннель (winbridge.TunnelStats.RelaysSilent).
			s.tone = toneCoral
			s.status = state.label()
			s.hint = "Сеть подключена, но релеи по ней не отвечают. Продолжаем попытки и подключимся, как только ответят."
		default:
			s.status = state.label()
		}
		s.session = "В сети: " + formatDuration(time.Since(a.connectedAt)) + " · трафик текущего соединения"
	} else if a.stats.RxBytes != 0 || a.stats.TxBytes != 0 {
		s.session = "Трафик последнего соединения · сброс при подключении"
	}
	s.received, s.sent = humanBytes(a.stats.RxBytes), humanBytes(a.stats.TxBytes)
	s.total = humanBytes(a.stats.RxBytes + a.stats.TxBytes)
	cfg := a.savedConfig
	s.configNote = "Сохранённый конфиг"
	if a.manager != nil && a.cfg != nil {
		cfg = a.cfg
		s.configNote = "Активный конфиг"
		if a.expertActive {
			s.configNote += " · режим эксперта"
		}
		if winbridge.RelaysOverTCP(a.cfg) {
			s.configNote += " · до релеев по TCP"
		}
		// Windows не дала поставить фильтры (winbridge.TunnelStats.Unfiltered).
		if a.stats.Unfiltered {
			s.configNote += " · DNS идёт и мимо VPN"
		}
		if a.activeConfigHash != a.settings.LastConfigHash {
			s.configNote += " · есть обновление для следующего подключения"
		}
	}
	// Резервный режим — в заметке у конфига и в подсказке (reserve.go).
	a.reserveDashboard(&s, modeHint)
	if cfg == nil {
		s.config = a.configError
	} else {
		endpoint := cfg.Endpoint
		if cfg.TURN.PeerAddr != "" {
			endpoint = cfg.TURN.PeerAddr
		}
		s.config = fmt.Sprintf("Сервер: %s\r\nАдрес: %s\r\nDNS: %s · MTU: %d\r\nМаршруты: %s",
			endpoint, strings.Join(cfg.Address, ", "), strings.Join(cfg.DNS, ", "), cfg.MTU, strings.Join(cfg.AllowedIPs, ", "))
		var checked []string
		if !a.settings.LastRefresh.IsZero() {
			checked = append(checked, "Проверен: "+a.settings.LastRefresh.Local().Format("02.01.2006 15:04"))
		}
		// Срок подписки, как его выдал сервер при импорте и последнем
		// обновлении (Android 801d3777): на одной строке с проверкой, чтобы
		// блок не вырос.
		if line := subscription.Line(a.settings.SubscriptionExpiresAt, time.Now(), time.Local); line != "" {
			checked = append(checked, line)
		}
		// Вход в VK (vkaccount.go): со своим аккаунтом без него с 2026-12-02
		// не подключиться; гостем VK Teams и с нашим сервером (vkaccess.go) он
		// не нужен, и строка — о способе. По сохранённому полю, без DPAPI на
		// каждом опросе окна.
		if a.settings.CredsFromServer() {
			checked = append(checked, "Доступ к VK: наш сервер")
		} else if !a.settings.CredsAsVKAccount() {
			checked = append(checked, "Доступ к VK: гость VK Teams")
		} else if a.settings.VKAccount != "" {
			checked = append(checked, "Вход в VK выполнен")
		} else {
			checked = append(checked, "Нет входа в VK")
		}
		if len(checked) > 0 {
			s.config += "\r\n" + strings.Join(checked, " · ")
		}
	}
	s.trafficTitle = "Трафик WireGuard"
	// По VLESS — свой блок: сервер подписки вместо конфига WireGuard.
	a.vlessDashboardLocked(&s, modeHint)
	s.picker = a.vlessPickerLocked()
	if a.settings.Mode == winbridge.ModeSOCKS {
		s.socksAddr = fmt.Sprintf("127.0.0.1:%d", a.settings.SocksPort)
	}
	// Главная кнопка.
	switch {
	case a.disconnecting:
		s.actionLabel = "Отключение…"
	case a.connecting && s.canDisconnect:
		s.action, s.actionLabel = actionCancel, "Отмена"
	case a.connecting:
		s.actionLabel = "Подключение…"
	case a.manager != nil:
		s.action, s.actionLabel = actionDisconnect, "Отключить"
	case s.canDisconnect:
		// Туннеля нет, а отменять есть что: ждём повторного подключения.
		s.action, s.actionLabel = actionCancel, "Отмена"
		s.status, s.tone = "Переподключение…", toneAmber
	case s.refreshing:
		s.actionLabel = "Обработка…"
	case a.savedConfig == nil:
		s.action, s.actionLabel = actionImport, "Импорт токена…"
		// Туннеля нет, и важнее этого сказать нечего.
		s.hint = noConfigHint
	default:
		s.action, s.actionLabel = actionConnect, "Подключить"
	}
	return s
}

func (a *App) runDashboard() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w, err := newNativeWindow("WgKeyBot", dashboardWidth, dashboardHeight, 0)
	if err != nil {
		log.Printf("[UI] dashboard: %v", err)
		go ShowError("WgKeyBot", "Не удалось открыть главное окно. Приложение доступно в трее.")
		return
	}
	defer w.dispose()
	a.dashboard.Store(w.hwnd)
	defer a.dashboard.Store(0)
	if a.exiting.Load() {
		return
	}
	dim := func(c *nativeControl) *nativeControl {
		c.tone = toneDim
		return c
	}

	w.label("WgKeyBot", 24, 12, 112, 32, fontTitle)
	dim(w.label("v"+Version, 140, 23, 200, 18, fontMono))
	checkUpdate := w.add("BUTTON", "Проверить обновление", wsTabstop, idCheckUpdate, 444, 14, 192, 28, 0)

	// Состояние и главная кнопка: одна на всё, что сейчас можно сделать с
	// подключением (dashAction). Под ними — пояснение к состоянию.
	w.add("BUTTON", "", bsGroupbox, 0, 24, 56, 612, 96, 0)
	status := w.label("● Отключено", 40, 72, 388, 28, fontValue)
	status.tone = toneDim
	action := w.add("BUTTON", "Подключить", bsPushbutton|wsTabstop|wsGroup, idAction, 440, 68, 180, 38, 0)
	action.big = true
	hint := dim(w.label("", 40, 108, 580, 36, fontBody))

	// «Способ подключения» — то же, что подменю трея «Способ подключения»
	// (vless_menu.go): группа есть только при подписке VLESS, и всё, что
	// ниже, тогда сдвинуто на pickerShift. Вторая строка плашки говорит, что
	// это за способ. Список серверов VLESS — ниже, на месте сведений о
	// конфиге WireGuard: при VLESS они не нужны.
	wayBox := w.add("BUTTON", protocolMenuTitle, bsGroupbox, 0, 24, pickerTop, 612, pickerHeight, 0)
	whitelists := w.add("BUTTON", "&Белые списки\nWireGuard через релеи VK", bsRadiobutton|wsTabstop|wsGroup, idWhitelists, 40, 182, 286, 46, 0)
	vlessWay := w.add("BUTTON", "&Стандартный VPN\nVLESS через сервер подписки", bsRadiobutton|wsTabstop, idVLESS, 334, 182, 286, 46, 0)
	for _, c := range []*nativeControl{wayBox, whitelists, vlessWay} {
		c.show(false)
	}
	belowPicker := len(w.controls)

	// «Режим работы» — VPN или SOCKS (в меню трея — «Режим»): «Режимом
	// подключения» трей называет «Основной»/«Резервный» (reserve.go). Справа
	// — адрес прокси и кнопка, которая его копирует.
	w.add("BUTTON", "Режим работы", bsGroupbox, 0, 24, 164, 612, 64, 0)
	vpn := w.add("BUTTON", "&VPN", bsRadiobutton|wsTabstop|wsGroup, idVPN, 40, 182, 110, 32, 0)
	socks := w.add("BUTTON", "SOCKS5 &прокси", bsRadiobutton|wsTabstop, idSOCKS, 158, 182, 170, 32, 0)
	modeNote := dim(w.add("STATIC", "", 0x80|0x4000, 0, 344, 190, 146, 18, fontMono))
	copySocks := w.add("BUTTON", "Копировать", wsTabstop, idCopySocks, 500, 182, 120, 32, 0)

	trafficBox := w.add("BUTTON", "Трафик WireGuard", bsGroupbox, 0, 24, 240, 612, 94, 0)
	dim(w.label("↓ ПОЛУЧЕНО", 40, 255, 180, 16, fontCaption))
	dim(w.label("↑ ОТПРАВЛЕНО", 240, 255, 180, 16, fontCaption))
	dim(w.label("Σ ВСЕГО", 440, 255, 180, 16, fontCaption))
	rx := w.label("0 Б", 40, 272, 190, 26, fontValue)
	tx := w.label("0 Б", 240, 272, 190, 26, fontValue)
	total := w.label("0 Б", 440, 272, 180, 26, fontValue)
	total.tone = toneAqua
	session := dim(w.label("", 40, 302, 580, 20, fontBody))

	// SS_ENDELLIPSIS: заметка в одну строку.
	note := dim(w.add("STATIC", "Сохранённый конфиг", 0x80|0x4000, 0, 24, 346, 612, 20, fontBody))
	// «Загрузить список серверов» — в строке заметки, пока списка нет.
	loadServers := w.add("BUTTON", serverLoadItem, wsTabstop, idLoadServers, 420, 338, 216, 30, 0)
	loadServers.show(false)
	// Read-only edit gives long config values scrolling and standard copy support.
	config := w.add("EDIT", "", 0x00200000|0x0800|0x0004|0x0040|wsTabstop, 0, 24, 372, 612, 106, 0)
	// Список серверов VLESS — на том же месте (serversInSlot): четыре строки.
	// Щелчок выбирает сервер, двойной — ещё и подключает.
	server := w.add("LISTBOX", "", wsTabstop, idServer, 24, 372, 612, 4*listRowHeight+2, 0)
	server.numbered = true
	server.show(false)
	importButton := w.add("BUTTON", "&Импорт токена…", wsTabstop, idImport, 24, 488, 190, 32, 0)
	refresh := w.add("BUTTON", "Обновить конфиг", wsTabstop, idRefresh, 222, 488, 190, 32, 0)
	expert := w.add("BUTTON", "Режим эксперта…", wsTabstop, idExpert, 420, 488, 216, 32, 0)
	autoConnect := w.add("BUTTON", "Подключаться при запуске", bsCheckbox|wsTabstop, idAutoConnect, 24, 528, 300, 28, 0)
	autoRefresh := w.add("BUTTON", "Автообновление конфига", bsCheckbox|wsTabstop, idAutoRefresh, 338, 528, 298, 28, 0)
	dim(w.label("Закрытие окна сворачивает приложение в трей. Выход через меню трея.", 24, 560, 612, 18, fontBody))

	// baseY — места без группы «Способ подключения».
	lower := w.controls[belowPicker:]
	baseY := make([]int, len(lower))
	for i, c := range lower {
		baseY[i] = c.y
	}
	pickerShown := false
	importShown := true
	animate := motionAllowed()
	// shown — что сейчас в списке серверов и какой отмечен; после выбора
	// пользователя отметку до holdUntil не трогаем: настройки его ещё пишут.
	var shown []string
	shownCurrent := -1
	var holdUntil time.Time
	// current — что главная кнопка делает сейчас (по последнему опросу);
	// copied — до какого времени кнопка копирования говорит «Скопировано».
	current, socksAddr := actionNone, ""
	var copied time.Time
	act := func() func() {
		switch current {
		case actionImport:
			return func() { go a.doImport() }
		case actionConnect:
			return func() { go a.doConnect() }
		case actionCancel, actionDisconnect:
			return func() { go a.doDisconnect() }
		}
		return nil
	}
	dispatch := func(action func()) {
		select {
		case a.actions <- action:
		default:
		}
	}
	w.selected = func(id int) {
		if i := server.selection(); id == idServer && i >= 0 && i < len(shown) {
			name := shown[i]
			shownCurrent, holdUntil = i, time.Now().Add(1500*time.Millisecond)
			dispatch(func() { go a.doChooseServerLabel(name) })
		}
	}
	// Двойной щелчок по серверу: выбрать (это сделал первый щелчок) и
	// подключиться, если сейчас это и есть действие главной кнопки.
	w.activated = func(id int) {
		if id == idServer && current == actionConnect {
			dispatch(func() { go a.doConnect() })
		}
	}
	w.close = func() { pShowWindow.Call(w.hwnd, 0) }
	w.command = func(id int) {
		if id == 2 {
			w.close()
			return
		}
		var action func()
		switch id {
		case idAction:
			action = act()
		case idCopySocks:
			if socksAddr != "" && setClipboardText(w.hwnd, socksAddr) {
				copied = time.Now().Add(1500 * time.Millisecond)
			}
		case idVPN:
			action = func() { a.doSetMode(winbridge.ModeVPN) }
		case idSOCKS:
			action = func() { a.doSetMode(winbridge.ModeSOCKS) }
		case idImport:
			action = func() { go a.doImport() }
		case idRefresh:
			action = func() { go a.doUpdate() }
		case idAutoConnect:
			action = a.doAutoConnectToggle
		case idAutoRefresh:
			action = a.doAutoRefreshToggle
		case idCheckUpdate:
			action = func() { go a.doCheckUpdate() }
		case idExpert:
			action = a.openExpert
		case idWhitelists:
			action = func() { go a.doSetProtocol(winbridge.ProtocolWhitelists) }
		case idVLESS:
			action = func() { go a.doSetProtocol(winbridge.ProtocolVLESS) }
		case idLoadServers:
			action = func() { go a.loadVLESSServers() }
		}
		if action != nil {
			dispatch(action)
		}
	}
	w.tick = func() {
		s := a.dashboardSnapshot()
		// Пока состояние «в пути», точка мигает: видно, что окно не зависло.
		dot := "● "
		if s.tone == toneAmber && animate && time.Now().UnixMilli()/500%2 == 1 {
			dot = "○ "
		}
		status.setText(dot + s.status)
		status.setTone(s.tone)
		current, socksAddr = s.action, s.socksAddr
		action.setText(s.actionLabel)
		action.enable(s.action != actionNone)
		action.setVariant(map[dashAction]int{actionImport: variantAccent, actionConnect: variantPrimary,
			actionCancel: variantWarn, actionDisconnect: variantDanger}[s.action])
		// Справа от режима: адрес прокси и его копирование.
		copySocks.show(s.socksAddr != "")
		if s.socksAddr != "" {
			modeNote.setText(s.socksAddr)
			modeNote.setTone(toneAqua)
		} else {
			modeNote.setText("")
		}
		if time.Now().Before(copied) {
			copySocks.setText("Скопировано")
		} else {
			copySocks.setText("Копировать")
		}
		hint.setText(s.hint)
		note.setText(s.configNote)
		trafficBox.setText(s.trafficTitle)
		config.setText(s.config)
		rx.setText(s.received)
		tx.setText(s.sent)
		total.setText(s.total)
		session.setText(s.session)

		p := s.picker
		known := len(p.servers) > 0
		if p.offered != pickerShown {
			pickerShown = p.offered
			shift := 0
			if pickerShown {
				shift = pickerShift
			}
			for i, c := range lower {
				c.y = baseY[i] + shift
			}
			w.layout()
			w.resize(dashboardWidth, dashboardHeight+shift)
		}
		wayBox.show(p.offered)
		whitelists.show(p.offered)
		vlessWay.show(p.offered)
		if p.wayLocked {
			wayBox.setText(protocolLockedTitle)
		} else {
			wayBox.setText(protocolMenuTitle)
		}
		whitelists.check(!p.vless)
		vlessWay.check(p.vless)
		whitelists.enable(!p.wayLocked)
		vlessWay.enable(!p.wayLocked)
		// Без списка серверов при VLESS — кнопка его загрузки в строке заметки.
		load := p.offered && p.vless && !known && !s.serversInSlot
		loadServers.show(load)
		if width := map[bool]int{true: 388, false: 612}[load]; note.width != width {
			note.width = width
			w.layout()
		}
		loadServers.enable(!p.loading)
		if p.loading {
			loadServers.setText(serverLoading)
		} else {
			loadServers.setText(serverLoadItem)
		}
		// Список серверов — на месте сведений о конфиге.
		config.show(!s.serversInSlot)
		server.show(s.serversInSlot)
		sameList := slices.Equal(shown, p.servers)
		// Выбор пользователя ещё в пути (или идёт смена сервера): отметку
		// оставляем его, пока список тот же.
		held := sameList && (time.Now().Before(holdUntil) || p.serverLocked)
		if !sameList || (shownCurrent != p.current && !held) {
			server.setItems(p.servers, p.current)
			shown, shownCurrent = p.servers, p.current
		}
		server.enable(!p.serverLocked)

		vpn.check(s.settings.Mode == winbridge.ModeVPN)
		socks.check(s.settings.Mode == winbridge.ModeSOCKS)
		// Поднятый туннель режим меняет на ходу (switchMode); идущее
		// подключение или отключение — нет.
		vpn.enable(!s.switching)
		socks.enable(!s.switching)
		// Пока конфига нет, импорт — главная кнопка окна; вторая такая же в
		// нижнем ряду лишняя, и ряд делят две оставшиеся.
		if show := s.action != actionImport; show != importShown {
			importShown = show
			importButton.show(show)
			refresh.x, refresh.width, expert.x, expert.width = 222, 190, 420, 216
			if !show {
				refresh.x, refresh.width, expert.x, expert.width = 24, 302, 334, 302
			}
			w.layout()
		}
		importButton.enable(!s.refreshing)
		refresh.enable(!s.refreshing && s.settings.AccessToken != "")
		autoConnect.check(s.settings.AutoConnect)
		autoRefresh.check(!s.settings.AutoRefreshDisabled)
		checkUpdate.enable(!s.checkingUpdate)
		if s.checkingUpdate {
			checkUpdate.setText("Проверяем…")
		} else {
			checkUpdate.setText("Проверить обновление")
		}
		if s.refreshing {
			refresh.setText("Обработка…")
		} else {
			refresh.setText("Обновить конфиг")
		}
	}
	// Первый опрос — до показа: окно с группой открывается уже нужной высоты.
	w.tick()
	pSetTimer.Call(w.hwnd, 1, 500, 0)
	if err := w.run(); err != nil {
		log.Printf("[UI] dashboard loop: %v", err)
		go ShowError("WgKeyBot", "Не удалось открыть главное окно. Приложение доступно в трее.")
	}
}
