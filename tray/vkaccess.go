//go:build windows

package tray

import (
	"log"
	"runtime"
	"unicode/utf8"

	"github.com/getlantern/systray"
	"github.com/wgkeybot/windows/winbridge"
)

// Доступ к звонкам VK (порт Android ec43ebfb и 11bfdca7: CredentialSource,
// «Доступ к звонкам VK» в настройках): по умолчанию гостем VK Teams, без
// аккаунта, а когда Teams не дал кредов — через наш сервер
// (pkg/proxy/vk_teams.go); или, по выбору пользователя, только свой аккаунт VK
// или только наш сервер (winbridge/server_creds.go). Выбор — только в подменю
// трея: вопроса при запуске с 2026-12-06 нет. Действует со следующего
// подключения. Тексты — Android values-ru, «Настройки» — меню трея.

const (
	vkAccessTitle = "Доступ к звонкам VK"
	// vkAccessAccountTitle — кнопка там, где отказ нашего сервера предлагает
	// свой аккаунт.
	vkAccessAccountTitle  = "Свой аккаунт VK"
	vkAccessTeamsChosen   = "Доступ к звонкам VK: гостем VK Teams, без аккаунта"
	vkAccessServerChosen  = "Доступ к звонкам VK будет выдавать наш сервер"
	vkAccessMenuTeams     = "Гостем VK Teams (рекомендуется)"
	vkAccessMenuTeamsTT   = "Аккаунт не нужен. Если так не выйдет, доступ пойдёт через наш сервер."
	vkAccessMenuAccount   = "Только свой аккаунт VK"
	vkAccessMenuAccountTT = "Доступ получает само устройство. Не используйте основной аккаунт: VK может его заморозить."
	vkAccessMenuServer    = "Только через наш сервер"
	vkAccessMenuServerTT  = "Аккаунт VK не нужен. Может не работать, когда наш сервер недоступен."
	// vkAccessUseServer — кнопка там, где трей просит войти в VK: второй путь
	// к звонкам, без аккаунта.
	vkAccessUseServer = "Без аккаунта VK, через наш сервер"
)

// askChoice показывает message с кнопками choices, по одной на строку, и
// говорит, какую нажали: её номер, или -1, если окно закрыли. Последняя кнопка
// — отмена (Esc); первая — по Enter. Для вопросов, где «Да» и «Нет» мало:
// войти в VK или без аккаунта, через наш сервер.
func askChoice(title, message string, choices ...string) int {
	n, err := runChoice(title, message, choices, nil)
	if err != nil {
		log.Printf("[Tray] choice dialog: %v", err)
		return -1
	}
	return n
}

// runChoice — askChoice; shown, если задан, получает окно перед показом.
func runChoice(title, message string, choices []string, shown func(w *nativeWindow)) (int, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const width, inner, buttonH, gap = 520, 480, 32, 8
	textH := choiceTextHeight(message, inner)
	height := 20 + textH + 16 + len(choices)*(buttonH+gap) + 12
	w, err := newNativeWindow(title, width, height, 0)
	if err != nil {
		return -1, err
	}
	defer w.dispose()
	w.label(message, 20, 20, inner, textH, 0)
	// Кнопка i — команда 100+i; Enter и Esc шлют IDOK и IDCANCEL.
	const first = 100
	y := 20 + textH + 16
	for i, c := range choices {
		style := uintptr(wsTabstop)
		if i == 0 {
			style |= 1 // BS_DEFPUSHBUTTON
		}
		w.add("BUTTON", c, style, first+i, 20, y, inner, buttonH, 0)
		y += buttonH + gap
	}
	picked := -1
	w.command = func(id int) {
		switch {
		case id == 1: // IDOK: Enter
			picked = 0
		case id == 2: // IDCANCEL: Esc
		case id >= first && id < first+len(choices):
			picked = id - first
		default:
			return
		}
		pDestroyWindow.Call(w.hwnd)
	}
	if shown != nil {
		shown(w)
	}
	err = w.run()
	if picked == len(choices)-1 && len(choices) > 1 {
		// Последняя — отмена.
		picked = -1
	}
	return picked, err
}

// choiceTextHeight — высота текста message в строке шириной width при шрифте
// окна (Segoe UI 14 px, в среднем 7 px на знак), с запасом на перенос слов.
func choiceTextHeight(message string, width int) int {
	perLine := width / 7
	lines := 0
	start := 0
	for i := 0; i <= len(message); i++ {
		if i < len(message) && message[i] != '\n' {
			continue
		}
		n := utf8.RuneCountInString(message[start:i])
		lines += max(1, (n+perLine-1)/perLine)
		start = i + 1
	}
	return lines*20 + 8
}

// refreshVKAccessChecks отмечает в подменю способ, с которым пойдёт следующее
// подключение (без выбора — гостем VK Teams), и прячет вход в VK, который
// нужен только своему аккаунту; выход остаётся, пока вход есть.
func (a *App) refreshVKAccessChecks() {
	if a.mVKAccessTeams == nil {
		return
	}
	s := a.settingsSnapshot()
	access := s.EffectiveVKAccess()
	for item, mine := range map[*systray.MenuItem]winbridge.VKAccess{
		a.mVKAccessTeams:   winbridge.VKAccessTeams,
		a.mVKAccessAccount: winbridge.VKAccessAccount,
		a.mVKAccessServer:  winbridge.VKAccessServer,
	} {
		if access == mine {
			item.Check()
		} else {
			item.Uncheck()
		}
	}
	if a.mVKAccount != nil {
		if !s.CredsAsVKAccount() && !s.VKSignedIn() {
			a.mVKAccount.Hide()
		} else {
			a.mVKAccount.Show()
		}
	}
}

// setVKAccess запоминает выбор. changed — он другой, чем был; live — туннель
// поднят или поднимается: выбор подействует со следующего подключения.
func (a *App) setVKAccess(choice winbridge.VKAccess) (changed, live bool) {
	a.mu.Lock()
	changed = a.settings.VKAccess != choice
	a.settings.VKAccess = choice
	winbridge.SaveSettings(a.settings)
	live = a.manager != nil || a.connecting
	a.mu.Unlock()
	a.refreshVKAccessChecks()
	if changed {
		log.Printf("[Tray] VK access: %s", choice)
	}
	return changed, live
}

// nextConnectNote — приписка к уведомлению о выборе при поднятом туннеле.
func nextConnectNote(live bool) string {
	if live {
		return ", со следующего подключения"
	}
	return ""
}

// doSetVKAccess — пункт подменю «Доступ к звонкам VK». Свой аккаунт без входа
// сразу открывает вход в VK, как Android; окно входа само скажет, когда вход
// подействует.
func (a *App) doSetVKAccess(choice winbridge.VKAccess) {
	changed, live := a.setVKAccess(choice)
	switch {
	case choice == winbridge.VKAccessTeams:
		if changed {
			go Notify(vkAccessTitle, vkAccessTeamsChosen+nextConnectNote(live), niifInfo)
		}
	case choice == winbridge.VKAccessServer:
		if changed {
			go Notify(vkAccessTitle, vkAccessServerChosen+nextConnectNote(live), niifInfo)
		}
	case !a.settingsSnapshot().VKSignedIn():
		go a.signInToVK(false)
	case changed:
		go Notify(vkAccessTitle, vkAccessAccountTitle+nextConnectNote(live), niifInfo)
	}
}

// launch — то, что трей делает при запуске после меню: автоподключение.
// Выбора доступа к звонкам VK оно не ждёт: без него подключение идёт гостем
// VK Teams.
func (a *App) launch() {
	if a.settingsSnapshot().AutoConnect {
		go a.doAutoConnect()
	}
}

// offerOwnVKAccount объясняет отказ нашего сервера и предлагает свой аккаунт
// VK — путь, который от сервера не зависит (Android TunnelListFragment
// showConnectError): выбрать его, войти, если входа нет, и подключиться.
func (a *App) offerOwnVKAccount(title string, err error) {
	if askChoice(title, err.Error(), vkAccessAccountTitle, "Отмена") != 0 {
		return
	}
	a.setVKAccess(winbridge.VKAccessAccount)
	if a.settingsSnapshot().VKSignedIn() {
		a.doConnect()
		return
	}
	a.signInToVK(true)
}

// connectThroughServer — «Без аккаунта VK, через наш сервер» там, где трей
// просил войти в VK: выбор сохраняется, и подключение идёт снова, уже на
// кредах нашего сервера.
func (a *App) connectThroughServer() {
	a.setVKAccess(winbridge.VKAccessServer)
	go Notify(vkAccessTitle, vkAccessServerChosen+", подключаемся", niifInfo)
	a.doConnect()
}
