//go:build windows

package tray

import (
	"log"
	"runtime"
	"unicode/utf8"

	"github.com/wgkeybot/windows/winbridge"
)

// Доступ к звонкам VK (порт Android ec43ebfb: CredentialSource,
// VkAccessWizardFragment, «Доступ к звонкам VK» в настройках): свой аккаунт VK
// — рекомендуется — или наш сервер, который выдаёт креды со своих аккаунтов
// (winbridge/server_creds.go). Выбор — в подменю трея и один раз при запуске,
// пока его нет; действует со следующего подключения. Тексты — Android
// values-ru, «Настройки» — меню трея.

const (
	vkAccessTitle         = "Доступ к звонкам VK"
	vkAccessBody          = "Приложение передаёт трафик через серверы звонков VK — так его труднее заблокировать. VK закрыл к ним анонимный доступ, поэтому приложению нужен аккаунт VK: ваш собственный или один из наших, через наш сервер."
	vkAccessAccountTitle  = "Свой аккаунт VK"
	vkAccessRecommended   = "Рекомендуется"
	vkAccessAccountDesc   = "Доступ получает само устройство, от имени вашего аккаунта. Не зависит от нашего сервера и работает, даже когда он недоступен."
	vkAccessAccountRisks  = "Риски: VK может заморозить или заблокировать аккаунт за необычную активность. Не используйте основной аккаунт — заведите отдельный. Пароль вводится только на странице VK, приложение хранит лишь сессию, в зашифрованном виде на этом устройстве."
	vkAccessServerTitle   = "Через наш сервер"
	vkAccessServerDesc    = "Аккаунт VK не нужен: доступ выдаёт наш сервер со своих аккаунтов. Может не работать, когда наш сервер недоступен (например, при белых списках у оператора) или перегружен."
	vkAccessFooter        = "Решение можно изменить в любой момент: меню WgKeyBot → «Доступ к звонкам VK»."
	vkAccessLater         = "Решить позже"
	vkAccessServerChosen  = "Доступ к звонкам VK будет выдавать наш сервер"
	vkAccessMenuAccount   = "Свой аккаунт VK (рекомендуется)"
	vkAccessMenuAccountTT = "Доступ получает само устройство. Не используйте основной аккаунт: VK может его заморозить."
	vkAccessMenuServer    = "Через наш сервер"
	vkAccessMenuServerTT  = "Аккаунт VK не нужен. Может не работать, когда наш сервер недоступен."
	// vkAccessUseServer — кнопка там, где трей просит войти в VK: второй путь
	// к звонкам, без аккаунта.
	vkAccessUseServer = "Без аккаунта VK — через наш сервер"
)

// Кнопки диалога выбора: Enter — свой аккаунт, Esc — решить позже
// (IsDialogMessage шлёт IDOK и IDCANCEL).
const (
	vkAccessIDAccount = 1 // IDOK
	vkAccessIDLater   = 2 // IDCANCEL
	vkAccessIDServer  = 3
)

// vkAccessDialog спрашивает, откуда брать доступ к звонкам VK: VKAccessAccount,
// VKAccessServer или VKAccessUnset — «Решить позже» или окно закрыли.
func vkAccessDialog() (winbridge.VKAccess, error) { return runVKAccessDialog(nil) }

// runVKAccessDialog — vkAccessDialog; shown, если задан, получает окно перед
// показом (тесты нажимают в нём кнопки).
func runVKAccessDialog(shown func(w *nativeWindow)) (winbridge.VKAccess, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w, err := newNativeWindow(vkAccessTitle, 600, 492, 0)
	if err != nil {
		return winbridge.VKAccessUnset, err
	}
	defer w.dispose()
	w.label(vkAccessBody, 20, 16, 560, 64, 0)
	w.add("BUTTON", vkAccessAccountTitle+" — "+vkAccessRecommended, 1|wsTabstop|wsGroup, vkAccessIDAccount, 20, 92, 560, 36, 2)
	w.label(vkAccessAccountDesc, 20, 136, 560, 40, 0)
	w.label(vkAccessAccountRisks, 20, 180, 560, 82, 0)
	w.add("BUTTON", vkAccessServerTitle, wsTabstop, vkAccessIDServer, 20, 274, 560, 36, 2)
	w.label(vkAccessServerDesc, 20, 318, 560, 62, 0)
	w.label(vkAccessFooter, 20, 392, 560, 40, 0)
	w.add("BUTTON", vkAccessLater, wsTabstop, vkAccessIDLater, 420, 440, 160, 32, 0)
	choice := winbridge.VKAccessUnset
	w.command = func(id int) {
		switch id {
		case vkAccessIDAccount:
			choice = winbridge.VKAccessAccount
		case vkAccessIDServer:
			choice = winbridge.VKAccessServer
		case vkAccessIDLater:
		default:
			return
		}
		pDestroyWindow.Call(w.hwnd)
	}
	if shown != nil {
		shown(w)
	}
	err = w.run()
	return choice, err
}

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

// refreshVKAccessChecks отмечает в подменю выбор, с которым пойдёт следующее
// подключение (без выбора — свой аккаунт), и прячет вход в VK, который с
// нашим сервером не нужен; выход остаётся, пока вход есть.
func (a *App) refreshVKAccessChecks() {
	if a.mVKAccessAccount == nil {
		return
	}
	s := a.settingsSnapshot()
	if s.CredsFromServer() {
		a.mVKAccessServer.Check()
		a.mVKAccessAccount.Uncheck()
	} else {
		a.mVKAccessAccount.Check()
		a.mVKAccessServer.Uncheck()
	}
	if a.mVKAccount != nil {
		if s.CredsFromServer() && !s.VKSignedIn() {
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
		return " — со следующего подключения"
	}
	return ""
}

// doSetVKAccess — пункт подменю «Доступ к звонкам VK». Свой аккаунт без входа
// сразу открывает вход в VK, как Android; окно входа само скажет, когда вход
// подействует.
func (a *App) doSetVKAccess(choice winbridge.VKAccess) {
	changed, live := a.setVKAccess(choice)
	switch {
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

// shouldAskVKAccess: выбора нет, конфиг есть (без него подключаться не к чему,
// как Android ждёт загруженного конфига), и в этом процессе ещё не спрашивали.
func (a *App) shouldAskVKAccess() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settings.VKAccess == winbridge.VKAccessUnset && a.savedConfig != nil && !a.vkAccessAsked.Load()
}

// launch — то, что трей делает при запуске после меню: выбор доступа к
// звонкам VK, пока его нет, и автоподключение. Без входа в VK подключение
// ждёт выбора: свой аккаунт без входа только попросил бы войти. С входом оно
// идёт сразу, а выбор подействует со следующего.
func (a *App) launch() {
	s := a.settingsSnapshot()
	if a.shouldAskVKAccess() && !s.VKSignedIn() {
		a.askVKAccess(s.AutoConnect)
		return
	}
	if s.AutoConnect {
		go a.doAutoConnect()
	}
	if a.shouldAskVKAccess() {
		a.askVKAccess(false)
	}
}

// askVKAccess показывает выбор доступа к звонкам VK один раз за процесс и
// применяет его; «Решить позже» ничего не сохраняет — следующий запуск спросит
// снова. connect — подключиться после выбора (автоподключение при запуске).
func (a *App) askVKAccess(connect bool) {
	if !a.vkAccessAsked.CompareAndSwap(false, true) {
		return
	}
	choice, err := vkAccessDialog()
	if err != nil {
		log.Printf("[Tray] VK access dialog: %v", err)
	}
	switch choice {
	case winbridge.VKAccessAccount:
		a.setVKAccess(choice)
		if !a.settingsSnapshot().VKSignedIn() {
			// Вход, затем подключение, если оно ждало выбора.
			a.signInToVK(connect)
			return
		}
	case winbridge.VKAccessServer:
		_, live := a.setVKAccess(choice)
		go Notify(vkAccessTitle, vkAccessServerChosen+nextConnectNote(live), niifInfo)
	default:
		log.Printf("[Tray] VK access: decided later")
	}
	if connect {
		a.doAutoConnect()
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

// connectThroughServer — «Без аккаунта VK — через наш сервер» там, где трей
// просил войти в VK: выбор сохраняется, и подключение идёт снова, уже на
// кредах нашего сервера.
func (a *App) connectThroughServer() {
	a.setVKAccess(winbridge.VKAccessServer)
	go Notify(vkAccessTitle, vkAccessServerChosen+" — подключаемся", niifInfo)
	a.doConnect()
}
