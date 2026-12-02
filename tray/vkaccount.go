//go:build windows

package tray

import (
	"context"
	"errors"
	"log"

	"github.com/wgkeybot/windows/winbridge"
)

// Аккаунт VK в трее (порт Android 529dfad4: VkLoginActivity, «Аккаунт VK» в
// настройках, диалог «Нужен вход в VK»). С 2026-12-02 VK не пускает в звонки
// анонимно, и без входа в VK подключиться нельзя. Вход — на странице VK в окне
// WebView2 (winbridge.SignInToVK), сессия — в settings.json под DPAPI; прокси
// получает её при каждом подключении (winbridge.ApplyVKAccount).

// Пункт меню: что он сделает, тем и назван.
const (
	vkMenuSignIn      = "Войти в аккаунт VK..."
	vkMenuSignInHint  = "VK закрыл анонимный доступ к звонкам: для подключения нужен аккаунт VK"
	vkMenuSignOut     = "Выйти из аккаунта VK"
	vkMenuSignOutHint = "Вход в VK выполнен"
)

// refreshVKAccountItem приводит пункт меню к сохранённому входу.
func (a *App) refreshVKAccountItem() {
	if a.mVKAccount == nil {
		return
	}
	if a.settingsSnapshot().VKSignedIn() {
		a.mVKAccount.SetTitle(vkMenuSignOut)
		a.mVKAccount.SetTooltip(vkMenuSignOutHint)
	} else {
		a.mVKAccount.SetTitle(vkMenuSignIn)
		a.mVKAccount.SetTooltip(vkMenuSignInHint)
	}
}

// doVKAccount — клик по пункту меню: вход, или выход после вопроса.
func (a *App) doVKAccount() {
	if !a.settingsSnapshot().VKSignedIn() {
		a.signInToVK(false)
		return
	}
	if !AskYesNo("Аккаунт VK", "Выйти из аккаунта VK?\n\n"+
		"Без аккаунта WgKeyBot не получит доступ к звонкам VK, пока анонимный доступ закрыт. "+
		"Поднятое подключение продолжит работать до переподключения.") {
		return
	}
	a.forgetVKAccount("signed out by the user")
}

// forgetVKAccount забывает сохранённый вход: пользователь вышел, или VK его
// больше не принимает.
func (a *App) forgetVKAccount(why string) {
	a.mu.Lock()
	had := a.settings.VKAccount != ""
	_ = a.settings.SetVKAccount("")
	if had {
		winbridge.SaveSettings(a.settings)
	}
	a.mu.Unlock()
	if had {
		log.Printf("[Tray] VK sign-in forgotten: %s", why)
	}
	// Открытое окно входа свой каталог данных сотрёт само, когда закроется, —
	// стирать его под ним значило бы сломать вход, который идёт сейчас.
	if !a.vkSigningIn.Load() {
		winbridge.ForgetVKSignInData()
	}
	a.refreshVKAccountItem()
}

// signInToVK открывает окно входа VK и сохраняет сессию; connectAfter —
// подключиться, когда вход сохранён (то подключение, ради которого вход
// понадобился). Одно окно за раз.
func (a *App) signInToVK(connectAfter bool) {
	if !a.vkSigningIn.CompareAndSwap(false, true) {
		return
	}
	defer a.vkSigningIn.Store(false)

	cookie, err := winbridge.SignInToVK(context.Background())
	switch {
	case errors.Is(err, winbridge.ErrVKSignInCancelled):
		log.Printf("[Tray] VK sign-in window closed without a sign-in")
		return
	case errors.Is(err, winbridge.ErrNoWebView2):
		if AskYesNo("Вход в VK", err.Error()+"\n\nОткрыть страницу загрузки WebView2?") {
			openOrSay(winbridge.WebView2DownloadURL)
		}
		return
	case err != nil:
		ShowError("Вход в VK", err.Error())
		return
	}

	a.mu.Lock()
	err = a.settings.SetVKAccount(cookie)
	if err == nil {
		winbridge.SaveSettings(a.settings)
	}
	a.mu.Unlock()
	if err != nil {
		ShowError("Вход в VK", err.Error())
		return
	}
	a.refreshVKAccountItem()
	log.Printf("[Tray] VK sign-in saved")

	if connectAfter {
		go Notify("WgKeyBot", "Вход в VK выполнен — подключаемся", niifInfo)
		a.doConnect()
		return
	}
	note := "Вход в VK выполнен."
	a.mu.Lock()
	live := a.manager != nil
	a.mu.Unlock()
	if live {
		note += " Он начнёт работать со следующего подключения."
	}
	go Notify("WgKeyBot", note, niifInfo)
}

// noteVKRefusal: VK отверг вход, с которым шло подключение (used — его
// Cookie-заголовок; сессию не принимает или аккаунт закрыт), — трей его
// забывает, и следующее подключение попросит войти, как Android и iOS. Вход,
// сохранённый после того подключения, отказ не трогает: он о другой сессии.
func (a *App) noteVKRefusal(err error, used string) {
	if !winbridge.VKAccountRefused(err) || used == "" {
		return
	}
	if used != a.settingsSnapshot().VKAccountCookie() {
		log.Printf("[Tray] VK refused a sign-in that is no longer the saved one — keeping the saved one")
		return
	}
	a.forgetVKAccount(err.Error())
}

// offerVKSignIn объясняет отказ, который лечит вход в VK, и предлагает войти и
// подключиться.
func (a *App) offerVKSignIn(title string, err error) {
	question := "\n\nВойти в аккаунт VK сейчас? Откроется страница VK: пароль вводится только там " +
		"и в WgKeyBot не сохраняется. Подойдёт и отдельный аккаунт. После входа подключимся."
	if winbridge.VKAccountBanned(err) {
		question = "\n\nВойти в другой аккаунт VK? После входа подключимся."
	}
	if AskYesNo(title, err.Error()+question) {
		a.signInToVK(true)
	}
}
