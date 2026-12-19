//go:build windows

package tray

import (
	"errors"
	"log"

	"github.com/wgkeybot/windows/winbridge"
)

// Ошибки, которые сами называют, что делать, — переключить транспорт, обновить
// конфиг, войти в VK, импортировать токен, продлить подписку, — предлагают это
// кнопкой «Да», а не оставляют пользователя искать нужный пункт меню.

// botURL — бот, который выдаёт конфиги и продлевает подписку.
const botURL = "https://t.me/wg_key_bot"

// refreshOutcome — чем кончилось обновление конфига (refreshConfig).
type refreshOutcome int

const (
	refreshFailed    refreshOutcome = iota // не получилось; пользователю уже сказано
	refreshUnchanged                       // на сервере тот же конфиг
	refreshChanged                         // сохранён новый конфиг
)

// explainConnectError говорит пользователю, почему ручное подключение не
// удалось, и предлагает то, что может помочь, если это известно.
func (a *App) explainConnectError(err error) {
	const title = "Ошибка подключения"
	// VK не отвечает в этой сети, или релеи не провели ничего и по UDP, и по
	// TCP: резервный режим (reserve.go). После одного UDP — TCP, как раньше.
	if a.offerReserveMode(err) {
		return
	}
	switch {
	case winbridge.VLESSWhitelistOnly(err):
		a.offerWhitelists(err)
	case winbridge.SuggestsRelayTCP(err):
		if AskYesNo(title, err.Error()+"\n\nПереключить транспорт до релеев на TCP и подключиться снова?") {
			a.doSetRelayTransport(winbridge.RelayTransportTCP)
			a.doConnect()
		}
	case winbridge.NeedsVKSignIn(err):
		a.offerVKSignIn(title, err)
	case winbridge.ServerCredsFailed(err):
		// Наш сервер не дал доступа к звонкам VK: свой аккаунт VK от него не
		// зависит (vkaccess.go).
		a.offerOwnVKAccount(title, err)
	case winbridge.NeedsFreshConfig(err):
		if AskYesNo(title, err.Error()+"\n\nОбновить конфиг сейчас? Если на сервере уже новый, сразу подключимся.") {
			a.refreshThenConnect()
		}
	default:
		ShowError(title, err.Error())
	}
}

// refreshThenConnect обновляет конфиг и подключается, если пришёл новый: с тем
// же самым подключение упадёт так же.
func (a *App) refreshThenConnect() {
	switch a.refreshConfig(true) {
	case refreshChanged:
		a.doConnect()
	case refreshUnchanged:
		log.Printf("[Tray] the config on the server is the same: not reconnecting")
		ShowInfo("Обновление конфига", "На сервере тот же конфиг, новой ссылки пока нет. "+
			"Попробуйте позже или напишите в поддержку в боте.")
	}
}

// explainRefreshError говорит, почему ручное обновление конфига не удалось, и
// предлагает выход: импорт для устаревшей сессии, бота для истёкшей подписки,
// страницу загрузки для устаревшей версии.
func (a *App) explainRefreshError(err error) {
	var upg *winbridge.UpgradeRequiredError
	switch {
	case errors.Is(err, winbridge.ErrSubscriptionExpired):
		if AskYesNo("Подписка истекла", err.Error()+"\n\nОткрыть бота, чтобы продлить?") {
			openOrSay(botURL)
		}
	case errors.Is(err, winbridge.ErrUnauthorized):
		a.offerImport("Обновление конфига", "Сессия устарела: сервер больше не узнаёт сохранённый токен.")
	case errors.As(err, &upg):
		const why = "Сервер требует новую версию WgKeyBot."
		if upg.DownloadURL == "" {
			ShowError("Требуется обновление", why)
		} else if AskYesNo("Требуется обновление", why+"\n\nОткрыть страницу загрузки?") {
			openOrSay(upg.DownloadURL)
		}
	default:
		ShowError("Ошибка обновления", err.Error())
	}
}

// offerImport говорит why и предлагает сразу открыть импорт токена.
func (a *App) offerImport(title, why string) {
	if AskYesNo(title, why+"\n\nИмпортировать токен или ссылку из бота сейчас?") {
		a.doImport()
	}
}

// openOrSay открывает адрес в браузере, а если не вышло — показывает его.
func openOrSay(url string) {
	if err := openURL(url); err != nil {
		log.Printf("[Tray] open %s: %v", url, err)
		ShowInfo("WgKeyBot", "Откройте в браузере: "+url)
	}
}

// offerWhitelists — подключение по VLESS не прошло, а сеть пускает только
// домашние сайты (проверка мимо туннеля, winbridge.VLESSWhitelistOnly):
// предложить «Белые списки» и подключиться ими (Android
// wgk_whitelist_offer_*, слово в слово).
func (a *App) offerWhitelists(err error) {
	log.Printf("[Tray] VLESS: the network lets only whitelisted sites through — offering Whitelists")
	if !AskYesNo("Обычный VPN здесь не проходит",
		"Похоже, эта сеть пропускает только сайты из белого списка. Подключиться через «Белые списки»?") {
		return
	}
	a.mu.Lock()
	a.settings.Protocol = winbridge.ProtocolWhitelists
	winbridge.SaveSettings(a.settings)
	a.mu.Unlock()
	a.refreshVLESSMenu()
	a.doConnect()
}
