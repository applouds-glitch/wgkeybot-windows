//go:build windows

package winbridge

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/wgkeybot/windows/pkg/proxy"
)

// Аккаунт VK. С 2026-12-02 VK не пускает в звонки анонимно: getCallPreview
// отвечает 960 на любую ссылку, и креды TURN прокси берёт от имени аккаунта VK
// (pkg/proxy/vk_account.go, порт Android 529dfad4). Пользователь входит на
// странице самого VK в окне WebView2 (vklogin_windows.go); хранится только
// Cookie-заголовок сессии, «remixsid=…; p=…», — пароль видит одна страница VK, —
// и User-Agent того окна: всё от имени аккаунта прокси делает тем же браузером
// (порт Android 09d1cd83). Свой аккаунт — один из двух путей к звонкам VK;
// второй — креды нашего сервера, без аккаунта VK (server_creds.go).
//
// Куки — ключи от аккаунта VK пользователя, поэтому лежат только под DPAPI (как
// ссылки режима эксперта): не зашифровалось — вход не сохраняется, а не ложится
// открытым текстом. В журнал не попадают ни куки, ни что-либо из них.

// errVKAccountStore — DPAPI не зашифровал сессию: вход не сохранён.
var errVKAccountStore = errors.New("вход в VK выполнен, но Windows не смогла сохранить его в защищённом виде, поэтому он не сохранён")

// VKAccountCookie возвращает Cookie-заголовок сохранённой сессии VK или "".
// Сессия, которая не расшифровалась (профиль перенесён на другую машину),
// считается отсутствующей: подключение попросит войти снова.
func (s AppSettings) VKAccountCookie() string {
	if s.VKAccount == "" {
		return ""
	}
	blob, err := base64.StdEncoding.DecodeString(s.VKAccount)
	if err == nil {
		var text []byte
		if text, err = decryptDPAPI(blob); err == nil {
			return strings.TrimSpace(string(text))
		}
	}
	log.Printf("[VK Account] saved sign-in unreadable (%v) — treated as signed out", err)
	return ""
}

// VKSignedIn сообщает, есть ли сохранённый вход в VK.
func (s AppSettings) VKSignedIn() bool { return s.VKAccountCookie() != "" }

// SetVKAccount сохраняет сессию VK и User-Agent окна, в котором был вход (или
// забывает обе при cookie == ""); на диск настройки пишет вызывающий —
// SaveSettings. Свой звонок (vkowncall.go) выход не стирает, как Android: вход
// снова в тот же аккаунт его оставляет, а лежит он под DPAPI.
func (s *AppSettings) SetVKAccount(cookie, userAgent string) error {
	cookie = strings.TrimSpace(cookie)
	if cookie == "" {
		s.VKAccount, s.VKAccountUA = "", ""
		return nil
	}
	blob, err := encryptDPAPI([]byte(cookie))
	if err != nil {
		log.Printf("[VK Account] DPAPI: %v", err)
		return errVKAccountStore
	}
	s.VKAccount = base64.StdEncoding.EncodeToString(blob)
	s.VKAccountUA = strings.TrimSpace(userAgent)
	return nil
}

// ApplyVKAccount кладёт сессию VK из настроек в копию cfg — ту, с которой
// поднимется подключение, — вместе с User-Agent окна входа: от имени аккаунта
// прокси идёт тем браузером, с которого VK видел вход (proxy vkAccountIdentity).
// Трей зовёт её перед каждым Connect, переподключение watchdog'а включительно:
// вход и выход действуют со следующего подключения, как на Android и iOS.
// Перезапуск транспорта под живым туннелем идёт с сессией своего подключения.
// Сессия VK в копии — только со своим аккаунтом (server_creds.go): гостем VK
// Teams и через наш сервер креды выдают они, без аккаунта VK.
func ApplyVKAccount(cfg *TunnelConfig, s AppSettings) *TunnelConfig {
	c := *cfg
	c.TURN.CredsSource = proxy.CredsSource{}
	switch s.EffectiveVKAccess() {
	case VKAccessServer:
		return applyAppSessionCreds(c, s, proxy.CredsModeServer)
	case VKAccessTeams:
		return applyAppSessionCreds(c, s, proxy.CredsModeTeams)
	}
	c.TURN.VKAccount = s.VKAccountCookie()
	c.TURN.VKAccountUA = ""
	if c.TURN.VKAccount != "" {
		c.TURN.VKAccountUA = s.VKAccountUA
		browser := "the sign-in browser unknown — the proxy's own identity"
		if c.TURN.VKAccountUA != "" {
			browser = "as the sign-in browser, UA #" + proxy.VKUserAgentTag(c.TURN.VKAccountUA)
		}
		log.Printf("[VK Account] connecting with the signed-in VK account (%s)", browser)
	}
	return &c
}

// Отказы VK, которые лечит вход в аккаунт VK. Маркеры в скобках — те же, что
// в причине TURN fatal из pkg/proxy (vk_account.go): watchdog отдаёт трею
// текст ошибки перезапуска, и трей узнаёт отказ по ним (TurnFatalError).
const (
	msgCallRequiresAuth  = "VK закрыл анонимный доступ к звонкам — для подключения нужен вход в аккаунт VK (CALL_REQUIRES_AUTH)"
	msgVKAccountRejected = "VK больше не принимает сохранённый вход в аккаунт VK — нужно войти снова (VK_LOGIN_REJECTED)"
	msgVKAccountBanned   = "VK сообщает, что этот аккаунт удалён, заблокирован или заморожен, и для звонков его использовать нельзя — проверьте его в VK или войдите в другой аккаунт (VK_ACCOUNT_BANNED)"
)

var (
	errVKAccountRejected = errors.New(msgVKAccountRejected)
	errVKAccountBanned   = errors.New(msgVKAccountBanned)
)

// NeedsVKSignIn сообщает, что подключение упёрлось во вход в VK: входа нет
// (CALL_REQUIRES_AUTH), VK его больше не принимает или аккаунт закрыт. Трей
// предлагает войти и подключиться.
func NeedsVKSignIn(err error) bool {
	return errors.Is(err, errCallRequiresAuth) || errors.Is(err, errVKAccountRejected) || errors.Is(err, errVKAccountBanned)
}

// VKAccountRefused сообщает, что VK отверг сохранённый вход: трей его забывает.
func VKAccountRefused(err error) bool {
	return errors.Is(err, errVKAccountRejected) || errors.Is(err, errVKAccountBanned)
}

// VKAccountBanned сообщает, что VK закрыл сам аккаунт: нужен другой.
func VKAccountBanned(err error) bool { return errors.Is(err, errVKAccountBanned) }

// TurnFatalError переводит причину, с которой TURN-прокси сдался (proxy
// turnFatalReason, или текст терминальной ошибки перезапуска транспорта, который
// watchdog отдаёт в onFatal), в ошибку с тем же смыслом, что у Connect: отказы
// VK по входу и по звонку узнаются по маркерам. Остальное — msgTurnFatal.
func TurnFatalError(reason string) error {
	switch {
	case strings.Contains(reason, "SERVER_CREDS_UNAUTHORIZED"):
		// Подписка кончилась посреди сессии на кредах нашего сервера.
		return errServerCredsRefused
	case strings.Contains(reason, "VK_ACCOUNT_BANNED"):
		return errVKAccountBanned
	case strings.Contains(reason, "VK_LOGIN_REJECTED"):
		return errVKAccountRejected
	case strings.Contains(reason, "CALL_REQUIRES_AUTH"):
		return errCallRequiresAuth
	case strings.Contains(reason, "CALL_UNAVAILABLE"):
		return errCallUnavailable
	default:
		return fmt.Errorf(msgTurnFatal, reason)
	}
}
