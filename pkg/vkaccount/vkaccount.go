// Package vkaccount — сессия VK, которую окно входа (winbridge/vklogin_windows.go)
// берёт из хранилища кук WebView2, когда пользователь вошёл в VK на странице
// самого VK. С 2026-12-02 VK не пускает в звонки анонимно, и креды TURN прокси
// берёт от имени этого аккаунта (pkg/proxy/vk_account.go).
//
// Порт Android VkAccount.cookieHeaderFrom (529dfad4) в форме iOS
// VkAccount.cookieHeader(from:): WebView2 отдаёт куки списком с доменами
// (CDP Network.getCookies), как WKHTTPCookieStore, а не строкой на URL, как
// Android CookieManager. Без Windows-зависимостей — тестируется на хосте.
//
// Здесь же — то, что окно входа и подключение берут вместе с сессией: браузер,
// с которого VK видел вход (UserAgentQuery), и свой звонок того, кто вошёл
// (OwnCall, порт Android 6491722d и 09d1cd83).
package vkaccount

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// StartURL — страница, с которой начинается вход: сайт VK сам ведёт на VK ID и
// возвращает на себя.
const StartURL = "https://vk.ru/"

// CookieQuery — параметры CDP Network.getCookies: куки, которые браузер послал
// бы сайту VK и хосту входа, на время переезда VK — в обоих доменах.
const CookieQuery = `{"urls":["https://vk.ru/","https://vk.com/","https://login.vk.ru/","https://login.vk.com/"]}`

// siteHosts — хосты сайта VK, на которые вход возвращает страницу: только там
// сессия забирается. Куки бывают уже на id.vk.ru / login.vk.ru (код из SMS,
// уведомление о заморозке), и сессия, взятая там, 2026-12-02 на Android
// оказалась у замороженного аккаунта: токен VK выдал, а первый же вызов
// ответил «User was deleted or banned».
var siteHosts = map[string]bool{"vk.ru": true, "m.vk.ru": true, "vk.com": true, "m.vk.com": true}

// SignedInPage сообщает, что страница входа вернулась на сайт VK: можно
// смотреть, есть ли сессия.
func SignedInPage(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return false
	}
	return siteHosts[strings.ToLower(u.Hostname())]
}

// Cookie — кука хранилища WebView2, как её отдаёт CDP.
type Cookie struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Domain string `json:"domain"`
}

// ParseCDPCookies разбирает ответ CDP Network.getCookies ({"cookies":[…]}).
// Ошибка не цитирует ответ: в нём сессия пользователя.
func ParseCDPCookies(raw string) ([]Cookie, error) {
	var out struct {
		Cookies []Cookie `json:"cookies"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("Network.getCookies: ответ не разобран (%d байт)", len(raw))
	}
	return out.Cookies, nil
}

// CookieHeader — Cookie-заголовок, который прокси шлёт в VK, из кук хранилища,
// или "", пока вход не закончен. Нужны обе: remixsid — сессия сайта (.vk.ru,
// или .vk.com на время переезда VK), p — хоста входа (.login.vk.ru), его
// читает act=web_token. vk.ru предпочтительнее vk.com.
func CookieHeader(cookies []Cookie) string {
	sid := firstValue("remixsid", cookies, "vk.ru", "vk.com")
	p := firstValue("p", cookies, "login.vk.ru", "login.vk.com")
	if sid == "" || p == "" {
		return ""
	}
	return "remixsid=" + sid + "; p=" + p
}

// firstValue — значение куки name, которую браузер послал бы первому из hosts,
// где она есть.
func firstValue(name string, cookies []Cookie, hosts ...string) string {
	for _, host := range hosts {
		for _, c := range cookies {
			if c.Name == name && appliesTo(c.Domain, host) && usable(c.Value) {
				return c.Value
			}
		}
	}
	return ""
}

// appliesTo: кука домена domain уходит на host — тот же хост или его поддомен.
func appliesTo(domain, host string) bool {
	domain = strings.TrimPrefix(strings.ToLower(domain), ".")
	return domain != "" && (host == domain || strings.HasSuffix(host, "."+domain))
}

// usable: удаляемую куку сначала ставят пустой или "DELETED", а значение с
// пробелом или «;» сломало бы заголовок.
func usable(value string) bool {
	return value != "" && value != "DELETED" && !strings.ContainsAny(value, " \t\r\n;")
}

// UserAgentQuery — параметры CDP Runtime.evaluate: User-Agent страницы, на
// которой закончился вход, — тот, что видел VK. Прокси идёт с ним от имени
// аккаунта и дальше (pkg/proxy vkAccountIdentity, Android 09d1cd83): иначе
// вход был бы с одного браузера, а сессией пользовался бы другой — так
// выглядит угнанная сессия. Как iOS, который берёт navigator.userAgent своего
// WKWebView.
const UserAgentQuery = `{"expression":"navigator.userAgent","returnByValue":true}`

// maxUserAgent — длиннее User-Agent браузера не бывает; прокси такой и не
// возьмёт (vkAccountIdentity).
const maxUserAgent = 512

// ParseCDPUserAgent — User-Agent из ответа Runtime.evaluate на UserAgentQuery
// ({"result":{"type":"string","value":"…"}}), "" — если в ответе не он:
// исключение, не строка, пусто, слишком длинно или с управляющими символами,
// которые сломали бы заголовок.
func ParseCDPUserAgent(raw string) string {
	var out struct {
		Result struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"result"`
		ExceptionDetails json.RawMessage `json:"exceptionDetails"`
	}
	if json.Unmarshal([]byte(raw), &out) != nil || len(out.ExceptionDetails) > 0 || out.Result.Type != "string" {
		return ""
	}
	ua := strings.TrimSpace(out.Result.Value)
	if ua == "" || len(ua) > maxUserAgent || strings.IndexFunc(ua, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return ""
	}
	return ua
}

// SignInTag называет вход для OwnCall.SignIn (порт Android VkAccount.signInTag,
// 6491722d): тот же Cookie-заголовок — та же строка, а куки по ней не
// восстановить.
func SignInTag(cookieHeader string) string {
	sum := sha256.Sum256([]byte("wgkeybot vk sign-in\x00" + cookieHeader))
	return hex.EncodeToString(sum[:8])
}

// OwnCall — свой звонок VK того, кто вошёл (pkg/proxy/vk_own_call.go), как его
// хранит трей: в settings.json под DPAPI, потому что ссылка пускает в звонок
// кого угодно (winbridge/vkowncall.go).
type OwnCall struct {
	// Link — ссылка, как её вернул calls.start.
	Link string `json:"link"`
	// User — чей звонок (vkUserKey из pkg/proxy): вход снова в тот же аккаунт
	// его оставляет.
	User string `json:"user,omitempty"`
	// SignIn — вход (SignInTag), при котором звонок последний раз сверен с VK:
	// подключение под ним берёт звонок, не спрашивая VK.
	SignIn string `json:"sign_in,omitempty"`
}

// CheckedUnder сообщает, что звонок сверен при входе с этим Cookie-заголовком.
func (c OwnCall) CheckedUnder(cookieHeader string) bool {
	return c.Link != "" && cookieHeader != "" && c.SignIn == SignInTag(cookieHeader)
}
