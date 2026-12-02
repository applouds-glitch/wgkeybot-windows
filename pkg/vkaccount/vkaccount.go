// Package vkaccount — сессия VK, которую окно входа (winbridge/vklogin_windows.go)
// берёт из хранилища кук WebView2, когда пользователь вошёл в VK на странице
// самого VK. С 2026-12-02 VK не пускает в звонки анонимно, и креды TURN прокси
// берёт от имени этого аккаунта (pkg/proxy/vk_account.go).
//
// Порт Android VkAccount.cookieHeaderFrom (529dfad4) в форме iOS
// VkAccount.cookieHeader(from:): WebView2 отдаёт куки списком с доменами
// (CDP Network.getCookies), как WKHTTPCookieStore, а не строкой на URL, как
// Android CookieManager. Без Windows-зависимостей — тестируется на хосте.
package vkaccount

import (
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
