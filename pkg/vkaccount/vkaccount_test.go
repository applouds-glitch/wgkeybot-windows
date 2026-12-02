package vkaccount

import (
	"strings"
	"testing"
)

func site(name, value string) Cookie { return Cookie{Name: name, Value: value, Domain: ".vk.ru"} }
func login(name, value string) Cookie {
	return Cookie{Name: name, Value: value, Domain: ".login.vk.ru"}
}

// Порт Android VkAccountTest (529dfad4): куки — списком с доменами, как их
// отдаёт CDP, а не строкой на URL.

func TestSessionIsTheSitesRemixsidAndTheLoginHostsP(t *testing.T) {
	got := CookieHeader([]Cookie{
		site("remixlang", "0"), site("remixsid", "1_abc"), site("remixstid", "9"),
		login("p", "xyz"), login("h", "1"),
	})
	if got != "remixsid=1_abc; p=xyz" {
		t.Fatalf("got %q", got)
	}
}

func TestNothingUntilBothAreThere(t *testing.T) {
	for name, cookies := range map[string][]Cookie{
		"no remixsid":   {site("remixlang", "0"), login("p", "xyz")},
		"no p":          {site("remixsid", "1_abc"), login("remixsid", "1_abc")},
		"nothing":       nil,
		"p of the site": {site("remixsid", "1_abc"), {Name: "p", Value: "xyz", Domain: "id.vk.ru"}},
		// remixsid хоста входа сайту не уходит.
		"remixsid of the login host": {login("remixsid", "1_abc"), login("p", "xyz")},
	} {
		if got := CookieHeader(cookies); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestVKRuIsPreferredAndVKComStandsInDuringTheMove(t *testing.T) {
	ru := CookieHeader([]Cookie{
		{Name: "remixsid", Value: "com", Domain: ".vk.com"}, site("remixsid", "ru"),
		{Name: "p", Value: "pcom", Domain: ".login.vk.com"}, login("p", "pru"),
	})
	if ru != "remixsid=ru; p=pru" {
		t.Fatalf("both domains: %q", ru)
	}
	com := CookieHeader([]Cookie{
		{Name: "remixsid", Value: "com", Domain: ".vk.com"},
		login("p", ""), {Name: "p", Value: "pcom", Domain: "login.vk.com"},
	})
	if com != "remixsid=com; p=pcom" {
		t.Fatalf("vk.com only: %q", com)
	}
}

func TestACookieBeingDeletedOrANameThatOnlyStartsTheSameDoesNotCount(t *testing.T) {
	for name, cookies := range map[string][]Cookie{
		"DELETED":     {site("remixsid", "DELETED"), login("p", "xyz")},
		"empty":       {site("remixsid", ""), login("p", "xyz")},
		"prefix":      {site("remixsid", "1_abc"), login("pp", "xyz"), login("px", "1")},
		"breaks list": {site("remixsid", "1; p=evil"), login("p", "xyz")},
	} {
		if got := CookieHeader(cookies); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Кука родительского домена уходит и на поддомен: p с домена .vk.ru браузер
// послал бы и login.vk.ru — как Android CookieManager.getCookie(login).
func TestACookieOfTheParentDomainReachesTheLoginHost(t *testing.T) {
	if got := CookieHeader([]Cookie{site("remixsid", "1"), site("p", "2")}); got != "remixsid=1; p=2" {
		t.Fatalf("got %q", got)
	}
}

func TestParseCDPCookies(t *testing.T) {
	raw := `{"cookies":[{"name":"remixsid","value":"1_abc","domain":".vk.ru","path":"/","expires":1830000000,` +
		`"size":14,"httpOnly":true,"secure":true,"session":false,"sameSite":"None"},` +
		`{"name":"p","value":"xyz","domain":".login.vk.ru","path":"/","httpOnly":true,"secure":true,"session":true}]}`
	cookies, err := ParseCDPCookies(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := CookieHeader(cookies); got != "remixsid=1_abc; p=xyz" {
		t.Fatalf("got %q from %+v", got, cookies)
	}
	if _, err := ParseCDPCookies(`{"cookies":[{"name":"remixsid","value":"secret-sid"`); err == nil ||
		strings.Contains(err.Error(), "secret-sid") {
		t.Fatalf("a broken answer: %v", err)
	}
}

func TestSignedInPage(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://vk.ru/feed":                    true,
		"https://VK.ru/":                        true,
		"https://m.vk.ru/login?act=x":           true,
		"https://vk.com/id1":                    true,
		"https://m.vk.com/":                     true,
		"https://id.vk.ru/auth?action=x":        false,
		"https://login.vk.ru/?act=web_token":    false,
		"https://vk.ru.example.com/":            false,
		"https://evil.example/?u=https://vk.ru": false,
		"about:blank":                           false,
		"":                                      false,
	} {
		if got := SignedInPage(raw); got != want {
			t.Errorf("%q: %v, want %v", raw, got, want)
		}
	}
}
