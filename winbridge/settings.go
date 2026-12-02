package winbridge

import (
	"encoding/json"
	"os"
	"time"
)

// Mode определяет, как поднимать туннель: полноценный VPN или локальный SOCKS-прокси.
type Mode string

const (
	// ModeVPN — wintun-интерфейс + системная маршрутизация (весь трафик в туннеле).
	ModeVPN Mode = "vpn"
	// ModeSOCKS — userspace netstack + локальный SOCKS5 на 127.0.0.1:SocksPort.
	ModeSOCKS Mode = "socks"
)

// DefaultSocksPort — порт локального SOCKS5-сервера по умолчанию.
const DefaultSocksPort = 1080

// AppSettings хранит пользовательские настройки приложения.
type AppSettings struct {
	AutoConnect bool `json:"auto_connect"`
	// AccessToken — Bearer-токен для /api/v1/config, полученный при init.
	AccessToken string `json:"access_token,omitempty"`
	// SubscriptionExpiresAt — срок подписки, как его выдал control plane при
	// импорте и при каждом обновлении конфига (RFC 3339, UTC; pkg/subscription).
	// subscription.Expired — сервер отказал токену за истёкшую подписку.
	SubscriptionExpiresAt string `json:"subscription_expires_at,omitempty"`
	// Mode — режим работы туннеля (vpn / socks). По умолчанию vpn.
	Mode Mode `json:"mode"`
	// SocksPort — порт локального SOCKS5-сервера в режиме socks.
	SocksPort int `json:"socks_port"`
	// AutoRefreshDisabled выключает фоновое обновление конфига (tray ходит за
	// ним раз в 12 часов через поднятый туннель). По умолчанию обновление
	// включено, поэтому хранится инверсия: нулевое значение в старом
	// settings.json означает «включено», а не «выключено».
	AutoRefreshDisabled bool `json:"auto_refresh_disabled,omitempty"`
	// LastRefresh — время последнего успешного запроса конфига у control plane,
	// ручного или фонового. От него отсчитывается следующее фоновое.
	LastRefresh time.Time `json:"last_refresh"`
	// LastConfigHash — SHA-256 последнего сохранённого конфига. Обновление,
	// принёсшее тот же конфиг, ничего не пересохраняет и не переподключает.
	LastConfigHash string `json:"last_config_hash,omitempty"`
	// Expert — режим эксперта: свои MTU, DNS и ссылки VK поверх конфига бота
	// (expert.go, pkg/expert).
	Expert ExpertStored `json:"expert"`
	// RelayTransport — транспорт до релеев (relay_transport.go): пусто — как в
	// конфиге, "udp" или "tcp" — выбор в трее поверх конфига.
	RelayTransport RelayTransport `json:"relay_transport,omitempty"`
	// VKAccount — сессия VK, в которую пользователь вошёл в трее (vkaccount.go):
	// base64(DPAPI(Cookie-заголовка «remixsid=…; p=…»)), пусто — входа нет.
	VKAccount string `json:"vk_account_dpapi,omitempty"`
}

// normalize проставляет дефолты для отсутствующих/некорректных полей.
func (s *AppSettings) normalize() {
	if s.Mode != ModeVPN && s.Mode != ModeSOCKS {
		s.Mode = ModeVPN
	}
	if s.SocksPort < 1 || s.SocksPort > 65535 {
		s.SocksPort = DefaultSocksPort
	}
	if !s.RelayTransport.valid() {
		s.RelayTransport = RelayTransportAsConfigured
	}
}

// LoadSettings загружает настройки из %APPDATA%\WgKeyBot\settings.json.
func LoadSettings() AppSettings {
	path := DefaultConfigDir() + `\settings.json`
	data, err := os.ReadFile(path)
	if err != nil {
		s := AppSettings{}
		s.normalize()
		return s
	}
	var s AppSettings
	if json.Unmarshal(data, &s) != nil {
		s = AppSettings{}
	}
	s.normalize()
	return s
}

// SaveSettings сохраняет настройки в %APPDATA%\WgKeyBot\settings.json.
func SaveSettings(s AppSettings) {
	dir := DefaultConfigDir()
	os.MkdirAll(dir, 0700)
	data, _ := json.MarshalIndent(s, "", "  ")
	os.WriteFile(dir+`\settings.json`, data, 0600)
}
