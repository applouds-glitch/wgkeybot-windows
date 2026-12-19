package winbridge

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"os"
	"sync"
	"time"

	"github.com/wgkeybot/windows/pkg/connmode"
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
	// Ключ от подписки пользователя: на диске он только под DPAPI
	// (access_token_dpapi, см. storedSettings), в памяти — открытым текстом.
	AccessToken string `json:"-"`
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
	// ConfigFetchedByVersion — версия приложения (tray.Version), которой конфиг
	// получен последний раз: при импорте и при каждом обновлении. Первый запуск
	// другой версии сразу один раз запрашивает конфиг (pkg/autorefresh,
	// Android b2d1d329); пусто — у сборок до этого правила, и это тоже другая
	// версия.
	ConfigFetchedByVersion string `json:"config_fetched_by_version,omitempty"`
	// LastConfigHash — SHA-256 последнего сохранённого конфига. Обновление,
	// принёсшее тот же конфиг, ничего не пересохраняет и не переподключает.
	LastConfigHash string `json:"last_config_hash,omitempty"`
	// Expert — режим эксперта: свои MTU, DNS и ссылки VK поверх конфига бота
	// (expert.go, pkg/expert).
	Expert ExpertStored `json:"expert"`
	// RelayTransport — транспорт до релеев (relay_transport.go): пусто — как в
	// конфиге, "udp" или "tcp" — выбор в трее поверх конфига.
	RelayTransport RelayTransport `json:"relay_transport,omitempty"`
	// ConnectionMode — «Основной» или «Резервный» (reserve.go, pkg/connmode):
	// выбор в трее; конфиг без резервного режима идёт основным.
	ConnectionMode connmode.Mode `json:"connection_mode,omitempty"`
	// DNSOffer — провалы подключения через релеи по каждому транспорту, с сетью
	// и временем (connmode.Failures): после двух в одной сети трей предлагает
	// резервный режим (Android DnsOffer).
	DNSOffer connmode.Failures `json:"dns_offer"`
	// VKAccount — сессия VK, в которую пользователь вошёл в трее (vkaccount.go):
	// base64(DPAPI(Cookie-заголовка «remixsid=…; p=…»)), пусто — входа нет.
	VKAccount string `json:"vk_account_dpapi,omitempty"`
	// VKAccountUA — User-Agent окна WebView2, в котором был этот вход
	// (vklogin_windows.go): с ним прокси идёт от имени аккаунта. Не секрет;
	// стирается вместе со входом.
	VKAccountUA string `json:"vk_account_ua,omitempty"`
	// VKOwnCall — свой звонок VK того, кто вошёл (vkowncall.go):
	// base64(DPAPI(JSON {link, user, sign_in})), пусто — звонка нет.
	VKOwnCall string `json:"vk_own_call_dpapi,omitempty"`
	// VKAccess — откуда креды звонков VK (server_creds.go): "teams" — гостем
	// VK Teams, "account" — только свой аккаунт VK, "server" — только наш
	// сервер; пусто — в меню ничего не выбрано, и подключение идёт гостем VK
	// Teams. Ключ новый с 2026-12-06 (Android 11bfdca7): выбор, сделанный до
	// VK Teams, когда вопрос при запуске ничего другого не предлагал, не
	// читается, и подключение идёт гостем.
	VKAccess VKAccess `json:"vk_access_after_teams,omitempty"`
	// VLESSSubscription — адрес подписки VLESS пользователя (vless.go,
	// pkg/vless): base64(DPAPI(https-адреса)), пусто — подписки нет, и VLESS не
	// предлагается. Приходит с каждым ответом API (subscription_url или
	// subscription_page) и с каждым же заменяется или убирается. Секрет: путь
	// называет пользователя.
	VLESSSubscription string `json:"vless_subscription_dpapi,omitempty"`
	// Protocol — способ подключения, выбранный в трее (vless.go): пусто —
	// по умолчанию, то есть VLESS, когда есть подписка (Android
	// VlessRules.chosenOrDefault); пишется, только когда выбирают.
	Protocol Protocol `json:"protocol,omitempty"`
	// VLESSServer — сервер VLESS, выбранный в трее, по подписи
	// (vless.ServerLabel: имя из подписки или «Сервер N»), а не по номеру:
	// провайдер может переставить список. Пусто — первый. Не секрет.
	VLESSServer string `json:"vless_server,omitempty"`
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
	if !s.VKAccess.valid() {
		s.VKAccess = VKAccessUnset
	}
	s.ConnectionMode = connmode.Parse(string(s.ConnectionMode))
	if !s.Protocol.valid() {
		s.Protocol = ProtocolDefault
	}
}

// storedSettings — settings.json как он лежит на диске: AppSettings и токен
// под DPAPI, base64(DPAPI(токена)), как ссылки режима эксперта и сессия VK.
// LegacyAccessToken — токен открытым текстом, как его хранили сборки до
// 2026-12-05: читается один раз и переносится под DPAPI, а не пишется.
type storedSettings struct {
	AppSettings
	AccessTokenDPAPI  string `json:"access_token_dpapi,omitempty"`
	LegacyAccessToken string `json:"access_token,omitempty"`
}

// sealedToken — последний токен, зашифрованный или расшифрованный здесь, и его
// блоб: SaveSettings зовут на каждое переключение в трее, и тот же токен не
// шифруется заново — а settings.json не меняется от сохранения к сохранению.
var sealedToken struct {
	mu          sync.Mutex
	token, blob string
}

func rememberSealedToken(token, blob string) {
	sealedToken.mu.Lock()
	sealedToken.token, sealedToken.blob = token, blob
	sealedToken.mu.Unlock()
}

// sealAccessToken — токен для settings.json: base64(DPAPI(token)), "" — без
// токена. Не зашифровалось — ошибка: открытым текстом токен не пишется.
func sealAccessToken(token string) (string, error) {
	if token == "" {
		return "", nil
	}
	sealedToken.mu.Lock()
	if sealedToken.token == token && sealedToken.blob != "" {
		blob := sealedToken.blob
		sealedToken.mu.Unlock()
		return blob, nil
	}
	sealedToken.mu.Unlock()
	raw, err := encryptDPAPI([]byte(token))
	if err != nil {
		return "", err
	}
	blob := base64.StdEncoding.EncodeToString(raw)
	rememberSealedToken(token, blob)
	return blob, nil
}

// openAccessToken — токен из access_token_dpapi.
func openAccessToken(blob string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return "", err
	}
	text, err := decryptDPAPI(raw)
	if err != nil {
		return "", err
	}
	token := string(text)
	rememberSealedToken(token, blob)
	return token, nil
}

func settingsPath() string { return DefaultConfigDir() + `\settings.json` }

// LoadSettings загружает настройки из %APPDATA%\WgKeyBot\settings.json.
//
// Токен открытым текстом от прежней сборки переносится под DPAPI сразу, при
// первом чтении, и файл переписывается без него: импортировать заново ничего
// не нужно. Токен, который не расшифровался (профиль перенесён на другую
// машину или другому пользователю), считается отсутствующим: конфиг
// обновится после нового импорта, как без токена.
func LoadSettings() AppSettings {
	data, err := os.ReadFile(settingsPath())
	if err != nil {
		s := AppSettings{}
		s.normalize()
		return s
	}
	var st storedSettings
	if json.Unmarshal(data, &st) != nil {
		st = storedSettings{}
	}
	s := st.AppSettings
	s.normalize()
	if st.AccessTokenDPAPI != "" {
		token, err := openAccessToken(st.AccessTokenDPAPI)
		if err == nil {
			s.AccessToken = token
		} else {
			log.Printf("[Settings] saved access token unreadable (%v) — treated as absent", err)
		}
	}
	if st.LegacyAccessToken != "" {
		if s.AccessToken == "" {
			s.AccessToken = st.LegacyAccessToken
		}
		// Файл переписывается, только если токен зашифровался. Иначе токен
		// работает до выхода, а на диске его не станет с первым же
		// сохранением настроек (SaveSettings): открытым текстом его не
		// пишет ничто.
		if err := saveSettings(s); err != nil {
			log.Printf("[Settings] access token left in the clear: %v", err)
		} else {
			log.Printf("[Settings] access token moved under DPAPI")
		}
	}
	return s
}

// SaveSettings сохраняет настройки в %APPDATA%\WgKeyBot\settings.json, токен —
// под DPAPI. Если Windows его не зашифровала, остальные настройки сохраняются
// без токена: открытым текстом он на диск не ложится, а в памяти остаётся до
// выхода.
func SaveSettings(s AppSettings) {
	if err := saveSettings(s); err != nil {
		log.Printf("[Settings] access token not saved: %v", err)
		s.AccessToken = ""
		saveSettings(s)
	}
}

// saveSettings пишет settings.json; ошибка — только DPAPI токена, и тогда не
// пишется ничего.
func saveSettings(s AppSettings) error {
	blob, err := sealAccessToken(s.AccessToken)
	if err != nil {
		return err
	}
	dir := DefaultConfigDir()
	os.MkdirAll(dir, 0700)
	data, _ := json.MarshalIndent(storedSettings{AppSettings: s, AccessTokenDPAPI: blob}, "", "  ")
	os.WriteFile(settingsPath(), data, 0600)
	return nil
}
