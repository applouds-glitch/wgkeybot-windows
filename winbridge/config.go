package winbridge

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/wgkeybot/windows/pkg/connlink"
	"github.com/wgkeybot/windows/pkg/proxy"
	"github.com/wgkeybot/windows/pkg/vless"
)

// defaultTURNMTU — MTU туннеля поверх TURN, когда конфиг его не называет; MTU из
// конфига берётся как есть (бот выдаёт 1280). Каждый внутренний пакет уходит
// завёрнутым в WireGuard (+32 Б), WRAP (+14 Б, а сервер добивает downlink ещё
// до 32 Б), TURN ChannelData (+4 Б) и UDP/IPv4 (+28 Б): при 1280 это до ~1390 Б
// на проводе, при 1200 — до ~1310. Значение то же, что у Android-клиента
// (TurnConfigProcessor.TURN_DEFAULT_MTU).
const defaultTURNMTU = 1200

// TunnelConfig — полная конфигурация тоннеля, прочитанная из .conf-файла.
type TunnelConfig struct {
	// Стандартный WireGuard [Interface]
	PrivateKey string
	Address    []string // CIDR-адреса интерфейса
	DNS        []string
	MTU        int

	// Стандартный WireGuard [Peer]
	PublicKey           string
	PresharedKey        string
	Endpoint            string // оригинальный endpoint из конфига
	AllowedIPs          []string
	PersistentKeepalive int

	// TURN-настройки (из #@wgt: комментариев)
	TURN proxy.Config

	// Имя тоннеля (имя файла без .conf)
	Name string
}

// ParseConfFile читает .conf файл WireGuard с опциональными #@wgt: расширениями.
func ParseConfFile(path string) (*TunnelConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseConfBytes(data, path)
}

// parseConfBytes парсит WireGuard конфиг из байтов.
// path используется только для извлечения имени тоннеля.
func parseConfBytes(data []byte, path string) (*TunnelConfig, error) {
	cfg := &TunnelConfig{MTU: defaultTURNMTU}

	// Имя тоннеля = имя файла без расширения
	base := path
	if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
		base = base[idx+1:]
	}
	// Убираем любое расширение (.conf, .wgkbot, ...)
	if idx := strings.LastIndex(base, "."); idx >= 0 {
		base = base[:idx]
	}
	cfg.Name = base

	var section string
	var wgtLines []string

	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#@wgt:") {
			wgtLines = append(wgtLines, line)
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)

		switch section {
		case "interface":
			switch strings.ToLower(k) {
			case "privatekey":
				cfg.PrivateKey = v
			case "address":
				cfg.Address = append(cfg.Address, splitCSV(v)...)
			case "dns":
				cfg.DNS = append(cfg.DNS, splitCSV(v)...)
			case "mtu":
				if n, err := strconv.Atoi(v); err == nil {
					cfg.MTU = n
				}
			}
		case "peer":
			switch strings.ToLower(k) {
			case "publickey":
				cfg.PublicKey = v
			case "presharedkey":
				cfg.PresharedKey = v
			case "endpoint":
				cfg.Endpoint = v
			case "allowedips":
				cfg.AllowedIPs = append(cfg.AllowedIPs, splitCSV(v)...)
			case "persistentkeepalive":
				if n, err := strconv.Atoi(v); err == nil {
					cfg.PersistentKeepalive = n
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	parseTURNSettings(wgtLines, &cfg.TURN)
	return cfg, nil
}

// parseTURNSettings заполняет proxy.Config из списка #@wgt: строк.
func parseTURNSettings(lines []string, t *proxy.Config) {
	// UDP — единственный транспорт до релеев в проде; TCP-ветка dialAndAllocate
	// осталась от апстрима. Конфиг без строки #@wgt:UseUDP должен подниматься по
	// UDP, а не проваливаться в нулевое значение false.
	t.UseUDP = true
	for _, line := range lines {
		if !strings.HasPrefix(line, "#@wgt:") {
			continue
		}
		k, v, ok := strings.Cut(line[6:], "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "enableturn":
			// Флаг включения — просто наличие @wgt: секции уже подразумевает включение
		case "vklink":
			t.VKLink = v
		case "useudp":
			t.UseUDP = strings.EqualFold(v, "true")
		case "streamnum":
			if n, err := strconv.Atoi(v); err == nil {
				t.StreamsTotal = clamp(n, 1, 128)
			}
		case "localport":
			if n, err := strconv.Atoi(v); err == nil {
				t.ListenAddr = fmt.Sprintf("127.0.0.1:%d", clamp(n, 1, 65535))
			}
		case "ipport":
			t.PeerAddr = v
		case "turnip":
			t.TurnIP = v
		case "turnport":
			if n, err := strconv.Atoi(v); err == nil {
				t.TurnPort = clamp(n, 1, 65535)
			}
		case "peertype":
			t.PeerType = v
		case "streamspercred":
			if n, err := strconv.Atoi(v); err == nil {
				t.StreamsPerCred = clamp(n, 1, proxy.MaxStreamsPerCredential)
			}
		case "watchdogtimeout":
			if n, err := strconv.Atoi(v); err == nil && n >= 5 {
				t.WatchdogSecs = n
			}
		case "wrapkey":
			t.WrapKey = v
		case "extrarelays":
			t.ExtraRelays = v
		}
	}
}

// BuildWGUAPIConfig строит строку конфигурации в формате WireGuard UAPI.
// listenAddr — адрес TURN-прокси (127.0.0.1:PORT), заменяет оригинальный Endpoint.
func (c *TunnelConfig) BuildWGUAPIConfig(listenAddr string) string {
	var sb strings.Builder

	// [Interface]
	sb.WriteString("private_key=" + keyToHex(c.PrivateKey) + "\n")

	// [Peer]
	sb.WriteString("public_key=" + keyToHex(c.PublicKey) + "\n")
	if c.PresharedKey != "" {
		sb.WriteString("preshared_key=" + keyToHex(c.PresharedKey) + "\n")
	}

	endpoint := listenAddr
	if endpoint == "" {
		endpoint = c.Endpoint
	}
	sb.WriteString("endpoint=" + endpoint + "\n")

	for _, a := range c.AllowedIPs {
		sb.WriteString("allowed_ip=" + strings.TrimSpace(a) + "\n")
	}
	if c.PersistentKeepalive > 0 {
		sb.WriteString(fmt.Sprintf("persistent_keepalive_interval=%d\n", c.PersistentKeepalive))
	}

	return sb.String()
}

const apiBaseURL = "https://" + connlink.ServiceHost

// AppVersion отправляется в заголовке X-App-Version каждого запроса к API.
// Устанавливается пакетом tray при старте.
var AppVersion = "dev"

// ErrUnauthorized возвращается когда сервер отвечает 401.
// Пользователю нужно заново выполнить импорт токена.
var ErrUnauthorized = errors.New("сессия устарела, выполните «Импорт токена...» заново")

// ErrSubscriptionExpired — 401 с телом {"error": "subscription expired"}: сессия
// жива, кончилась подписка. Отдельно от ErrUnauthorized: повторный импорт
// токена тут не поможет, а совет сделать его уводил человека не туда. Бот
// отвечает так и на /api/v1/config, и на /api/v1/init.
var ErrSubscriptionExpired = errors.New("Подписка истекла. Продлите её в боте, после этого обновите конфиг.")

// unauthorizedError разбирает тело ответа 401: истёкшая подписка — своя
// ошибка, всё прочее — ErrUnauthorized.
func unauthorizedError(body []byte) error {
	var j struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &j) == nil && j.Error == "subscription expired" {
		return ErrSubscriptionExpired
	}
	return ErrUnauthorized
}

// statusError — сервер ответил, и ответ не 2xx.
type statusError struct {
	code int
	body string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("сервер вернул %d: %s", e.code, e.body)
}

// UpgradeRequiredError возвращается когда сервер отвечает 426.
type UpgradeRequiredError struct {
	DownloadURL string
}

func (e *UpgradeRequiredError) Error() string {
	return "требуется обновление приложения"
}

// apiResolver резолвит хосты control-plane (key.shadowgate.online и зеркало
// API) через закалённый резолвер прокси (UDP→DoH→DoT-фолбэк) вместо
// системного DNS. Это снимает зависимость от роутерного DNS: при его таймауте
// запрос всё равно уходит на Yandex/Google (в т.ч. поверх DoH/DoT, если UDP/53
// режут). Кэш отдельный от bootstrap-кэша прокси — лукапы API не попадают в
// ResolvedHostIPs() и не порождают лишних bypass-маршрутов: в режиме VPN
// запросы к API и зеркалу идут через туннель.
var apiResolver = proxy.NewDnsCache()

// apiClient — HTTP-клиент прямых запросов к API и к его зеркалу (apiDirect).
// DialContext подменяет резолвинг на apiResolver; TLS (SNI/проверка серта) при
// этом по-прежнему идёт по имени хоста из URL, а не по IP, потому что
// http.Transport накладывает TLS поверх уже установленного TCP-соединения.
// Запрос целиком ограничивает proxy.APIClient (3 с); Timeout — только страховка.
var apiClient = &http.Client{
	Timeout: 15 * time.Second,
	Transport: &http.Transport{
		// Запросов к API — единицы за день, а соединение, открытое до
		// подключения VPN, после него ведёт в никуда и съело бы все 3 с пути.
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			// IP-литералы пропускаем как есть — резолвить нечего.
			if net.ParseIP(host) == nil {
				ip, rerr := apiResolver.Resolve(ctx, host)
				if rerr != nil {
					return nil, fmt.Errorf("resolve %s: %w", host, rerr)
				}
				host = ip
			}
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(host, port))
		},
	},
}

// unreachableError — до API не дошёл ни один путь: ни его адрес, ни зеркало,
// ни DNS-туннель (proxy.APIClient). cause — неудача первого пути, без URL (в
// пути /api/v1/init — токен) и без имени зеркала.
type unreachableError struct{ cause error }

func (e *unreachableError) Error() string {
	if errors.Is(e.cause, proxy.ErrAPINoAnswer) {
		return "Не удалось связаться с сервером: он не ответил"
	}
	return "Не удалось связаться с сервером: " + e.cause.Error()
}

func (e *unreachableError) Unwrap() error { return e.cause }

// apiGet выполняет GET path у API с заголовками X-App-Version и Authorization:
// адрес API, затем зеркало (по 3 с), затем — только при опущенном туннеле —
// DNS-туннель (proxy.APIClient, порт Android ApiClient.request). Раньше запрос
// трижды повторялся по одному адресу с таймаутом 15 с: под белым списком это
// почти минута ожидания впустую. Любой HTTP-ответ (401/426/404/5xx) — слово
// сервера, с какого бы пути он ни пришёл, и разбирается одинаково.
func apiGet(path, accessToken string) ([]byte, error) {
	headers := map[string]string{
		"Accept":        "application/json",
		"X-App-Version": strings.SplitN(AppVersion, "-", 2)[0],
	}
	if accessToken != "" {
		headers["Authorization"] = "Bearer " + accessToken
	}
	answer, err := apiRoute().Get(context.Background(), path, headers)
	if err != nil {
		var unreachable *proxy.APIUnreachableError
		if errors.As(err, &unreachable) {
			return nil, &unreachableError{cause: unreachable.Err}
		}
		return nil, err
	}
	switch body := answer.Body; answer.Status {
	case http.StatusUnauthorized:
		return nil, unauthorizedError(body)
	case http.StatusUpgradeRequired:
		var j struct {
			DownloadURL string `json:"download_url"`
		}
		json.Unmarshal(body, &j)
		return nil, &UpgradeRequiredError{DownloadURL: j.DownloadURL}
	default:
		if answer.Status < 200 || answer.Status >= 300 {
			return nil, &statusError{code: answer.Status, body: strings.TrimSpace(string(body))}
		}
		return body, nil
	}
}

// Fetched — то, что control plane отдаёт вместе с конфигом.
type Fetched struct {
	Config      []byte
	AccessToken string
	// SubscriptionExpiresAt — срок подписки, как его выдал сервер (RFC 3339,
	// UTC; pkg/subscription); пусто, если сервер его не прислал.
	SubscriptionExpiresAt string
	// VLESSSubscriptionURL — адрес подписки VLESS пользователя
	// (subscriptionURLOf), пусто — подписки нет.
	VLESSSubscriptionURL string
}

// subscriptionURLOf — адрес подписки VLESS из ответа API, "" без него
// (Android ApiClient.subscriptionUrlOf): бот присылает его как
// subscription_page (2026-12-13: адрес живой подписки Bedolaga, один на все
// устройства одного аккаунта Telegram; нет подписки — нет поля);
// subscription_url, имя, которое приложение читало первым, берётся, когда он
// есть. Всё, что не https-адрес, считается отсутствием.
func subscriptionURLOf(fields ...looseString) string {
	for _, f := range fields {
		if v := strings.TrimSpace(string(f)); vless.IsSubscriptionURL(v) {
			return v
		}
	}
	return ""
}

// looseString — строковое поле ответа API, которое необязательно: null,
// число или объект на его месте читаются как "", а не роняют разбор всего
// ответа — вместе с конфигом, ради которого он запрошен.
type looseString string

func (l *looseString) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*l = looseString(s)
	} else {
		*l = ""
	}
	return nil
}

// InitFromToken выполняет первичный импорт по одноразовому токену.
// Возвращает конфиг и access_token для последующих вызовов FetchConfig.
func InitFromToken(token string) (*Fetched, error) {
	body, err := apiGet("/api/v1/init/"+token, "")
	if err != nil {
		return nil, initError(err)
	}
	var result struct {
		AccessToken string      `json:"access_token"`
		Config      string      `json:"config"`
		Expires     string      `json:"subscription_expires_at"`
		SubURL      looseString `json:"subscription_url"`
		SubPage     looseString `json:"subscription_page"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}
	if result.AccessToken == "" {
		return nil, fmt.Errorf("сервер вернул пустой access_token")
	}
	if result.Config == "" {
		return nil, fmt.Errorf("сервер вернул пустой config")
	}
	return &Fetched{Config: []byte(strings.TrimSpace(result.Config)), AccessToken: result.AccessToken,
		SubscriptionExpiresAt: result.Expires, VLESSSubscriptionURL: subscriptionURLOf(result.SubURL, result.SubPage)}, nil
}

// FetchConfig обновляет конфиг по сохранённому access_token.
func FetchConfig(accessToken string) (*Fetched, error) {
	body, err := apiGet("/api/v1/config", accessToken)
	if err != nil {
		return nil, err
	}
	var result struct {
		Config  string      `json:"config"`
		Expires string      `json:"subscription_expires_at"`
		SubURL  looseString `json:"subscription_url"`
		SubPage looseString `json:"subscription_page"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}
	if result.Config == "" {
		return nil, fmt.Errorf("сервер вернул пустой config")
	}
	return &Fetched{Config: []byte(strings.TrimSpace(result.Config)), AccessToken: accessToken,
		SubscriptionExpiresAt: result.Expires, VLESSSubscriptionURL: subscriptionURLOf(result.SubURL, result.SubPage)}, nil
}

// ConfigHash — SHA-256 конфига в hex. По нему tray решает, изменился ли
// конфиг с последнего сохранения: control plane отдаёт его целиком при каждом
// запросе, а рвать туннель ради того же самого конфига незачем.
func ConfigHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// DefaultConfigDir возвращает директорию хранения конфигов.
func DefaultConfigDir() string {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		appData = os.TempDir()
	}
	return appData + `\WgKeyBot`
}

// DefaultConfigPath возвращает путь к единственному конфигу приложения.
// Приложение хранит ровно один конфиг — без выбора между несколькими.
func DefaultConfigPath() string {
	return DefaultConfigDir() + `\config.wgkbot`
}

// SaveConfig шифрует конфиг через DPAPI и сохраняет в единственный файл
// config.wgkbot. Файл нечитаем без Windows-аккаунта пользователя.
// Любые устаревшие конфиги удаляются — должен остаться только один.
func SaveConfig(data []byte) (string, error) {
	dir := DefaultConfigDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("create config dir: %w", err)
	}
	path := DefaultConfigPath()

	encrypted, err := encryptDPAPI(data)
	if err != nil {
		return "", fmt.Errorf("encrypt config: %w", err)
	}

	if _, err := os.Stat(path); err == nil {
		os.Rename(path, path+".bak")
	}
	if err := os.WriteFile(path, encrypted, 0600); err != nil {
		return "", fmt.Errorf("write config: %w", err)
	}

	// Удаляем устаревшие конфиги (в т.ч. со старыми именами по токену),
	// чтобы в директории остался ровно один config.wgkbot.
	if old, _ := ListConfigs(); len(old) > 0 {
		for _, p := range old {
			if p != path {
				os.Remove(p)
			}
		}
	}
	return path, nil
}

// ParseEncryptedConfig расшифровывает .wgkbot файл и парсит его как WireGuard конфиг.
func ParseEncryptedConfig(path string) (*TunnelConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	plaintext, err := decryptDPAPI(raw)
	if err != nil {
		return nil, fmt.Errorf("decrypt config: %w", err)
	}
	return parseConfBytes(plaintext, path)
}

// ListConfigs возвращает пути ко всем .wgkbot файлам в DefaultConfigDir.
func ListConfigs() ([]string, error) {
	dir := DefaultConfigDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var paths []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".wgkbot") {
			paths = append(paths, dir+`\`+e.Name())
		}
	}
	return paths, nil
}

// splitCSV разбивает строку через запятую, убирая пробелы.
func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// keyToHex converts a base64-encoded WireGuard key to lowercase hex.
// wireguard-go IpcSet only accepts hex for private_key/public_key/preshared_key.
func keyToHex(b64key string) string {
	b64key = strings.TrimSpace(b64key)
	if b64key == "" {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(b64key)
	if err != nil {
		// Try without padding (some configs omit it)
		raw, err = base64.RawStdEncoding.DecodeString(b64key)
		if err != nil {
			return b64key // already hex or unknown format — pass through
		}
	}
	return hex.EncodeToString(raw)
}

// ValidateEndpoint проверяет, что строка является корректным host:port.
func ValidateEndpoint(ep string) error {
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return err
	}
	if host == "" || port == "" {
		return fmt.Errorf("empty host or port in endpoint %q", ep)
	}
	return nil
}
