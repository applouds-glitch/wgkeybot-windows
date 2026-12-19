package winbridge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wgkeybot/windows/pkg/crashlog"
	"github.com/wgkeybot/windows/pkg/expert"
	"github.com/wgkeybot/windows/pkg/proxy"
	"github.com/wgkeybot/windows/pkg/watchdog"
	"github.com/wgkeybot/windows/pkg/wintundll"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// LogPath — путь к файлу логов (устанавливается через InitLogging).
var LogPath string

// InitLogging перенаправляет логи proxy-пакета и стандартного log в файл.
// Вызывать один раз при старте приложения.
func InitLogging() {
	dir := DefaultConfigDir()
	os.MkdirAll(dir, 0700)
	path := dir + `\wgkeybot.log`
	LogPath = path

	proxy.SetLogFilePath(path)

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err == nil {
		log.SetOutput(nulFreeWriter{f})
	}
}

// crashLogLimit — за этим размером crash.log при старте уезжает в crash.log.old.
// Паника пишет сообщение и стек паникующей горутины — килобайты, так что предел
// достигается только серией падений.
const crashLogLimit = 1 << 20

// InitCrashOutput направляет паники и fatal error Go в файл (pkg/crashlog): с
// --debug — в wgkeybot.log, следом за строками журнала, без него — в
// crash.log, потому что журнала тогда нет вовсе. Вызывать из main до создания
// трея: паника раньше этого уходит в никуда.
func InitCrashOutput(debug bool) {
	dir := DefaultConfigDir()
	os.MkdirAll(dir, 0700)
	path, limit := dir+`\crash.log`, int64(crashLogLimit)
	if debug {
		path, limit = dir+`\wgkeybot.log`, 0
	}
	if err := crashlog.Open(path, limit); err != nil {
		log.Printf("[Crash] паники Go не будут записаны в %s: %v", path, err)
	}
}

// InitProxyState называет прокси папку, где он держит то, что должно пережить
// перезапуск приложения: адреса VK API на случай мёртвого DNS
// (pkg/proxy/vk_host_memory.go) и отдых релеев (pkg/proxy/relay_rest_store.go).
// Вызывать один раз при старте приложения — до первого Connect и до проверки
// ссылки в режиме эксперта.
func InitProxyState() {
	dir := DefaultConfigDir()
	os.MkdirAll(dir, 0700)
	proxy.SetStateDir(dir)
	// И креды нашего сервера — под DPAPI (server_creds.go).
	proxy.SetServerCredsStore(ServerCredsStore())
}

// nulFreeWriter вырезает NUL из строк стандартного log: ошибки прокси, которые
// пишут winbridge и tray, несут reason phrase релея VK вместе с его
// завершающим нулём (то же делает logf в pkg/proxy).
type nulFreeWriter struct{ w io.Writer }

func (n nulFreeWriter) Write(p []byte) (int, error) {
	if bytes.IndexByte(p, 0) < 0 {
		return n.w.Write(p)
	}
	if _, err := n.w.Write(bytes.ReplaceAll(p, []byte{0}, nil)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Manager управляет жизненным циклом одного WireGuard/TURN-тоннеля на Windows.
type Manager struct {
	mu        sync.Mutex
	cfg       *TunnelConfig
	tunnel    *proxy.Tunnel
	routeMgr  *RouteManager
	socks     *SocksServer
	mode      Mode
	socksPort int
	phys      physNet       // physical network at connect time, for detecting network changes
	wgLUID    winipcfg.LUID // wintun adapter LUID (VPN mode), for route cleanup on disconnect
	netWatch  *NetworkWatcher
	connected bool

	// dnsFilter — фильтры WFP, которые не пускают DNS мимо туннеля WireGuard
	// (dnsfilter.go), в режиме VPN; dnsUnfiltered — Windows их не дала, и
	// туннель работает без них.
	dnsFilter     *dnsFilter
	dnsUnfiltered bool

	// netLost — физический шлюз был и пропал. Ведёт CheckNetworkChange; без
	// сети watchdog не объявляет туннель мёртвым. Если шлюза не было с самого
	// подключения (SOCKS-режим на аплинке без next-hop, например PPPoE), флаг
	// так и остаётся false — иначе watchdog на таком аплинке молчал бы всегда.
	netLost atomic.Bool

	// relaySwitchedAt — когда транспорт до релеев последний раз переключали
	// (SetRelayTransport): в начале перезапуска и когда он поднялся или не
	// поднялся. Сторож превращает это в Course.Rebuilt — старое рукопожатие не
	// в счёт, новому транспорту даётся RebuiltGrace, — иначе он судил бы новый
	// транспорт по рукопожатию старого и перезапустил бы или снёс его, пока
	// тот поднимается (ревью Codex порта на Windows, 2026-10-23).
	relaySwitchedAt atomic.Pointer[time.Time]

	// ownCalls — где трей держит свой звонок VK того, кто вошёл (vkowncall.go,
	// UseVKOwnCall); nil — подключению он не положен. onOwnCall — подключение
	// идёт по нему.
	ownCalls  VKOwnCallStore
	onOwnCall atomic.Bool

	// vless — план подключения по VLESS (vless_tunnel.go, UseVLESS); nil —
	// через релеи VK. xray — его живое подключение.
	vless *VLESSPlan
	xray  *vlessRun
	// xraySwitching — идёт смена сервера VLESS (SwitchVLESSServer): сторож
	// не считает Xray упавшим, Stats не показывает «рукопожатие».
	xraySwitching atomic.Bool
}

// NewManager создаёт Manager для заданного конфига в режиме VPN.
func NewManager(cfg *TunnelConfig) *Manager {
	return &Manager{cfg: cfg, mode: ModeVPN, socksPort: DefaultSocksPort}
}

// SetMode задаёт режим работы (vpn / socks) и порт SOCKS5-сервера.
// Вызывать до Connect; на подключённом туннеле игнорируется.
func (m *Manager) SetMode(mode Mode, socksPort int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.connected {
		return
	}
	if mode != ModeVPN && mode != ModeSOCKS {
		mode = ModeVPN
	}
	if socksPort < 1 || socksPort > 65535 {
		socksPort = DefaultSocksPort
	}
	m.mode = mode
	m.socksPort = socksPort
}

// Connect запускает тоннель: TURN-прокси → WireGuard → маршруты.
// terminalConnectError — отказ Connect, который повтор не исправит: VK требует
// вход в аккаунт или не принимает его, звонок мёртв, TURN-прокси сдался, капча
// не решена, в конфиге нет TURN. Реконнект watchdog'а на нём останавливается, а
// не повторяет попытку.
type terminalConnectError struct{ err error }

func (e *terminalConnectError) Error() string { return e.err.Error() }
func (e *terminalConnectError) Unwrap() error { return e.err }

func terminal(err error) error { return &terminalConnectError{err: err} }

// IsTerminalConnectError сообщает, что ошибку Connect повтор не исправит.
func IsTerminalConnectError(err error) bool {
	var t *terminalConnectError
	return errors.As(err, &t)
}

// errVKUnreachable — старт прокси истёк без кредов, и VK не вернул ни байта ни
// по одному соединению (proxy.ReadyStatusVKUnreachable): за шлюзом нет
// интернета, не пройден captive portal или перед VK фильтр. Не терминальная:
// сеть может вернуться, и реконнект watchdog'а пробует снова, — но пользователю
// говорится, что дело в сети, а не в TURN или конфиге.
var errVKUnreachable = errors.New(msgVKUnreachable)

// IsVKUnreachable сообщает, что Connect не дошёл до VK по этой сети.
func IsVKUnreachable(err error) bool { return errors.Is(err, errVKUnreachable) }

// errRelaysCarryNothing — старт истёк с кредами и аллокациями, но ни один поток
// не провёл через релей ни одного круга (proxy.ReadyStatusRelaysCarryNothing).
// По UDP так выглядит сеть, где ответы на Allocate доходят, а данные через релей
// — нет (мобильный Ростелеком за белым списком), и пользователю предлагается
// TCP до релеев; по TCP — релеи отвечают, а сервер через них нет. Не
// терминальная, как errVKUnreachable.
var (
	errRelaysCarryNothingUDP = errors.New(msgRelaysCarryNothingUDP)
	errRelaysCarryNothingTCP = errors.New(msgRelaysCarryNothingTCP)
)

func relaysCarryNothing(overTCP bool) error {
	if overTCP {
		return errRelaysCarryNothingTCP
	}
	return errRelaysCarryNothingUDP
}

// serverSilentError — релеи ответили, а сервер за ними молчит через все
// (proxy.ReadyStatusServerSilent, Android f0cda74b: так с 2026-12-04 выглядели
// berlin и berlin2 из российских сетей). Это errRelaysCarryNothing* того же
// транспорта, только узнанный точнее: текст, подсказка TCP и предложение
// резервного режима — как у неё (по UDP так же выглядит и сеть, где помогает
// TCP), а трей сперва запрашивает конфиг вне расписания — бот мог перевести
// пользователя на другой сервер (IsServerSilent).
type serverSilentError struct{ relays error }

func (e serverSilentError) Error() string { return e.relays.Error() }
func (e serverSilentError) Unwrap() error { return e.relays }

func serverSilent(overTCP bool) error {
	return serverSilentError{relays: relaysCarryNothing(overTCP)}
}

// LocalPortBusyError — локальный порт WireGuard (#@wgt:LocalPort) занят
// другим приложением, скорее всего другим VPN-клиентом (Android 10e51a86,
// wgk_local_port_busy). До VK и релеев дело не дошло: это не провал релеев
// (в счёт резервного режима не идёт) и не повод предлагать TCP или резервный
// режим, который занимает тот же порт. Повтор не терминальный: приложение
// может порт отпустить.
type LocalPortBusyError struct{ Port int }

func (e *LocalPortBusyError) Error() string {
	where := "локальный порт"
	if e.Port > 0 {
		where = fmt.Sprintf("локальный порт 127.0.0.1:%d", e.Port)
	}
	return "Не удаётся подключиться: " + where + " занят другим приложением, скорее всего другим VPN-клиентом. " +
		"Закройте его (или перезагрузите компьютер) и подключитесь снова."
}

func localPortBusy(listenAddr string) error {
	_, port, _ := net.SplitHostPort(listenAddr)
	n, _ := strconv.Atoi(port)
	log.Printf("[Manager] The local port %s is taken by another app — not retrying another transport or the reserve mode", listenAddr)
	return &LocalPortBusyError{Port: n}
}

// IsLocalPortBusy сообщает, что подключение не прошло из-за занятого
// локального порта.
func IsLocalPortBusy(err error) bool {
	var e *LocalPortBusyError
	return errors.As(err, &e)
}

// IsServerSilent сообщает, что подключение не прошло потому, что сервер молчал
// за отвечавшими релеями.
func IsServerSilent(err error) bool {
	var silent serverSilentError
	return errors.As(err, &silent)
}

// errCallRequiresAuth — VK не пускает в звонок без входа в аккаунт VK
// (vkaccount.go; с 2026-12-02 анонимно — ни в один звонок): лечит вход в VK.
// errCallUnavailable — звонок мёртв или ссылка неверна: лечит только новый
// конфиг.
var (
	errCallRequiresAuth = errors.New(msgCallRequiresAuth)
	errCallUnavailable  = errors.New(msgCallUnavailable)
)

// NeedsFreshConfig сообщает, что Connect упёрся в ссылку на звонок VK, которую
// исправит только новый конфиг с сервера (CALL_UNAVAILABLE): трей предлагает
// обновить его сразу. CALL_REQUIRES_AUTH до 2026-12-02 тоже лечился новым
// конфигом, теперь — входом в VK (NeedsVKSignIn).
func NeedsFreshConfig(err error) bool {
	return errors.Is(err, errCallUnavailable)
}

// SuggestsRelayTCP сообщает, что релеи по UDP отвечали, а данные через них не
// шли — сеть, где помогает TCP до релеев (errRelaysCarryNothingUDP): трей
// предлагает переключиться и подключиться снова.
func SuggestsRelayTCP(err error) bool { return errors.Is(err, errRelaysCarryNothingUDP) }

// IsRelaysCarryNothing сообщает, что релеи отвечали, а данные через них не шли.
func IsRelaysCarryNothing(err error) bool {
	return errors.Is(err, errRelaysCarryNothingUDP) || errors.Is(err, errRelaysCarryNothingTCP)
}

// HadGateway сообщает, был ли у подключения физический шлюз — при подключении
// или появившийся после (см. CheckNetworkChange).
func (m *Manager) HadGateway() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.phys.gw != ""
}

// physNet — физическая сеть подключения: дефолтный шлюз и интерфейс, через
// который он доступен. Тот же шлюз за другим интерфейсом — тоже другая сеть:
// Wi-Fi и Ethernet к одному роутеру видят один 192.168.1.1, а сокеты выходят с
// разных адресов, и для релея это чужой 5-tuple. Принцип iOS network_switch.go
// (интерфейс плюс адреса); смену адреса по DHCP на том же интерфейсе это не
// ловит.
type physNet struct{ gw, ifIndex string }

func (n physNet) String() string { return n.gw + " (if " + n.ifIndex + ")" }

// currentPhysNet читает физическую сеть из таблицы маршрутов; false — шлюза нет.
func currentPhysNet() (physNet, bool) {
	gw, ifIndex, err := DefaultGateway()
	if err != nil || gw == "" {
		return physNet{}, false
	}
	return physNet{gw: gw, ifIndex: ifIndex}, true
}

// ctx используется для отмены ожидания (captcha, timeout).
func (m *Manager) Connect(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.connected {
		return fmt.Errorf("tunnel already connected")
	}

	// По VLESS — Xray вместо TURN и WireGuard (vless_tunnel.go).
	if m.vless != nil {
		if err := m.connectXray(ctx); err != nil {
			return err
		}
		m.connected = true
		log.Printf("[Manager] VLESS connected")
		return nil
	}

	// Clean up partial state on failure or cancellation — the caller may
	// cancel ctx and call Disconnect concurrently; this defer ensures
	// routeMgr and tunnel are freed even if Disconnect never reaches them.
	var connected bool
	defer func() {
		if connected {
			return
		}
		if m.socks != nil {
			m.socks.Close()
			m.socks = nil
		}
		m.closeDNSFilterLocked()
		if m.tunnel != nil {
			m.tunnel.Stop()
			m.tunnel = nil
		}
		if m.routeMgr != nil {
			proxy.ClearBypassRouter(m.routeMgr)
			m.routeMgr.Cleanup()
			m.routeMgr = nil
		}
	}()

	cfg := m.cfg

	// 1. В режиме VPN создаём RouteManager ДО поднятия WireGuard (чтобы TURN
	//    трафик шёл через физический интерфейс при добавлении маршрутов).
	//    В режиме SOCKS системная маршрутизация не трогается — RouteManager не нужен.
	var routeMgr *RouteManager
	if m.mode == ModeVPN {
		rm, err := NewRouteManager(cfg.DNS)
		if err != nil {
			return fmt.Errorf("route manager: %w", err)
		}
		routeMgr = rm
		m.routeMgr = rm
		// Прокси спрашивает маршрут перед каждым дозвоном (pkg/proxy/bypass.go):
		// адреса, узнанные уже под поднятым VPN, тоже уходят мимо туннеля.
		proxy.SetBypassRouter(rm)
	}

	// 1b. Физический шлюз — точка отсчёта для детекта смены сети (в обоих
	//     режимах) и первый ответ на вопрос «есть ли сеть вообще»: без шлюза
	//     воркеры прокси ждут у гейта (proxy.SetNetworkAvailable), а не жгут
	//     креды и Allocate-квоту впустую. Дальше флаг ведёт CheckNetworkChange.
	m.phys, _ = currentPhysNet()
	proxy.SetNetworkAvailable(m.phys.gw != "")

	// 2. Определяем DNS — сначала пробуем системный, иначе встроенный.
	sysDNS := GetSystemDNS()
	log.Printf("[Manager] System DNS: %v", sysDNS)

	// 3. Строим proxy.Config из TunnelConfig.
	proxyCfg := cfg.TURN
	proxyCfg.SystemDNS = sysDNS
	if proxyCfg.ListenAddr == "" {
		proxyCfg.ListenAddr = "127.0.0.1:0"
	}

	if proxyCfg.VKLink == "" && !proxyCfg.DNSMode {
		return terminal(fmt.Errorf(
			"конфиг %q не содержит настроек TURN.\n\n"+
				"Убедитесь, что конфиг получен через бота @wg_key_bot\n"+
				"и содержит строку #@wgt:VKLink = ...",
			cfg.Name,
		))
	}

	// 3b. Свой звонок VK того, кто вошёл (vkowncall.go, Android 6491722d): его
	//     ссылка — ссылка этого старта вместо ссылок конфига; не вышло — ссылки
	//     конфига. Ссылки считаются, не пишутся: журнал уходит в поддержку, а
	//     ссылка пускает в звонок кого угодно.
	ownCalls := m.ownCalls
	m.onOwnCall.Store(false)
	// Гостем VK Teams и с кредами нашего сервера (server_creds.go) звонок — из
	// конфига: от имени аккаунта VK такой старт никуда не ходит. Резервный
	// режим в VK не ходит вовсе (reserve.go): ни своего звонка, ни входа.
	if ownCalls != nil && proxyCfg.VKAccount != "" && proxyCfg.CredsSource.AsVKAccount() && !proxyCfg.DNSMode {
		// Резолверы этой сети — до похода в VK: прокси узнает их только в
		// StartBootstrap, а за белым списком одни они и отвечают.
		if len(sysDNS) > 0 {
			proxy.InitSystemDns(sysDNS)
		}
		configLinks := len(expert.SplitConfigLinks(proxyCfg.VKLink))
		call, ok := EnsureVKOwnCall(ctx, ownCalls, proxyCfg.VKAccount, proxyCfg.VKAccountUA)
		if err := ctx.Err(); err != nil {
			return err
		}
		if ok {
			proxyCfg.VKLink = call.Link
			m.onOwnCall.Store(true)
			log.Printf("[Manager] VK link: the own call of the signed-in VK account stands in for the %d from the config", configLinks)
		} else {
			log.Printf("[Manager] VK link: no own call of the signed-in VK account — the %d from the config", configLinks)
		}
	}

	// 4. Создаём и запускаем TURN-прокси (в резервном режиме — транспорт через
	//    DNS-туннель на том же локальном порту, reserve.go).
	bootstrapBegan := time.Now()
	start := func() (*proxy.Tunnel, error) {
		t, err := proxy.NewTunnel(proxyCfg)
		if err != nil {
			return nil, fmt.Errorf("new tunnel: %w", err)
		}
		m.tunnel = t
		t.StartBootstrap()
		return t, nil
	}
	t, err := start()
	if err != nil {
		return err
	}
	// Свой звонок заменяется на старте один раз (Android 09d1cd83).
	renewedOwnCall := false

	// 5. Добавляем host-маршруты для TURN-серверов через физический шлюз.
	//    Делаем до WireGuard, чтобы при старте WireGuard они уже работали.
	//    Только в VPN-режиме — в SOCKS нет 0.0.0.0/0, петли не возникает.
	if routeMgr != nil && cfg.TURN.TurnIP != "" && !proxyCfg.DNSMode {
		routeMgr.AddTURNRoutes([]string{cfg.TURN.TurnIP})
	}

	// 6. Ждём готовности прокси.
	// pkg/proxy решает капчу поэтапно: HTTP auto → Manual (browser) → ManualVisible (dialog).
	// Каждый переход вызывает RequestCaptcha снова, поэтому WaitReady может вернуть
	// ReadyStatusCaptchaRequired несколько раз подряд — loop обрабатывает все раунды.
	log.Printf("[Manager] Waiting for TURN proxy ready...")
	for {
		status := t.WaitReadyContext(ctx, 90*time.Second)
		// Отмена («Отключить» во время подключения) — выходим сразу, не поднимая
		// WireGuard и маршруты; прокси остановит defer выше.
		if err := ctx.Err(); err != nil {
			return err
		}
		if status == proxy.ReadyStatusOK {
			break
		}
		// Своего звонка больше нет (VK: CALL_UNAVAILABLE — OK 1107 «Call not
		// found», Android 09d1cd83): новый и одна попытка заново, как Android.
		// Не вышло — ErrOwnVKCallEnded, «подключитесь снова»: следующее
		// подключение опять сверит или заведёт свой звонок, — а не «обновите
		// конфиг», как у мёртвой ссылки конфига: она тут ни при чём.
		if m.onOwnCall.Load() && (status == proxy.ReadyStatusCallUnavailable ||
			(status == proxy.ReadyStatusTurnFatal && NeedsFreshConfig(TurnFatalError(t.TurnFatalReason())))) {
			if renewedOwnCall {
				return terminal(ErrOwnVKCallEnded)
			}
			renewedOwnCall = true
			call, ok := renewVKOwnCall(ctx, ownCalls, proxyCfg.VKAccount, proxyCfg.VKAccountUA)
			if err := ctx.Err(); err != nil {
				return err
			}
			if !ok {
				m.onOwnCall.Store(false)
				return terminal(ErrOwnVKCallEnded)
			}
			log.Printf("[Manager] Starting the TURN proxy again on the new own VK call")
			proxyCfg.VKLink = call.Link
			t.Stop()
			m.tunnel = nil
			if t, err = start(); err != nil {
				return err
			}
			continue
		}
		if err := reserveStartError(status); err != nil {
			return err
		}
		switch status {
		case proxy.ReadyStatusCaptchaRequired:
			captchaURL := t.PendingCaptchaURL()
			log.Printf("[Manager] Captcha required: %s", proxy.CaptchaURLForLog(captchaURL))
			token, err := SolveCaptchaProxy(ctx, captchaURL)
			if err != nil {
				return terminal(fmt.Errorf("captcha: %w", err))
			}
			t.SolveCaptcha(token)
			// Continue loop: pkg/proxy may request another captcha (next solve mode).
		case proxy.ReadyStatusAuthRequired:
			return terminal(errCallRequiresAuth)
		case proxy.ReadyStatusVKAccountRejected:
			return terminal(errVKAccountRejected)
		case proxy.ReadyStatusVKAccountBanned:
			return terminal(errVKAccountBanned)
		case proxy.ReadyStatusCallUnavailable:
			return terminal(errCallUnavailable)
		case proxy.ReadyStatusTurnFatal:
			return terminal(TurnFatalError(t.TurnFatalReason()))
		case proxy.ReadyStatusVKUnreachable:
			return errVKUnreachable
		case proxy.ReadyStatusRelaysCarryNothing:
			return relaysCarryNothing(t.RelaysOverTCP())
		case proxy.ReadyStatusServerSilent:
			return serverSilent(t.RelaysOverTCP())
		case proxy.ReadyStatusServerCredsUnauthorized:
			return terminal(errServerCredsRefused)
		case proxy.ReadyStatusServerCredsUnavailable:
			return errServerCredsUnavailable
		case proxy.ReadyStatusServerUnreachable:
			return errServerUnreachable
		case proxy.ReadyStatusLocalPortBusy:
			return localPortBusy(t.ListenAddr())
		default:
			return fmt.Errorf("TURN proxy failed (status %d)", status)
		}
	}

	// 7. Получаем реальный ListenAddr прокси (может быть 127.0.0.1:PORT).
	listenAddr := t.ListenAddr()
	log.Printf("[Manager] TURN proxy listening at %s", listenAddr)

	// 8. Строим UAPI-конфиг для WireGuard.
	uapiCfg := cfg.BuildWGUAPIConfig(listenAddr)

	wgCfg := proxy.WireGuardConfig{
		InterfaceName: sanitizeIfaceName(cfg.Name),
		MTU:           cfg.MTU,
		UAPIConfig:    uapiCfg,
		Address:       strings.Join(cfg.Address, ","),
		DNS:           cfg.DNS,
	}

	// 9. Поднимаем WireGuard. Развилка по режиму:
	//    SOCKS — userspace netstack + локальный SOCKS5; VPN — wintun + маршруты.
	if m.mode == ModeSOCKS {
		log.Printf("[Manager] Attaching WireGuard (netstack/SOCKS mode)...")
		netDev, err := t.AttachWireGuardNetstack(wgCfg)
		if err != nil {
			return fmt.Errorf("attach WireGuard (netstack): %w", err)
		}

		socksAddr := fmt.Sprintf("127.0.0.1:%d", m.socksPort)
		srv, err := NewSocksServer(socksAddr, netDev.DialContext)
		if err != nil {
			return fmt.Errorf("start SOCKS server: %w", err)
		}
		m.socks = srv
		go srv.Serve()
		log.Printf("[Manager] SOCKS5 proxy listening at %s", srv.Addr())
	} else {
		// 9. Создаём wintun-интерфейс и поднимаем WireGuard. wintun.dll грузится
		//    только из папки exe: если его там нет (exe запущен прямо из zip или
		//    скопирован один), кладём туда копию, которую несёт exe.
		if err := wintundll.Ensure(); err != nil {
			return err
		}
		log.Printf("[Manager] Attaching WireGuard interface %q...", wgCfg.InterfaceName)
		if err := t.AttachWireGuard(wgCfg); err != nil {
			return fmt.Errorf("attach WireGuard: %w", err)
		}

		// 10. Назначаем IP и DNS через IP Helper API (по LUID адаптера).
		luid := winipcfg.LUID(t.InterfaceLUID())
		if luid == 0 {
			return fmt.Errorf("setup interface: wintun adapter LUID unavailable")
		}
		m.wgLUID = luid
		if err := SetupInterface(luid, cfg.Address, cfg.DNS); err != nil {
			return fmt.Errorf("setup interface: %w", err)
		}

		// 11. Добавляем bypass-маршруты для динамических TURN-серверов.
		//     Делаем ДО VPN-маршрутов — иначе подсеть 0.0.0.0/0 или широкий CIDR
		//     накроет TURN IP и новые стримы уйдут в петлю через VPN-интерфейс.
		if turnAddrs := m.tunnel.ActiveTURNAddrs(); len(turnAddrs) > 0 {
			var turnIPs []string
			for _, addr := range turnAddrs {
				host, _, err := net.SplitHostPort(addr)
				if err == nil && net.ParseIP(host) != nil {
					turnIPs = append(turnIPs, host)
				}
			}
			if len(turnIPs) > 0 {
				log.Printf("[Manager] Adding TURN bypass routes for: %v", turnIPs)
				routeMgr.AddTURNRoutes(turnIPs)
			}
		}

		// 11b. Bypass-маршруты для VK/OK auth-хостов (login/api/id/static.vk.ru,
		//      calls.okcdn.ru). Без этого ре-фетч credentials после поднятия VPN
		//      уходит в туннель и виснет (туннелю нужны creds, а creds нужен
		//      туннель). Список резолвится здесь, до AllowedIPs, даже если этот
		//      старт взял креды из кеша и в VK не ходил. Используем тот же
		//      механизм /32-через-physGW, маршруты снимаются на Disconnect.
		if authIPs := m.tunnel.AuthBypassIPs(ctx); len(authIPs) > 0 {
			log.Printf("[Manager] Adding auth bypass routes for: %v", authIPs)
			routeMgr.AddTURNRoutes(authIPs)
		}

		// 12. Добавляем VPN маршруты (AllowedIPs).
		if err := AddVPNRoutes(luid, cfg.AllowedIPs); err != nil {
			log.Printf("[Manager] Warning: add VPN routes: %v", err)
		}

		// 12a. DNS — только через туннель (dnsfilter.go). Не дала Windows
		//      поставить фильтры — лучше VPN с такой утечкой, чем никакого:
		//      до фильтров он так и работал, а окно об этом скажет.
		m.dnsFilter, err = blockDNSOutsideTunnel(luid, cfg.DNS)
		m.dnsUnfiltered = err != nil
		switch {
		case err != nil:
			log.Printf("[Manager] Warning: Windows refused the filters that keep DNS inside the tunnel, running without them: %v", err)
		case m.dnsFilter == nil:
			log.Printf("[Manager] The config names no DNS server: DNS is left as it is")
		default:
			log.Printf("[Manager] DNS is blocked outside the tunnel")
		}
	}

	// 12b. Резервный режим судят по первому рукопожатию (reserve.go): без него
	//      пользователь узнаёт, что не так, а не видит «Подключено».
	if proxyCfg.DNSMode {
		if err := m.awaitReserveHandshake(ctx, t, bootstrapBegan); err != nil {
			return err
		}
	}

	// 13. Событийный детект смены сети (см. NetworkWatcher); опрос из tray
	//     остаётся страховкой. Неудача регистрации не фатальна — останется
	//     только опрос.
	if w, err := WatchNetwork(func() { m.CheckNetworkChange() }); err == nil {
		m.netWatch = w
	} else {
		log.Printf("[Manager] Warning: network change notifications unavailable: %v", err)
	}

	m.connected = true
	connected = true // disarm cleanup defer
	log.Printf("[Manager] Tunnel %q connected", cfg.Name)
	return nil
}

// Тексты отказов TURN-прокси — одни и те же при подключении и при перезапуске
// транспорта (TurnFatalError узнаёт терминальные по маркерам). Отказы, которые
// лечит вход в VK, — в vkaccount.go. msgVKUnreachable и msgRelaysCarryNothing*
// — не терминальные.
const (
	msgCallUnavailable = "VK-звонок завершён/удалён или ссылка недействительна (CALL_UNAVAILABLE): получите новую ссылку и обновите конфиг"
	msgTurnFatal       = "TURN недоступен: %s. Попробуйте позже или обновите конфиг"
	msgVKUnreachable   = "VK не отвечает через эту сеть, подключиться не получится. Проверьте, есть ли интернет (вход в сеть Wi-Fi через браузер, оплата у провайдера), или попробуйте другую сеть"

	msgRelaysCarryNothingUDP = "Релеи VK отвечают, но данные через них не доходят. Если это мобильная сеть или раздача с телефона (например, Ростелеком), выберите в меню «Транспорт до релеев» → TCP и подключитесь снова"
	msgRelaysCarryNothingTCP = "Релеи VK отвечают, но сервер через них не отвечает: попробуйте позже или обновите конфиг"
)

// errNotConnected — перезапуск транспорта запрошен у отключённого туннеля.
var errNotConnected = errors.New("tunnel is not connected")

// rebuildBudget — сколько всего ждать старта перезапущенного прокси, пока на
// экране нет капчи: пре-фетч кредов (до трёх попыток по 20 с) плюс 30 с
// стартового таймаута самого прокси, с запасом.
const rebuildBudget = 4 * time.Minute

// RebuildTransport перезапускает TURN-транспорт под живым WireGuard — шаг
// watchdog'а перед тем, как сдаться на сессии, у которой минуты нет handshake
// (см. pkg/watchdog.Course). Воркеры всё это время переподключаются сами; что
// добавляет перезапуск — чистый старт (новые сессии на сервере, забытые
// здоровье релеев и выборы) и, при newCredentials, новая VK-идентичность ценой
// одного похода в VK. Device, wintun/netstack, SOCKS-сервер и маршруты
// остаются: приложения не теряют соединений, а WireGuard так и шлёт на тот же
// локальный порт. Новые адреса релеев получают bypass-маршруты по требованию
// (RouteManager.EnsureBypassRoute).
//
// Manager.mu не держится на время ожидания: опрос статуса, доставка капчи
// (tray.watchStatus) и «Отключить» должны проходить. Отмена ctx (teardown)
// прерывает ожидание сразу. Терминальный отказ (VK-авторизация, мёртвый звонок,
// TURN fatal) возвращается как terminalConnectError — как у Connect.
func (m *Manager) RebuildTransport(ctx context.Context, newCredentials bool) error {
	m.mu.Lock()
	t := m.tunnel
	connected := m.connected
	m.mu.Unlock()
	if !connected || t == nil {
		return errNotConnected
	}
	if t.DNSMode() {
		return m.rebuildReserve(t)
	}
	line := "No WireGuard handshake for minutes — rebuilding the TURN transport"
	if newCredentials {
		line += " on new credentials"
	}
	log.Printf("[Manager] %s", line)
	if err := t.RestartTransport(newCredentials); err != nil {
		return err
	}
	return m.awaitTransport(ctx, t)
}

// awaitTransport ждёт, пока перезапущенный прокси поднимет первый поток.
// Капчу по дороге решает опрос tray (watchStatus → PendingCaptchaURL →
// SolveCaptchaProxy) — тот же путь, что и для ре-фетча кредов посреди сессии, —
// поэтому здесь ожидание не прерывается на капче, а продолжается, пока она
// висит; без капчи оно ограничено rebuildBudget.
func (m *Manager) awaitTransport(ctx context.Context, t *proxy.Tunnel) error {
	deadline := time.Now().Add(rebuildBudget)
	for {
		status, started := t.WaitStartedContext(ctx, 30*time.Second)
		if err := ctx.Err(); err != nil {
			return err
		}
		if !started {
			if t.PendingCaptchaURL() != "" || time.Now().Before(deadline) {
				continue
			}
			return fmt.Errorf("TURN transport did not start within %v", rebuildBudget)
		}
		switch status {
		case proxy.ReadyStatusOK:
			return nil
		case proxy.ReadyStatusAuthRequired:
			return terminal(errCallRequiresAuth)
		case proxy.ReadyStatusVKAccountRejected:
			return terminal(errVKAccountRejected)
		case proxy.ReadyStatusVKAccountBanned:
			return terminal(errVKAccountBanned)
		case proxy.ReadyStatusCallUnavailable:
			return terminal(errCallUnavailable)
		case proxy.ReadyStatusTurnFatal:
			return terminal(TurnFatalError(t.TurnFatalReason()))
		case proxy.ReadyStatusVKUnreachable:
			// Под живым туннелем сеть может вернуться: следующий шаг watchdog'а
			// решает, как для любого перезапуска, который не поднялся.
			return errVKUnreachable
		case proxy.ReadyStatusRelaysCarryNothing:
			return relaysCarryNothing(t.RelaysOverTCP())
		case proxy.ReadyStatusServerSilent:
			return serverSilent(t.RelaysOverTCP())
		case proxy.ReadyStatusServerCredsUnauthorized:
			return terminal(errServerCredsRefused)
		case proxy.ReadyStatusServerCredsUnavailable:
			return errServerCredsUnavailable
		case proxy.ReadyStatusServerUnreachable:
			return errServerUnreachable
		case proxy.ReadyStatusLocalPortBusy:
			// Прежний слушатель был наш и остановлен первым: порт за это время
			// занял кто-то другой. Он может его отпустить — следующий шаг
			// сторожа решает (Android TurnProxyManager, Rebuild.Done).
			return localPortBusy(t.ListenAddr())
		default:
			return fmt.Errorf("TURN transport failed to start (status %d)", status)
		}
	}
}

// Disconnect корректно останавливает тоннель и очищает маршруты.
func (m *Manager) Disconnect() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.connected {
		return
	}
	if m.vless != nil {
		m.disconnectXrayLocked()
		return
	}

	cfg := m.cfg

	// Снимаем подписку на изменения сети до остановки туннеля: её колбэк
	// зовёт CheckNetworkChange, которому нужен живой m.tunnel.
	if m.netWatch != nil {
		m.netWatch.Close()
		m.netWatch = nil
	}

	// Останавливаем SOCKS5-сервер (если был в SOCKS-режиме).
	if m.socks != nil {
		m.socks.Close()
		m.socks = nil
	}

	// Удаляем VPN маршруты (только в VPN-режиме они добавлялись).
	if m.mode == ModeVPN && cfg != nil && m.wgLUID != 0 {
		RemoveVPNRoutes(m.wgLUID, cfg.AllowedIPs)
		m.wgLUID = 0
	}
	// Трафик уже идёт мимо туннеля — и DNS пора.
	m.closeDNSFilterLocked()

	// Останавливаем тоннель (TURN + WireGuard)
	if m.tunnel != nil {
		m.tunnel.Stop()
		m.tunnel = nil
	}

	// Удаляем TURN host-маршруты
	if m.routeMgr != nil {
		proxy.ClearBypassRouter(m.routeMgr)
		m.routeMgr.Cleanup()
		m.routeMgr = nil
	}

	m.connected = false
	log.Printf("[Manager] Tunnel %q disconnected", cfg.Name)
}

// closeDNSFilterLocked снимает фильтры DNS (dnsfilter.go). Под m.mu.
func (m *Manager) closeDNSFilterLocked() {
	m.dnsFilter.Close()
	m.dnsFilter = nil
	m.dnsUnfiltered = false
}

// TunnelStats — снимок состояния туннеля для отображения пользователю.
type TunnelStats struct {
	Connected     bool
	RxBytes       uint64
	TxBytes       uint64
	LastHandshake time.Time // нулевое, если рукопожатия ещё не было
	// PathSilent — сколько ни один релей не отвечает по живой сети: темнота
	// пути, которую нашли сами потоки (proxy.Tunnel.PathSilence); ноль, пока
	// её нет.
	PathSilent time.Duration
	// PeerConflict — сколько этот конфиг выглядит поднятым ещё на одном
	// устройстве (proxy.Tunnel.PeerConflict): сервер отвечает на рукопожатие
	// сразу и снова замолкает, раз за разом. Ноль, пока не выглядит.
	PeerConflict time.Duration
	// ReserveMode — подключение идёт резервным режимом (reserve.go), и
	// DNSStream — его поток через DNS-туннель до шлюза.
	ReserveMode bool
	DNSStream   proxy.DNSTransportStatus
	// VLESS — подключение идёт по VLESS (vless_tunnel.go), VLESSServer — на
	// этом сервере подписки (его подпись, vless.ServerLabel: у сервера без
	// имени — «Сервер N»). LastHandshake у него — «сейчас», пока Xray
	// работает.
	VLESS       bool
	VLESSServer string
	// VLESSSwitching — идёт смена сервера VLESS (SwitchVLESSServer).
	VLESSSwitching bool
	// Unfiltered — режим VPN работает без фильтров WFP: Windows их не дала.
	// Мимо туннеля идут запросы DNS (dnsfilter.go), а по VLESS и IPv6
	// (vlessBlockLeaks).
	Unfiltered bool
}

// RelaysSilentShown — сколько путь должен молчать, чтобы трей сказал «Релеи не
// отвечают» (Android NETWORK_SILENT_SECONDS): короче — переключение сети,
// полная очередь, — проходит под порогом.
const RelaysSilentShown = 10 * time.Second

// RelaysSilent сообщает, что трею пора сказать «Релеи не отвечают»: сеть есть,
// но релеи по ней молчат дольше RelaysSilentShown. Не «туннель сломался» и не
// «нет сети»: в тёмные полосы Android 18.10 сеть была подключена по две минуты,
// а экран полминуты говорил «Подключено», потом «Переподключение…» — будто
// виноват туннель, а не сеть, которая не доходила до релеев.
func (st TunnelStats) RelaysSilent() bool { return st.PathSilent >= RelaysSilentShown }

// OnAnotherDevice сообщает, что конфиг, похоже, подключён ещё на одном
// устройстве: один ключ WireGuard — одно устройство, и рукопожатия двух
// перехватывают сессию друг у друга (Android eb1074c7). Вернуть её отсюда
// нельзя — только сказать пользователю.
func (st TunnelStats) OnAnotherDevice() bool { return st.PeerConflict > 0 }

// PeerConflictTitle и PeerConflictText — уведомление о втором устройстве на
// том же конфиге, слово в слово как у Android.
const (
	PeerConflictTitle = "Конфиг подключён на другом устройстве"
	PeerConflictText  = "Этот же конфиг сейчас подключён на другом устройстве, поэтому соединение обрывается у обоих: один конфиг работает только на одном устройстве. Отключите VPN на другом устройстве или получите для него отдельный конфиг в боте."
)

// Stats возвращает текущую статистику туннеля.
func (m *Manager) Stats() TunnelStats {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.connected && m.vless != nil {
		return m.statsXrayLocked()
	}
	if !m.connected || m.tunnel == nil {
		return TunnelStats{}
	}

	uapi, err := m.tunnel.IpcGet()
	if err != nil {
		return m.withReserve(TunnelStats{Connected: true, PathSilent: m.tunnel.PathSilence(), PeerConflict: m.tunnel.PeerConflict(), Unfiltered: m.dnsUnfiltered})
	}
	st := parseWGStats(uapi)
	st.PathSilent = m.tunnel.PathSilence()
	st.PeerConflict = m.tunnel.PeerConflict()
	st.Unfiltered = m.dnsUnfiltered
	return m.withReserve(st)
}

// IsConnected возвращает true если тоннель поднят.
func (m *Manager) IsConnected() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.connected
}

// PendingCaptchaURL returns the pending captcha URL if a WorkerGroup is
// blocked waiting for captcha input, or empty string otherwise.
func (m *Manager) PendingCaptchaURL() string {
	m.mu.Lock()
	t := m.tunnel
	m.mu.Unlock()
	if t == nil {
		return ""
	}
	return t.PendingCaptchaURL()
}

// TurnFatalReason возвращает причину, по которой все воркеры TURN-прокси
// сдались, или "" пока у туннеля есть транспорт. Читает m.tunnel под мьютексом
// так же, как PendingCaptchaURL: watchdog опрашивает её из своей горутины, а
// Disconnect обнуляет поле.
func (m *Manager) TurnFatalReason() string {
	m.mu.Lock()
	t := m.tunnel
	m.mu.Unlock()
	if t == nil {
		return ""
	}
	return t.TurnFatalReason()
}

// SolveCaptcha delivers a captcha answer to a blocked WorkerGroup.
// Safe to call when there is no pending captcha (no-op).
func (m *Manager) SolveCaptcha(answer string) {
	m.mu.Lock()
	t := m.tunnel
	m.mu.Unlock()
	if t != nil {
		t.SolveCaptcha(answer)
	}
}

// CheckNetworkChange сверяет текущую физическую сеть (шлюз и его интерфейс,
// physNet) с записанной и делает две вещи. Во-первых, сообщает прокси и
// watchdog'у, есть ли сеть вообще: без шлюза воркеры ждут у гейта вместо того,
// чтобы жечь креды и Allocate-квоту (proxy.SetNetworkAvailable, переходы
// логируются там), а watchdog не объявляет туннель мёртвым (netLost).
// Во-вторых, если сеть сменилась — уведомляет туннель: сброс DNS-кеша и
// доказательства пути. Возвращает true, если сеть сменилась.
//
// И вернувшийся шлюз, и сменившийся будят потоки (Tunnel.Wake): каждый
// спрашивает релей, жива ли аллокация, и за один RTT узнаёт, что после сна или
// переезда сокет релею больше не знаком, — вместо 90 с детектора.
//
// Зовётся из опроса tray раз в 5 с и из NetworkWatcher по событию; оба пути
// идемпотентны, повторный вызов без изменений ничего не делает.
func (m *Manager) CheckNetworkChange() bool {
	m.mu.Lock()
	if m.vless != nil {
		m.mu.Unlock()
		return m.checkXrayNetwork()
	}
	t := m.tunnel
	rm := m.routeMgr
	prev := m.phys
	m.mu.Unlock()

	if t == nil {
		return false
	}

	cur, online := currentPhysNet()
	if online && cur != prev {
		m.noteReserveNetwork(t) // до сигналов прокси: поток заменится сразу
	}
	proxy.SetNetworkAvailable(online)
	back := false
	if lost := !online && prev.gw != ""; m.netLost.Swap(lost) != lost {
		if lost {
			log.Printf("[Manager] Physical gateway %s lost — waiting for the network", prev)
		} else {
			log.Printf("[Manager] Physical gateway is back: %s", cur)
			back = true
		}
	}
	if !online {
		return false
	}
	if cur == prev {
		if back {
			// Та же сеть вернулась: Reassert вернёт маршруты, которые Windows
			// мог снять вместе с интерфейсом (Refresh — если таблица успела
			// смениться между опросами).
			if rm != nil && !rm.Refresh() {
				rm.Reassert()
			}
			t.Wake("gateway back")
		}
		return false
	}

	m.mu.Lock()
	m.phys = cur
	m.mu.Unlock()
	if prev.gw == "" {
		// Шлюза при подключении не было (Connect без сети или SOCKS-режим
		// на отвалившемся аплинке) — это не смена сети, а её появление;
		// доказательство пути сбрасывать нечего.
		log.Printf("[Manager] Gateway appeared: %s", cur)
		return false
	}

	if cur.gw == prev.gw {
		// Дефолтный маршрут перешёл на другой интерфейс к тому же роутеру
		// (Wi-Fi ↔ Ethernet), без промежуточного «нет сети»: по одному адресу
		// шлюза это было не отличить, и потоки ждали детектора 90 с.
		log.Printf("[Manager] Interface changed under gateway %s: if %s -> if %s", cur.gw, prev.ifIndex, cur.ifIndex)
	} else {
		log.Printf("[Manager] Gateway changed: %s -> %s", prev, cur)
	}
	// Сначала маршруты: воркеры прокси начнут передозваниваться до релеев сразу
	// после сигнала, и host-маршруты через старый шлюз или интерфейс увели бы их
	// в туннель (Refresh сравнивает и шлюз, и LUID).
	if rm != nil {
		rm.Refresh()
	}
	t.OnNetworkChange()
	// Сокеты потоков теперь выходят с другого адреса: по UDP для релея это чужой
	// 5-tuple, и проверка аллокации получит 400 за один RTT; TCP-поток, прибитый
	// к старому адресу, встанет, и его снимет сторож записей (stuckFor). Недавнее
	// эхо со старой сети пробу не отменяет (wakeProbeDue).
	t.Wake("network changed")
	return true
}

// OnNetworkChange вызывается при смене физической сети.
// Сбрасывает DNS-кеш и переподключает TURN-стримы.
func (m *Manager) OnNetworkChange() {
	m.mu.Lock()
	t := m.tunnel
	m.mu.Unlock()

	if t != nil {
		log.Printf("[Manager] Network change detected — notifying TURN proxy")
		t.OnNetworkChange()
	}
}

// sanitizeIfaceName возвращает допустимое имя Windows-интерфейса (макс 64 символа).
func sanitizeIfaceName(name string) string {
	if name == "" {
		return "WgKeyBot"
	}
	// Wintun: имя не должно превышать MAX_ADAPTER_NAME_LENGTH (128 символов),
	// но netsh ограничивает до 64. Обрезаем до безопасного предела.
	if len(name) > 32 {
		name = name[:32]
	}
	return name
}

// StartWatchdog запускает фоновую горутину, которая следит за состоянием WG
// handshake (решение — в pkg/watchdog). Если handshake устарел (>3 мин) при
// растущем TX — соединение считается мёртвым: сначала дважды перезапускается
// TURN-транспорт под живым WireGuard (второй раз на новых кредах,
// RebuildTransport), и лишь затем вызывается onDead — полный реконнект. Если
// же TURN-прокси сообщил, что все воркеры сдались, или перезапуск упёрся в
// терминальный отказ, вызывается onFatal: это диагноз, а не симптом, и
// переподключение уехало бы в ту же стену. Горутина завершается при отмене ctx
// или если туннель уже отключён.
func (m *Manager) StartWatchdog(ctx context.Context, onDead func(), onFatal func(reason string)) {
	if m.VLESS() {
		m.startXrayWatchdog(ctx, onDead)
		return
	}
	go func() {
		ticker := time.NewTicker(watchdog.PollInterval)
		defer ticker.Stop()
		w := watchdog.NewCourse(time.Now())
		var seenSwitch time.Time
		if at := m.relaySwitchedAt.Load(); at != nil {
			seenSwitch = *at
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			stats := m.Stats()
			if !stats.Connected {
				return
			}
			// Фатальный отказ TURN проверяется первым: мёртвый handshake — только
			// симптом, и наступает он позже. Сброс счётчиков по висящей капче ниже
			// этой проверки не касается: до фатального состояния доходят лишь
			// когда лестницы решения уже кончились, то есть капчи на экране нет.
			if reason := m.TurnFatalReason(); reason != "" {
				log.Printf("[Watchdog] TURN fatal: %s — останавливаемся без реконнекта", reason)
				if onFatal != nil {
					onFatal(reason)
				}
				return
			}
			now := time.Now()
			// Транспорт до релеев переключили из трея: это перезапуск, только не
			// сторожа, и в счёт перезапусков он не идёт.
			if at := m.relaySwitchedAt.Load(); at != nil && *at != seenSwitch {
				seenSwitch = *at
				log.Printf("[Watchdog] The transport to the relays was switched — handshake gets %v", watchdog.RebuiltGrace)
				w.Rebuilt(*at)
			}
			// Пока висит капча, TURN-прокси заблокирован в ожидании ответа
			// пользователя, поэтому WG handshake закономерно устаревает. Это НЕ
			// мёртвый туннель: reconnect здесь отменил бы ctx и снёс окно капчи
			// прямо во время решения, зациклив процесс. Сбрасываем счётчики, чтобы
			// после решения капчи туннель получил свежий grace-период.
			if m.PendingCaptchaURL() != "" {
				w.Hold(now)
				continue
			}
			// Без сети туннель не мёртв, а ждёт её: реконнект без шлюза падает
			// (в VPN-режиме — уже на NewRouteManager), и приложение оставалось
			// отключённым до ручного подключения.
			if m.netLost.Load() {
				w.Offline(now)
				continue
			}
			// Пока релеи молчат по живой сети, перезапуск транспорта и новые креды
			// ничего не дадут: вердикт удерживается (watchdog.StepHold).
			switch step := w.Poll(now, stats.LastHandshake, stats.TxBytes, stats.PathSilent > 0); step {
			case watchdog.StepHold:
				log.Printf("[Watchdog] WG handshake stale while no relay answers over the network (%v) — holding: no rebuild, no new credentials, for up to %v",
					stats.PathSilent.Round(time.Second), watchdog.SilentHold)
			case watchdog.StepResumed:
				log.Printf("[Watchdog] Resumed from sleep — handshake gets %v to recover", watchdog.NeverAfter)
			case watchdog.StepRecovered:
				log.Printf("[Watchdog] WG handshakes again after the transport rebuild")
			case watchdog.StepRebuild, watchdog.StepRebuildNewCreds:
				newCreds := step == watchdog.StepRebuildNewCreds
				log.Printf("[Watchdog] WG handshake stale — rebuilding the TURN transport (%d/%d)", w.Rebuilds(), watchdog.Rebuilds)
				err := m.RebuildTransport(ctx, newCreds)
				switch {
				case err == nil:
					log.Printf("[Watchdog] TURN transport rebuilt — handshake gets %v", watchdog.RebuiltGrace)
					w.Rebuilt(time.Now())
				case ctx.Err() != nil, errors.Is(err, errNotConnected):
					return
				case IsTerminalConnectError(err):
					log.Printf("[Watchdog] TURN rebuild hit a terminal failure: %v — stopping without reconnect", err)
					if onFatal != nil {
						onFatal(err.Error())
					}
					return
				default:
					// Не стартовал — вердикт следующего шага решит: ещё один
					// перезапуск или полный реконнект.
					log.Printf("[Watchdog] TURN rebuild did not start: %v — the next verdict decides", err)
					w.Rebuilt(time.Now())
				}
			case watchdog.StepTearDown:
				log.Printf("[Manager] Watchdog: WG handshake still stale after %d transport rebuilds — triggering reconnect", watchdog.Rebuilds)
				onDead()
				return
			}
		}
	}()
}

// parseWGStats извлекает счётчики трафика и время рукопожатия из UAPI-ответа.
func parseWGStats(uapi string) TunnelStats {
	st := TunnelStats{Connected: true}
	var lastHandshake int64
	for _, line := range strings.Split(uapi, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "rx_bytes":
			fmt.Sscanf(v, "%d", &st.RxBytes)
		case "tx_bytes":
			fmt.Sscanf(v, "%d", &st.TxBytes)
		case "last_handshake_time_sec":
			fmt.Sscanf(v, "%d", &lastHandshake)
		}
	}
	if lastHandshake > 0 {
		st.LastHandshake = time.Unix(lastHandshake, 0)
	}
	return st
}
