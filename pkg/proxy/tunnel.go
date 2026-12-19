package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// ReadyStatus — результат WaitReady.
type ReadyStatus int

const (
	ReadyStatusError           ReadyStatus = -1
	ReadyStatusOK              ReadyStatus = 0
	ReadyStatusCaptchaRequired ReadyStatus = 1
	// ReadyStatusAuthRequired — VK не пускает в звонок без аккаунта VK
	// (960/9005; анонимно — ни в один звонок с 2026-12-02), а входа в VK у
	// старта нет. Terminal: пользователь должен войти в VK (vk_account.go).
	ReadyStatusAuthRequired ReadyStatus = 2
	// ReadyStatusCallUnavailable — VK-звонок завершён/удалён или ссылка
	// недействительна. Terminal: ни captcha, ни ретраи не помогут — нужна
	// новая ссылка (новый конфиг).
	ReadyStatusCallUnavailable ReadyStatus = 3
	// ReadyStatusTurnFatal — все воркеры сессии сдались: капча не решается
	// столько раз подряд, что дальше пробовать бессмысленно, либо звонок умер
	// уже после старта. Terminal: watchdog не должен переподключаться.
	ReadyStatusTurnFatal ReadyStatus = 4
	// ReadyStatusVKUnreachable — старт истёк без кредов, и ни одно соединение с
	// VK не вернуло ни байта (start_outcome.go): за шлюзом нет интернета,
	// captive portal не пройден или перед VK фильтр. Не терминальный — сеть может
	// вернуться, — но и не «TURN не поднялся»: до релеев дело не дошло.
	ReadyStatusVKUnreachable ReadyStatus = 5
	// ReadyStatusRelaysCarryNothing — старт истёк с кредами и аллокациями, но ни
	// один поток не провёл через релей ни одного круга (start_outcome.go). По UDP
	// так выглядит сеть, где поможет TCP до релеев; так же — и сервер, который не
	// отвечает. Не терминальный.
	ReadyStatusRelaysCarryNothing ReadyStatus = 6
	// ReadyStatusVKAccountRejected — VK больше не принимает сессию аккаунта VK,
	// в который вошёл пользователь (вышел из VK в другом месте, сменил пароль,
	// куки истекли — startVKAccountRejected). Terminal: нужен новый вход.
	ReadyStatusVKAccountRejected ReadyStatus = 7
	// ReadyStatusVKAccountBanned — VK говорит, что аккаунт удалён, заблокирован
	// или заморожен (error 18, startVKAccountBanned). Terminal: нужен вход в
	// другой аккаунт.
	ReadyStatusVKAccountBanned ReadyStatus = 8
	// ReadyStatusServerCredsUnauthorized — креды берутся у нашего сервера
	// (Config.CredsSource, server_creds.go), а он не обслуживает сессию
	// приложения: 401 — сессия неизвестна или кончилась подписка
	// (startServerCredsUnauthorized). Terminal: повтор спросит то же.
	ReadyStatusServerCredsUnauthorized ReadyStatus = 9
	// ReadyStatusServerCredsUnavailable — креды нашего сервера, и ни одна
	// группа их не получила: у него нет готовых, он ограничивает выдачу (429,
	// 503) или старт истёк без единого креда (startServerCredsUnavailable). Не
	// терминальный.
	ReadyStatusServerCredsUnavailable ReadyStatus = 10
	// ReadyStatusServerUnreachable — креды нашего сервера, и ни одна группа не
	// получила от него ответа ни одним путём: ни напрямую, ни через зеркало, ни
	// через DNS-туннель (startServerUnreachable) — эта сеть не пускает. Не
	// терминальный.
	ReadyStatusServerUnreachable ReadyStatus = 11
	// ReadyStatusServerSilent — креды были, релеи ответили — приняли Allocate и
	// дали серверу permission, — а сервер за ними молчит через все
	// (startPeerSilent, peer_silence.go; Android f0cda74b). Не терминальный;
	// трей тут же спрашивает новый конфиг: бот мог перевести пользователя на
	// другой сервер.
	ReadyStatusServerSilent ReadyStatus = 14
	// ReadyStatusLocalPortBusy — локальный порт WireGuard (#@wgt:LocalPort)
	// занят другим приложением, скорее всего другим VPN-клиентом
	// (startLocalPortBusy; Android 10e51a86). До VK и релеев дело не дошло:
	// ни другой транспорт, ни резервный режим (он занимает тот же порт) не
	// помогут. Не терминальный: приложение может порт отпустить.
	ReadyStatusLocalPortBusy ReadyStatus = 15
)

// Config — параметры TURN-прокси + WireGuard для Windows-клиента.
// Соответствует @wgt:-секции в .conf файле.
type Config struct {
	// VK / TURN
	VKLink         string `json:"vk_link"`
	UseUDP         bool   `json:"use_udp"`
	StreamsTotal   int    `json:"streams_total"`
	StreamsPerCred int    `json:"streams_per_cred"`
	WatchdogSecs   int    `json:"watchdog_secs"`

	// Peer endpoint — всегда 127.0.0.1:<port> (WireGuard → TURN-прокси → TURN-сервер)
	PeerAddr   string `json:"peer_addr"`
	ListenAddr string `json:"listen_addr"`

	// Опциональный override TURN-сервера
	TurnIP   string `json:"turn_ip"`
	TurnPort int    `json:"turn_port"`
	PeerType string `json:"peer_type"`

	// Релеи сверх выданных VK для ссылки (#@wgt:ExtraRelays, relay_extra.go):
	// IP с необязательным портом через запятую.
	ExtraRelays string `json:"extra_relays,omitempty"`

	// Обфускация WRAP
	WrapKey string `json:"wrap_key,omitempty"`

	// DNSMode — «Резервный» режим (порт Android 27766611, dns_transport.go,
	// dns_mode.go): WireGuard через DNS-туннель и наш шлюз до TURN-прокси
	// сервера конфига (PeerAddr, WrapKey) вместо релеев VK. VK, кредов,
	// капчи и VKLink ему не нужно.
	DNSMode bool `json:"dns_mode,omitempty"`

	// DNS и fallback
	SystemDNS []string `json:"system_dns,omitempty"`

	// VKAccount — Cookie-заголовок сессии VK, в которую пользователь вошёл в
	// трее («remixsid=…; p=…», vk_account.go), "" без входа. С 2026-12-02 VK не
	// пускает в звонки анонимно, и креды TURN берутся от имени аккаунта. Не
	// сериализуется и не логируется: это ключ от аккаунта VK пользователя.
	VKAccount string `json:"-"`
	// VKAccountUA — User-Agent окна WebView2, в котором пользователь вошёл в VK
	// (winbridge/vklogin_windows.go): с ним и ClientHello того же Chrome идут
	// все запросы от имени аккаунта (vkAccountIdentity). "" — идентичность
	// сессии, как до этого поля. Не секрет, но приходит вместе с VKAccount и,
	// как он, не сериализуется.
	VKAccountUA string `json:"-"`
	// CredsSource — откуда креды TURN этого старта: свой аккаунт VK (нулевое
	// значение) или наш сервер (server_creds.go) с сессией приложения. Не
	// сериализуется и не логируется: в нём токен сессии.
	CredsSource CredsSource `json:"-"`
}

// WireGuardConfig — параметры для wgTurnOn / IpcSet.
type WireGuardConfig struct {
	// Имя wintun-интерфейса (например "WgKeyBot")
	InterfaceName string
	// MTU туннеля
	MTU int
	// WireGuard UAPI конфиг (приватный ключ, пиры и т.д.)
	UAPIConfig string
	// IP-адрес интерфейса с маской, напр. "10.10.11.1/32"
	Address string
	// DNS-серверы для туннеля, напр. ["8.8.8.8", "8.8.4.4"]
	DNS []string
}

// Tunnel — единичный VPN-тоннель (TURN-прокси + WireGuard device).
//
// Жизненный цикл:
//
//	t, _ := NewTunnel(cfg)
//	t.StartBootstrap()
//	switch t.WaitReady(120 * time.Second) {
//	case ReadyStatusOK:
//	    t.AttachWireGuard(wgCfg)
//	case ReadyStatusCaptchaRequired:
//	    url := t.PendingCaptchaURL()
//	    // показать браузер / WebView2
//	}
//	defer t.Stop()
type Tunnel struct {
	cfg Config

	mu sync.RWMutex
	// boot — текущее поколение TURN-прокси; новое создаёт StartBootstrap и
	// RestartTransport. listenAddr — фактический адрес слушателя, как только
	// прокси его занял (порт :0 разрешается ОС).
	boot       *bootState
	listenAddr string

	// lifeMu упорядочивает старт, перезапуск и остановку прокси; stopped —
	// после Stop поколений больше не бывает.
	lifeMu  sync.Mutex
	stopped bool

	device      *device.Device
	tunDev      tun.Device
	wgKeepalive *wireGuardKeepaliveSender
	stopOnce    sync.Once

	// conflict — наблюдатель за вторым устройством на том же конфиге
	// (peer_conflict.go): живёт с WireGuard-устройством, переживает
	// перезапуски транспорта. nil до startDevice.
	conflict *peerConflict

	// dns — резервный режим (cfg.DNSMode, dns_mode.go): транспорт через
	// DNS-туннель вместо TURN-прокси.
	dns dnsModeState
}

// NewTunnel создаёт Tunnel из Config. Не делает сетевых вызовов.
func NewTunnel(cfg Config) (*Tunnel, error) {
	if cfg.VKLink == "" && !cfg.DNSMode {
		return nil, errors.New("vk_link is empty")
	}
	if cfg.StreamsTotal == 0 {
		cfg.StreamsTotal = 8
	}
	if cfg.StreamsPerCred == 0 {
		cfg.StreamsPerCred = 4
	}
	cfg.StreamsPerCred = clampStreamsPerCred(cfg.StreamsPerCred)
	if cfg.WatchdogSecs == 0 {
		cfg.WatchdogSecs = 30
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.PeerType == "" {
		cfg.PeerType = "proxy_v2"
	}
	return &Tunnel{cfg: cfg}, nil
}

// bootState — одно поколение TURN-прокси: его контекст, канал готовности
// (закрывается, когда StartProxy вернулся) и код возврата (пишется до
// закрытия канала).
type bootState struct {
	ctx    context.Context
	cancel context.CancelFunc
	ready  chan struct{}
	result int32
}

// NewTunnelJSON создаёт Tunnel из JSON-строки.
func NewTunnelJSON(configJSON string) (*Tunnel, error) {
	var cfg Config
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return nil, fmt.Errorf("parse Config: %w", err)
	}
	return NewTunnel(cfg)
}

// StartBootstrap запускает TURN-прокси в фоне. Не блокирует.
// Важно: вызывается до того, как WireGuard-тоннель поднят, чтобы
// TURN-сокеты использовали физический интерфейс.
func (t *Tunnel) StartBootstrap() {
	if len(t.cfg.SystemDNS) > 0 {
		InitSystemDns(t.cfg.SystemDNS)
	}
	t.lifeMu.Lock()
	defer t.lifeMu.Unlock()
	if t.stopped {
		return
	}
	if t.cfg.DNSMode {
		t.startDNSGeneration()
		return
	}
	t.startGeneration(false)
}

// startGeneration запускает новое поколение прокси (под lifeMu). keepDNS —
// см. StartProxyParams.KeepDNSCache. Слушатель занимает адрес, который уже
// опубликовало предыдущее поколение, — тот же порт, что и у Endpoint WireGuard.
func (t *Tunnel) startGeneration(keepDNS bool) *bootState {
	ctx, cancel := context.WithCancel(context.Background())
	b := &bootState{ctx: ctx, cancel: cancel, ready: make(chan struct{})}
	t.mu.Lock()
	t.boot = b
	listenAddr := t.listenAddr
	t.mu.Unlock()
	if listenAddr == "" {
		listenAddr = t.cfg.ListenAddr
	}
	// The generation's own copy: the transport may change under lifeMu
	// (SetRelayOverTCP) while this one starts.
	cfg := t.cfg

	go func() {
		b.result = StartProxy(StartProxyParams{
			PeerAddr:        cfg.PeerAddr,
			VKLink:          cfg.VKLink,
			StreamNum:       cfg.StreamsTotal,
			UseUDP:          cfg.UseUDP,
			ListenAddr:      listenAddr,
			TurnIP:          cfg.TurnIP,
			TurnPort:        cfg.TurnPort,
			ExtraRelays:     cfg.ExtraRelays,
			PeerType:        cfg.PeerType,
			StreamsPerCred:  cfg.StreamsPerCred,
			WatchdogTimeout: cfg.WatchdogSecs,
			WrapKey:         cfg.WrapKey,
			SystemDNS:       cfg.SystemDNS,
			Parent:          ctx,
			OnListen:        t.publishListenAddr,
			KeepDNSCache:    keepDNS,
			VKAccount:       cfg.VKAccount,
			VKAccountUA:     cfg.VKAccountUA,
			CredsSource:     cfg.CredsSource,
		})
		close(b.ready)
	}()
	return b
}

func (t *Tunnel) publishListenAddr(addr string) {
	t.mu.Lock()
	t.listenAddr = addr
	t.mu.Unlock()
}

// RestartTransport перезапускает TURN-прокси под живым WireGuard: старое
// поколение останавливается (его аллокации освобождаются), при
// dropCredentials кеш кредов сбрасывается — следующий старт берёт у VK новую
// идентичность, — и стартует новое поколение на том же порту. Device, wintun
// и netstack не трогаются: WireGuard так и шлёт на 127.0.0.1:<порт>. Дальше —
// WaitStartedContext.
//
// Не Stop + StartBootstrap: Stop закрывает device и снимает WireGuard-keepalive.
func (t *Tunnel) RestartTransport(dropCredentials bool) error {
	t.lifeMu.Lock()
	defer t.lifeMu.Unlock()
	return t.restartTransportLocked(dropCredentials)
}

// SetRelayOverTCP переключает транспорт до релеев (relay_transport.go) и, если
// он поменялся, перезапускает TURN-транспорт под живым WireGuard, как
// RestartTransport, с теми же кредами: у прокси один транспорт на поколение,
// и записи пути — услышанные релеи, темнота — начинаются заново с новым.
// changed — был ли перезапуск; дальше — WaitStartedContext.
func (t *Tunnel) SetRelayOverTCP(overTCP bool) (changed bool, err error) {
	t.lifeMu.Lock()
	defer t.lifeMu.Unlock()
	if t.stopped {
		return false, errors.New("tunnel is stopped")
	}
	if t.cfg.UseUDP != overTCP {
		return false, nil
	}
	t.cfg.UseUDP = !overTCP
	if t.cfg.DNSMode {
		// No relays in the reserve mode: the choice is the next standard start's.
		return false, nil
	}
	if overTCP {
		turnLog("[PROXY] Relay transport is now TCP — restarting the TURN transport under the live WireGuard")
	} else {
		turnLog("[PROXY] Relay transport is now UDP — restarting the TURN transport under the live WireGuard")
	}
	return true, t.restartTransportLocked(false)
}

// RelaysOverTCP — ходит ли прокси до релеев по TCP (SetRelayOverTCP).
func (t *Tunnel) RelaysOverTCP() bool {
	t.lifeMu.Lock()
	defer t.lifeMu.Unlock()
	return !t.cfg.UseUDP
}

// restartTransportLocked — RestartTransport под lifeMu.
func (t *Tunnel) restartTransportLocked(dropCredentials bool) error {
	if t.cfg.DNSMode {
		return t.restartDNSTransportLocked()
	}
	if t.stopped {
		return errors.New("tunnel is stopped")
	}
	// Повтор рукопожатия, отвеченный, как только поднимется новый транспорт, —
	// наш обрыв, не второе устройство (peer_conflict.go).
	t.excusePeerConflict()
	t.mu.RLock()
	prev := t.boot
	t.mu.RUnlock()
	if prev != nil {
		prev.cancel()
	}
	StopProxy()
	if dropCredentials {
		// After the old transport is gone: its departing workers must not fetch.
		invalidateAllCaches()
		turnLog("[PROXY] Credential caches dropped for the rebuild — the next start fetches a new VK identity")
	}
	t.startGeneration(true)
	return nil
}

// WaitReady блокирует до готовности первого TURN-стрима, до запроса captcha или таймаута.
func (t *Tunnel) WaitReady(timeout time.Duration) ReadyStatus {
	return t.WaitReadyContext(context.Background(), timeout)
}

// WaitReadyContext — WaitReady, который прерывается отменой ctx и тогда
// возвращает ReadyStatusError: вызывающий отличает её по ctx.Err(). Без этого
// «Отключить» во время подключения ждало весь таймаут — Connect держит
// Manager.mu, и teardown стоял на нём до 90 с.
func (t *Tunnel) WaitReadyContext(ctx context.Context, timeout time.Duration) ReadyStatus {
	if t.cfg.DNSMode {
		return t.waitDNSMode(ctx, timeout)
	}
	t.mu.RLock()
	b := t.boot
	t.mu.RUnlock()
	if b == nil {
		return ReadyStatusError
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
wait:
	for {
		select {
		case <-b.ready:
			// StartProxy returned — check outcome below.
			break wait
		case <-CaptchaNotifyChan():
			// RequestCaptcha was called while prefetch was still running — or
			// long before, with nobody waiting here: the channel keeps one
			// notification, and a captcha asked for mid-session (solved by the
			// tray's poll, tray.watchStatus) left one behind. The next Connect
			// took it for a captcha of its own and opened the captcha window on
			// an empty URL. Only a captcha still pending is one.
			if PendingCaptchaURL() != "" {
				return ReadyStatusCaptchaRequired
			}
		case <-timer.C:
			// StartProxy ещё идёт — например, кредов всё ещё ждёт prefetch, — а
			// ни одного креда и ни байта от VK: то же «VK не отвечает», что дал
			// бы его собственный таймаут (start_outcome.go).
			if vkUnreachableSoFar() {
				return ReadyStatusVKUnreachable
			}
			// На кредах нашего сервера VK не спрашивался вовсе: старт без
			// единого креда — о сервере, а не «VK не отвечает».
			if serverCredsMissingSoFar() {
				return ReadyStatusServerCredsUnavailable
			}
			return ReadyStatusError
		case <-ctx.Done():
			return ReadyStatusError
		}
	}
	if reason := turnFatalReason(); reason != "" {
		return ReadyStatusTurnFatal
	}
	if PendingCaptchaURL() != "" {
		return ReadyStatusCaptchaRequired
	}
	return b.status()
}

// WaitStartedContext ждёт, пока текущее поколение прокси (после
// RestartTransport) поднимет первый поток или сдастся. Капчу по дороге не
// возвращает: под живым туннелем её решает опрос хоста (tray.watchStatus →
// PendingCaptchaURL), а ожидание просто продолжается. started=false — ни того,
// ни другого до timeout или отмены ctx.
func (t *Tunnel) WaitStartedContext(ctx context.Context, timeout time.Duration) (status ReadyStatus, started bool) {
	if t.cfg.DNSMode {
		return t.dnsModeStarted()
	}
	t.mu.RLock()
	b := t.boot
	t.mu.RUnlock()
	if b == nil {
		return ReadyStatusError, true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-b.ready:
	case <-timer.C:
		return ReadyStatusError, false
	case <-ctx.Done():
		return ReadyStatusError, false
	}
	if reason := turnFatalReason(); reason != "" {
		return ReadyStatusTurnFatal, true
	}
	return b.status(), true
}

// status переводит код возврата StartProxy в ReadyStatus. Читается только
// после закрытия ready: результат записан раньше.
func (b *bootState) status() ReadyStatus {
	switch b.result {
	case 0:
		return ReadyStatusOK
	case -2:
		return ReadyStatusAuthRequired
	case -4:
		return ReadyStatusCallUnavailable
	case startVKUnreachable:
		return ReadyStatusVKUnreachable
	case startRelaysCarryNothing:
		return ReadyStatusRelaysCarryNothing
	case startVKAccountRejected:
		return ReadyStatusVKAccountRejected
	case startVKAccountBanned:
		return ReadyStatusVKAccountBanned
	case startServerCredsUnauthorized:
		return ReadyStatusServerCredsUnauthorized
	case startServerCredsUnavailable:
		return ReadyStatusServerCredsUnavailable
	case startServerUnreachable:
		return ReadyStatusServerUnreachable
	case startPeerSilent:
		return ReadyStatusServerSilent
	case startLocalPortBusy:
		return ReadyStatusLocalPortBusy
	default:
		return ReadyStatusError
	}
}

// AttachWireGuard создаёт wintun-интерфейс и запускает wireguard-go.
// Вызывается после WaitReady вернул ReadyStatusOK.
// После успешного возврата winbridge должен добавить IP/маршруты через netsh.
func (t *Tunnel) AttachWireGuard(wgCfg WireGuardConfig) error {
	name := wgCfg.InterfaceName
	if name == "" {
		name = "WgKeyBot"
	}
	mtu := wgCfg.MTU
	if mtu == 0 {
		mtu = 1280
	}
	SetWrapMTU(mtu)

	tunDev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return fmt.Errorf("create wintun %q: %w", name, err)
	}

	if err := t.startDevice(tunDev, wgCfg.UAPIConfig); err != nil {
		return err
	}

	turnLog("[WG] Interface %q up, MTU=%d", name, mtu)
	return nil
}

// AttachWireGuardNetstack создаёт WireGuard поверх userspace-стека gVisor
// (без wintun-интерфейса и системной маршрутизации) и возвращает *netstack.Net,
// чей DialContext проксирует TCP/UDP через туннель. Используется в SOCKS-режиме.
func (t *Tunnel) AttachWireGuardNetstack(wgCfg WireGuardConfig) (*netstack.Net, error) {
	mtu := wgCfg.MTU
	if mtu == 0 {
		mtu = 1280
	}
	SetWrapMTU(mtu)

	localAddrs, err := parseNetipAddrs(wgCfg.Address)
	if err != nil {
		return nil, fmt.Errorf("parse interface address %q: %w", wgCfg.Address, err)
	}
	if len(localAddrs) == 0 {
		return nil, errors.New("no interface address for netstack tunnel")
	}
	dnsAddrs, _ := parseNetipAddrs(strings.Join(wgCfg.DNS, ","))

	tunDev, netDev, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
	if err != nil {
		return nil, fmt.Errorf("create netstack tun: %w", err)
	}

	if err := t.startDevice(tunDev, wgCfg.UAPIConfig); err != nil {
		return nil, err
	}

	turnLog("[WG] Netstack tunnel up, MTU=%d, addrs=%v", mtu, localAddrs)
	return netDev, nil
}

// startDevice строит wireguard-go device поверх заданного tun.Device,
// применяет UAPI-конфиг, поднимает интерфейс и сохраняет ссылки в Tunnel.
// При ошибке корректно закрывает device/tun.
func (t *Tunnel) startDevice(tunDev tun.Device, uapiConfig string) error {
	// Through the thinner (wg_log_filter.go): keepalives are counted, not
	// written one by one, and the per-core worker lines are dropped.
	thinned := newWGLogThinner(
		func(msg string) { turnLog("[WG] %s", msg) },
		func(msg string) { turnLog("[WG-ERR] %s", msg) },
	)
	// До создания device, чтобы прочитать и первые строки рукопожатия.
	thinned.watch = newPeerConflict(turnLog)
	logger := &device.Logger{Verbosef: thinned.Verbosef, Errorf: thinned.Errorf}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	if err := dev.IpcSet(uapiConfig); err != nil {
		dev.Close()
		return fmt.Errorf("IpcSet: %w", err)
	}
	// Before the device sends anything: the first initiation goes out on Up,
	// and the uplink read loop may read it at once. The watch must see its
	// index to know the first session's packets for ours (peer_conflict.go;
	// Android 235881b1).
	setActivePeerConflict(thinned.watch)
	if err := dev.Up(); err != nil {
		clearActivePeerConflict(thinned.watch)
		dev.Close()
		return fmt.Errorf("device.Up: %w", err)
	}

	// WireGuard's own keepalive rides the TURN keepalive grid (see
	// wireguard_keepalive.go) so both layers share one wake, and so the first
	// grid tick kicks the initial handshake instead of waiting for traffic.
	sender := installWireGuardKeepaliveSender(newWireGuardKeepaliveSendFunc(dev, uapiConfig))

	t.mu.Lock()
	t.device = dev
	t.tunDev = tunDev
	t.wgKeepalive = sender
	t.conflict = thinned.watch
	t.mu.Unlock()
	// Our tunnel is up: our server's credentials go through it now, and never
	// through the DNS tunnel (our_tunnel.go).
	noteOurWireGuard(t)
	return nil
}

// parseNetipAddrs разбирает CSV-список адресов (с маской или без) в []netip.Addr.
// Пустые элементы пропускаются; маска (/32, /24, …) отбрасывается.
func parseNetipAddrs(csv string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, part := range strings.Split(csv, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.IndexByte(part, '/'); i >= 0 {
			part = part[:i]
		}
		addr, err := netip.ParseAddr(part)
		if err != nil {
			return nil, err
		}
		out = append(out, addr)
	}
	return out, nil
}

// Stop корректно останавливает тоннель. Прокси закрывается до device,
// чтобы избежать дедлока между device.Close() и proxy-горутинами.
func (t *Tunnel) Stop() {
	t.stopOnce.Do(func() {
		t.lifeMu.Lock()
		t.stopped = true
		t.mu.Lock()
		b := t.boot
		dev := t.device
		sender := t.wgKeepalive
		clearActivePeerConflict(t.conflict)
		t.device = nil
		t.wgKeepalive = nil
		t.mu.Unlock()
		t.lifeMu.Unlock()
		forgetOurWireGuard(t)

		if b != nil {
			b.cancel()
		}
		if t.cfg.DNSMode {
			t.stopDNSMode()
		} else {
			StopProxy()
		}
		// Blocks until an already-started send returns, so the device is never
		// closed underneath one.
		clearWireGuardKeepaliveSender(sender)
		if dev != nil {
			dev.Close()
		}
	})
}

// ListenAddr возвращает адрес, на котором слушает TURN-прокси (нужен winbridge
// для настройки Endpoint в WireGuard-конфиге): фактический, как только прокси
// занял порт (в том числе выбранный ОС для «:0»), до того — из конфига.
func (t *Tunnel) ListenAddr() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.listenAddr != "" {
		return t.listenAddr
	}
	return t.cfg.ListenAddr
}

// PendingCaptchaURL — URL slider-captcha если PoW не сработал. Иначе "".
// В резервном режиме капчи нет: VK он не спрашивает.
func (t *Tunnel) PendingCaptchaURL() string {
	if t.cfg.DNSMode {
		return ""
	}
	return PendingCaptchaURL()
}

// TurnFatalReason возвращает причину, по которой все воркеры сессии сдались,
// или "" пока у туннеля есть транспорт. Опрашивается winbridge в двух точках:
// в цикле WaitReady на подключении и в тике watchdog'а уже после него. В
// резервном режиме TURN нет — и вердикта прошлой TURN-сессии тоже.
func (t *Tunnel) TurnFatalReason() string {
	if t.cfg.DNSMode {
		return ""
	}
	return turnFatalReason()
}

// PathSilence — сколько путь до релеев молчит, когда потоки это знают:
// найденная темнота пути (dark_scout.go); ноль, пока её нет — простой туннель,
// который какое-то время ничего не слышит, не молчит. Ноль и без работающего
// прокси (как -1 у Android): темнота, найденная остановленным или отменённым
// поколением, держала бы сторожа в HOLD, хотя дозваниваться в неё уже некому.
func (t *Tunnel) PathSilence() time.Duration {
	if t.cfg.DNSMode {
		return 0 // релеев, которые могли бы молчать, в резервном режиме нет
	}
	set := activeStreams.Load()
	if set == nil {
		return 0
	}
	return pathSilence(*set, activeOverTCP.Load(), time.Now())
}

// SolveCaptcha — передаёт ответ captcha ожидающей Go-горутине.
func (t *Tunnel) SolveCaptcha(answer string) { PublishCaptchaAnswer(answer) }

// OnNetworkChange сбрасывает DNS-кеш и пересоздаёт HTTP-соединения.
// Вызывается когда Windows обнаруживает смену физической сети. В резервном
// режиме — новый поток через DNS-туннель новой сети (dns_mode.go).
func (t *Tunnel) OnNetworkChange() {
	if t.cfg.DNSMode {
		t.dnsModeNetworkMoved()
		return
	}
	NotifyNetworkChange()
}

// Wake сообщает потокам, что сеть у хоста снова есть: каждый спрашивает релей,
// жива ли его аллокация (alloc_check.go), и слушает эхо пробы (wake_probe.go) —
// если не слышал релей последние секунды и не пробовался только что. Сон
// ноутбука цикл keepalive видит сам, но Wi-Fi в этот момент часто ещё не
// поднят, и проба уходит в никуда; winbridge зовёт Wake, когда физический шлюз
// вернулся или сменился — тогда ответ получить можно. Поток, родившийся после
// вызова, его не обслуживает (newWakeWatch).
func (t *Tunnel) Wake(why string) {
	if t.cfg.DNSMode {
		// Relays to ask there are none: the transport hears the network's
		// return and moves on its own (dns_transport.go).
		t.excusePeerConflict()
		return
	}
	turnLog("[PROXY] host wake (%s) — the streams ask their relays", why)
	t.excusePeerConflict()
	broadcastHostWake()
}

// PeerConflict — сколько конфиг выглядит поднятым ещё на одном устройстве
// (peer_conflict.go): рукопожатия WireGuard перехватывают сессию друг у друга.
// Ноль, если не выглядит или WireGuard не поднят. Вернуть сессию отсюда
// нельзя — только сказать пользователю.
func (t *Tunnel) PeerConflict() time.Duration {
	t.mu.RLock()
	c := t.conflict
	t.mu.RUnlock()
	return time.Duration(c.seconds(time.Now())) * time.Second
}

// excusePeerConflict — свой обрыв пути (перезапуск транспорта, пробуждение):
// отвеченные следом повторы рукопожатия — не другое устройство.
func (t *Tunnel) excusePeerConflict() {
	t.mu.RLock()
	c := t.conflict
	t.mu.RUnlock()
	c.excuse(time.Now())
}

// IpcGet возвращает текущую статистику WireGuard в UAPI-формате.
func (t *Tunnel) IpcGet() (string, error) {
	t.mu.RLock()
	dev := t.device
	t.mu.RUnlock()
	if dev == nil {
		return "", errors.New("WireGuard device not attached")
	}
	return dev.IpcGet()
}

// ActiveTURNAddrs возвращает все уникальные адреса TURN-серверов из кеша учётных данных.
// Вызывается после WaitReady для получения динамически резолвленных IP-адресов,
// которым нужны bypass-маршруты до установки VPN-маршрутов.
func (t *Tunnel) ActiveTURNAddrs() []string {
	if t.cfg.DNSMode {
		return nil // релеев VK в резервном режиме нет
	}
	return ActiveTURNAddrs()
}

// AuthBypassIPs возвращает IP control-plane хостов (VK/OK auth): и тех, что
// зарезолвились при bootstrap, и фиксированного списка authHosts, который
// резолвится здесь же (см. ResolveAuthHosts — при кешированных кредах bootstrap
// в VK не ходит и сам ничего не резолвит). winbridge ставит для них
// bypass-маршруты мимо VPN — иначе ре-фетч credentials после поднятия туннеля
// уходит в сам туннель и виснет.
func (t *Tunnel) AuthBypassIPs(ctx context.Context) []string {
	if t.cfg.DNSMode {
		return nil // в VK резервный режим не ходит
	}
	ResolveAuthHosts(ctx)
	return ResolvedHostIPs()
}

// ActiveTURNServer возвращает настроенный IP TURN-сервера (если задан явно).
func (t *Tunnel) ActiveTURNServer() string {
	if t.cfg.TurnIP != "" {
		if ip := net.ParseIP(t.cfg.TurnIP); ip != nil {
			return t.cfg.TurnIP
		}
	}
	return ""
}
