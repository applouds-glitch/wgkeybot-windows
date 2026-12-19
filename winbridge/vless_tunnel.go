package winbridge

import (
	"context"
	"crypto/md5"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"

	"github.com/wgkeybot/windows/pkg/vless"
	"github.com/wgkeybot/windows/pkg/watchdog"
	"github.com/wgkeybot/windows/pkg/wintundll"
	"github.com/wgkeybot/windows/pkg/xray"
	"github.com/wgkeybot/windows/pkg/xrayconf"
)

// Подключение по VLESS (Xray-core, pkg/xray) тем же Manager'ом, что и через
// релеи VK: трей зовёт те же Connect, Disconnect, Stats и StartWatchdog, а
// Manager с планом VLESS (UseVLESS) поднимает Xray вместо TURN и WireGuard.
// Порядок — как у Android (XrayConnect, TunnelManager): подписка (копия сразу,
// панель — только без копии), сервер по имени, конфиг как его выдал провайдер
// (xrayconf.Prepare), geo-файлы и DirectIp профиля Happ, запуск, и проба через
// туннель вместо рукопожатия WireGuard. Не прошла — туннель снимается, и
// проверка мимо него говорит, сервер виноват или сеть пускает только белый
// список.
//
// В режиме VPN Xray сам настраивает адаптер wintun своим tun-входом: адрес
// 172.19.0.1/30, DNS 1.1.1.1, маршрут 0.0.0.0/0 с нулевой метрикой и привязку
// своих сокетов к физическому интерфейсу (autoSystemRoutingTable). Адаптер
// создаёт и держит Manager: Xray открывает его по имени и при остановке
// только закрывает свой хэндл — смена сервера (перезапуск Xray) не удаляет и
// не создаёт адаптер заново. В режиме SOCKS — вход SOCKS5 на 127.0.0.1, без
// адаптера и маршрутов.

const (
	// vlessAdapterName — адаптер wintun режима VPN; не тот, что у WireGuard.
	vlessAdapterName = "WgKeyBot VLESS"
	// vlessTunGateway — адрес адаптера (его сеть — vless.TunCIDR).
	vlessTunGateway = "172.19.0.1/30"
	// vlessTunDNS — DNS адаптера, как у Android (XrayOverrides.DEFAULT_DNS):
	// запросы к нему идут в туннель.
	vlessTunDNS = "1.1.1.1"
	// vlessMTU — MTU tun-входа (Android DEFAULT_MTU).
	vlessMTU = 1500
	// vlessLogLevel — уровень журнала Xray (Android DEFAULT_LOG_LEVEL).
	vlessLogLevel = "warning"
	// vlessGeoDirName — папка geo-файлов профиля, asset-папка Xray.
	vlessGeoDirName = "xray"
	// vlessGeoStateFileName — состояние geo-файлов под DPAPI (в нём их URL).
	vlessGeoStateFileName = "xray_geo_state.dpapi"
	// vlessProofFileName — запись о последнем подключении на копии подписки
	// (vless.Proof): только хеши, не секрет.
	vlessProofFileName = "xray_connect.json"
)

// vlessBlockLeaks — фильтры WFP режима VPN (autoSystemWfpBlockLeak Xray), как
// закрыто у Android. Пропускаются loopback, то, без чего Windows не держит
// сеть (DHCP, обнаружение соседей IPv6), и сам процесс приложения: в нём Xray,
// его выходы идут мимо адаптера нарочно. Фильтры — в динамической сессии WFP:
// снимаются при остановке Xray и при смерти процесса.
var vlessBlockLeaks = []string{
	// IPv6, маршрута которого в адаптер нет, не выходит и мимо него. Туннель
	// только с IPv4 (XrayOverrides: без xrayv6) — и Android закрывает IPv6
	// приложениям внутри VPN. Без фильтра Windows отправляла IPv6 напрямую,
	// мимо сервера.
	"misconfigtun",
	// Запросы DNS — только через адаптер. Без фильтра Windows спрашивала имя и
	// у DNS-серверов физической сети (dnsfilter.go — то же для WireGuard).
	// Свои имена Xray с ним ищет сам, по физической сети.
	"dns",
}

// VLESSPlan — подключение по VLESS: адрес подписки и сервер, выбранный в трее
// (его подпись, vless.ServerLabel, или имя из подписки, сохранённое до
// подписей; "" — первый).
type VLESSPlan struct {
	SubscriptionURL string
	Server          string
}

// VLESSFailure — отказ подключения по VLESS. Текст — для пользователя (без
// адреса подписки, тела и конфига), как у Android XrayFailure.
type VLESSFailure struct {
	msg string
	// Direct — что нашла проверка мимо туннеля после пробы, которая не
	// прошла (vless.DirectCheck); nil — её не было.
	Direct *vless.Verdict
	// final — повтор не поможет: подписка отказала устройству или в ней нет
	// годного сервера.
	final bool
	// filters — Xray не стартовал, потому что Windows не дала поставить
	// фильтры WFP (vlessBlockLeaks): без них он запустится.
	filters bool
}

func (e *VLESSFailure) Error() string { return e.msg }

// IsVLESSFailure сообщает, что подключение по VLESS не удалось.
func IsVLESSFailure(err error) bool {
	var f *VLESSFailure
	return errors.As(err, &f)
}

// VLESSWhitelistOnly сообщает, что после неудачной пробы сеть пустила только
// домашний хост (vless.VerdictWhitelist): трею пора предложить «Белые списки».
func VLESSWhitelistOnly(err error) bool {
	var f *VLESSFailure
	return errors.As(err, &f) && f.Direct != nil && *f.Direct == vless.VerdictWhitelist
}

func vlessFailure(msg string, final bool) error {
	f := &VLESSFailure{msg: msg, final: final}
	if final {
		return terminal(f)
	}
	return f
}

// vlessRun — живое подключение по VLESS.
type vlessRun struct {
	adapter *wintun.Adapter // режим VPN; nil в SOCKS
	// launch — сервер, который работает сейчас: с ним же смена сервера
	// возвращается назад (SwitchVLESSServer).
	launch   vlessLaunch
	opts     xrayconf.Options
	provenAt time.Time
	socks    string // адрес входа SOCKS5 в режиме SOCKS
}

// vlessLaunch — сервер, готовый к запуску: подпись (vless.ServerLabel: имя
// из подписки или «Сервер N»), номер в подписке, конфиг и параметры старта
// Xray.
type vlessLaunch struct {
	server string
	index  int
	config string
	start  xray.StartOptions
}

// vlessOptions — локальный вход Xray для режима: tun на адаптере
// vlessAdapterName (VPN) или SOCKS5 на 127.0.0.1:socksPort.
func vlessOptions(vpn bool, socksPort int) xrayconf.Options {
	opts := xrayconf.Options{MTU: vlessMTU, LogLevel: vlessLogLevel, KeepFakePools: true}
	if vpn {
		opts.Inbound = xrayconf.InboundTUN
		opts.TunName = vlessAdapterName
		opts.TunGateway = []string{vlessTunGateway}
		opts.TunDNS = []string{vlessTunDNS}
		opts.TunRoutes = []string{"0.0.0.0/0"}
		opts.TunBlockLeak = slices.Clone(vlessBlockLeaks)
	} else {
		opts.Inbound = xrayconf.InboundSOCKS
		opts.SocksListen = fmt.Sprintf("127.0.0.1:%d", socksPort)
	}
	return opts
}

// prepareVLESSLaunch — сервер name из подписки got (по имени: провайдер
// может переставить список; "" или пропавший — первый) как конфиг для Xray:
// как его выдал провайдер, с нашим локальным входом. Отказ — VLESSFailure.
func prepareVLESSLaunch(got vless.Obtained, name string, opts xrayconf.Options) (vlessLaunch, error) {
	index, found := vless.FindServer(got.Remarks, name)
	why := "none chosen, the first"
	switch {
	case found:
		why = "chosen"
	case name != "":
		why = "the chosen one is gone, the first"
	}
	prepared := xrayconf.Prepare([]byte(got.Body), index, opts)
	if prepared.Error != "" || prepared.Config == "" {
		log.Printf("[VLESS] server #%d of %d is not usable: %s", index, prepared.Count, prepared.Error)
		return vlessLaunch{}, vlessFailure(vless.Message(vless.Unusable), true)
	}
	l := vlessLaunch{index: prepared.Index, config: prepared.Config}
	if prepared.Index >= 0 && prepared.Index < len(prepared.Remarks) {
		l.server = vless.ServerLabel(prepared.Remarks[prepared.Index], prepared.Index)
	}
	source := "saved copy"
	if got.Fresh {
		source = "fresh"
	}
	// Имена серверов провайдера не секрет; конфиг — секрет.
	log.Printf("[VLESS] %d server(s) in the subscription (%s), preparing #%d %q (%s; %d chars prepared)",
		prepared.Count, source, l.index, l.server, why, len(l.config))
	return l, nil
}

// startVLESS запускает Xray с l; отказ — VLESSFailure.
func startVLESS(l vlessLaunch) error {
	switch code := xray.Start(l.config, l.start); code {
	case xray.StartOK:
		return nil
	case xray.StartConfigRejected:
		log.Printf("[VLESS] Xray refused the config of %q: %s", l.server, xray.Status().LastError)
		return vlessFailure(vless.Message(vless.Unusable), true)
	default:
		last := xray.Status().LastError
		log.Printf("[VLESS] Xray did not start (%d): %s", code, last)
		return &VLESSFailure{msg: "VLESS не запустился: " + vlessStartReason(code, last), filters: leakFiltersRefused(last)}
	}
}

// leakFiltersRefused сообщает, что Xray не стартовал из-за фильтров WFP
// (autoSystemWfpBlockLeak): Windows не дала их поставить, и Xray, по своему
// правилу «лучше без туннеля, чем с утечкой», не поднял tun-вход. Его ошибка
// предлагает убрать этот параметр (proxy/tun/tun_windows.go).
func leakFiltersRefused(last string) bool {
	return strings.Contains(last, "autoSystemWfpBlockLeak")
}

// startVLESSFiltered запускает l, а если Windows не дала поставить фильтры
// WFP — запускает сервер ещё раз без них: VLESS с открытыми IPv6 и DNS лучше,
// чем никакого (до фильтров он так и работал). Возвращает то, что запущено,
// и run.opts без фильтров, если так вышло; это видно в окне
// (TunnelStats.Unfiltered), а смена сервера готовит конфиг с теми же run.opts.
func startVLESSFiltered(run *vlessRun, l vlessLaunch, got vless.Obtained, name string) (vlessLaunch, error) {
	err := startVLESS(l)
	var f *VLESSFailure
	if err == nil || !errors.As(err, &f) || !f.filters || len(run.opts.TunBlockLeak) == 0 {
		return l, err
	}
	log.Printf("[VLESS] Windows refused the WFP filters that keep IPv6 and DNS out of the physical network: running without them, both go around the tunnel")
	run.opts.TunBlockLeak = nil
	plain, err := prepareVLESSLaunch(got, name, run.opts)
	if err != nil {
		return l, err
	}
	plain.start = l.start
	return plain, startVLESS(plain)
}

// UseVLESS — подключаться по VLESS с этим планом; nil — как обычно, через
// релеи. Вызывать до Connect.
func (m *Manager) UseVLESS(p *VLESSPlan) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.connected {
		return
	}
	m.vless = p
}

// VLESS сообщает, что Manager подключается по VLESS.
func (m *Manager) VLESS() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.vless != nil
}

// VLESSServer — подпись сервера, на котором поднят туннель VLESS
// (vless.ServerLabel), "" без него.
func (m *Manager) VLESSServer() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.xray == nil {
		return ""
	}
	return m.xray.launch.server
}

var xrayLoggerOnce sync.Once

// connectXray — Connect по плану VLESS. Под m.mu (держит его Connect).
func (m *Manager) connectXray(ctx context.Context) (err error) {
	xrayLoggerOnce.Do(func() { xray.SetLogger(func(line string) { log.Print(line) }) })
	plan := *m.vless
	vpn := m.mode == ModeVPN
	run := &vlessRun{}
	started := false
	var attempt *proofAttempt
	defer func() {
		if err == nil {
			return
		}
		// Остановка, пришедшая первой, о копии ничего не говорит; провал
		// оставляет её «не прошедшей» (vless.Proof).
		if attempt != nil && ctx.Err() != nil {
			attempt.undecided()
		}
		if started {
			xray.Stop()
		}
		m.closeVLESSLocked(run)
	}()

	// 1. Подписка: сохранённая копия сразу, панель первой — только без неё
	//    (vless.Decide). Запрос — по физической сети: туннеля ещё нет.
	subs := VLESSSubscriptions()
	now := time.Now()
	var got vless.Obtained
	refreshAfter := false
	proof := loadVLESSProof()
	_, hasCopy := subs.SavedAt(plan.SubscriptionURL)
	saved, ok := vless.Obtained{}, false
	if vless.Decide(hasCopy) == vless.SavedNow {
		saved, ok = subs.Saved(plan.SubscriptionURL)
	}
	if ok {
		got = saved
		refreshAfter = vless.RefreshAfterConnect(got.FetchedAt, now)
		log.Printf("[VLESS] the saved subscription from %d min ago, at once (last connect on it: %s); the panel is asked after the connect: %v",
			int(now.Sub(got.FetchedAt)/time.Minute), proof.LastConnect(vless.CopyID(plan.SubscriptionURL, got.FetchedAt)), refreshAfter)
	} else {
		if hasCopy {
			log.Printf("[VLESS] the saved subscription is unusable; asking the panel first")
		} else {
			log.Printf("[VLESS] asking the panel first (no saved subscription for this URL)")
		}
		got, err = subs.Obtain(ctx, plan.SubscriptionURL, true)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			kind := vless.KindOf(err)
			log.Printf("[VLESS] no subscription: %v, %v", kind, err)
			return vlessFailure(vless.Message(kind), kind == vless.Refused || kind == vless.DeviceLimit)
		}
		// Панель не ответила, и выручила копия: свежая — через туннель.
		refreshAfter = !got.Fresh && vless.RefreshAfterConnect(got.FetchedAt, now)
		if got.Fresh {
			go noteVLESSSaved()
		}
	}
	// «Не прошла» — до всего, что может сорваться: подключение, которое
	// бросит ошибку ниже или не закончится, оставит копию под подозрением.
	attempt = beginVLESSProof(vless.CopyID(plan.SubscriptionURL, got.FetchedAt), proof)

	// 2–3. Сервер по имени, его конфиг с нашим локальным входом.
	run.opts = vlessOptions(vpn, m.socksPort)
	run.socks = run.opts.SocksListen
	launch, err := prepareVLESSLaunch(got, plan.Server, run.opts)
	if err != nil {
		return err
	}

	// 4. Geo-файлы профиля (asset-папка Xray) и его DirectIp мимо туннеля.
	geo := VLESSGeoFiles().ForConnect(ctx, got.Profile, got.Body, plan.SubscriptionURL, vless.GeoConnectWait)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if got.Profile != "" {
		log.Printf("[VLESS] the server's config as delivered (as Happ), routing profile %s for its geo files and %d DirectIp route(s) out of the tunnel (%d entries not)",
			geo.Summary, len(geo.DirectCIDRs), geo.Skipped)
	}

	// 5. Сеть и маршруты (режим VPN).
	m.phys, _ = currentPhysNet()
	xray.SetNetwork(vlessNetworkID(m.phys), physIfindex(m.phys))
	sysDNS := GetSystemDNS()
	if vpn {
		rm, err := NewRouteManager([]string{vlessTunDNS})
		if err != nil {
			return fmt.Errorf("route manager: %w", err)
		}
		m.routeMgr = rm
		if len(geo.DirectCIDRs) > 0 {
			ips := make([]string, 0, len(geo.DirectCIDRs))
			for _, c := range geo.DirectCIDRs {
				if p, err := netip.ParsePrefix(c); err == nil && p.IsSingleIP() {
					ips = append(ips, p.Addr().String())
				}
			}
			added, failed := rm.AddQuietRoutes(ips)
			log.Printf("[VLESS] DirectIp: %d route(s) out of the tunnel, %d failed", added, failed)
		}
		if err := wintundll.Ensure(); err != nil {
			return err
		}
		adapter, err := openVLESSAdapter()
		if err != nil {
			return fmt.Errorf("адаптер wintun: %w", err)
		}
		run.adapter = adapter
	}

	// 6. Xray. Резолверы физической сети — те, что были до туннеля: с ними
	//    же стартует и сервер, на который сменят этот.
	launch.start = xray.StartOptions{
		AssetDir: geo.AssetDir, LogLevel: vlessLogLevel, ServerDNS: "doh", SystemDNS: sysDNS, BindPhysical: vpn,
	}
	launch, err = startVLESSFiltered(run, launch, got, plan.Server)
	if err != nil {
		return err
	}
	started = true
	run.launch = launch

	// 7. Проба через туннель вместо рукопожатия WireGuard.
	probe := vless.Probe(ctx, vlessProbeClient(run.socks), vless.ProbeURL, xray.Running)
	switch probe.Outcome {
	case vless.ProbeOK:
		log.Printf("[VLESS] the probe got HTTP %d through the tunnel after %d ms", probe.Code, probe.After.Milliseconds())
	case vless.ProbeAborted:
		return ctx.Err()
	case vless.ProbeDown:
		st := xray.Status()
		log.Printf("[VLESS] Xray stopped under the probe: %s", st.LastError)
		return vlessFailure("VLESS остановился сразу после запуска. Попробуйте другой сервер.", false)
	default:
		st := xray.Status()
		log.Printf("[VLESS] nothing through the tunnel within %v (%s; Xray running=%v, up=%d, down=%d, last error: %s) — taking it down",
			vless.ProbeTimeout, probe.LastProblem, st.Running, st.Up, st.Down, st.LastError)
		xray.Stop()
		started = false
		m.closeVLESSLocked(run)
		run = &vlessRun{}
		// Мимо туннеля: сервер виноват или сеть пускает только белый список?
		direct := vless.DirectCheck(ctx, vlessDirectClient())
		if ctx.Err() != nil {
			return ctx.Err()
		}
		verdict := direct.Verdict()
		log.Printf("[VLESS] direct check: google %s, domestic %s, verdict %v, %d ms",
			direct.Google, direct.Domestic, verdict, direct.Took.Milliseconds())
		msg := vless.NoTrafficMessage()
		if verdict == vless.VerdictServer {
			msg = vless.ServerSilentMessage
		}
		return &VLESSFailure{msg: msg, Direct: &verdict}
	}
	attempt.proven()
	run.provenAt = time.Now()
	m.xray = run

	// 8. Смена сети — событием (опрос трея — страховка).
	if w, err := WatchNetwork(func() { m.CheckNetworkChange() }); err == nil {
		m.netWatch = w
	} else {
		log.Printf("[Manager] Warning: network change notifications unavailable: %v", err)
	}

	// 9. Свежая подписка — после подключения, через туннель, для следующего.
	if refreshAfter {
		go refreshVLESSAfterConnect(plan.SubscriptionURL)
	}
	return nil
}

// closeVLESSLocked снимает то, что подняло подключение по VLESS, кроме самого
// Xray: адаптер, маршруты. Под m.mu.
func (m *Manager) closeVLESSLocked(run *vlessRun) {
	if run != nil && run.adapter != nil {
		run.adapter.Close()
		run.adapter = nil
	}
	if m.routeMgr != nil {
		m.routeMgr.Cleanup()
		m.routeMgr = nil
	}
}

// disconnectXrayLocked — Disconnect подключения по VLESS. Под m.mu.
func (m *Manager) disconnectXrayLocked() {
	if m.netWatch != nil {
		m.netWatch.Close()
		m.netWatch = nil
	}
	xray.Stop()
	m.closeVLESSLocked(m.xray)
	m.xray = nil
	m.connected = false
	log.Printf("[Manager] VLESS disconnected")
}

// statsXrayLocked — Stats подключения по VLESS: счётчики локального входа
// Xray. «Рукопожатие» — сейчас, пока Xray работает: проба уже доказала путь,
// а мёртвый Xray ловит сторож. Под m.mu.
func (m *Manager) statsXrayLocked() TunnelStats {
	st := xray.Status()
	out := TunnelStats{Connected: true, RxBytes: uint64(max(st.Down, 0)), TxBytes: uint64(max(st.Up, 0)), VLESS: true}
	if m.xray != nil {
		out.VLESSServer = m.xray.launch.server
	}
	// Пока идёт смена сервера, нового ещё ничто не доказало: «рукопожатия»
	// нет, как до пробы при подключении.
	out.VLESSSwitching = m.xraySwitching.Load()
	// Режим VPN без фильтров WFP: Windows их не дала (startVLESSFiltered).
	out.Unfiltered = m.xray != nil && m.xray.adapter != nil && len(m.xray.opts.TunBlockLeak) == 0
	if st.Running && !out.VLESSSwitching {
		out.LastHandshake = time.Now()
	}
	return out
}

// checkXrayNetwork — CheckNetworkChange подключения по VLESS: Xray узнаёт
// новую физическую сеть (его сокеты на старой закрываются, pkg/xray), а
// DirectIp-маршруты переезжают на новый шлюз.
func (m *Manager) checkXrayNetwork() bool {
	m.mu.Lock()
	if !m.connected || m.xray == nil {
		m.mu.Unlock()
		return false
	}
	rm := m.routeMgr
	prev := m.phys
	m.mu.Unlock()

	cur, online := currentPhysNet()
	if lost := !online && prev.gw != ""; m.netLost.Swap(lost) != lost {
		if lost {
			log.Printf("[Manager] Physical gateway %s lost — waiting for the network", prev)
		} else {
			log.Printf("[Manager] Physical gateway is back: %s", cur)
		}
	}
	if !online {
		xray.SetNetwork(0, 0)
		return false
	}
	xray.SetNetwork(vlessNetworkID(cur), physIfindex(cur))
	if cur == prev {
		if rm != nil && !rm.Refresh() {
			rm.Reassert()
		}
		return false
	}
	m.mu.Lock()
	m.phys = cur
	m.mu.Unlock()
	log.Printf("[Manager] Network changed under VLESS: %s -> %s", prev, cur)
	if rm != nil {
		rm.Refresh()
	}
	return prev.gw != ""
}

// startXrayWatchdog — сторож подключения по VLESS: Xray, переставший работать
// (упал, закрылся), — повод переподключиться. Рукопожатия, которое могло бы
// устареть, у VLESS нет; путь через сервер проверяет проба при подключении.
func (m *Manager) startXrayWatchdog(ctx context.Context, onDead func()) {
	go func() {
		ticker := time.NewTicker(watchdog.PollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if !m.IsConnected() {
				return
			}
			// Без сети и пока сервер меняют (между остановкой и стартом Xray
			// не работает) — не повод переподключаться.
			if m.netLost.Load() || m.xraySwitching.Load() {
				continue
			}
			if st := xray.Status(); !st.Running {
				log.Printf("[Watchdog] Xray is not running any more (%s) — triggering reconnect", st.LastError)
				onDead()
				return
			}
		}
	}()
}

// vlessStartReason — причина, по которой Xray не стартовал, для пользователя.
func vlessStartReason(code int, last string) string {
	switch {
	case code == xray.StartAlreadyRunning:
		return "предыдущий запуск ещё не остановлен, попробуйте ещё раз"
	case strings.Contains(strings.ToLower(last), "access is denied"), strings.Contains(last, "Access is denied"):
		return "Windows не дала создать сетевой адаптер (нужны права администратора)"
	case strings.Contains(last, "address already in use"), strings.Contains(last, "Only one usage of each socket address"):
		return "локальный порт SOCKS занят другим приложением"
	case leakFiltersRefused(last):
		return "Windows не дала поставить фильтры, которые не пускают IPv6 и DNS мимо туннеля"
	}
	return "ошибка Xray (подробности в журнале)"
}

// openVLESSAdapter открывает адаптер wintun режима VPN или создаёт его — с
// тем же GUID, что дал бы Xray (md5 имени): Xray потом открывает его по
// имени. Созданный здесь удаляется при Close.
func openVLESSAdapter() (*wintun.Adapter, error) {
	if a, err := wintun.OpenAdapter(vlessAdapterName); err == nil {
		log.Printf("[VLESS] adapter %q is there from before — reused", vlessAdapterName)
		return a, nil
	}
	id := md5.Sum([]byte(vlessAdapterName))
	guid := (*windows.GUID)(unsafe.Pointer(&id[0]))
	return wintun.CreateAdapter(vlessAdapterName, "WgKeyBot", guid)
}

// vlessNetworkID — идентичность физической сети для xray.SetNetwork: шлюз и
// интерфейс (как physNet); 0 — сети нет.
func vlessNetworkID(n physNet) int64 {
	if n.gw == "" {
		return 0
	}
	h := fnv.New64a()
	h.Write([]byte(n.gw + "|" + n.ifIndex))
	id := int64(h.Sum64() & (1<<63 - 1))
	if id == 0 {
		id = 1
	}
	return id
}

func physIfindex(n physNet) int {
	i, _ := strconv.Atoi(n.ifIndex)
	return i
}

// vlessProbeClient — клиент пробы: туда же, куда трафик пользователя. В
// режиме VPN — по маршрутам системы, то есть в адаптер, и только по IPv4:
// маршрут в адаптер есть только у него, а IPv6 ушёл бы мимо туннеля (фильтр
// WFP наш процесс пропускает), и проба прошла бы в сети с IPv6, когда сервер
// молчит. Имя — тоже через туннель (vlessTunResolver). В режиме SOCKS — через
// вход SOCKS5 Xray. Без редиректов, без keep-alive.
func vlessProbeClient(socks string) *http.Client {
	tr := &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: true}
	if socks != "" {
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "socks5", Host: socks})
	} else {
		tr.DialContext = vlessDialIPv4
	}
	return &http.Client{Transport: tr, CheckRedirect: vless.NoRedirects}
}

// vlessDialIPv4 — DialContext пробы в режиме VPN: tcp как tcp4, имя — у DNS
// адаптера.
func vlessDialIPv4(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{Resolver: vlessTunResolver}).DialContext(ctx, ipv4Only(network), addr)
}

// vlessTunResolver ищет имена у DNS адаптера через туннель, как Windows при
// поднятом VPN (и как проба Android). Резолвер процесса спрашивал бы DNS
// физической сети: сервер, который не везёт DNS, прошёл бы пробу, а с
// фильтрами (vlessBlockLeaks) другого DNS у Windows нет — «Подключено» было бы
// без интернета.
var vlessTunResolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, ipv4Only(network), net.JoinHostPort(vlessTunDNS, "53"))
	},
}

// ipv4Only — сеть network только по IPv4: tcp и udp — tcp4 и udp4.
func ipv4Only(network string) string {
	switch network {
	case "tcp", "udp":
		return network + "4"
	}
	return network
}

// vlessDirectClient — клиент проверки мимо туннеля (он уже снят): сеть
// системы, без редиректов.
func vlessDirectClient() *http.Client {
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: true},
		CheckRedirect: vless.NoRedirects}
}

// ── подписка и geo-файлы вне подключения ──────────────────────────────────

var vlessGeo struct {
	once sync.Once
	geo  *vless.GeoFiles
}

// VLESSGeoFiles — geo-файлы профиля маршрутизации в %APPDATA%\WgKeyBot\xray.
func VLESSGeoFiles() *vless.GeoFiles {
	vlessGeo.once.Do(func() {
		vlessGeo.geo = &vless.GeoFiles{
			Dir:   filepath.Join(DefaultConfigDir(), vlessGeoDirName),
			State: dpapiFile{path: filepath.Join(DefaultConfigDir(), vlessGeoStateFileName)},
			Logf:  log.Printf,
		}
	})
	return vlessGeo.geo
}

// vlessSavedHook — кого известить, что сохранена новая копия подписки
// (SetVLESSSavedHook): трей перечитывает список серверов.
var vlessSavedHook atomic.Pointer[func()]

// SetVLESSSavedHook называет, кого известить о новой копии подписки VLESS
// (трей, при старте). Зовётся из той горутины, что сохранила копию.
func SetVLESSSavedHook(f func()) { vlessSavedHook.Store(&f) }

func noteVLESSSaved() {
	if f := vlessSavedHook.Load(); f != nil {
		(*f)()
	}
}

// FetchVLESS запрашивает подписку сейчас и ждёт ответа: пункт «Загрузить
// список серверов» (Android fetchVlessServers). Ошибка — текст для
// пользователя (vless.Message).
func FetchVLESS(ctx context.Context, subscriptionURL string) ([]string, error) {
	if subscriptionURL == "" {
		return nil, errors.New(vless.Message(vless.Unreachable))
	}
	got, err := VLESSSubscriptions().Obtain(ctx, subscriptionURL, false)
	if err != nil {
		kind := vless.KindOf(err)
		log.Printf("[VLESS] the server list was not fetched: %v, %v", kind, err)
		return nil, errors.New(vless.Message(kind))
	}
	log.Printf("[VLESS] the server list fetched: %d server(s)", len(got.Remarks))
	noteVLESSSaved()
	if got.Profile != "" {
		VLESSGeoFiles().Refresh(got.Profile, got.Body, subscriptionURL)
	}
	return got.Remarks, nil
}

// vlessFetching — идёт фоновый запрос подписки (после подключения или
// недостающей копии): один за раз.
var vlessFetching atomic.Bool

// refreshVLESSAfterConnect запрашивает подписку после подключения на копии
// старше суток — через туннель — и сохраняет для следующего (Android
// XrayConnect.refreshAfterConnect). Поднятый туннель не трогается. Неудача
// оставляет копию и только пишется в журнал.
func refreshVLESSAfterConnect(subscriptionURL string) {
	fetchVLESSInBackground(subscriptionURL, "after the connect", false)
}

// RefreshVLESSSubscription запрашивает подписку заново, в фоне — кнопкой
// «Обновить конфиг» (Android refreshVlessServers, iOS 37223b0). Поднятый
// туннель не трогается; неудача оставляет копию и только пишется в журнал.
func RefreshVLESSSubscription(subscriptionURL, trigger string) {
	if subscriptionURL == "" {
		return
	}
	go fetchVLESSInBackground(subscriptionURL, trigger, false)
}

// FetchVLESSIfMissing запрашивает подписку, у которой нет сохранённой копии
// (Android XrayConnect.fetchIfMissing, 503ec9ab): после первого рукопожатия
// WireGuard (запрос идёт через туннель, мимо белого списка) и когда от API
// пришёл адрес. Иначе подключение по VLESS под белым списком не нашло бы ни
// панели, ни копии. Ничего, если копия есть или запрос уже идёт.
func FetchVLESSIfMissing(subscriptionURL, trigger string) {
	if subscriptionURL == "" {
		return
	}
	if _, ok := VLESSSubscriptions().SavedAt(subscriptionURL); ok {
		return
	}
	go fetchVLESSInBackground(subscriptionURL, trigger, true)
}

func fetchVLESSInBackground(subscriptionURL, trigger string, missing bool) {
	if !vlessFetching.CompareAndSwap(false, true) {
		log.Printf("[VLESS] a fetch of the subscription is already under way (%s)", trigger)
		return
	}
	defer vlessFetching.Store(false)
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	got, err := VLESSSubscriptions().Obtain(ctx, subscriptionURL, false)
	what := "the subscription refreshed"
	if missing {
		what = "the missing subscription fetched"
	}
	if err != nil {
		log.Printf("[VLESS] %s: not (%s: %v, %v); the saved copy stays", trigger, what, vless.KindOf(err), err)
		return
	}
	log.Printf("[VLESS] %s (%s) in %d ms, %d server(s); the next connect runs on it",
		what, trigger, time.Since(started).Milliseconds(), len(got.Remarks))
	noteVLESSSaved()
	if got.Profile != "" {
		VLESSGeoFiles().Refresh(got.Profile, got.Body, subscriptionURL)
	}
}

// VLESSServers — серверы сохранённой копии подписки, без сети; false — копии
// нет.
func VLESSServers(subscriptionURL string) ([]string, bool) {
	if subscriptionURL == "" {
		return nil, false
	}
	got, ok := VLESSSubscriptions().Saved(subscriptionURL)
	return got.Remarks, ok
}

// ── запись о последнем подключении на копии ───────────────────────────────

var vlessProofMu sync.Mutex

func vlessProofPath() string { return filepath.Join(DefaultConfigDir(), vlessProofFileName) }

func loadVLESSProof() vless.Proof {
	vlessProofMu.Lock()
	defer vlessProofMu.Unlock()
	var p vless.Proof
	if b, err := os.ReadFile(vlessProofPath()); err == nil {
		_ = json.Unmarshal(b, &p)
	}
	return p
}

func saveVLESSProof(p vless.Proof) {
	vlessProofMu.Lock()
	defer vlessProofMu.Unlock()
	b, _ := json.Marshal(p)
	os.MkdirAll(DefaultConfigDir(), 0o700)
	if err := os.WriteFile(vlessProofPath(), b, 0o600); err != nil {
		log.Printf("[VLESS] the connect record was not written: %v", err)
	}
}

// proofAttempt — подключение на копии copy и запись до него.
type proofAttempt struct {
	copy     string
	previous vless.Proof
}

// beginVLESSProof записывает копию «не прошедшей» до подключения на ней.
func beginVLESSProof(copyID string, previous vless.Proof) *proofAttempt {
	saveVLESSProof(vless.Proof{Copy: copyID})
	return &proofAttempt{copy: copyID, previous: previous}
}

// proven: подключение прошло (проба).
func (a *proofAttempt) proven() { saveVLESSProof(vless.Proof{Copy: a.copy, Proven: true}) }

// undecided: подключение ничего не доказало (остановка пришла первой) —
// запись возвращается к прежней.
func (a *proofAttempt) undecided() {
	if loadVLESSProof().Copy == a.copy {
		saveVLESSProof(a.previous)
	}
}
