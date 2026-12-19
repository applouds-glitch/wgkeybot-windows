package winbridge

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/wgkeybot/windows/pkg/dnstun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// RouteManager управляет маршрутами Windows на время жизни тоннеля.
// Принцип: перед поднятием WireGuard-интерфейса запоминаем физический
// шлюз по умолчанию и добавляем явные host-маршруты для TURN-серверов
// через этот шлюз. После остановки тоннеля — удаляем их.
//
// Маршруты ставятся не только пачкой до AllowedIPs, но и по требованию:
// прокси перед каждым дозвоном (TURN, VK, DNS, капча) зовёт EnsureBypassRoute
// (proxy.BypassRouter), так что адрес, узнанный уже под поднятым VPN — релей
// новых кредов, следующая A-запись VK, хост виджета капчи — тоже уходит в
// физический интерфейс, а не в туннель. Смена шлюза (Refresh) переносит все
// поставленные маршруты на новый.
//
// DNS-серверы самого туннеля (Interface.DNS) — исключение: bypass к ним не
// ставится никогда. Закалённый резолвер прокси спрашивает системные DNS, Yandex
// и Google, и /32 к такому серверу жил бы до отключения. Если тот же адрес
// стоит DNS-сервером туннеля (1.1.1.1 у адаптера и в конфиге, 8.8.8.8 в
// конфиге), все DNS-запросы Windows к нему шли бы мимо туннеля.
//
// Вся работа идёт через IP Helper API (winipcfg), без запуска netsh/route —
// спавн внешних процессов из админ-процесса повышает heuristic-score антивируса.
type RouteManager struct {
	mu       sync.Mutex
	physLUID winipcfg.LUID // LUID физического интерфейса с дефолтным маршрутом
	physGW   netip.Addr    // IP шлюза физической сети
	// physIndex — индекс того же интерфейса: к нему привязывается сокет,
	// которому нужно мимо туннеля без маршрута (PhysicalInterfaceIndex).
	physIndex uint32
	owned     map[netip.Addr]struct{}
	order     []netip.Addr            // owned в порядке добавления (для журнала и отката)
	inTunnel  map[netip.Addr]struct{} // DNS-серверы туннеля: bypass к ним запрещён
	// quiet — адреса, которых нет в журнале (AddQuietRoutes): DirectIp
	// профиля маршрутизации VLESS — данные провайдера.
	quiet map[netip.Addr]struct{}
}

// shown — ip для журнала: сам адрес или заглушка для тихого. Под r.mu.
func (r *RouteManager) shown(ip netip.Addr) string {
	if _, ok := r.quiet[ip]; ok {
		return "<DirectIp>"
	}
	return ip.String()
}

// shownPrefix — /32 (/128) до ip для журнала. Под r.mu.
func (r *RouteManager) shownPrefix(ip netip.Addr) string {
	if _, ok := r.quiet[ip]; ok {
		return "<DirectIp>"
	}
	return netip.PrefixFrom(ip, ip.BitLen()).String()
}

// AddQuietRoutes ставит host-маршруты через физический шлюз, как
// AddTURNRoutes, но без адресов в журнале — только счёт: DirectIp профиля
// маршрутизации VLESS (адреса провайдера). Возвращает, сколько адресов
// получили маршрут или уже его имели, и сколько отказали.
func (r *RouteManager) AddQuietRoutes(ips []string) (ok, failed int) {
	for _, ipStr := range ips {
		ip, err := netip.ParseAddr(ipStr)
		if err != nil {
			failed++
			continue
		}
		r.mu.Lock()
		if r.quiet == nil {
			r.quiet = map[netip.Addr]struct{}{}
		}
		r.quiet[ip.Unmap()] = struct{}{}
		r.mu.Unlock()
		if err := r.EnsureBypassRoute(ip.String()); err != nil {
			failed++
			continue
		}
		ok++
	}
	return ok, failed
}

// errTunnelDNS — отказ в bypass-маршруте к DNS-серверу туннеля. Резолвер прокси
// получает его как ошибку дозвона и сразу берёт следующий сервер из списка.
var errTunnelDNS = errors.New("is the tunnel's DNS server, kept inside the tunnel")

// NewRouteManager создаёт RouteManager, определяя текущий дефолтный шлюз.
// tunnelDNS — DNS-серверы туннеля (Interface.DNS); записи, которые не IP
// (домены поиска), пропускаются.
func NewRouteManager(tunnelDNS []string) (*RouteManager, error) {
	gw, luid, ifIndex, err := defaultRoute()
	if err != nil {
		return nil, fmt.Errorf("cannot find default gateway: %w", err)
	}
	routeLogf("[ROUTE] Physical gateway: %s via ifindex %d", gw, ifIndex)
	inTunnel := tunnelDNSSet(tunnelDNS)
	if len(inTunnel) > 0 {
		routeLogf("[ROUTE] Tunnel DNS servers never get a bypass route: %v", tunnelDNS)
	}
	return &RouteManager{physLUID: luid, physGW: gw, physIndex: ifIndex, owned: map[netip.Addr]struct{}{}, inTunnel: inTunnel}, nil
}

// PhysicalInterfaceIndex — индекс физического интерфейса, через шлюз которого
// идут bypass-маршруты (proxy.PhysicalInterfaceRouter): к нему
// proxy.DialIPOutsideTunnel привязывает свой сокет (IP_UNICAST_IF), а не ставит
// маршрут, который увёл бы мимо туннеля и чужой трафик к тому же адресу.
// Смена шлюза (Refresh) обновляет индекс.
func (r *RouteManager) PhysicalInterfaceIndex() (uint32, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.physIndex, r.physIndex != 0
}

// tunnelDNSSet разбирает Interface.DNS в множество адресов для inTunnel.
func tunnelDNSSet(servers []string) map[netip.Addr]struct{} {
	set := map[netip.Addr]struct{}{}
	for _, s := range servers {
		if ip, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			set[ip.Unmap()] = struct{}{}
		}
	}
	return set
}

// EnsureBypassRoute ставит host-маршрут до ip через физический шлюз, если его
// ещё нет. Реализует proxy.BypassRouter: прокси зовёт это перед каждым
// дозвоном, ошибка означает «не дозваниваться» — иначе пакет уйдёт в туннель.
//
// Приватные, link-local и прочие неглобальные адреса не трогаются: DNS-сервер
// в локальной сети и так on-link, а /32 через шлюз увёл бы трафик к нему
// кружным путём. Адрес другого семейства, чем шлюз, тоже оставляется как есть —
// маршрутизировать его не через что. DNS-сервер туннеля получает отказ
// (errTunnelDNS) — см. комментарий к RouteManager.
func (r *RouteManager) EnsureBypassRoute(ipStr string) error {
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return fmt.Errorf("bypass route: %q is not an IP", ipStr)
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.inTunnel[ip]; ok {
		return fmt.Errorf("%s %w", r.shown(ip), errTunnelDNS)
	}
	if _, ok := r.owned[ip]; ok {
		return nil
	}
	if ip.Is4() != r.physGW.Is4() {
		routeLogf("[ROUTE] Skipping %s: address family differs from gateway %s", r.shown(ip), r.physGW)
		return nil
	}
	if err := r.addLocked(ip); err != nil {
		return err
	}
	r.owned[ip] = struct{}{}
	r.order = append(r.order, ip)
	return nil
}

// addLocked ставит /32 (или /128) до ip через текущий шлюз. Уже существующий
// маршрут — например, оставшийся от аварийно завершённого процесса — считается
// нашим: он ведёт туда же, а Cleanup его снимет.
func (r *RouteManager) addLocked(ip netip.Addr) error {
	dst := netip.PrefixFrom(ip, ip.BitLen())
	err := r.physLUID.AddRoute(dst, r.physGW, 0)
	switch {
	case err == nil:
		routeLogf("[ROUTE] Added bypass route: %s via %s", r.shownPrefix(ip), r.physGW)
	case errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS):
		routeLogf("[ROUTE] Bypass route %s via %s already present — adopted", r.shownPrefix(ip), r.physGW)
	default:
		return fmt.Errorf("add route %s via %s: %w", r.shownPrefix(ip), r.physGW, err)
	}
	return nil
}

// AddTURNRoutes добавляет host-маршруты для списка адресов через физический
// шлюз (пачка до поднятия WireGuard-интерфейса). Отказ по одному адресу не
// останавливает остальные — он попадёт в журнал, а прокси спросит маршрут ещё
// раз перед дозвоном.
func (r *RouteManager) AddTURNRoutes(turnServerIPs []string) {
	for _, ipStr := range turnServerIPs {
		if err := r.EnsureBypassRoute(ipStr); err != nil {
			routeLogf("[ROUTE] Warning: %v", err)
		}
	}
}

// Refresh перечитывает дефолтный маршрут и, если шлюз или интерфейс сменились,
// переносит все поставленные host-маршруты на новые: маршрут через исчезнувший
// шлюз неактивен, и трафик к релеям падал бы в 0.0.0.0/0 туннеля. Возвращает
// true, если перенос был.
func (r *RouteManager) Refresh() bool {
	gw, luid, ifIndex, err := defaultRoute()
	if err != nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if gw == r.physGW && luid == r.physLUID {
		r.physIndex = ifIndex
		return false
	}
	routeLogf("[ROUTE] Physical gateway changed: %s -> %s (ifindex %d), re-homing %d bypass route(s)", r.physGW, gw, ifIndex, len(r.order))
	for _, ip := range r.order {
		dst := netip.PrefixFrom(ip, ip.BitLen())
		if err := r.physLUID.DeleteRoute(dst, r.physGW); err != nil {
			routeLogf("[ROUTE] Warning: cannot remove route for %s via old gateway: %v", r.shown(ip), err)
		}
	}
	r.physGW, r.physLUID, r.physIndex = gw, luid, ifIndex
	for _, ip := range r.order {
		if ip.Is4() != r.physGW.Is4() {
			continue
		}
		if err := r.addLocked(ip); err != nil {
			routeLogf("[ROUTE] Warning: %v", err)
		}
	}
	return true
}

// Reassert заново ставит все свои host-маршруты через текущий шлюз — когда
// вернулся тот же шлюз (Wi-Fi переподключился, ноутбук проснулся). Если Windows
// снял маршруты вместе с интерфейсом, owned об этом не знает, и
// EnsureBypassRoute считал бы их стоящими: TURN и VK ушли бы в туннель до
// переподключения. Уже стоящий маршрут не трогается; в журнал — только если
// какие-то действительно пропадали.
func (r *RouteManager) Reassert() {
	r.mu.Lock()
	defer r.mu.Unlock()
	restored := 0
	for _, ip := range r.order {
		if ip.Is4() != r.physGW.Is4() {
			continue
		}
		dst := netip.PrefixFrom(ip, ip.BitLen())
		err := r.physLUID.AddRoute(dst, r.physGW, 0)
		switch {
		case err == nil:
			restored++
		case errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS):
		default:
			routeLogf("[ROUTE] Warning: cannot re-add route for %s via %s: %v", r.shown(ip), r.physGW, err)
		}
	}
	if restored > 0 {
		routeLogf("[ROUTE] %d of %d bypass route(s) had gone with the interface — restored via %s", restored, len(r.order), r.physGW)
	}
}

// Cleanup удаляет добавленные host-маршруты.
func (r *RouteManager) Cleanup() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ip := range r.order {
		dst := netip.PrefixFrom(ip, ip.BitLen())
		if err := r.physLUID.DeleteRoute(dst, r.physGW); err != nil {
			routeLogf("[ROUTE] Warning: cannot remove route for %s: %v", r.shown(ip), err)
		} else {
			routeLogf("[ROUTE] Removed bypass route: %s", r.shownPrefix(ip))
		}
	}
	r.order = nil
	r.owned = map[netip.Addr]struct{}{}
	r.quiet = nil
}

// SetupInterface назначает IP-адреса и DNS wintun-интерфейсу через IP Helper API.
func SetupInterface(luid winipcfg.LUID, addresses []string, dnsServers []string) error {
	if len(addresses) == 0 {
		return fmt.Errorf("no addresses to configure")
	}

	prefixes := make([]netip.Prefix, 0, len(addresses))
	for _, a := range addresses {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			return fmt.Errorf("invalid address %q: %w", a, err)
		}
		prefixes = append(prefixes, p)
	}
	if err := luid.SetIPAddresses(prefixes); err != nil {
		return fmt.Errorf("set ip addresses: %w", err)
	}

	// DNS назначается отдельно по семействам (IPv4 / IPv6).
	if len(dnsServers) > 0 {
		var v4, v6 []netip.Addr
		for _, d := range dnsServers {
			a, err := netip.ParseAddr(d)
			if err != nil {
				routeLogf("[ROUTE] Skipping invalid DNS %q: %v", d, err)
				continue
			}
			if a.Is4() {
				v4 = append(v4, a)
			} else {
				v6 = append(v6, a)
			}
		}
		if len(v4) > 0 {
			if err := luid.SetDNS(windows.AF_INET, v4, nil); err != nil {
				routeLogf("[ROUTE] Warning: set IPv4 DNS: %v", err)
			}
		}
		if len(v6) > 0 {
			if err := luid.SetDNS(windows.AF_INET6, v6, nil); err != nil {
				routeLogf("[ROUTE] Warning: set IPv6 DNS: %v", err)
			}
		}
	}

	routeLogf("[ROUTE] Interface configured: addr=%v dns=%v", addresses, dnsServers)
	return nil
}

// AddVPNRoutes добавляет маршруты AllowedIPs через wintun-интерфейс (on-link).
func AddVPNRoutes(luid winipcfg.LUID, allowedIPs []string) error {
	for _, cidr := range allowedIPs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			routeLogf("[ROUTE] Skipping invalid AllowedIP %q: %v", cidr, err)
			continue
		}
		dst := p.Masked() // destination маршрута — адрес сети
		if err := luid.AddRoute(dst, onLinkNextHop(dst), 0); err != nil {
			routeLogf("[ROUTE] Warning: add route %s: %v", cidr, err)
		} else {
			routeLogf("[ROUTE] Added VPN route: %s", dst)
		}
	}
	return nil
}

// RemoveVPNRoutes удаляет маршруты AllowedIPs. При удалении самого wintun-адаптера
// маршруты исчезают автоматически — этот вызов лишь подстраховка/явная очистка.
func RemoveVPNRoutes(luid winipcfg.LUID, allowedIPs []string) {
	for _, cidr := range allowedIPs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		dst := p.Masked()
		luid.DeleteRoute(dst, onLinkNextHop(dst))
	}
}

// DefaultGateway возвращает IP дефолтного шлюза и индекс интерфейса (строкой).
// Сохранена сигнатура (gateway, iface, err) для совместимости с вызывающим кодом.
func DefaultGateway() (string, string, error) {
	gw, _, ifIndex, err := defaultRoute()
	if err != nil {
		return "", "", err
	}
	return gw.String(), strconv.FormatUint(uint64(ifIndex), 10), nil
}

// defaultRoute находит лучший дефолтный маршрут IPv4 с настоящим next-hop'ом,
// игнорируя on-link маршруты (в т.ч. 0.0.0.0/0 нашего собственного
// wintun-интерфейса, у которого next-hop неопределён).
//
// «Лучший» — как его выбирает Windows: по сумме метрики маршрута и метрики
// интерфейса. Одной метрики маршрута мало: у маршрутов от DHCP она обычно 0 и
// у Wi-Fi, и у Ethernet, а предпочтение задаёт метрика интерфейса (по скорости
// линка). По одной метрике маршрута побеждал первый в таблице, и переход
// Windows на Ethernet к тому же роутеру не был виден ни CheckNetworkChange, ни
// RouteManager.Refresh (ревью Codex 24.10).
func defaultRoute() (gw netip.Addr, luid winipcfg.LUID, ifIndex uint32, err error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return netip.Addr{}, 0, 0, fmt.Errorf("get ip forward table: %w", err)
	}
	best := -1
	var bestMetric uint32
	for i := range rows {
		p := rows[i].DestinationPrefix.Prefix()
		if !p.IsValid() || p.Bits() != 0 {
			continue // не дефолтный маршрут
		}
		nh := rows[i].NextHop.Addr()
		if !nh.IsValid() || nh.IsUnspecified() {
			continue // on-link (например, наш wintun) — пропускаем
		}
		metric := rows[i].Metric
		if iface, err := rows[i].InterfaceLUID.IPInterface(windows.AF_INET); err == nil {
			metric += iface.Metric
		}
		if best == -1 || metric < bestMetric {
			best = i
			bestMetric = metric
		}
	}
	if best == -1 {
		return netip.Addr{}, 0, 0, fmt.Errorf("default gateway not found in route table")
	}
	return rows[best].NextHop.Addr(), rows[best].InterfaceLUID, rows[best].InterfaceIndex, nil
}

// onLinkNextHop возвращает неопределённый адрес нужного семейства — признак
// on-link маршрута (трафик уходит прямо в интерфейс, без шлюза).
func onLinkNextHop(p netip.Prefix) netip.Addr {
	if p.Addr().Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

// routeLogf — строка журнала о маршрутах. Адреса встроенных резолверов
// DNS-туннеля в ней заменены (dnstun.RedactBuiltin): в резервном режиме они
// получают bypass-маршруты (reserve.go), в исходниках они замаскированы, и
// журнал, отправленный в поддержку, не должен их раздавать.
func routeLogf(format string, args ...any) {
	log.Print(dnstun.RedactBuiltin(fmt.Sprintf(format, args...)))
}
