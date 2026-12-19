//go:build windows

package winbridge

import (
	"fmt"
	"net/netip"
	"os"
	"slices"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// ── DNS режима VPN не идёт мимо туннеля (WireGuard) ───────────────────────
//
// DNS адаптера туннеля мало: Windows спрашивает имя у DNS-серверов всех
// сетевых интерфейсов, и через сам этот интерфейс, какие бы маршруты ни
// стояли. Провайдер видел имена сайтов, открытых через VPN, а его подменённый
// ответ мог прийти первым. Android отдаёт DNS приложений только в VPN; здесь то
// же делают фильтры WFP: запросы DNS (порт 53 и DoT/DoQ, порт 853) выходят
// только через адаптер туннеля.
//
// По VLESS то же самое ставит Xray (vlessBlockLeaks), эти фильтры — по образцу
// его (proxy/tun/tun_windows_wfp.go). Пропускаются:
//   - сам процесс приложения: резолвер прокси ищет релеи и VK мимо туннеля
//     нарочно, а резервный режим весь идёт запросами DNS;
//   - loopback: локальные резолверы; их запросы наружу судят отдельно;
//   - адаптер туннеля;
//   - DNS-серверы из конфига, где бы они ни были: в режиме эксперта это может
//     быть сервер в своей сети.
//
// Фильтры — в динамической сессии WFP: снимаются с её закрытием и со смертью
// процесса, так что упавшее приложение не оставит Windows без DNS.

// dnsClientSID — SID службы DNS-клиента Windows, NT SERVICE\Dnscache (SID
// службы выводится из её имени, он везде один: sc showsid dnscache).
const dnsClientSID = "S-1-5-80-859482183-879914841-863379149-1145462774-2388618682"

// dnsClientAnyPortBuild — сборка Windows (Server 2022, за ней Windows 11), с
// которой служба DNS-клиента умеет DoH, то есть любой порт. Раньше она ходит
// только на 53-й и может делить процесс с другими службами, которые фильтр по
// её SID задел бы тоже.
const dnsClientAnyPortBuild = 20348

// Веса фильтров: решает самый тяжёлый из подошедших.
const (
	dnsFilterBlock uint64 = iota
	dnsFilterPermit
)

// dnsFilter — поставленные фильтры; снимает их Close.
type dnsFilter struct{ session *wf.Session }

// blockDNSOutsideTunnel закрывает DNS мимо адаптера tun. servers — DNS-серверы
// конфига; без них (nil, nil) и без фильтров: адаптеру некого спрашивать, и
// Windows осталась бы без DNS.
func blockDNSOutsideTunnel(tun winipcfg.LUID, servers []string) (_ *dnsFilter, err error) {
	var own []netip.Addr
	for ip := range tunnelDNSSet(servers) {
		own = append(own, ip)
	}
	if len(own) == 0 {
		return nil, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	appID, err := wf.AppID(exe)
	if err != nil {
		return nil, fmt.Errorf("app id of %s: %w", exe, err)
	}
	var dnsClient *windows.SECURITY_DESCRIPTOR
	if _, _, build := windows.RtlGetNtVersionNumbers(); build >= dnsClientAnyPortBuild {
		// Фильтр узнаёт службу по праву FWP_ACTRL_MATCH_FILTER (CC в SDDL),
		// которое дескриптор даёт её SID, — как правила брандмауэра Windows.
		relative, err := windows.SecurityDescriptorFromString("O:SYG:SYD:(A;;CCRC;;;" + dnsClientSID + ")")
		if err != nil {
			return nil, fmt.Errorf("DNS Client descriptor: %w", err)
		}
		// wf marshals the descriptor to self-relative form itself.
		dnsClient, err = relative.ToAbsolute()
		if err != nil {
			return nil, fmt.Errorf("convert DNS Client descriptor: %w", err)
		}
	}

	session, err := wf.New(&wf.Options{Name: "WgKeyBot DNS", Dynamic: true})
	if err != nil {
		return nil, fmt.Errorf("open the filtering engine: %w", err)
	}
	f := &dnsFilter{session: session}
	defer func() {
		if err != nil {
			f.Close()
		}
	}()
	guid, err := windows.GenerateGUID()
	if err != nil {
		return nil, err
	}
	sublayer := wf.SublayerID(guid)
	if err := session.AddSublayer(&wf.Sublayer{ID: sublayer, Name: "WgKeyBot DNS", Weight: 0xffff}); err != nil {
		return nil, fmt.Errorf("add the sublayer: %w", err)
	}
	for _, r := range dnsFilterRules(uint64(tun), appID, own, dnsClient) {
		if guid, err = windows.GenerateGUID(); err != nil {
			return nil, err
		}
		r.ID, r.Sublayer = wf.RuleID(guid), sublayer
		if err := session.AddRule(r); err != nil {
			return nil, fmt.Errorf("add %q: %w", r.Name, err)
		}
	}
	return f, nil
}

// Close снимает фильтры; nil — нечего снимать.
func (f *dnsFilter) Close() {
	if f == nil {
		return
	}
	f.session.Close()
}

// dnsFilterRules — правила blockDNSOutsideTunnel в порядке установки: сначала
// разрешения, чтобы ни на миг не закрыть лишнего (транзакций у wf нет). Только
// исходящие: запрос — это соединение наружу. dnsClient — служба DNS-клиента,
// nil — Windows, где ей хватает фильтра по портам.
func dnsFilterRules(tun uint64, appID string, servers []netip.Addr, dnsClient *windows.SECURITY_DESCRIPTOR) []*wf.Rule {
	equal := func(field wf.FieldID, value any) *wf.Match {
		return &wf.Match{Field: field, Op: wf.MatchTypeEqual, Value: value}
	}
	var permits, blocks []*wf.Rule
	for _, layer := range []struct {
		id   wf.LayerID
		name string
		ipv6 bool
	}{
		{wf.LayerALEAuthConnectV4, "IPv4", false},
		{wf.LayerALEAuthConnectV6, "IPv6", true},
	} {
		rule := func(name string, action wf.Action, weight uint64, conditions ...*wf.Match) *wf.Rule {
			return &wf.Rule{Name: "WgKeyBot: " + name + " (" + layer.name + ")", Layer: layer.id,
				Action: action, Weight: weight, Conditions: conditions}
		}
		permit := func(name string, conditions ...*wf.Match) {
			permits = append(permits, rule("permit "+name, wf.ActionPermit, dnsFilterPermit, conditions...))
		}
		block := func(name string, conditions ...*wf.Match) {
			blocks = append(blocks, rule("block "+name, wf.ActionBlock, dnsFilterBlock, conditions...))
		}

		permit("the app", equal(wf.FieldALEAppID, appID))
		permit("loopback", &wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: wf.ConditionFlagIsLoopback})
		// Через туннель — когда и адрес соединения его, и уходит оно в него:
		// при weak host send пакеты с его адресом могут уйти другим интерфейсом.
		permit("the tunnel", equal(wf.FieldIPLocalInterface, tun), equal(wf.FieldIPNexthopInterface, tun))
		for _, ip := range servers {
			if ip.Is6() == layer.ipv6 {
				permit("the config's DNS server", equal(wf.FieldIPRemoteAddress, ip))
			}
		}
		if dnsClient != nil {
			service := equal(wf.FieldALEUserID, dnsClient)
			// Имена своей сети (mDNS, LLMNR) служба ищет в ней же.
			for _, port := range []uint16{5353, 5355} {
				permit("the DNS Client service's local name resolution", service,
					equal(wf.FieldIPProtocol, wf.IPProtoUDP), equal(wf.FieldIPRemotePort, port))
			}
			block("the DNS Client service outside the tunnel", service)
		}
		// Keep each match unambiguous: one value per WFP field.
		for _, proto := range []wf.IPProto{wf.IPProtoTCP, wf.IPProtoUDP} {
			for _, port := range []uint16{53, 853} {
				block(fmt.Sprintf("DNS outside the tunnel: %s %d", proto, port),
					equal(wf.FieldIPProtocol, proto), equal(wf.FieldIPRemotePort, port))
			}
		}
	}
	return slices.Concat(permits, blocks)
}
