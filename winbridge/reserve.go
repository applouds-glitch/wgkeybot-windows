package winbridge

import (
	"context"
	"errors"
	"log"
	"net/netip"
	"time"

	"github.com/wgkeybot/windows/pkg/connmode"
	"github.com/wgkeybot/windows/pkg/dnstun"
	"github.com/wgkeybot/windows/pkg/proxy"
)

// «Резервный» режим (порт Android 27766611; iOS d68a90f): WireGuard через
// DNS-туннель к нашему шлюзу и дальше к TURN-прокси серверу конфига
// (pkg/proxy/dns_transport.go), для сети, где проходит только DNS. Без VK: ни
// входа в VK, ни своего звонка, ни кредов, ни капчи. Режимов два — «Основной» и
// «Резервный» (решение владельца 2026-12-05): «Совместимого» Android на
// Windows не было и нет.
//
// Подключение в нём (Manager.Connect): прокси поднимает транспорт и ждёт
// первый поток до шлюза до 90 с (proxy.ReadyStatusDNSNoStream — не поднялся);
// дальше WireGuard и маршруты, как обычно, на локальном порту транспорта, и
// Connect ждёт первое рукопожатие (Android HANDSHAKE_TIMEOUT_DNS_MS) — без него
// errReserveNoHandshake. Сторож перезапускает поток (RebuildTransport), смена
// сети заменяет его сразу.
//
// Резолверы DNS-туннеля — физической сети, потом встроенные. При подключении —
// снимок GetSystemDNS до наших маршрутов; при смене сети и перезапуске — DNS
// физического интерфейса (physicalDNS), а не процесса: в режиме VPN системный
// резолвер — DNS туннеля. В режиме VPN каждый резолвер получает bypass-маршрут
// до первого запроса через него (proxy resolversOutsideTunnel), а DNS-сервер
// туннеля из списка выпадает — его запросы ехали бы в самом туннеле, который
// они везут.

// Отказы резервного режима — тексты Android (values-ru, wgk_dns_failed_*), но
// основной режим выбирается в меню трея, а не в настройках приложения.
const (
	msgReserveNoStream    = "Резервный режим: DNS-туннель не поднялся — эта сеть не пропускает DNS-запросы к нашему серверу. Попробуйте другую сеть или основной режим в меню «Режим подключения»."
	msgReserveNoHandshake = "Резервный режим: DNS-туннель есть, но VPN-сервер через него не ответил. Попробуйте ещё раз чуть позже."
	msgReserveNotStarted  = "Резервный режим не запустился. Обновите конфигурацию или выберите основной режим в меню «Режим подключения»."
)

var (
	// errReserveNoStream — потока до шлюза нет за 90 с: сеть не несёт
	// DNS-туннель к нашему серверу. Не терминальная: другая сеть может.
	errReserveNoStream = errors.New(msgReserveNoStream)
	// errReserveNoHandshake — поток есть, а рукопожатия через него нет.
	errReserveNoHandshake = errors.New(msgReserveNoHandshake)
	// errReserveNotStarted — режим не запустить с этим конфигом (или порт
	// WireGuard занят). Терминальная.
	errReserveNotStarted = errors.New(msgReserveNotStarted)
)

// IsReserveFailure сообщает, что подключение в резервном режиме не прошло.
func IsReserveFailure(err error) bool {
	return errors.Is(err, errReserveNoStream) || errors.Is(err, errReserveNoHandshake) ||
		errors.Is(err, errReserveNotStarted)
}

// reserveStartError — ответ старта резервного режима как ошибка Connect; nil —
// не его ответ.
func reserveStartError(status proxy.ReadyStatus) error {
	switch status {
	case proxy.ReadyStatusDNSNoStream:
		return errReserveNoStream
	case proxy.ReadyStatusDNSModeNotStarted:
		return terminal(errReserveNotStarted)
	}
	return nil
}

// reserveSettings — то в конфиге, от чего зависит, есть ли у него резервный
// режим (#@wgt:PeerType, WrapKey, IPPort).
func reserveSettings(cfg *TunnelConfig) connmode.Settings {
	return connmode.Settings{PeerType: cfg.TURN.PeerType, WrapKey: cfg.TURN.WrapKey, Peer: cfg.TURN.PeerAddr}
}

// OffersReserve сообщает, есть ли у конфига резервный режим (Android
// ConnectionMode.isOffered): peer type wireguard, WRAP-ключ и IPPort.
func OffersReserve(cfg *TunnelConfig) bool {
	return cfg != nil && connmode.Offered(connmode.DNS, reserveSettings(cfg))
}

// ModeInEffect — режим, которым пойдёт подключение с cfg при выборе chosen:
// выбор, которого у конфига нет, не действует.
func ModeInEffect(chosen connmode.Mode, cfg *TunnelConfig) connmode.Mode {
	if cfg == nil {
		return connmode.Standard
	}
	return connmode.InEffect(chosen, reserveSettings(cfg))
}

// ReserveInEffect сообщает, что подключение с cfg идёт резервным режимом
// (ApplyConnectionMode уже наложен).
func ReserveInEffect(cfg *TunnelConfig) bool { return cfg != nil && cfg.TURN.DNSMode }

// ApplyConnectionMode накладывает режим подключения на копию конфига, как
// ApplyRelayTransport: сохранённый конфиг и его хеш не трогаются. Выбор,
// которого у конфига нет, не действует — подключение идёт основным.
func ApplyConnectionMode(cfg *TunnelConfig, chosen connmode.Mode) *TunnelConfig {
	if cfg == nil {
		return nil
	}
	dns := ModeInEffect(chosen, cfg) == connmode.DNS
	if chosen == connmode.DNS && !dns {
		log.Printf("[Config] Connection mode: the reserve mode is not offered for this config (peer type %q) — the standard one", cfg.TURN.PeerType)
	}
	if cfg.TURN.DNSMode == dns {
		return cfg
	}
	c := *cfg
	c.TURN.DNSMode = dns
	if dns {
		log.Printf("[Config] Connection mode: reserve — WireGuard through the DNS tunnel, no VK")
	}
	return &c
}

// RelaysUnansweredOver сообщает, что подключение не прошло потому, что релеи
// ничего не провели (errRelaysCarryNothing*), и каким транспортом шло: такой
// провал трей запоминает для предложения резервного режима (connmode
// DnsOffer).
func RelaysUnansweredOver(err error) (overTCP, ok bool) {
	switch {
	case errors.Is(err, errRelaysCarryNothingTCP):
		return true, true
	case errors.Is(err, errRelaysCarryNothingUDP):
		return false, true
	}
	return false, false
}

// ReserveOfferReason — почему отказ подключения зовёт резервный режим, если
// зовёт: VK не отвечает в этой сети или релеи ничего не провели.
func ReserveOfferReason(err error) connmode.Reason {
	switch {
	case IsVKUnreachable(err):
		return connmode.VKUnreachable
	case IsRelaysCarryNothing(err):
		return connmode.RelaysUnanswered
	}
	return connmode.NoReason
}

// NetworkID — физическая сеть подключения (шлюз и интерфейс, physNet), ""
// — шлюза не было: сеть, в которой случился провал (connmode.Failure).
func (m *Manager) NetworkID() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.phys.gw == "" {
		return ""
	}
	return m.phys.String()
}

// CurrentNetworkID — физическая сеть сейчас, как NetworkID; "" — её нет.
func CurrentNetworkID() string {
	if n, ok := currentPhysNet(); ok {
		return n.String()
	}
	return ""
}

// withReserve дописывает в статистику состояние резервного режима. Под m.mu.
func (m *Manager) withReserve(st TunnelStats) TunnelStats {
	if m.tunnel == nil {
		return st
	}
	if s, ok := m.tunnel.DNSTransportStatus(); ok {
		st.ReserveMode = true
		st.DNSStream = s
	}
	return st
}

// reserveHandshakeWait — сколько резервный режим ждёт первое рукопожатие от
// начала старта (Android HANDSHAKE_TIMEOUT_DNS_MS): сессия DNS-туннеля, потом
// рукопожатие через неё. reserveHandshakeFloor — не меньше этого после того,
// как поток уже есть (Android HANDSHAKE_TIMEOUT_MS): поток, поднявшийся на 85-й
// секунде, тоже получает время на рукопожатие.
const (
	reserveHandshakeWait  = 90 * time.Second
	reserveHandshakeFloor = 25 * time.Second
)

// awaitReserveHandshake ждёт первое рукопожатие WireGuard в резервном режиме:
// Android судит этот режим по нему (awaitFirstHandshake), и без него говорит,
// что не так, — поток не поднялся или сервер через него не ответил. Обычно
// рукопожатие — через секунду-полторы после потока. began — начало старта.
func (m *Manager) awaitReserveHandshake(ctx context.Context, t *proxy.Tunnel, began time.Time) error {
	deadline := time.Now().Add(max(reserveHandshakeWait-time.Since(began), reserveHandshakeFloor))
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		if uapi, err := t.IpcGet(); err == nil && !parseWGStats(uapi).LastHandshake.IsZero() {
			log.Printf("[Manager] Reserve mode: first WireGuard handshake through the DNS tunnel %v after the start",
				time.Since(began).Round(100*time.Millisecond))
			return nil
		}
		if time.Now().After(deadline) {
			st, _ := t.DNSTransportStatus()
			log.Printf("[Manager] Reserve mode: no WireGuard handshake in %v (transport %s, %d stream(s), last error: %s)",
				time.Since(began).Round(time.Second), st.State, st.Sessions, dnstun.RedactBuiltin(st.LastError))
			if st.Sessions == 0 {
				return errReserveNoStream
			}
			return errReserveNoHandshake
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// rebuildReserve — RebuildTransport в резервном режиме: новая сессия
// DNS-туннеля под живым WireGuard (Android wgDnsTransportRestart). Кредов и
// релеев, которые можно сменить, здесь нет; прокси не пересоздаёт поток чаще
// раза в 150 с. Резолверы — физической сети как она есть сейчас.
func (m *Manager) rebuildReserve(t *proxy.Tunnel) error {
	log.Printf("[Manager] No WireGuard handshake for minutes — a new DNS tunnel session for the reserve mode")
	t.SetSystemDNS(physicalDNS())
	return t.RestartTransport(false)
}

// noteReserveNetwork — сеть сменилась или появилась: в резервном режиме
// следующая сессия DNS-туннеля пойдёт через резолверы новой сети. До сигнала
// прокси о смене — он сразу заменяет поток.
func (m *Manager) noteReserveNetwork(t *proxy.Tunnel) {
	if !t.DNSMode() {
		return
	}
	dns := physicalDNS()
	log.Printf("[Manager] Reserve mode: %d resolver(s) of the new network", len(dns))
	t.SetSystemDNS(dns)
}

// physicalDNS — IPv4 DNS-серверы физического интерфейса: того, за которым
// дефолтный маршрут с настоящим шлюзом (defaultRoute, без on-link маршрута
// wintun). Не GetSystemDNS: под поднятым VPN тот отдал бы и DNS туннеля.
func physicalDNS() []string {
	_, luid, _, err := defaultRoute()
	if err != nil {
		return nil
	}
	addrs, err := luid.DNS()
	if err != nil {
		return nil
	}
	var out []string
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		a = a.Unmap()
		if !a.Is4() || a.IsUnspecified() || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a.String())
	}
	return out
}
