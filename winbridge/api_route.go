package winbridge

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/wgkeybot/windows/pkg/proxy"
)

// Пути к API для импорта и обновления конфига: цепочка — в pkg/proxy
// (APIClient: адрес API, зеркало, DNS-туннель; порт Android ApiClient.request
// и iOS ConfigImporter.request), здесь — её транспорты и то, что с нашим
// туннелем.

// apiBodyLimit — сколько читать из ответа API: конфиг — килобайты.
const apiBodyLimit = 1 << 20

// apiRoute — цепочка путей для одного запроса. Отметка «зеркало первым»
// (api_route.json) и TLS-тикеты DNS-туннеля (dnstun_tls.json) — в папке
// приложения, как у Android и iOS — в его личных файлах.
func apiRoute() *proxy.APIClient {
	return &proxy.APIClient{
		Primary:   apiBaseURL,
		Dir:       DefaultConfigDir(),
		Direct:    apiDirect,
		OurTunnel: apiOurTunnel,
		// DNS-туннель спрашивается, только пока наш туннель опущен: тогда это
		// серверы физической сети.
		Resolvers: GetSystemDNS,
	}
}

// OurTunnel — наш туннель, каким его видит трей в один момент.
type OurTunnel struct {
	// Busy — туннель поднят, поднимается, переподключается или ещё снимается.
	Busy bool
	// Mode — режим, в котором он поднят или поднимается.
	Mode Mode
	// Live — поднятый туннель; nil, пока он поднимается или снимается.
	Live *Manager
}

var ourTunnelState atomic.Pointer[func() OurTunnel]

// SetOurTunnelState называет, у кого запросы к API спрашивают про наш туннель
// (трей, при старте). Пока он поднят или поднимается, DNS-туннель не
// спрашивается никогда (правило Android f6d0b5a0): неудача прямого запроса
// тогда значит, что не везёт наш туннель, а не что мешает белый список, а
// запросы DNS-туннеля ушли бы мимо него. В режиме VPN запросы и так идут в
// wintun; в режиме SOCKS трафик системы идёт мимо туннеля, поэтому при
// поднятом запрос сначала идёт через его netstack — раньше обновление в
// режиме SOCKS ходило только напрямую.
func SetOurTunnelState(f func() OurTunnel) { ourTunnelState.Store(&f) }

// apiOurTunnel — наш туннель для proxy.APIClient. Прямой запрос идёт по
// физической сети, пока туннель опущен, и в режиме SOCKS при любом его
// состоянии; в режиме VPN — нет: его маршруты уводят запрос в туннель.
func apiOurTunnel() proxy.APIOurTunnel {
	var st OurTunnel
	if f := ourTunnelState.Load(); f != nil {
		st = (*f)()
	}
	t := proxy.APIOurTunnel{Up: st.Busy, Physical: !st.Busy || st.Mode == ModeSOCKS}
	// В режиме VPN мимо туннеля — с bypass-маршрутом до адреса. Только для
	// кредов нашего сервера, когда через туннель не дошло (proxy
	// getServerCreds): запросы приложения при поднятом туннеле идут через него.
	if st.Busy && st.Mode != ModeSOCKS {
		t.Outside = apiOutside
	}
	if st.Live != nil {
		if dial := st.Live.apiDial(); dial != nil {
			t.Through = throughOurTunnel(dial)
		}
	}
	return t
}

// apiDial — дайлер netstack туннеля, поднятого в режиме SOCKS (тот же, что у
// SOCKS-сервера: имя резолвит DNS из конфига, через туннель); nil в режиме VPN
// и пока туннель не поднят. Только для поднятого Manager'а: Connect держит
// m.mu, пока поднимает туннель.
func (m *Manager) apiDial() DialFunc {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.connected || m.mode != ModeSOCKS || m.socks == nil {
		return nil
	}
	return m.socks.dial
}

// apiDirect — запрос по сети, в которую уходят сокеты процесса, с резолвом
// через apiResolver.
func apiDirect(ctx context.Context, target string, headers map[string]string) (int, []byte, error) {
	return apiDo(ctx, apiClient, target, headers)
}

// RouteManager называет физический интерфейс: без этого DialIPOutsideTunnel
// отказал бы, а не привязал сокет.
var _ proxy.PhysicalInterfaceRouter = (*RouteManager)(nil)

// apiOutsideClient — запросы мимо нашего туннеля в режиме VPN: адрес — из
// apiResolver, как у apiClient (адреса API не попадают в ResolvedHostIPs, чьи
// маршруты ставит каждое подключение), соединение — сокетом, привязанным к
// физическому интерфейсу (proxy.DialIPOutsideTunnel, IP_UNICAST_IF), без
// bypass-маршрута. Маршрут /32 жил бы до отключения, и с ним весь трафик
// других программ к тому же адресу шёл бы мимо VPN — а зеркало стоит за CDN,
// чьи адреса делят многие сайты.
var apiOutsideClient = &http.Client{
	Timeout: 15 * time.Second,
	Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if net.ParseIP(host) == nil {
				ip, rerr := apiResolver.Resolve(ctx, host)
				if rerr != nil {
					return nil, fmt.Errorf("resolve %s: %w", host, rerr)
				}
				host = ip
			}
			return proxy.DialIPOutsideTunnel(ctx, network, net.JoinHostPort(host, port))
		},
	},
}

// apiOutside — запрос по физической сети мимо нашего туннеля в режиме VPN
// (proxy.APIOurTunnel.Outside).
func apiOutside(ctx context.Context, target string, headers map[string]string) (int, []byte, error) {
	return apiDo(ctx, apiOutsideClient, target, headers)
}

// throughOurTunnel — запрос через netstack нашего туннеля: соединение на
// каждый запрос, их редко больше одного.
func throughOurTunnel(dial DialFunc) proxy.APIGetFunc {
	return func(ctx context.Context, target string, headers map[string]string) (int, []byte, error) {
		client := &http.Client{Transport: &http.Transport{DialContext: dial}}
		defer client.CloseIdleConnections()
		return apiDo(ctx, client, target, headers)
	}
}

// apiDo — один GET. Ошибка — без URL: в пути /api/v1/init — токен.
func apiDo(ctx context.Context, client *http.Client, target string, headers map[string]string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, nil, withoutURL(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, withoutURL(err)
	}
	defer resp.Body.Close()
	// Обрыв посреди тела — тоже «нет ответа»: следующий путь.
	body, err := io.ReadAll(io.LimitReader(resp.Body, apiBodyLimit))
	if err != nil {
		return 0, nil, withoutURL(err)
	}
	return resp.StatusCode, body, nil
}

// withoutURL снимает с ошибки net/http адрес запроса, который *url.Error
// печатает целиком.
func withoutURL(err error) error {
	if ue, ok := err.(*url.Error); ok && ue.Err != nil {
		return ue.Err
	}
	return err
}
