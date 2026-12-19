// wgkeybot (not upstream).

package xrayconf

import (
	"errors"
	"net/netip"
	"strings"
)

// localInbound is the one inbound the rewritten config keeps, under the
// provider's tag and with its sniffing (rewrite picks both): Xray's tun
// inbound, or on Windows in the SOCKS mode a SOCKS5 listener on loopback.
//
// Windows-side (wgkeybot-windows, 2026-12-13). Android and iOS build only the
// tun inbound with a name and an MTU: their VPN service sets the interface up
// and hands Xray its descriptor. On Windows Xray opens the Wintun adapter by
// name and sets it up itself (proxy/tun/tun_windows.go Start), so the tun
// inbound also carries what the VPN service would have applied, when the app
// passes it (Options.TunGateway and the rest).
func localInbound(tag string, sniffing any, opts Options) (map[string]any, error) {
	if opts.Inbound == InboundSOCKS {
		host, port, err := socksListen(opts.SocksListen)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"tag":      tag,
			"protocol": "socks",
			"listen":   host,
			"port":     port,
			"settings": map[string]any{
				"auth": "noauth",
				"udp":  true,
				// The address UDP ASSOCIATE answers with: where the
				// client sends its datagrams.
				"ip": host,
			},
			"sniffing": sniffing,
		}, nil
	}
	name := strings.TrimSpace(opts.TunName)
	if name == "" {
		name = tunName
	}
	settings := map[string]any{
		"name": name,
		"mtu":  opts.MTU,
	}
	for key, list := range map[string][]string{
		"gateway":                opts.TunGateway,
		"dns":                    opts.TunDNS,
		"autoSystemRoutingTable": opts.TunRoutes,
		"autoSystemWfpBlockLeak": opts.TunBlockLeak,
	} {
		if kept := nonEmpty(list); len(kept) > 0 {
			settings[key] = toAnyList(kept)
		}
	}
	return map[string]any{
		"tag":      tag,
		"protocol": "tun",
		"settings": settings,
		"sniffing": sniffing,
	}, nil
}

// errSocksListen: the app's SOCKS address is not one to listen on. A
// listener on anything but loopback would open the user's VLESS server to
// the local network, so it is refused rather than corrected.
var errSocksListen = errors.New("socks inbound: the listen address is not a loopback IP and a port")

// socksListen splits the SOCKS inbound's address, DefaultSocksListen when
// empty.
func socksListen(s string) (string, int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		s = DefaultSocksListen
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return "", 0, errSocksListen
	}
	return ap.Addr().String(), int(ap.Port()), nil
}

// nonEmpty is list without its blank entries, each trimmed.
func nonEmpty(list []string) []string {
	var out []string
	for _, s := range list {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
