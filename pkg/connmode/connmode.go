// Package connmode is the connection mode — «Основной» or «Резервный» — and
// when the tray offers the second one after a connect that failed. Pure, so
// that the tests pin it on any OS; the tray and winbridge keep the choice and
// the failures in settings.json.
//
// Port of Android turn/ConnectionMode.kt and turn/DnsOffer.kt (27766611) by way
// of iOS RelayTransport.swift (ConnectionMode) and DnsOffer.swift. Windows has
// two modes only (the owner's decision of 2026-12-05): Android's «Совместимый»
// (proxy_v2 without WRAP) was never on Windows and is not here either.
package connmode

import "strings"

// Mode is the connection mode as settings.json keeps it.
type Mode string

const (
	// Standard («Основной»): the config as it is, through VK's relays.
	Standard Mode = "standard"
	// DNS («Резервный»): WireGuard through the DNS tunnel to our gate and on to
	// the config's TURN proxy server (pkg/proxy/dns_transport.go), with no VK
	// in the way — for a network that lets nothing through but DNS. Speed
	// enough to stay in touch, no more.
	DNS Mode = "dns"
)

// Parse reads a stored mode; anything else — nothing stored, Android's
// "compatible", a value of a later version — is the standard one.
func Parse(s string) Mode {
	if Mode(strings.TrimSpace(s)) == DNS {
		return DNS
	}
	return Standard
}

// Settings is what of a config decides whether it has a mode: its #@wgt
// lines PeerType, WrapKey and IPPort.
type Settings struct {
	PeerType string
	WrapKey  string
	Peer     string
}

// Offered reports whether a config with these settings has mode m at all.
// The DNS mode speaks to the config's TURN proxy server as a relay does for
// peer type "wireguard": the WRAP'd session header, then WireGuard. It needs
// that server (#@wgt:IPPort), its WRAP key, and a server that takes WRAP (peer
// type wireguard). Android ConnectionMode.isOffered, iOS ImportedTunnel.offers.
func Offered(m Mode, s Settings) bool {
	switch m {
	case Standard:
		return true
	case DNS:
		return strings.TrimSpace(s.PeerType) == "wireguard" &&
			strings.TrimSpace(s.WrapKey) != "" && strings.TrimSpace(s.Peer) != ""
	}
	return false
}

// InEffect is the mode the next connect with these settings uses: the one
// chosen if the config has it, the standard one otherwise — a choice stored
// while another config was in use does not count.
func InEffect(chosen Mode, s Settings) Mode {
	if Offered(chosen, s) {
		return chosen
	}
	return Standard
}

// Texts of the modes, word for word Android's (values-ru,
// wgk_connection_mode_*).
const (
	StandardName = "Основной"
	DNSName      = "Резервный"
	StandardDesc = "Быстрее, рекомендуется"
	DNSDesc      = "Через DNS, без VK. Скорости хватает только чтобы остаться на связи: сообщения, без видео. В сетях Ростелекома и Yota скорее всего не заработает"
)

// Name is m as the tray names it.
func (m Mode) Name() string {
	if m == DNS {
		return DNSName
	}
	return StandardName
}
