package connmode

import "time"

// When the tray offers the DNS mode after a connect that failed: when VK's
// relays answered neither over UDP nor over TCP on this network, or VK itself
// does not answer on it — what the DNS mode is for, a network that lets
// nothing through but DNS (the user's wish of 2026-12-05). Android DnsOffer.
//
// One connect tries one transport to the relays (the tray's «Транспорт до
// релеев»), so the two failures come from two connects — the tray offers TCP
// after the UDP one (winbridge.SuggestsRelayTCP) — and are remembered between
// them: per transport, with the network they happened on and when. A failure
// on another network, or older than Window, says nothing about this one; a
// connect that gets a handshake through clears its transport's.
//
// Windows: the network is the physical gateway and its interface, as the
// Manager tracks it (winbridge physNet), "" for none — Android's network
// handle, 0 for none.

// Window is how long a failure counts toward the offer.
const Window = 30 * time.Minute

// Failure is a connect over one transport that got nothing through the relays.
type Failure struct {
	At      time.Time `json:"at"`
	Network string    `json:"network"`
}

// Failures are the last failure of each transport, as settings.json keeps them.
type Failures struct {
	UDP *Failure `json:"udp,omitempty"`
	TCP *Failure `json:"tcp,omitempty"`
}

// With books f (nil: clears it) against its transport.
func (fs Failures) With(overTCP bool, f *Failure) Failures {
	if overTCP {
		fs.TCP = f
	} else {
		fs.UDP = f
	}
	return fs
}

// Reason is why a connect failed, as far as the offer cares.
type Reason int

const (
	// NoReason: nothing the DNS mode is for.
	NoReason Reason = iota
	// VKUnreachable: VK never answered over this network.
	VKUnreachable
	// RelaysUnanswered: the relays got nothing through, over the transport the
	// connect tried.
	RelaysUnanswered
)

// BothTransportsFailed: UDP and TCP both failed on network within Window
// before now.
func BothTransportsFailed(fs Failures, network string, now time.Time) bool {
	counts := func(f *Failure) bool {
		if f == nil || network == "" || f.Network != network {
			return false
		}
		age := now.Sub(f.At)
		return age >= 0 && age <= Window
	}
	return counts(fs.UDP) && counts(fs.TCP)
}

// ShouldOffer reports whether a connect that failed for reason offers the DNS
// mode: only when the config has that mode (dnsOffered) and it is not the
// one that failed (inEffect).
func ShouldOffer(reason Reason, fs Failures, network string, now time.Time, dnsOffered bool, inEffect Mode) bool {
	if !dnsOffered || inEffect == DNS {
		return false
	}
	switch reason {
	case VKUnreachable:
		return true
	case RelaysUnanswered:
		return BothTransportsFailed(fs, network, now)
	}
	return false
}

// Texts of the offer, word for word Android's (values-ru, wgk_dns_offer_*),
// but for where the standard mode is chosen back: the tray's menu, not the
// app's settings.
const (
	OfferTitle   = "Включить резервный режим?"
	OfferRelays  = "В этой сети релеи VK не ответили ни по UDP, ни по TCP."
	OfferVK      = "VK не отвечает в этой сети."
	OfferBody    = "Резервный режим идёт через DNS, без VK. Скорости хватит только чтобы остаться на связи: сообщения, без видео. В сетях Ростелекома и Yota он скорее всего тоже не заработает. Вернуть основной режим можно в меню «Режим подключения»."
	OfferConfirm = "Включить и подключить?"
)
