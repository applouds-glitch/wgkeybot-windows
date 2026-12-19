//go:build windows

package tray

import (
	"time"

	"github.com/wgkeybot/windows/pkg/subscription"
	"github.com/wgkeybot/windows/winbridge"
)

// linkState — что сейчас с поднятым подключением. Одна классификация на всех,
// кто об этом говорит: иконку трея, строку состояния в меню, подсказку и окно
// состояния — чтобы они не расходились.
type linkState int

const (
	linkUp           linkState = iota // всё в порядке
	linkWaiting                       // поднято, рукопожатия WireGuard ещё не было
	linkOtherDevice                   // конфиг, похоже, поднят ещё на одном устройстве
	linkRelaysSilent                  // сеть есть, а релеи по ней молчат
	linkRecovering                    // рукопожатие старше linkHandshakeStale
	linkSwitching                     // VLESS: идёт смена сервера
)

// linkHandshakeStale — рукопожатие старше этого: связь с сервером потеряна, и
// трей говорит «Восстановление связи…». WireGuard обновляет сессию раз в две
// минуты, пока идёт трафик.
const linkHandshakeStale = 3 * time.Minute

// linkWaitTroubled — сколько ожидание первого рукопожатия ещё не проблема:
// сразу после подключения оно идёт секунду-другую, и иконка не должна
// мигать «бедой» на каждом подключении.
const linkWaitTroubled = 30 * time.Second

// classifyLink — состояние поднятого подключения по его статистике.
func classifyLink(st winbridge.TunnelStats, now time.Time) linkState {
	switch {
	case st.VLESS && st.VLESSSwitching:
		return linkSwitching
	case st.VLESS && st.LastHandshake.IsZero():
		// У VLESS «рукопожатие» — работающий Xray (проба уже прошла): его нет
		// — сторож сейчас переподключит.
		return linkRecovering
	case st.LastHandshake.IsZero():
		return linkWaiting
	case st.OnAnotherDevice():
		return linkOtherDevice
	case st.RelaysSilent():
		return linkRelaysSilent
	case now.Sub(st.LastHandshake) > linkHandshakeStale:
		return linkRecovering
	}
	return linkUp
}

// label — как состояние называется в окне состояния и в меню; "" для linkUp,
// у которого своё слово в каждом месте.
func (s linkState) label() string {
	switch s {
	case linkWaiting:
		return "Ожидание ответа WireGuard…"
	case linkOtherDevice:
		return winbridge.PeerConflictTitle
	case linkRelaysSilent:
		return "Релеи не отвечают"
	case linkRecovering:
		return "Восстановление связи…"
	case linkSwitching:
		return "Смена сервера…"
	}
	return ""
}

// linkTroubled сообщает, что поднятому подключению нужно внимание: иконка трея
// тогда меняет зелёную галочку на коралловый восклицательный знак. Ожидание
// первого рукопожатия — беда, только если тянется дольше linkWaitTroubled от
// connectedAt; истёкшая подписка — всегда: туннель ещё может работать, но
// скоро перестанет.
func linkTroubled(st winbridge.TunnelStats, connectedAt time.Time, subscriptionRaw string, now time.Time) bool {
	switch classifyLink(st, now) {
	case linkOtherDevice, linkRelaysSilent, linkRecovering:
		return true
	case linkWaiting:
		if now.Sub(connectedAt) > linkWaitTroubled {
			return true
		}
	}
	return subscription.Of(subscriptionRaw, now).Kind == subscription.Lapsed
}

// menuStatusText — строка состояния в начале меню трея: то же, что окно
// состояния, одной строкой, и сколько подключение уже держится. Под a.mu.
func (a *App) menuStatusText(now time.Time) string {
	switch {
	case a.disconnecting:
		return "Отключение…"
	case a.connecting:
		return "Подключение…"
	case a.manager != nil && a.stats.Connected:
		if state := classifyLink(a.stats, now); state != linkUp {
			return state.label()
		}
		return "Подключено · " + formatDuration(now.Sub(a.connectedAt))
	}
	return "Отключено"
}

// refreshMenuStatus — refreshMenuStatusLocked под a.mu.
func (a *App) refreshMenuStatus() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.refreshMenuStatusLocked()
}

// refreshMenuStatusLocked переписывает строки состояния и подписки в меню, если
// они изменились; строка подписки скрыта, пока срок не известен. Под a.mu.
func (a *App) refreshMenuStatusLocked() {
	if a.mStatus == nil {
		return // меню ещё не построено (OnReady)
	}
	now := time.Now()
	if text := a.menuStatusText(now); text != a.menuStatus {
		a.menuStatus = text
		a.mStatus.SetTitle(text)
	}
	text := subscription.Line(a.settings.SubscriptionExpiresAt, now, time.Local)
	if text == a.menuSubscription {
		return
	}
	a.menuSubscription = text
	if text == "" {
		a.mSubscription.Hide()
		return
	}
	a.mSubscription.SetTitle(text)
	a.mSubscription.Show()
}
