//go:build windows

package winbridge

import (
	"errors"
	"fmt"
	"testing"
)

// The local port taken: Android's text with the port, the computer in place of
// the phone; not terminal, not the relays' failure, nothing to offer.
func TestLocalPortBusy(t *testing.T) {
	err := localPortBusy("127.0.0.1:9000")
	want := "Не удаётся подключиться: локальный порт 127.0.0.1:9000 занят другим приложением, скорее всего другим VPN-клиентом. " +
		"Закройте его (или перезагрузите компьютер) и подключитесь снова."
	if err.Error() != want {
		t.Errorf("text:\n%s\nwant:\n%s", err, want)
	}
	wrapped := fmt.Errorf("connect: %w", err)
	if !IsLocalPortBusy(wrapped) {
		t.Error("IsLocalPortBusy misses a wrapped error")
	}
	if IsTerminalConnectError(err) || IsRelaysCarryNothing(err) || IsVKUnreachable(err) || SuggestsRelayTCP(err) {
		t.Error("a taken port reads as another failure")
	}
	if _, ok := RelaysUnansweredOver(err); ok {
		t.Error("a taken port is booked toward the reserve mode")
	}
	if IsLocalPortBusy(errors.New("other")) {
		t.Error("IsLocalPortBusy on another error")
	}
	if got := localPortBusy("127.0.0.1:0").Error(); got != "Не удаётся подключиться: локальный порт занят другим приложением, скорее всего другим VPN-клиентом. "+
		"Закройте его (или перезагрузите компьютер) и подключитесь снова." {
		t.Errorf("without a port: %s", got)
	}
}
