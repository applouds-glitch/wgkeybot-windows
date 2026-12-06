//go:build windows

package winbridge

import (
	"errors"
	"fmt"
	"testing"

	"github.com/wgkeybot/windows/pkg/connmode"
)

// The server silent behind relays that answered (Android f0cda74b) is the
// relays carrying nothing, known more closely: the same text, TCP hint and
// reserve-mode offer, and on top of them IsServerSilent, on which the tray
// fetches the config ahead of its schedule.
func TestServerSilentIsRelaysCarryingNothing(t *testing.T) {
	for _, overTCP := range []bool{false, true} {
		err := serverSilent(overTCP)
		plain := relaysCarryNothing(overTCP)
		if !IsServerSilent(err) || !IsServerSilent(fmt.Errorf("connect: %w", err)) {
			t.Errorf("tcp=%v: not known as the server's silence", overTCP)
		}
		if err.Error() != plain.Error() || !IsRelaysCarryNothing(err) {
			t.Errorf("tcp=%v: %q is not the relays' failure", overTCP, err)
		}
		if SuggestsRelayTCP(err) != !overTCP {
			t.Errorf("tcp=%v: TCP suggested %v", overTCP, SuggestsRelayTCP(err))
		}
		if got, ok := RelaysUnansweredOver(err); !ok || got != overTCP {
			t.Errorf("tcp=%v: booked for the reserve offer as tcp=%v, %v", overTCP, got, ok)
		}
		if ReserveOfferReason(err) != connmode.RelaysUnanswered {
			t.Errorf("tcp=%v: reserve reason %v", overTCP, ReserveOfferReason(err))
		}
		if IsServerSilent(plain) || IsTerminalConnectError(err) {
			t.Errorf("tcp=%v: plain relays read as the server's silence, or the silence is terminal", overTCP)
		}
	}
	if IsServerSilent(errors.New("anything")) || IsServerSilent(nil) {
		t.Error("another error read as the server's silence")
	}
}
