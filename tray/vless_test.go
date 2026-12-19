//go:build windows

package tray

import (
	"testing"

	"github.com/wgkeybot/windows/winbridge"
)

// Android VlessRulesTest.serverChange: a connect or a switch under way locks
// the choice; a VLESS session takes it live; nothing up keeps it for the next
// connect; a tunnel through the relays locks it.
func TestServerChangeNow(t *testing.T) {
	mgr := winbridge.NewManager(nil)
	for _, c := range []struct {
		name      string
		app       *App
		switching bool
		want      serverChange
	}{
		{"idle", &App{}, false, serverChangeStore},
		{"connecting", &App{connecting: true}, false, serverChangeLocked},
		{"disconnecting", &App{disconnecting: true}, false, serverChangeLocked},
		{"VLESS up", &App{manager: mgr, liveVLESS: true}, false, serverChangeLive},
		{"VLESS switching", &App{manager: mgr, liveVLESS: true}, true, serverChangeLocked},
		{"relays up", &App{manager: mgr}, false, serverChangeLocked},
	} {
		c.app.switchingServer.Store(c.switching)
		if got := c.app.serverChangeNowLocked(); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
