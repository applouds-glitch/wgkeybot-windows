//go:build windows

package tray

import (
	"errors"
	"testing"
	"time"
)

// A fetch after a silent server that is not due leaves the failure to be shown
// at once: the switch off, no session, a fetch under way, one minutes ago, or a
// try of its own minutes ago (autorefresh.SilentServerDue has the rest).
func TestSilentServerRefreshNotDue(t *testing.T) {
	err := errors.New("silent")
	fresh := func() *App {
		a := &App{}
		a.settings.AccessToken = "app-session"
		a.settings.LastRefresh = time.Now().Add(-3 * time.Hour)
		return a
	}
	for name, change := range map[string]func(a *App){
		"auto-refresh off": func(a *App) { a.settings.AutoRefreshDisabled = true },
		"no session":       func(a *App) { a.settings.AccessToken = "" },
		"fetching already": func(a *App) { a.refreshing.Store(true) },
		"fetched just now": func(a *App) { a.settings.LastRefresh = time.Now() },
		"tried just now":   func(a *App) { a.silentServerRefreshAt.Store(time.Now().UnixNano()) },
	} {
		a := fresh()
		change(a)
		if a.refreshAfterSilentServer(err, false) {
			t.Errorf("%s: fetched", name)
		}
		if name != "tried just now" && a.silentServerRefreshAt.Load() != 0 {
			t.Errorf("%s: a try was booked", name)
		}
	}
}
