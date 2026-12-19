//go:build windows

package tray

import (
	"context"
	"log"

	"github.com/wgkeybot/windows/pkg/vless"
	"github.com/wgkeybot/windows/winbridge"
)

// Выбор сервера VLESS (Android VlessRules.serverChange, TunnelManager
// .switchXrayServer): в поднятой и доказанной сессии VLESS — смена без
// отключения (winbridge.SwitchVLESSServer); без туннеля — выбор запоминается
// для следующего подключения; пока подключение идёт или туннель поднят через
// релеи — «Дождитесь подключения».

// serverChange — что сейчас делает выбор сервера.
type serverChange int

const (
	serverChangeLocked serverChange = iota // подключение идёт: ждать
	serverChangeLive                       // смена в поднятой сессии VLESS
	serverChangeStore                      // туннеля нет: запомнить
)

// serverChangeNow — serverChange по состоянию трея. Под a.mu.
func (a *App) serverChangeNowLocked() serverChange {
	switch {
	case a.connecting || a.disconnecting || a.switchingServer.Load():
		return serverChangeLocked
	case a.manager != nil && a.liveVLESS:
		// Доказана ли сессия, знает Manager; ещё нет — SwitchVLESSServer
		// ответит NotNow, и трей скажет «Дождитесь подключения».
		return serverChangeLive
	case a.manager == nil:
		return serverChangeStore
	}
	return serverChangeLocked
}

// chooseVLESSServer — пользователь выбрал сервер name из списка подписки (его
// подпись, vless.ServerLabel: так его называют и Manager, и настройки).
func (a *App) chooseVLESSServer(name string) {
	a.mu.Lock()
	change := a.serverChangeNowLocked()
	previous := a.settings.VLESSServer
	mgr, ctx := a.manager, a.liveCtx
	if change == serverChangeLocked {
		a.mu.Unlock()
		go Notify("VLESS", vless.SwitchWaitMessage, niifInfo)
		return
	}
	// Выбор пишется первым: подключение и смена читают его оттуда же. Не
	// удержалась смена — прежний возвращается.
	a.settings.VLESSServer = name
	winbridge.SaveSettings(a.settings)
	a.mu.Unlock()
	if change == serverChangeStore {
		log.Printf("[Tray] VLESS server chosen for the next connect: %q", name)
		return
	}
	if mgr.VLESSServer() == name {
		return // уже на нём
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !a.switchingServer.CompareAndSwap(false, true) {
		go Notify("VLESS", vless.SwitchWaitMessage, niifInfo)
		return
	}
	a.refreshMenuStatus()
	go func() {
		defer func() {
			a.switchingServer.Store(false)
			a.refreshMenuStatus()
		}()
		a.finishServerSwitch(mgr, name, previous, mgr.SwitchVLESSServer(ctx, name))
	}()
}

// finishServerSwitch — что делать с исходом смены сервера.
func (a *App) finishServerSwitch(mgr *winbridge.Manager, name, previous string, r winbridge.VLESSSwitch) {
	if !r.Outcome.KeepsChoice() {
		a.mu.Lock()
		if a.settings.VLESSServer == name {
			a.settings.VLESSServer = previous
			winbridge.SaveSettings(a.settings)
		}
		a.mu.Unlock()
	}
	switch r.Outcome {
	case winbridge.VLESSSwitched:
		log.Printf("[Tray] VLESS server switched to %q", name)
	case winbridge.VLESSKeptPrevious:
		go Notify("VLESS", r.Message, niifWarning)
	case winbridge.VLESSSwitchDown:
		// Как Android downAfterSwitch: туннель снимается.
		a.mu.Lock()
		current := a.manager == mgr
		a.mu.Unlock()
		if current {
			a.doDisconnect()
		}
		go Notify("VLESS", r.Message, niifError)
	case winbridge.VLESSSwitchNotNow:
		go Notify("VLESS", vless.SwitchWaitMessage, niifInfo)
	case winbridge.VLESSSwitchAborted:
		// Пришло отключение: оно и идёт дальше. Выбор остаётся.
	}
	a.refreshVLESSMenu()
}

// clipRunes — s не длиннее n символов, с многоточием на месте лишнего.
func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
