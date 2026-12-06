//go:build windows

package tray

import (
	"log"
	"time"

	"github.com/wgkeybot/windows/pkg/autorefresh"
)

// Сервер молчит за релеями — сразу новый конфиг (порт Android f0cda74b,
// SilentServerRefresh). С 2026-12-04 berlin и berlin2 отрезаны от российских
// сетей: релеи VK дают серверу permission, а ответа через них нет, и
// подключение кончалось обычным «релеи ничего не провели». Ни число потоков,
// ни транспорт, ни креды тут не помогут, а другой сервер может дать бот: он
// мог перевести пользователя, пока приложение держит старый конфиг до 12
// часов. Поэтому такое подключение (winbridge.IsServerSilent) сразу
// спрашивает конфиг — напрямую, через зеркало, через DNS-туннель, — и с новым
// подключается снова; с тем же или без ответа пользователь видит провал
// подключения, как раньше. Не чаще раза в 10 минут и только при включённом
// автообновлении (autorefresh.SilentServerDue).

const (
	silentServerTitle     = "Подключение"
	silentServerChecking  = "Сервер не отвечает. Проверяем, не выдал ли бот новый конфиг…"
	silentServerNewConfig = "Бот выдал новый конфиг. Подключаемся с ним"
	silentServerLater     = "Бот выдал новый конфиг — он применится при следующем подключении"
)

// refreshAfterSilentServer запрашивает конфиг вне расписания после
// подключения, которое не прошло потому, что сервер молчал за отвечавшими
// релеями (err). automatic — подключение было автоматическим: тогда провал,
// как и без этого запроса, не объясняется. false — запрос не к сроку, и
// провал показывается как обычно.
func (a *App) refreshAfterSilentServer(err error, automatic bool) bool {
	if a.refreshing.Load() {
		return false
	}
	s := a.settingsSnapshot()
	now := time.Now()
	last := a.silentServerRefreshAt.Load()
	due := autorefresh.SilentServerDue(autorefresh.SilentServer{
		Enabled:        !s.AutoRefreshDisabled,
		HasSession:     s.AccessToken != "",
		SinceLastFetch: now.Sub(s.LastRefresh),
		Tried:          last != 0,
		SinceLastTry:   now.Sub(time.Unix(0, last)),
	})
	if !due {
		return false
	}
	a.silentServerRefreshAt.Store(now.UnixNano())
	log.Printf("[Tray] the server did not answer through the relays: fetching the config ahead of its schedule")
	go Notify(silentServerTitle, silentServerChecking, niifInfo)
	go func() {
		if a.refreshConfig(false) == refreshChanged {
			a.connectOnNewConfig(automatic)
			return
		}
		log.Printf("[Tray] no new config after a server that did not answer")
		if !automatic {
			a.explainConnectError(err)
		}
	}()
	return true
}

// connectOnNewConfig подключается снова, уже с новым конфигом, который бот
// выдал после молчавшего сервера, — если с тех пор не начато другое
// подключение: тогда новый конфиг — для следующего.
func (a *App) connectOnNewConfig(automatic bool) {
	// Провалившееся подключение снимает свой флаг, когда выходит из connect, —
	// почти сразу после запуска этого запроса; дождаться его, а не принять за
	// другое подключение.
	idle := func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.manager == nil && !a.connecting && !a.disconnecting
	}
	for i := 0; i < 20 && !idle(); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if !idle() {
		go Notify(silentServerTitle, silentServerLater, niifInfo)
		return
	}
	log.Printf("[Tray] a new config after a server that did not answer: connecting with it")
	go Notify(silentServerTitle, silentServerNewConfig, niifInfo)
	a.connect(automatic)
}
