package winbridge

import (
	"context"
	"errors"
	"log"

	"github.com/wgkeybot/windows/pkg/vless"
	"github.com/wgkeybot/windows/pkg/xray"
)

// Смена сервера VLESS без отключения (Android TunnelManager.switchXrayServer,
// 10e51a86; пользователь: «vless можно сменить сервер без отключения, это же
// дешево»): Xray перезапускается с другим сервером на том же адаптере — его
// держит Manager, и Xray при остановке его не удаляет. Новый сервер не
// стартовал или не ответил на пробу — снова прежний: у пользователя остаётся
// рабочий туннель, а не сломанный. Только если и прежний не поднялся, туннель
// снимается (это делает трей).

// VLESSSwitchOutcome — чем кончилась смена сервера.
type VLESSSwitchOutcome int

const (
	// VLESSSwitched: новый сервер работает, проба через него прошла.
	VLESSSwitched VLESSSwitchOutcome = iota
	// VLESSKeptPrevious: новый не стартовал или не ответил; снова прежний.
	VLESSKeptPrevious
	// VLESSSwitchDown: не работает ни один; трею пора отключиться.
	VLESSSwitchDown
	// VLESSSwitchAborted: пришло отключение; оно и идёт дальше.
	VLESSSwitchAborted
	// VLESSSwitchNotNow: нет устоявшейся сессии VLESS (не поднята, ещё не
	// доказана, уже меняют); ничего не изменилось.
	VLESSSwitchNotNow
)

// KeepsChoice сообщает, что выбранным остаётся новый сервер: он работает, или
// смену прервало отключение — выбор пользователя ничто не опровергло. Иначе
// выбранным снова становится прежний, и когда не поднялся ни один: следующее
// подключение не должно идти на сервер, который только что уронил туннель
// (Android 903c7d64).
func (o VLESSSwitchOutcome) KeepsChoice() bool {
	return o == VLESSSwitched || o == VLESSSwitchAborted
}

// VLESSSwitch — исход смены и текст для пользователя ("" у Switched,
// Aborted и NotNow).
type VLESSSwitch struct {
	Outcome VLESSSwitchOutcome
	Message string
}

var errVLESSSwitchGone = errors.New("the session ended under the switch")

// SwitchVLESSServer запускает в поднятой сессии VLESS сервер name (его
// подпись, vless.ServerLabel). Подписка — сохранённая копия, из которой трей
// взял список; панель — только без копии. О копии ничего не записывается: смена сервера
// о ней ничего не говорит. ctx — подключения: отключение его отменяет, и
// смена кончается VLESSSwitchAborted.
//
// m.mu держится только на остановке и запуске Xray: опрос статуса и
// «Отключить» проходят и во время подготовки, и во время пробы.
func (m *Manager) SwitchVLESSServer(ctx context.Context, name string) VLESSSwitch {
	m.mu.Lock()
	run := m.xray
	if !m.connected || m.vless == nil || run == nil || run.provenAt.IsZero() || !m.xraySwitching.CompareAndSwap(false, true) {
		m.mu.Unlock()
		return VLESSSwitch{Outcome: VLESSSwitchNotNow}
	}
	plan := *m.vless
	previous := run.launch
	opts := run.opts
	m.mu.Unlock()
	// Когда не работает ни один сервер, отметка остаётся: сторож не
	// переподключает сессию, которую трей сейчас снимет.
	nothingRuns := false
	defer func() {
		if !nothingRuns {
			m.xraySwitching.Store(false)
		}
	}()
	down := func() VLESSSwitch {
		nothingRuns = true
		return VLESSSwitch{Outcome: VLESSSwitchDown, Message: vless.SwitchDownMessage}
	}
	log.Printf("[VLESS] switching from %q to %q in the running session", previous.server, name)

	// 1. Новый сервер — из сохранённой копии, целиком, с телом (Android
	//    ce83f151: копия без тела ломала каждую смену); без неё — панель,
	//    через туннель.
	subs := VLESSSubscriptions()
	got, ok := subs.Saved(plan.SubscriptionURL)
	if !ok {
		var err error
		got, err = subs.Obtain(ctx, plan.SubscriptionURL, true)
		if ctx.Err() != nil {
			return VLESSSwitch{Outcome: VLESSSwitchAborted}
		}
		if err != nil {
			kind := vless.KindOf(err)
			log.Printf("[VLESS] no subscription to switch servers: %v, %v", kind, err)
			return VLESSSwitch{Outcome: VLESSKeptPrevious, Message: vless.Message(kind)}
		}
	}
	if _, found := vless.FindServer(got.Remarks, name); !found {
		// Выбранного в копии уже нет: запускать первый вместо него никто не
		// просил.
		log.Printf("[VLESS] %q is not in the saved subscription any more — keeping %q", name, previous.server)
		return VLESSSwitch{Outcome: VLESSKeptPrevious, Message: vless.Message(vless.Unusable)}
	}
	next, err := prepareVLESSLaunch(got, name, opts)
	if err != nil {
		return VLESSSwitch{Outcome: VLESSKeptPrevious, Message: err.Error()}
	}
	geo := VLESSGeoFiles().ForConnect(ctx, got.Profile, got.Body, plan.SubscriptionURL, vless.GeoConnectWait)
	if ctx.Err() != nil {
		return VLESSSwitch{Outcome: VLESSSwitchAborted}
	}
	next.start = previous.start
	next.start.AssetDir = geo.AssetDir

	// 2. Остановка прежнего и старт нового — под m.mu: Disconnect не должен
	//    вклиниться между ними и оставить Xray работать без туннеля.
	switch err := m.restartXray(ctx, run, next, previous); {
	case errors.Is(err, errVLESSSwitchGone), errors.Is(err, context.Canceled):
		return VLESSSwitch{Outcome: VLESSSwitchAborted}
	case errors.Is(err, errVLESSKeptPrevious):
		return VLESSSwitch{Outcome: VLESSKeptPrevious, Message: vless.SwitchRefusedMessage(name)}
	case err != nil:
		return down()
	}

	// 3. Проба через новый сервер.
	probe := vless.Probe(ctx, vlessProbeClient(run.socks), vless.ProbeURL, xray.Running)
	switch probe.Outcome {
	case vless.ProbeOK:
		log.Printf("[VLESS] %q answered HTTP %d through the tunnel after %d ms", name, probe.Code, probe.After.Milliseconds())
		return VLESSSwitch{Outcome: VLESSSwitched}
	case vless.ProbeAborted:
		return VLESSSwitch{Outcome: VLESSSwitchAborted}
	case vless.ProbeDown:
		log.Printf("[VLESS] Xray stopped under the probe of %q: %s", name, xray.Status().LastError)
		return down()
	}
	log.Printf("[VLESS] nothing through %q within %v (%s) — back to the previous server", name, vless.ProbeTimeout, probe.LastProblem)
	switch err := m.restartXray(ctx, run, previous, vlessLaunch{}); {
	case err == nil:
		return VLESSSwitch{Outcome: VLESSKeptPrevious, Message: vless.SwitchNoAnswerMessage(name)}
	case errors.Is(err, errVLESSSwitchGone), errors.Is(err, context.Canceled):
		return VLESSSwitch{Outcome: VLESSSwitchAborted}
	}
	return down()
}

// errVLESSKeptPrevious: next не стартовал, снова работает fallback.
var errVLESSKeptPrevious = errors.New("the new server did not start; the previous one runs again")

// restartXray останавливает Xray сессии run и запускает next; не стартовал —
// fallback (если он задан). nil — работает next; errVLESSKeptPrevious —
// работает fallback; иная ошибка — не работает ничего. Сессия, которая
// кончилась или сменилась, пока шла подготовка, не трогается
// (errVLESSSwitchGone).
func (m *Manager) restartXray(ctx context.Context, run *vlessRun, next, fallback vlessLaunch) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.connected || m.xray != run {
		return errVLESSSwitchGone
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	xray.Stop()
	if err := startVLESS(next); err == nil {
		run.launch = next
		log.Printf("[VLESS] %q runs on the same adapter", next.server)
		return nil
	}
	if fallback.config == "" {
		log.Printf("[VLESS] %q did not start again either", next.server)
		return errors.New("nothing runs")
	}
	log.Printf("[VLESS] %q did not start; %q again", next.server, fallback.server)
	if err := startVLESS(fallback); err != nil {
		log.Printf("[VLESS] %q did not start again either", fallback.server)
		return err
	}
	run.launch = fallback
	return errVLESSKeptPrevious
}
