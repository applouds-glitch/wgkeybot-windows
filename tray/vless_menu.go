//go:build windows

package tray

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/systray"

	"github.com/wgkeybot/windows/pkg/subscription"
	"github.com/wgkeybot/windows/pkg/vless"
	"github.com/wgkeybot/windows/winbridge"
)

// Подменю «Способ подключения» и «Сервер» (Android: переключатель «Белые
// списки / Стандартный VPN» и строка сервера на главном экране, 79619bcc,
// 85d7bae8). Оба — только когда есть подписка VLESS; «Сервер» — только
// когда способ — VLESS. Способ не меняется, пока туннель поднят или
// поднимается («Сначала отключитесь, чтобы изменить»); сервер в поднятой
// сессии VLESS меняется на ходу (vless.go).

// Тексты Android (wgk_protocol_*, wgk_vless_server_*), слово в слово; в
// пункте меню подпись способа — в скобках.
const (
	protocolMenuTitle  = "Способ подключения"
	protocolWhitelists = "Белые списки (WireGuard)"
	protocolVLESS      = "Стандартный VPN (VLESS)"
	protocolDisconnect = "Сначала отключитесь, чтобы изменить"
	// protocolLockedTitle — заголовок группы окна, пока способ не сменить.
	protocolLockedTitle   = protocolMenuTitle + " · сначала отключитесь, чтобы изменить"
	serverMenuLabel       = "Сервер"
	serverUnknown         = "Не загружен"
	serverLoading         = "Загрузка…"
	serverLoadItem        = "Загрузить список серверов"
	serversLoadFailed     = "Не удалось загрузить список серверов"
	protocolWhitelistsTip = "Через релеи VK: работает и там, где открыты только сайты из белого списка"
	protocolVLESSTip      = "Обычный VPN через сервер подписки"
	// vlessVPNHint — подсказка под режимом VPN при способе VLESS.
	vlessVPNHint = "Весь трафик идёт через сервер подписки, кроме адресов DirectIp профиля."
	// vlessUnfilteredLine — в окне, когда Windows не дала поставить фильтры
	// WFP и VLESS работает без них (winbridge.TunnelStats.Unfiltered).
	vlessUnfilteredLine = "IPv6 и запросы DNS идут мимо туннеля: Windows не дала поставить фильтры"
)

// vlessMenu — пункты подменю и список серверов, который они показывают.
type vlessMenu struct {
	mProtocol   *systray.MenuItem
	mWhitelists *systray.MenuItem
	mVLESS      *systray.MenuItem
	mServer     *systray.MenuItem
	mLoad       *systray.MenuItem

	mu sync.Mutex
	// items — пункты серверов: пул, который только растёт (systray не
	// удаляет пункты); лишние спрятаны. items[i] показывает servers[i].
	items []*systray.MenuItem
	// servers — серверы сохранённой копии подписки; nil — не известны.
	servers []string
	loading atomic.Bool
}

// addVLESSMenu строит подменю (зовётся из OnReady, на своём месте в меню).
func (a *App) addVLESSMenu() {
	v := &a.vlessMenu
	v.mProtocol = systray.AddMenuItem(protocolMenuTitle, "Белые списки или стандартный VPN")
	v.mWhitelists = v.mProtocol.AddSubMenuItemCheckbox(protocolWhitelists, protocolWhitelistsTip, false)
	v.mVLESS = v.mProtocol.AddSubMenuItemCheckbox(protocolVLESS, protocolVLESSTip, false)
	v.mServer = systray.AddMenuItem(serverMenuLabel+": "+serverUnknown, "Сервер подписки VLESS")
	v.mLoad = v.mServer.AddSubMenuItem(serverLoadItem, "Скачать список серверов подписки")
	v.mProtocol.Hide()
	v.mServer.Hide()
	go func() {
		for {
			select {
			case <-v.mWhitelists.ClickedCh:
				go a.doSetProtocol(winbridge.ProtocolWhitelists)
			case <-v.mVLESS.ClickedCh:
				go a.doSetProtocol(winbridge.ProtocolVLESS)
			case <-v.mLoad.ClickedCh:
				go a.loadVLESSServers()
			}
		}
	}()
	winbridge.SetVLESSSavedHook(func() { go a.reloadVLESSServers() })
	go a.reloadVLESSServers()
}

// reloadVLESSServers перечитывает список серверов сохранённой копии (DPAPI и
// разбор подписки — не на каждом обновлении меню, а когда копия сменилась) и
// обновляет подменю.
func (a *App) reloadVLESSServers() {
	url := a.settingsSnapshot().VLESSSubscriptionURL()
	servers, ok := winbridge.VLESSServers(url)
	v := &a.vlessMenu
	v.mu.Lock()
	if ok {
		v.servers = servers
	} else {
		v.servers = nil
	}
	v.mu.Unlock()
	a.refreshVLESSMenu()
}

// vlessMenuView — что показывают подменю. Под a.mu.
type vlessMenuView struct {
	offered, vless, live bool
	running, chosen      string
}

func (a *App) vlessMenuViewLocked() vlessMenuView {
	return vlessMenuView{
		offered: a.settings.VLESSOffered(),
		vless:   a.settings.ProtocolInEffect() == winbridge.ProtocolVLESS,
		live:    a.manager != nil && a.liveVLESS && a.stats.Connected,
		running: a.stats.VLESSServer,
		chosen:  a.settings.VLESSServer,
	}
}

// currentServer — подпись сервера (vless.ServerLabel), который подменю
// отмечает: тот, на котором поднят туннель; без туннеля — выбранный, если он
// в списке, иначе первый (так подключение и выберет, vless.PickServer).
func currentServer(view vlessMenuView, servers []string) string {
	if view.live && view.running != "" {
		return view.running
	}
	if len(servers) == 0 {
		return ""
	}
	i := vless.PickServer(servers, view.chosen)
	return vless.ServerLabel(servers[i], i)
}

// serverMenuTitle — заголовок подменю «Сервер».
func serverMenuTitle(current string, known, loading bool) string {
	switch {
	case current != "":
		return serverMenuLabel + ": " + current
	case loading && !known:
		return serverMenuLabel + ": " + serverLoading
	}
	return serverMenuLabel + ": " + serverUnknown
}

// refreshVLESSMenu приводит подменю в соответствие с настройками, туннелем и
// списком серверов.
func (a *App) refreshVLESSMenu() {
	v := &a.vlessMenu
	if v.mProtocol == nil {
		return // меню ещё не построено
	}
	a.mu.Lock()
	view := a.vlessMenuViewLocked()
	a.mu.Unlock()
	if !view.offered {
		v.mProtocol.Hide()
		v.mServer.Hide()
		return
	}
	v.mProtocol.Show()
	if view.vless {
		v.mVLESS.Check()
		v.mWhitelists.Uncheck()
	} else {
		v.mWhitelists.Check()
		v.mVLESS.Uncheck()
	}
	if !view.vless {
		v.mServer.Hide()
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	loading := v.loading.Load()
	current := currentServer(view, v.servers)
	v.mServer.SetTitle(serverMenuTitle(current, len(v.servers) > 0, loading))
	v.mServer.Show()
	switch {
	case len(v.servers) > 0:
		v.mLoad.Hide()
	case loading:
		v.mLoad.SetTitle(serverLoading)
		v.mLoad.Disable()
		v.mLoad.Show()
	default:
		v.mLoad.SetTitle(serverLoadItem)
		v.mLoad.Enable()
		v.mLoad.Show()
	}
	for len(v.items) < len(v.servers) {
		i := len(v.items)
		item := v.mServer.AddSubMenuItemCheckbox("", "", false)
		v.items = append(v.items, item)
		go func() {
			for range item.ClickedCh {
				a.onServerItem(i)
			}
		}()
	}
	// Отметка — одна: у двух серверов с одним именем — первый, его и
	// выберет подключение.
	marked := false
	for i, item := range v.items {
		if i >= len(v.servers) {
			item.Hide()
			continue
		}
		label := vless.ServerLabel(v.servers[i], i)
		item.SetTitle(label)
		if !marked && label == current {
			item.Check()
			marked = true
		} else {
			item.Uncheck()
		}
		item.Show()
	}
}

// onServerItem — выбран пункт сервера i.
func (a *App) onServerItem(i int) {
	v := &a.vlessMenu
	v.mu.Lock()
	if i >= len(v.servers) {
		v.mu.Unlock()
		return
	}
	name := vless.ServerLabel(v.servers[i], i)
	v.mu.Unlock()
	a.chooseVLESSServer(name)
	a.refreshVLESSMenu()
}

// doSetProtocol — выбор в подменю «Способ подключения». Пока туннель поднят
// или поднимается, способ не меняется (Android VlessRules.choiceLocked).
// VLESS без списка серверов — список качается сразу (Android chooseProtocol).
func (a *App) doSetProtocol(p winbridge.Protocol) {
	a.mu.Lock()
	locked := a.manager != nil || a.connecting || a.disconnecting
	same := a.settings.ProtocolInEffect() == p
	if !locked && !same {
		a.settings.Protocol = p
		winbridge.SaveSettings(a.settings)
	}
	a.mu.Unlock()
	switch {
	case same:
	case locked:
		go Notify(protocolMenuTitle, protocolDisconnect, niifInfo)
	default:
		log.Printf("[Tray] connection way chosen: %s", p)
		if p == winbridge.ProtocolVLESS {
			v := &a.vlessMenu
			v.mu.Lock()
			known := len(v.servers) > 0
			v.mu.Unlock()
			if !known {
				go a.loadVLESSServers()
			}
		}
	}
	a.refreshVLESSMenu()
	a.refreshMenuStatus()
}

// loadVLESSServers качает список серверов сейчас (пункт «Загрузить список
// серверов», выбор VLESS без списка); неудача — уведомлением.
func (a *App) loadVLESSServers() {
	v := &a.vlessMenu
	if !v.loading.CompareAndSwap(false, true) {
		return
	}
	a.refreshVLESSMenu()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, err := winbridge.FetchVLESS(ctx, a.settingsSnapshot().VLESSSubscriptionURL())
	v.loading.Store(false)
	if err != nil {
		go Notify(serversLoadFailed, err.Error(), niifWarning)
	}
	a.reloadVLESSServers()
}

// vlessPicker — группа «Способ подключения» главного окна: то же, что подменю
// трея «Способ подключения» и «Сервер», на экране (Android: сегмент над
// кольцом и строка сервера).
type vlessPicker struct {
	// offered — подписка VLESS есть: без неё группы в окне нет.
	offered bool
	// vless — способ VLESS; иначе «Белые списки».
	vless bool
	// wayLocked — туннель поднят или поднимается: способ не сменить.
	wayLocked bool
	// servers — подписи серверов (vless.ServerLabel) по порядку подписки;
	// current — номер отмеченного, -1 — в списке его нет.
	servers []string
	current int
	// placeholder — что стоит на месте сервера без списка: сервер поднятого
	// туннеля, «Загрузка…» или «Не загружен».
	placeholder string
	// serverLocked — выбор сервера сейчас ответит «Дождитесь подключения».
	serverLocked bool
	loading      bool
}

// vlessPickerLocked — vlessPicker по настройкам, туннелю и списку серверов
// подменю. Под a.mu.
func (a *App) vlessPickerLocked() vlessPicker {
	view := a.vlessMenuViewLocked()
	p := vlessPicker{offered: view.offered, vless: view.vless, current: -1,
		wayLocked:    a.manager != nil || a.connecting || a.disconnecting,
		serverLocked: a.serverChangeNowLocked() == serverChangeLocked}
	if !p.offered || !p.vless {
		return p
	}
	v := &a.vlessMenu
	v.mu.Lock()
	defer v.mu.Unlock()
	p.loading = v.loading.Load()
	current := currentServer(view, v.servers)
	switch {
	case current != "":
		p.placeholder = current
	case p.loading:
		p.placeholder = serverLoading
	default:
		p.placeholder = serverUnknown
	}
	for i, remark := range v.servers {
		label := vless.ServerLabel(remark, i)
		p.servers = append(p.servers, label)
		// Как в подменю: у двух серверов с одним именем отмечен первый.
		if p.current < 0 && label == current {
			p.current = i
		}
	}
	return p
}

// doChooseServerLabel — в окне выбран сервер с подписью name.
func (a *App) doChooseServerLabel(name string) {
	a.chooseVLESSServer(name)
	a.refreshVLESSMenu()
}

// vlessDashboardLocked — окно состояния, когда подключение идёт или пойдёт
// по VLESS: способ, сервер и вход вместо конфига WireGuard. Под a.mu; список
// серверов — из подменю, без DPAPI на каждом опросе окна.
func (a *App) vlessDashboardLocked(s *dashboardSnapshot, modeHint string) {
	view := a.vlessMenuViewLocked()
	live := a.manager != nil && a.liveVLESS
	if !live && (!view.offered || !view.vless || a.manager != nil) {
		return
	}
	v := &a.vlessMenu
	v.mu.Lock()
	servers := v.servers
	loading := v.loading.Load()
	v.mu.Unlock()
	current := currentServer(view, servers)
	title := serverMenuTitle(current, len(servers) > 0, loading)
	if live {
		s.trafficTitle = "Трафик VLESS"
		s.configNote = protocolVLESS + " · поднятое подключение"
	} else {
		s.configNote = protocolVLESS + " · следующее подключение"
	}
	lines := []string{title}
	if len(servers) > 0 {
		lines = append(lines, fmt.Sprintf("Серверов в подписке: %d", len(servers)))
	}
	if a.settings.Mode == winbridge.ModeSOCKS {
		lines = append(lines, fmt.Sprintf("Вход: SOCKS5 127.0.0.1:%d", a.settings.SocksPort))
	} else {
		lines = append(lines, "Вход: адаптер VPN · весь трафик через сервер, кроме адресов DirectIp профиля")
		if live && a.stats.Unfiltered {
			lines = append(lines, vlessUnfilteredLine)
		}
	}
	term := subscription.Line(a.settings.SubscriptionExpiresAt, time.Now(), time.Local)
	if term != "" {
		lines = append(lines, term)
	}
	s.config = strings.Join(lines, "\r\n")
	// Подсказка под режимом — о VLESS, если её место не заняло что-то важнее.
	if s.hint == modeHint && a.settings.Mode != winbridge.ModeSOCKS {
		s.hint = vlessVPNHint
		if live && a.stats.Unfiltered {
			s.hint = vlessUnfilteredLine
		}
	}
	// Со списком серверов окно показывает его на месте этих строк: срок
	// подписки тогда — в заметке над ним.
	if len(servers) > 0 {
		s.serversInSlot = true
		if term != "" {
			s.configNote += " · " + term
		}
	}
}
