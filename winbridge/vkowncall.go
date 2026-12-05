//go:build windows

package winbridge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/wgkeybot/windows/pkg/proxy"
	"github.com/wgkeybot/windows/pkg/vkaccount"
)

// Свой звонок VK того, кто вошёл (порт Android OwnVkCall.kt и VkAccount.OwnCall,
// 6491722d и 09d1cd83; iOS TunnelManager.ensureOwnVKCall). С ~2026-08-03 VK
// завершает звонок, созданный руками в браузере, как только создатель вышел, а
// звонок из calls.start живёт и пустым (anton48/vk-turn-proxy-ios, issue #69).
// После входа трей заводит такой звонок от имени аккаунта
// (pkg/proxy/vk_own_call.go), и подключение идёт по его ссылке вместо ссылок
// конфига: с ним пользователь не ходит в звонки, куда ходят все остальные
// пользователи конфига.
//
// Вход заводит звонок сразу, в фоне; каждое подключение сверяется с ним до
// старта прокси (Manager.Connect): сверенный при нынешнем входе берётся как
// есть, без похода в VK, иначе Go сверяет хранимый с аккаунтом (тот же
// пользователь VK — тот же звонок) или заводит новый. Свои ссылки режима
// эксперта важнее: их пользователь задал сам. Не вышло — ссылки конфига, а
// следующее подключение пробует снова. Звонок кончился (CALL_UNAVAILABLE) — на
// старте новый и одна попытка заново, посреди сессии трей его забывает.
//
// Ссылка пускает в звонок кого угодно: она лежит под DPAPI в settings.json, как
// сессия и ссылки режима эксперта, и в журнал не пишется.

// VKOwnCall — свой звонок VK, как его хранит трей.
type VKOwnCall = vkaccount.OwnCall

// StoredVKOwnCall возвращает сохранённый свой звонок, нулевой — если его нет. Тот,
// что не расшифровался (профиль перенесён на другую машину), считается
// отсутствующим: подключение сверит или заведёт новый.
func (s AppSettings) StoredVKOwnCall() VKOwnCall {
	if s.VKOwnCall == "" {
		return VKOwnCall{}
	}
	blob, err := base64.StdEncoding.DecodeString(s.VKOwnCall)
	if err == nil {
		var text []byte
		if text, err = decryptDPAPI(blob); err == nil {
			var call VKOwnCall
			if err = json.Unmarshal(text, &call); err == nil {
				return call
			}
		}
	}
	log.Printf("[VK Own call] saved own call unreadable (%v) — treated as none", err)
	return VKOwnCall{}
}

// SetVKOwnCall сохраняет свой звонок (нулевой — забывает); на диск настройки
// пишет вызывающий — SaveSettings. Не зашифровалось — не сохраняется: ссылка
// открытым текстом в профиле пустила бы в звонок любого, кто прочтёт файл.
func (s *AppSettings) SetVKOwnCall(call VKOwnCall) error {
	if call.Link == "" {
		s.VKOwnCall = ""
		return nil
	}
	text, err := json.Marshal(call)
	if err != nil {
		return err
	}
	blob, err := encryptDPAPI(text)
	if err != nil {
		return fmt.Errorf("DPAPI: %w", err)
	}
	s.VKOwnCall = base64.StdEncoding.EncodeToString(blob)
	return nil
}

// VKOwnCallStore — где лежит свой звонок: настройки трея. Пишет их только трей,
// под своим мьютексом: запись мимо него затёр бы его следующий SaveSettings.
type VKOwnCallStore interface {
	// LoadVKOwnCall — сохранённый звонок, нулевой — нет.
	LoadVKOwnCall() VKOwnCall
	// SaveVKOwnCall сохраняет звонок, нулевой — забывает; false — не сохранён.
	SaveVKOwnCall(VKOwnCall) bool
}

// vkOwnCallSlot — свой звонок заводится по одному: вход заводит его в фоне, и
// подключение сразу следом должно дождаться этого, а не завести второй.
var vkOwnCallSlot = make(chan struct{}, 1)

// EnsureVKOwnCall возвращает свой звонок входа cookie, ok=false — его нет: не
// завёлся (причина в журнале) или ctx кончился раньше. Звонок, сверенный при
// этом входе, — как есть, без VK; иначе Go сверяет хранимый с аккаунтом или
// заводит новый (proxy.EnsureOwnCall, тем же браузером, что и вход, — userAgent)
// и store его сохраняет. Блокирует до ~45 с; по одному за раз.
func EnsureVKOwnCall(ctx context.Context, store VKOwnCallStore, cookie, userAgent string) (VKOwnCall, bool) {
	cookie = strings.TrimSpace(cookie)
	if cookie == "" || store == nil {
		return VKOwnCall{}, false
	}
	select {
	case vkOwnCallSlot <- struct{}{}:
	case <-ctx.Done():
		return VKOwnCall{}, false
	}
	defer func() { <-vkOwnCallSlot }()

	known := store.LoadVKOwnCall()
	if known.CheckedUnder(cookie) {
		return known, true
	}
	call, created, err := proxy.EnsureOwnCall(ctx, cookie, userAgent, proxy.OwnCall{Link: known.Link, User: known.User})
	if err != nil {
		// Отказ VK по входу встретит и сам старт и попросит войти снова.
		log.Printf("[VK Own call] no own call this time: %v", err)
		return VKOwnCall{}, false
	}
	own := VKOwnCall{Link: call.Link, User: call.User, SignIn: vkaccount.SignInTag(cookie)}
	saved := store.SaveVKOwnCall(own)
	what := "kept for this sign-in"
	if created {
		what = "created"
	}
	if !saved {
		// Этот старт его возьмёт, а следующий спросит VK снова.
		what += " — not saved"
	}
	log.Printf("[VK Own call] own VK call %s", what)
	return own, true
}

// renewVKOwnCall: свой звонок кончился (VK: CALL_UNAVAILABLE) — он забывается и
// заводится новый: хранимый Go оставил бы, ведь он того же пользователя.
func renewVKOwnCall(ctx context.Context, store VKOwnCallStore, cookie, userAgent string) (VKOwnCall, bool) {
	log.Printf("[VK Own call] the own VK call has ended — starting a new one")
	store.SaveVKOwnCall(VKOwnCall{})
	return EnsureVKOwnCall(ctx, store, cookie, userAgent)
}

// ErrOwnVKCallEnded — свой звонок VK кончился, а новый завести не вышло (или и
// он не пустил). Не «обновите конфиг», как у ссылок конфига: ссылку заменит
// следующее подключение. Маркер — тот же, что у мёртвого звонка
// (TurnFatalError).
var ErrOwnVKCallEnded = errors.New("Свой звонок VK завершён (CALL_UNAVAILABLE) — подключитесь снова: WgKeyBot заведёт новый")

// expertVKLinksOn — у ближайшего подключения свои ссылки режима эксперта.
func expertVKLinksOn(s AppSettings) bool {
	o, ok := s.ExpertSettings().Overrides()
	return ok && len(o.VKLinks) > 0
}

// UseVKOwnCall велит подключению идти по своему звонку VK того, кто вошёл, если
// он ему положен: свои ссылки режима эксперта важнее (s — настройки, с
// которыми трей накладывал режим эксперта). Есть ли вход, Connect смотрит по
// сессии в конфиге (ApplyVKAccount). store — где трей держит звонок. Вызывать
// до Connect; false — подключение пойдёт без своего звонка.
func (m *Manager) UseVKOwnCall(store VKOwnCallStore, s AppSettings) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.connected {
		return false
	}
	m.ownCalls = nil
	if store != nil && !expertVKLinksOn(s) {
		m.ownCalls = store
	}
	return m.ownCalls != nil
}

// OnOwnVKCall сообщает, что подключение идёт по своему звонку VK: CALL_UNAVAILABLE
// посреди сессии — его конец, и трей его забывает.
func (m *Manager) OnOwnVKCall() bool { return m.onOwnCall.Load() }
