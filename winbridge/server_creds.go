//go:build windows

package winbridge

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/wgkeybot/windows/pkg/proxy"
)

// Доступ к звонкам VK (порт Android CredentialSource, ec43ebfb и 11bfdca7). С
// 2026-12-02 VK не пускает в звонки анонимно. По умолчанию с 2026-12-06 креды
// TURN берутся гостем VK Teams, без аккаунта (pkg/proxy/vk_teams.go), а когда
// Teams их не дал — у нашего сервера. Два других способа — выбор
// пользователя, и каждый работает сам по себе: только свой аккаунт VK, в
// который он вошёл в трее (vkaccount.go), или только наш сервер — он выдаёт
// креды со своих аккаунтов (pkg/proxy/server_creds.go, GET /api/v1/turn-creds
// бота) по сессии приложения. Выбор — в настройках (AppSettings.VKAccess),
// меняется в меню трея «Доступ к звонкам VK» и действует со следующего
// подключения. Вопроса при запуске больше нет.
//
// Креды нашего сервера переживают перезапуск приложения: сервер выдаёт
// устройству немного кредов в сутки, и каждый перезапуск тратил бы один. Они
// лежат в папке приложения под DPAPI (ServerCredsStore), под ключом сессии
// приложения — креды другой сессии не читаются (pkg/proxy
// server_creds_store.go). Там же креды гостей VK Teams, под ключом своего
// режима: перезапуск не регистрирует нового гостя. Креды аккаунта VK — только
// в памяти (решение 2026-10-24).

// VKAccess — откуда креды звонков VK.
type VKAccess string

const (
	// VKAccessUnset — в меню ничего не выбрано: гостем VK Teams, как
	// VKAccessTeams.
	VKAccessUnset VKAccess = ""
	// VKAccessTeams — гостем VK Teams, без аккаунта; наш сервер — запасной
	// (рекомендуется).
	VKAccessTeams VKAccess = "teams"
	// VKAccessAccount — только свой аккаунт VK.
	VKAccessAccount VKAccess = "account"
	// VKAccessServer — только через наш сервер: аккаунт VK не нужен.
	VKAccessServer VKAccess = "server"
)

func (a VKAccess) valid() bool {
	return a == VKAccessUnset || a == VKAccessTeams || a == VKAccessAccount || a == VKAccessServer
}

// EffectiveVKAccess — способ, с которым пойдёт подключение: выбор, а без него —
// гостем VK Teams.
func (s AppSettings) EffectiveVKAccess() VKAccess {
	if s.VKAccess == VKAccessUnset {
		return VKAccessTeams
	}
	return s.VKAccess
}

// CredsFromServer сообщает, что креды звонков VK выдаёт только наш сервер.
func (s AppSettings) CredsFromServer() bool { return s.EffectiveVKAccess() == VKAccessServer }

// CredsAsVKAccount сообщает, что креды звонков VK берутся только от имени
// своего аккаунта VK: только тогда нужен вход в VK.
func (s AppSettings) CredsAsVKAccount() bool { return s.EffectiveVKAccess() == VKAccessAccount }

// applyAppSessionCreds кладёт в копию конфига c источник кредов mode — гостем
// VK Teams (proxy.CredsModeTeams) или наш сервер (proxy.CredsModeServer) — с
// сессией приложения и путями к API (apiRoute: адрес API, зеркало,
// DNS-туннель; с поднятым нашим туннелем — через него и мимо него, без
// DNS-туннеля): в режиме Teams наш сервер — запасной. Сессии VK в конфиге нет:
// от имени аккаунта VK такой старт никуда не ходит, и свой звонок VK ему не
// нужен.
func applyAppSessionCreds(c TunnelConfig, s AppSettings, mode string) *TunnelConfig {
	c.TURN.VKAccount, c.TURN.VKAccountUA = "", ""
	c.TURN.CredsSource = proxy.CredsSource{
		Mode:       mode,
		Token:      s.AccessToken,
		AppVersion: strings.SplitN(AppVersion, "-", 2)[0],
		API:        apiRoute(),
	}
	if mode == proxy.CredsModeTeams {
		log.Printf("[VK Access] connecting as a VK Teams guest, our server the reserve; no VK account")
	} else {
		log.Printf("[VK Access] connecting with credentials from our server, not a VK account")
	}
	return &c
}

// Отказы нашего сервера (pkg/proxy: ReadyStatusServerCredsUnauthorized,
// ReadyStatusServerCredsUnavailable, ReadyStatusServerUnreachable). Тексты —
// Android turn_server_*, «в настройках» — меню трея. Маркеры в скобках — те же,
// что в причине TURN fatal из pkg/proxy: TurnFatalError узнаёт по ним отказ
// посреди сессии.
const (
	msgServerCredsRefused     = "Наш сервер не выдал доступ к звонкам VK: подписка истекла или вход в приложение устарел. Обновите конфиг или выберите свой аккаунт VK в меню «Доступ к звонкам VK» (SERVER_CREDS_UNAUTHORIZED)"
	msgServerCredsUnavailable = "Наш сервер сейчас не выдаёт доступ к звонкам VK. Попробуйте позже или выберите свой аккаунт VK в меню «Доступ к звонкам VK» (SERVER_CREDS_UNAVAILABLE)"
	msgServerUnreachable      = "Не удалось связаться с нашим сервером из этой сети: соединение блокируется и напрямую, и через запасной канал. Подключитесь через другую сеть, например Wi-Fi, или выберите свой аккаунт VK в меню «Доступ к звонкам VK» (SERVER_UNREACHABLE)"
)

// errServerCredsRefused — сервер не обслуживает сессию приложения (401):
// терминальная, повтор спросит то же. errServerCredsUnavailable и
// errServerUnreachable — не терминальные: у сервера не нашлось кредов или до
// него не дошёл ни один путь, а через минуту может и найтись, и дойти.
var (
	errServerCredsRefused     = errors.New(msgServerCredsRefused)
	errServerCredsUnavailable = errors.New(msgServerCredsUnavailable)
	errServerUnreachable      = errors.New(msgServerUnreachable)
)

// ServerCredsFailed сообщает, что подключение упёрлось в наш сервер: он
// отказал сессии, не выдал кредов или недоступен из этой сети. Трей предлагает
// свой аккаунт VK — он от нашего сервера не зависит.
func ServerCredsFailed(err error) bool {
	return errors.Is(err, errServerCredsRefused) || errors.Is(err, errServerCredsUnavailable) || errors.Is(err, errServerUnreachable)
}

// ServerCredsRefused сообщает, что наш сервер отказал сессии приложения.
func ServerCredsRefused(err error) bool { return errors.Is(err, errServerCredsRefused) }

// serverCredsFileName — файл кредов нашего сервера в папке приложения.
const serverCredsFileName = "server_creds.dpapi"

// ServerCredsStore — хранилище кредов нашего сервера в папке приложения
// (proxy.ServerCredsStore): файл под DPAPI. Содержимое — дело pkg/proxy;
// здесь только шифрование и файл.
func ServerCredsStore() proxy.ServerCredsStore {
	return dpapiFile{path: filepath.Join(DefaultConfigDir(), serverCredsFileName)}
}

// dpapiFile — файл в папке приложения, зашифрованный DPAPI: креды нашего
// сервера, копия подписки VLESS, случайный идентификатор устройства. Не
// зашифровалось — не пишется: открытым текстом такое на диск не ложится.
type dpapiFile struct{ path string }

func (s dpapiFile) Load() ([]byte, error) {
	blob, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) || (err == nil && len(blob) == 0) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return decryptDPAPI(blob)
}

// Save пишет через временный файл и переименование: оборванная запись не
// оставляет полфайла. nil удаляет файл.
func (s dpapiFile) Save(data []byte) error {
	if len(data) == 0 {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	blob, err := encryptDPAPI(data)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(s.path)+".*.tmp")
	if err != nil {
		return err
	}
	_, err = tmp.Write(blob)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), s.path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}
