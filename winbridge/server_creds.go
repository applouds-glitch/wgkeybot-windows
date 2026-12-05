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

// Доступ к звонкам VK: свой аккаунт VK или наш сервер (порт Android
// CredentialSource, ec43ebfb). С 2026-12-02 VK не пускает в звонки анонимно, и
// креды TURN берутся от имени аккаунта VK: своего, в который пользователь
// вошёл в трее (vkaccount.go), или одного из наших — их выдаёт наш сервер
// (pkg/proxy/server_creds.go, GET /api/v1/turn-creds бота) по сессии
// приложения. Выбор — в настройках (AppSettings.VKAccess), меняется в меню
// трея «Доступ к звонкам VK» и действует со следующего подключения. Пока
// выбора нет, подключение идёт как со своим аккаунтом — как до выбора.
//
// Креды нашего сервера переживают перезапуск приложения: сервер выдаёт
// устройству немного кредов в сутки, и каждый перезапуск тратил бы один. Они
// лежат в папке приложения под DPAPI (serverCredsStore), под ключом сессии
// приложения — креды другой сессии не читаются (pkg/proxy
// server_creds_store.go). Креды аккаунта VK — только в памяти (решение
// 2026-10-24).

// VKAccess — откуда креды звонков VK.
type VKAccess string

const (
	// VKAccessUnset — выбор ещё не сделан: подключение идёт как со своим
	// аккаунтом VK, а трей при запуске спрашивает (диалог «Доступ к звонкам VK»).
	VKAccessUnset VKAccess = ""
	// VKAccessAccount — свой аккаунт VK (рекомендуется).
	VKAccessAccount VKAccess = "account"
	// VKAccessServer — через наш сервер: аккаунт VK не нужен.
	VKAccessServer VKAccess = "server"
)

func (a VKAccess) valid() bool {
	return a == VKAccessUnset || a == VKAccessAccount || a == VKAccessServer
}

// CredsFromServer сообщает, что креды звонков VK выдаёт наш сервер. Без выбора
// — нет: свой аккаунт, как до выбора.
func (s AppSettings) CredsFromServer() bool { return s.VKAccess == VKAccessServer }

// applyServerCreds кладёт в копию конфига c источник кредов «наш сервер» с
// сессией приложения и путями к API (apiRoute: адрес API, зеркало,
// DNS-туннель; с поднятым нашим туннелем — через него и мимо него, без
// DNS-туннеля). Сессии VK в конфиге нет: от имени аккаунта VK такой старт
// никуда не ходит, и свой звонок VK ему не нужен.
func applyServerCreds(c TunnelConfig, s AppSettings) *TunnelConfig {
	c.TURN.VKAccount, c.TURN.VKAccountUA = "", ""
	c.TURN.CredsSource = proxy.CredsSource{
		Server:     true,
		Token:      s.AccessToken,
		AppVersion: strings.SplitN(AppVersion, "-", 2)[0],
		API:        apiRoute(),
	}
	log.Printf("[VK Access] connecting with credentials from our server, not a VK account")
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

// serverCredsStore — креды нашего сервера на диске под DPAPI
// (proxy.ServerCredsStore). Содержимое — дело pkg/proxy; здесь только
// шифрование и файл. Не зашифровалось — не пишется: открытым текстом креды на
// диск не ложатся.
type serverCredsStore struct{ path string }

// ServerCredsStore — хранилище кредов нашего сервера в папке приложения.
func ServerCredsStore() proxy.ServerCredsStore {
	return serverCredsStore{path: filepath.Join(DefaultConfigDir(), serverCredsFileName)}
}

func (s serverCredsStore) Load() ([]byte, error) {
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
func (s serverCredsStore) Save(data []byte) error {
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
	tmp, err := os.CreateTemp(dir, serverCredsFileName+".*.tmp")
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
