//go:build windows

package tray

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wgkeybot/windows/winbridge"
)

// Доступ к звонкам VK (vkaccess.go, winbridge/server_creds.go). Тесты не
// трогают папку приложения: APPDATA у каждого своя.

// Выбор при запуске: каждая кнопка — свой выбор, «Решить позже», Esc и
// закрытое окно — никакого.
func TestVKAccessDialogChoices(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  uintptr
		id   uintptr
		want winbridge.VKAccess
	}{
		{"own account", wmCommand, vkAccessIDAccount, winbridge.VKAccessAccount},
		{"our server", wmCommand, vkAccessIDServer, winbridge.VKAccessServer},
		{"later", wmCommand, vkAccessIDLater, winbridge.VKAccessUnset},
		{"closed", wmClose, 0, winbridge.VKAccessUnset},
	} {
		var texts []string
		got, err := runVKAccessDialog(func(w *nativeWindow) {
			for _, c := range w.controls {
				texts = append(texts, c.text)
			}
			pPostMessage.Call(w.hwnd, tc.msg, tc.id, 0)
		})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Errorf("%s: chose %q, want %q", tc.name, got, tc.want)
		}
		all := strings.Join(texts, "\n")
		for _, want := range []string{vkAccessBody, vkAccessRecommended, vkAccessAccountRisks, vkAccessServerDesc, vkAccessLater} {
			if !strings.Contains(all, want) {
				t.Errorf("%s: the dialog does not say %q", tc.name, want)
			}
		}
	}
}

// Вопрос с несколькими ответами: номер нажатой кнопки; последняя — отмена,
// как Esc и закрытое окно; Enter — первая.
func TestChoiceDialog(t *testing.T) {
	choices := []string{"Войти в аккаунт VK", vkAccessUseServer, "Отмена"}
	for _, tc := range []struct {
		name string
		msg  uintptr
		id   uintptr
		want int
	}{
		{"first", wmCommand, 100, 0},
		{"second", wmCommand, 101, 1},
		{"cancel button", wmCommand, 102, -1},
		{"Enter", wmCommand, 1, 0},
		{"Esc", wmCommand, 2, -1},
		{"closed", wmClose, 0, -1},
	} {
		got, err := runChoice("Ошибка подключения", strings.Repeat("Очень длинное объяснение. ", 20)+"\n\nВойти?", choices,
			func(w *nativeWindow) { pPostMessage.Call(w.hwnd, tc.msg, tc.id, 0) })
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
	if h := choiceTextHeight("one line", 480); h != 28 {
		t.Errorf("one line: %d px", h)
	}
	if h := choiceTextHeight(strings.Repeat("я", 200)+"\n\nвопрос", 480); h != (3+1+1)*20+8 {
		t.Errorf("three wrapped lines, a blank one and a question: %d px", h)
	}
}

// С нашим сервером подключение идёт без сессии VK и без своего звонка, с
// сессией приложения и путями к API; со своим аккаунтом и без выбора — как
// до выбора.
func TestApplyVKAccountWithOurServer(t *testing.T) {
	prevVersion := winbridge.AppVersion
	winbridge.AppVersion = "2.9.0-test"
	t.Cleanup(func() { winbridge.AppVersion = prevVersion })
	var s winbridge.AppSettings
	if err := s.SetVKAccount(testVKCookie, "UA"); err != nil {
		t.Fatal(err)
	}
	s.AccessToken = "app-session"

	for _, access := range []winbridge.VKAccess{winbridge.VKAccessUnset, winbridge.VKAccessAccount} {
		s.VKAccess = access
		cfg := winbridge.ApplyVKAccount(&winbridge.TunnelConfig{}, s)
		if cfg.TURN.VKAccount != testVKCookie || cfg.TURN.CredsSource.Server {
			t.Errorf("%q: VK account %q, from our server %v", access, cfg.TURN.VKAccount, cfg.TURN.CredsSource.Server)
		}
	}

	s.VKAccess = winbridge.VKAccessServer
	cfg := winbridge.ApplyVKAccount(&winbridge.TunnelConfig{}, s)
	src := cfg.TURN.CredsSource
	if cfg.TURN.VKAccount != "" || cfg.TURN.VKAccountUA != "" {
		t.Error("a start on our server's credentials carries the VK session")
	}
	if !src.Server || src.Token != "app-session" || src.AppVersion != "2.9.0" || src.API == nil {
		t.Errorf("source: server %v, token %v, version %q, API %v", src.Server, src.Token == "app-session", src.AppVersion, src.API != nil)
	}
	// Обратно на свой аккаунт: сервер из конфига уходит.
	s.VKAccess = winbridge.VKAccessAccount
	if back := winbridge.ApplyVKAccount(cfg, s); back.TURN.CredsSource.Server || back.TURN.VKAccount != testVKCookie {
		t.Error("the account after the server kept the server's source")
	}
}

// Отказы нашего сервера предлагают свой аккаунт VK, а не вход в VK и не новый
// конфиг; посреди сессии отказ узнаётся по маркеру причины TURN fatal.
func TestServerRefusalsOfferTheOwnAccount(t *testing.T) {
	for _, reason := range []string{
		"SERVER_CREDS_UNAUTHORIZED: HTTP 401 \"subscription expired\"",
		winbridge.TurnFatalError("SERVER_CREDS_UNAUTHORIZED").Error(),
	} {
		err := winbridge.TurnFatalError(reason)
		if !winbridge.ServerCredsFailed(err) || !winbridge.ServerCredsRefused(err) ||
			winbridge.NeedsVKSignIn(err) || winbridge.NeedsFreshConfig(err) {
			t.Errorf("%q: server %v refused %v sign-in %v fresh config %v", reason, winbridge.ServerCredsFailed(err),
				winbridge.ServerCredsRefused(err), winbridge.NeedsVKSignIn(err), winbridge.NeedsFreshConfig(err))
		}
		if msg := turnFatalMessage(reason); !strings.Contains(msg, "Наш сервер не выдал доступ") || !strings.Contains(msg, "Доступ к звонкам VK") {
			t.Errorf("%q: the balloon says %q", reason, msg)
		}
	}
	if winbridge.ServerCredsFailed(winbridge.TurnFatalError("CALL_REQUIRES_AUTH")) {
		t.Error("VK's refusal read as our server's")
	}
}

// Креды нашего сервера на диске: под DPAPI, не открытым текстом; nil их
// стирает; чужое содержимое — ошибка чтения, а не креды.
func TestServerCredsStoreSealsWithDPAPI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	store := winbridge.ServerCredsStore()
	if data, err := store.Load(); data != nil || err != nil {
		t.Fatalf("nothing stored: %q, %v", data, err)
	}
	secret := []byte(`{"v":1,"account":"server:1","slots":[{"user":"u","pass":"TURN-PASSWORD"}]}`)
	if err := store.Save(secret); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "WgKeyBot", "server_creds.dpapi")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("TURN-PASSWORD")) {
		t.Fatal("the credentials are on disk in the clear")
	}
	if data, err := store.Load(); err != nil || !bytes.Equal(data, secret) {
		t.Fatalf("read back %q, %v", data, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "WgKeyBot", "*.tmp")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
	if err := store.Save(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("Save(nil) left the file: %v", err)
	}
	if err := store.Save(nil); err != nil {
		t.Fatalf("removing what is not there: %v", err)
	}
	if err := os.WriteFile(path, []byte("not a DPAPI blob"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := store.Load(); err == nil || data != nil {
		t.Fatalf("foreign content read as %q, %v", data, err)
	}
}

// Выбор хранится в settings.json; чужое значение — как без выбора.
func TestVKAccessSetting(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	s := winbridge.LoadSettings()
	if s.VKAccess != winbridge.VKAccessUnset || s.CredsFromServer() {
		t.Fatalf("fresh settings: %q", s.VKAccess)
	}
	s.VKAccess = winbridge.VKAccessServer
	winbridge.SaveSettings(s)
	if got := winbridge.LoadSettings(); got.VKAccess != winbridge.VKAccessServer || !got.CredsFromServer() {
		t.Fatalf("read back %q", got.VKAccess)
	}
	if err := os.WriteFile(filepath.Join(dir, "WgKeyBot", "settings.json"), []byte(`{"vk_access":"vk"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := winbridge.LoadSettings(); got.VKAccess != winbridge.VKAccessUnset {
		t.Fatalf("an unknown value read as %q", got.VKAccess)
	}
}

// Выбор спрашивается один раз за процесс, пока его нет и есть конфиг.
func TestVKAccessIsAskedOnceWithAConfig(t *testing.T) {
	a := &App{}
	if a.shouldAskVKAccess() {
		t.Error("asked without a config")
	}
	a.savedConfig = &winbridge.TunnelConfig{}
	if !a.shouldAskVKAccess() {
		t.Error("not asked with a config and no choice")
	}
	a.settings.VKAccess = winbridge.VKAccessAccount
	if a.shouldAskVKAccess() {
		t.Error("asked with a choice made")
	}
	a.settings.VKAccess = winbridge.VKAccessUnset
	a.vkAccessAsked.Store(true)
	if a.shouldAskVKAccess() {
		t.Error("asked twice in one process")
	}
}
