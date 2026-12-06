//go:build windows

package tray

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wgkeybot/windows/pkg/proxy"
	"github.com/wgkeybot/windows/winbridge"
)

// Доступ к звонкам VK (vkaccess.go, winbridge/server_creds.go). Тесты не
// трогают папку приложения: APPDATA у каждого своя.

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

// Гостем VK Teams — и без выбора — подключение идёт без сессии VK и без своего
// звонка, с сессией приложения и путями к API: наш сервер — запасной. Так же
// только через наш сервер; со своим аккаунтом — сессия VK и никакого сервера.
func TestApplyVKAccountByAccess(t *testing.T) {
	prevVersion := winbridge.AppVersion
	winbridge.AppVersion = "2.9.0-test"
	t.Cleanup(func() { winbridge.AppVersion = prevVersion })
	var s winbridge.AppSettings
	if err := s.SetVKAccount(testVKCookie, "UA"); err != nil {
		t.Fatal(err)
	}
	s.AccessToken = "app-session"

	for access, mode := range map[winbridge.VKAccess]string{
		winbridge.VKAccessUnset:  proxy.CredsModeTeams,
		winbridge.VKAccessTeams:  proxy.CredsModeTeams,
		winbridge.VKAccessServer: proxy.CredsModeServer,
	} {
		s.VKAccess = access
		cfg := winbridge.ApplyVKAccount(&winbridge.TunnelConfig{}, s)
		src := cfg.TURN.CredsSource
		if cfg.TURN.VKAccount != "" || cfg.TURN.VKAccountUA != "" || src.AsVKAccount() {
			t.Errorf("%q: the start carries the VK session", access)
		}
		if src.Mode != mode || src.Token != "app-session" || src.AppVersion != "2.9.0" || src.API == nil {
			t.Errorf("%q: mode %q, token %v, version %q, API %v", access, src.Mode, src.Token == "app-session", src.AppVersion, src.API != nil)
		}
	}

	// Обратно на свой аккаунт: Teams и сервер из конфига уходят.
	s.VKAccess = winbridge.VKAccessTeams
	cfg := winbridge.ApplyVKAccount(&winbridge.TunnelConfig{}, s)
	s.VKAccess = winbridge.VKAccessAccount
	back := winbridge.ApplyVKAccount(cfg, s)
	if !back.TURN.CredsSource.AsVKAccount() || back.TURN.CredsSource.Token != "" || back.TURN.VKAccount != testVKCookie {
		t.Errorf("the account after Teams: mode %q, VK account %v", back.TURN.CredsSource.Mode, back.TURN.VKAccount == testVKCookie)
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

// Выбор хранится в settings.json под ключом, новым с VK Teams: без выбора —
// гостем VK Teams; выбор, сохранённый до VK Teams, и чужое значение — как без
// выбора.
func TestVKAccessSetting(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	s := winbridge.LoadSettings()
	if s.VKAccess != winbridge.VKAccessUnset || s.EffectiveVKAccess() != winbridge.VKAccessTeams ||
		s.CredsFromServer() || s.CredsAsVKAccount() {
		t.Fatalf("fresh settings: %q, effective %q", s.VKAccess, s.EffectiveVKAccess())
	}
	s.VKAccess = winbridge.VKAccessServer
	winbridge.SaveSettings(s)
	if got := winbridge.LoadSettings(); got.VKAccess != winbridge.VKAccessServer || !got.CredsFromServer() {
		t.Fatalf("read back %q", got.VKAccess)
	}
	s.VKAccess = winbridge.VKAccessAccount
	winbridge.SaveSettings(s)
	if got := winbridge.LoadSettings(); !got.CredsAsVKAccount() || got.CredsFromServer() {
		t.Fatalf("read back %q", got.VKAccess)
	}
	path := filepath.Join(dir, "WgKeyBot", "settings.json")
	for _, raw := range []string{`{"vk_access":"account"}`, `{"vk_access":"server"}`, `{"vk_access_after_teams":"vk"}`} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := winbridge.LoadSettings(); got.VKAccess != winbridge.VKAccessUnset || got.EffectiveVKAccess() != winbridge.VKAccessTeams {
			t.Fatalf("%s read as %q", raw, got.VKAccess)
		}
	}
}
