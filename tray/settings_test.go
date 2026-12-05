//go:build windows

package tray

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/wgkeybot/windows/winbridge"
)

// Токен доступа (winbridge/settings.go) — ключ от подписки: в settings.json он
// только под DPAPI, а открытый от прежней сборки переносится под DPAPI при
// первом чтении.

func readSettingsFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Сохранённый токен на диске — только под DPAPI и читается обратно; тот же
// токен второй раз не перешифровывается, и файл не меняется.
func TestAccessTokenSavedUnderDPAPI(t *testing.T) {
	path := settingsInTempDir(t)
	s := winbridge.LoadSettings()
	s.AccessToken = "SECRET-ACCESS-TOKEN-1"
	winbridge.SaveSettings(s)

	raw := readSettingsFile(t, path)
	if bytes.Contains(raw, []byte("SECRET-ACCESS-TOKEN-1")) {
		t.Fatalf("the token is on disk in the clear:\n%s", raw)
	}
	if bytes.Contains(raw, []byte(`"access_token"`)) || !bytes.Contains(raw, []byte(`"access_token_dpapi"`)) {
		t.Fatalf("want access_token_dpapi and no access_token:\n%s", raw)
	}
	if got := winbridge.LoadSettings().AccessToken; got != "SECRET-ACCESS-TOKEN-1" {
		t.Fatalf("read back %q", got)
	}

	winbridge.SaveSettings(s)
	if again := readSettingsFile(t, path); !bytes.Equal(again, raw) {
		t.Fatal("the same token was sealed again: settings.json changed on a save that changed nothing")
	}

	// Без токена (до импорта) поля нет вовсе.
	s.AccessToken = ""
	winbridge.SaveSettings(s)
	if raw := readSettingsFile(t, path); bytes.Contains(raw, []byte("access_token")) {
		t.Fatalf("no token, yet a token field:\n%s", raw)
	}
	if got := winbridge.LoadSettings().AccessToken; got != "" {
		t.Fatalf("read back %q", got)
	}
}

// Открытый токен прежней сборки: первое чтение его отдаёт, переносит под DPAPI
// и переписывает файл без него; остальные настройки остаются.
func TestPlaintextAccessTokenMovedUnderDPAPI(t *testing.T) {
	path := settingsInTempDir(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := []byte(`{"auto_connect":true,"access_token":"OLD-PLAIN-TOKEN-2","mode":"socks","socks_port":1090}`)
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}

	s := winbridge.LoadSettings()
	if s.AccessToken != "OLD-PLAIN-TOKEN-2" || !s.AutoConnect || s.Mode != winbridge.ModeSOCKS || s.SocksPort != 1090 {
		t.Fatalf("loaded %+v", s)
	}
	raw := readSettingsFile(t, path)
	if bytes.Contains(raw, []byte("OLD-PLAIN-TOKEN-2")) || !bytes.Contains(raw, []byte(`"access_token_dpapi"`)) {
		t.Fatalf("the token was not moved under DPAPI:\n%s", raw)
	}
	again := winbridge.LoadSettings()
	if again.AccessToken != "OLD-PLAIN-TOKEN-2" || again.Mode != winbridge.ModeSOCKS || again.SocksPort != 1090 {
		t.Fatalf("after the move: %+v", again)
	}
}

// Токен, который не расшифровался (профиль с другой машины), — как без токена;
// открытый рядом с ним — тот, что есть, и тоже уходит под DPAPI.
func TestUnreadableAccessToken(t *testing.T) {
	path := settingsInTempDir(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	// base64 от «not a DPAPI blob».
	unreadable := `"access_token_dpapi":"bm90IGEgRFBBUEkgYmxvYg=="`
	if err := os.WriteFile(path, []byte(`{`+unreadable+`,"mode":"socks"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := winbridge.LoadSettings(); s.AccessToken != "" || s.Mode != winbridge.ModeSOCKS {
		t.Fatalf("an unreadable token was taken for one: %+v", s)
	}

	if err := os.WriteFile(path, []byte(`{`+unreadable+`,"access_token":"OLD-PLAIN-TOKEN-3"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := winbridge.LoadSettings(); s.AccessToken != "OLD-PLAIN-TOKEN-3" {
		t.Fatalf("the plain token beside an unreadable one was lost: %q", s.AccessToken)
	}
	if raw := readSettingsFile(t, path); bytes.Contains(raw, []byte("OLD-PLAIN-TOKEN-3")) {
		t.Fatalf("the token was left in the clear:\n%s", raw)
	}
	if s := winbridge.LoadSettings(); s.AccessToken != "OLD-PLAIN-TOKEN-3" {
		t.Fatalf("after the move: %q", s.AccessToken)
	}
}
