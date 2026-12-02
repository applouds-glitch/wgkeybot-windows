//go:build windows

package tray

import (
	"strings"
	"testing"

	"github.com/wgkeybot/windows/winbridge"
)

// Причина, с которой сдался прокси, — сырая из pkg/proxy или текст
// терминальной ошибки перезапуска транспорта (так её отдаёт watchdog), —
// узнаётся как отказ, который лечит вход в VK, и трей предлагает войти, а не
// обновить конфиг.
func TestTurnFatalNamesTheVKSignIn(t *testing.T) {
	for _, tc := range []struct {
		reason                  string
		signIn, refused, banned bool
		freshConfig             bool
	}{
		{reason: "CALL_REQUIRES_AUTH", signIn: true},
		{reason: "CALL_REQUIRES_AUTH: VK_LOGIN_REJECTED: account step1 web_token: no access_token", signIn: true, refused: true},
		{reason: "CALL_REQUIRES_AUTH: VK_LOGIN_REJECTED: VK_ACCOUNT_BANNED: account step2: VK API error_code=18", signIn: true, refused: true, banned: true},
		{reason: "CALL_UNAVAILABLE: step2: VK call unavailable (error_code 951)", freshConfig: true},
		{reason: "CAPTCHA_WAIT_REQUIRED: solve ladder exhausted"},
	} {
		for _, reason := range []string{tc.reason, winbridge.TurnFatalError(tc.reason).Error()} {
			err := winbridge.TurnFatalError(reason)
			if winbridge.NeedsVKSignIn(err) != tc.signIn || winbridge.VKAccountRefused(err) != tc.refused ||
				winbridge.VKAccountBanned(err) != tc.banned || winbridge.NeedsFreshConfig(err) != tc.freshConfig {
				t.Errorf("%q: sign-in=%v refused=%v banned=%v fresh config=%v", reason, winbridge.NeedsVKSignIn(err),
					winbridge.VKAccountRefused(err), winbridge.VKAccountBanned(err), winbridge.NeedsFreshConfig(err))
			}
		}
	}
	if msg := turnFatalMessage("CALL_REQUIRES_AUTH"); !strings.Contains(msg, "вход в аккаунт VK") {
		t.Errorf("CALL_REQUIRES_AUTH says %q", msg)
	}
	if msg := turnFatalMessage("dial tcp: i/o timeout"); strings.Contains(msg, "dial") {
		t.Errorf("a raw reason reached the balloon: %q", msg)
	}
}
