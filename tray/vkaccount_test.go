//go:build windows

package tray

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wgkeybot/windows/pkg/expert"
	"github.com/wgkeybot/windows/pkg/vkaccount"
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

// Свой звонок VK (winbridge/vkowncall.go, Android 6491722d). Тесты не пишут
// settings.json: хранилище звонка — в памяти, а не настройки трея.

const testVKCookie = "remixsid=1_abc; p=xyz"

// memoryOwnCalls — хранилище звонка в памяти вместо настроек трея; load, если
// задан, держит чтение (а с ним и очередь звонков) до своего возврата.
type memoryOwnCalls struct {
	mu    sync.Mutex
	call  winbridge.VKOwnCall
	saves int
	load  func()
}

func (m *memoryOwnCalls) LoadVKOwnCall() winbridge.VKOwnCall {
	if m.load != nil {
		m.load()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.call
}

func (m *memoryOwnCalls) SaveVKOwnCall(c winbridge.VKOwnCall) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.call = c
	m.saves++
	return true
}

func checkedOwnCall() winbridge.VKOwnCall {
	return winbridge.VKOwnCall{Link: "https://vk.com/call/join/SecretHash", User: "u", SignIn: vkaccount.SignInTag(testVKCookie)}
}

// Ссылка пускает в звонок кого угодно: в settings.json она только под DPAPI, и
// нулевой звонок поле стирает.
func TestOwnVKCallKeptUnderDPAPI(t *testing.T) {
	var s winbridge.AppSettings
	call := checkedOwnCall()
	if err := s.SetVKOwnCall(call); err != nil {
		t.Fatal(err)
	}
	if s.VKOwnCall == "" || strings.Contains(s.VKOwnCall, "SecretHash") {
		t.Fatalf("stored as %q", s.VKOwnCall)
	}
	if got := s.StoredVKOwnCall(); got != call {
		t.Fatalf("read back %+v", got)
	}
	if err := s.SetVKOwnCall(winbridge.VKOwnCall{}); err != nil || s.VKOwnCall != "" || s.StoredVKOwnCall() != (winbridge.VKOwnCall{}) {
		t.Fatalf("not forgotten: %q, %v", s.VKOwnCall, err)
	}
}

// Звонок, сверенный при этом входе, берётся как есть: ни VK, ни записи.
func TestOwnVKCallOfThisSignInGoesWithoutVK(t *testing.T) {
	store := &memoryOwnCalls{call: checkedOwnCall()}
	got, ok := winbridge.EnsureVKOwnCall(context.Background(), store, " "+testVKCookie+" ", "")
	if !ok || got != checkedOwnCall() || store.saves != 0 {
		t.Fatalf("got %+v ok=%v saves=%d", got, ok, store.saves)
	}
	if _, ok := winbridge.EnsureVKOwnCall(context.Background(), store, "", ""); ok {
		t.Fatal("a call without a sign-in")
	}
}

// По одному за раз: подключение ждёт звонок, который заводится после входа, —
// а «Отключить» (отмена ctx) это ожидание прерывает.
func TestOwnVKCallWaitsForTheOneInFlight(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	first := &memoryOwnCalls{call: checkedOwnCall(), load: func() {
		once.Do(func() { close(entered) })
		<-release
	}}
	done := make(chan bool)
	go func() {
		_, ok := winbridge.EnsureVKOwnCall(context.Background(), first, testVKCookie, "")
		done <- ok
	}()
	<-entered

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	second := &memoryOwnCalls{call: checkedOwnCall()}
	if _, ok := winbridge.EnsureVKOwnCall(ctx, second, testVKCookie, ""); ok {
		t.Fatal("went past the call in flight")
	}
	close(release)
	if !<-done {
		t.Fatal("the call in flight failed")
	}
}

// Свои ссылки режима эксперта важнее своего звонка: их пользователь задал сам.
// Режим без ссылок (только MTU) звонку не мешает.
func TestExpertLinksStandBeforeTheOwnVKCall(t *testing.T) {
	const link = "https://vk.com/call/join/MineHash123"
	for _, tc := range []struct {
		name string
		e    expert.Settings
		own  bool
	}{
		{"expert off", expert.Settings{VKLinks: link}, true},
		{"expert links", expert.Settings{Enabled: true, VKLinks: link}, false},
		{"expert MTU only", expert.Settings{Enabled: true, MTU: 1280}, true},
	} {
		var s winbridge.AppSettings
		if err := s.SetExpertSettings(tc.e); err != nil {
			t.Fatal(err)
		}
		if got := winbridge.NewManager(&winbridge.TunnelConfig{}).UseVKOwnCall(&memoryOwnCalls{}, s); got != tc.own {
			t.Errorf("%s: own call %v, want %v", tc.name, got, tc.own)
		}
	}
}

// Выход стирает и сессию, и браузер входа; свой звонок остаётся, как на
// Android: вход снова в тот же аккаунт его оставит.
func TestVKSignOutForgetsTheBrowserButNotTheCall(t *testing.T) {
	const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0"
	s := winbridge.AppSettings{VKAccess: winbridge.VKAccessAccount}
	if err := s.SetVKAccount(testVKCookie, " "+ua+" "); err != nil {
		t.Fatal(err)
	}
	if err := s.SetVKOwnCall(checkedOwnCall()); err != nil {
		t.Fatal(err)
	}
	cfg := winbridge.ApplyVKAccount(&winbridge.TunnelConfig{}, s)
	if cfg.TURN.VKAccount != testVKCookie || cfg.TURN.VKAccountUA != ua {
		t.Fatalf("signed in: %q / %q", cfg.TURN.VKAccount, cfg.TURN.VKAccountUA)
	}
	if err := s.SetVKAccount("", ""); err != nil {
		t.Fatal(err)
	}
	cfg = winbridge.ApplyVKAccount(&winbridge.TunnelConfig{}, s)
	if s.VKAccountUA != "" || cfg.TURN.VKAccount != "" || cfg.TURN.VKAccountUA != "" {
		t.Fatalf("signed out: %q / %q / %q", s.VKAccountUA, cfg.TURN.VKAccount, cfg.TURN.VKAccountUA)
	}
	if s.StoredVKOwnCall().Link == "" {
		t.Fatal("the own call went with the sign-out")
	}
}

// Кончившийся свой звонок — не «обновите конфиг» и не вход, а причина TURN
// fatal с его текстом — та же CALL_UNAVAILABLE, что трей узнаёт посреди сессии.
func TestOwnVKCallEndedIsNotAStaleConfig(t *testing.T) {
	err := winbridge.ErrOwnVKCallEnded
	if winbridge.NeedsFreshConfig(err) || winbridge.NeedsVKSignIn(err) {
		t.Fatal("the own call's end asks for a config or a sign-in")
	}
	if !winbridge.NeedsFreshConfig(winbridge.TurnFatalError(err.Error())) {
		t.Fatal("its text lost the CALL_UNAVAILABLE marker")
	}
}
