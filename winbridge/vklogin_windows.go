package winbridge

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"time"

	webview2 "github.com/jchv/go-webview2"
	"github.com/wgkeybot/windows/pkg/proxy"
	"github.com/wgkeybot/windows/pkg/vkaccount"
)

// Вход в аккаунт VK (порт Android VkLoginActivity, 529dfad4; iOS VkLoginView):
// страница самого VK в окне WebView2, так что пароль, код из SMS или
// приложения VK, QR-код, капча — всё, что VK спросит, — между пользователем и
// VK. Приложение только смотрит в хранилище кук WebView2 и забирает сессию,
// когда в нём есть обе куки (они HttpOnly: странице не видны, браузеру —
// да, см. webview2_com_windows.go). С ними — User-Agent страницы
// (navigator.userAgent, как iOS): с ним прокси делает всё от имени аккаунта,
// чтобы VK видел одно устройство, а не вход с одного и сессию с другого
// (Android 09d1cd83, 3d04f022).
//
// Windows: у окна свой каталог данных WebView2 (vkLoginDataDir), не общий с
// окном капчи, — Android для того же чистит единственное хранилище кук
// приложения до и после входа. Каталог стирается до входа (чужой недоделанный
// вход не должен закончить этот), куки — в браузере сразу после того, как
// сессия взята, и сам каталог — когда окно закрыто: сессия живёт в
// settings.json под DPAPI и больше нигде.

// ErrVKSignInCancelled — пользователь закрыл окно входа, не войдя.
var ErrVKSignInCancelled = errors.New("вход в VK отменён")

// ErrNoWebView2 — окно входа не открылось: нет Microsoft Edge WebView2 Runtime
// (или go-webview2 изменилась так, что куки не достать). Системный браузер,
// как у капчи, здесь не замена: из него куки сессии не взять.
var ErrNoWebView2 = errors.New("для входа в VK нужен Microsoft Edge WebView2 Runtime — установите его и попробуйте снова")

// WebView2DownloadURL — страница загрузки WebView2 Runtime.
const WebView2DownloadURL = "https://developer.microsoft.com/microsoft-edge/webview2/"

const (
	// vkLoginPoll — как часто смотреть, вернулась ли страница на сайт VK и
	// есть ли сессия (Android и iOS — тоже 1,5 с).
	vkLoginPoll = 1500 * time.Millisecond
	vkLoginWinW = 520
	vkLoginWinH = 680
)

// vkLoginDataDir — каталог данных WebView2 окна входа: локальный, не
// перемещаемый профиль, отдельно от окна капчи.
func vkLoginDataDir() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = filepath.Dir(DefaultConfigDir())
	}
	return filepath.Join(base, "WgKeyBot", "vk-login")
}

// ForgetVKSignInData стирает каталог данных окна входа — после выхода из VK и
// после каждого входа. Браузерный процесс WebView2 закрывается не сразу и
// держит файлы, поэтому несколько попыток в фоне.
func ForgetVKSignInData() {
	dir := vkLoginDataDir()
	go func() {
		var err error
		for i := 0; i < 20; i++ {
			if err = os.RemoveAll(dir); err == nil {
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		log.Printf("[VK Login] could not remove the sign-in WebView2 data: %v", err)
	}()
}

// SignInToVK открывает страницу входа VK и ждёт, пока пользователь войдёт:
// возвращает Cookie-заголовок сессии («remixsid=…; p=…») и User-Agent окна, с
// которого VK видел вход ("" — страница его не сказала),
// ErrVKSignInCancelled, если окно закрыли, ctx.Err() при отмене или
// ErrNoWebView2. Блокирует до закрытия окна; одно окно за раз — следит
// вызывающий.
func SignInToVK(ctx context.Context) (cookie, userAgent string, err error) {
	dir := vkLoginDataDir()
	if err := os.RemoveAll(dir); err != nil {
		// Занят прошлым окном, которое ещё закрывается: этому — свежий рядом.
		log.Printf("[VK Login] previous sign-in data still busy (%v) — using a fresh folder", err)
		dir = fmt.Sprintf("%s-%d", dir, time.Now().UnixNano())
		defer removeLater(dir)
	}
	defer ForgetVKSignInData()

	header, ua, ok := showVKLoginWindow(ctx, dir)
	switch {
	case !ok:
		return "", "", ErrNoWebView2
	case header != "":
		browser := "the sign-in browser unknown"
		if ua != "" {
			browser = "sign-in browser UA #" + proxy.VKUserAgentTag(ua)
		}
		log.Printf("[VK Login] VK sign-in complete — session taken from the WebView2 cookie store (%s)", browser)
		return header, ua, nil
	case ctx.Err() != nil:
		return "", "", ctx.Err()
	default:
		return "", "", ErrVKSignInCancelled
	}
}

func removeLater(dir string) {
	go func() {
		for i := 0; i < 20; i++ {
			if os.RemoveAll(dir) == nil {
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
	}()
}

// showVKLoginWindow ведёт окно входа на своём OS-потоке (WebView2 требует
// цикл сообщений на одном потоке). ok=false — WebView2 не создался.
func showVKLoginWindow(ctx context.Context, dataDir string) (header, userAgent string, ok bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	defer func() {
		if r := recover(); r != nil {
			log.Printf("[VK Login] WebView2 panic: %v", r)
			header, userAgent, ok = "", "", false
		}
	}()

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		AutoFocus: true,
		DataPath:  dataDir,
		WindowOptions: webview2.WindowOptions{
			Title:  "WgKeyBot — вход в VK (пароль остаётся на странице VK)",
			Width:  vkLoginWinW,
			Height: vkLoginWinH,
			Center: true,
		},
	})
	if w == nil {
		log.Printf("[VK Login] WebView2 unavailable")
		return "", "", false
	}
	wv := coreWebView2Of(w)
	if wv == nil {
		log.Printf("[VK Login] WebView2 cookie store unreachable (go-webview2 internals changed?)")
		w.Destroy()
		w.Run()
		return "", "", false
	}
	defer wv.release()

	// Всё ниже, кроме горутин, — на потоке окна: harvest зовётся через Dispatch,
	// ответы CDP приходят в цикле сообщений.
	var done, asking bool
	finish := func() {
		// Сессия не остаётся в хранилище WebView2: куки — сразу, каталог — когда
		// окно закроется (ForgetVKSignInData).
		if err := callDevTools(wv, "Network.clearBrowserCookies", "{}", func(bool, string) { w.Destroy() }); err != nil {
			log.Printf("[VK Login] %v", err)
			w.Destroy()
		}
	}
	harvest := func() {
		// Только когда VK вернул страницу на сайт: куки бывают уже на id.vk.ru /
		// login.vk.ru, где вход не кончен (vkaccount.SignedInPage).
		if done || asking || !vkaccount.SignedInPage(webViewSource(wv)) {
			return
		}
		asking = true
		err := callDevTools(wv, "Network.getCookies", vkaccount.CookieQuery, func(ok bool, result string) {
			asking = false
			if done || !ok {
				return
			}
			cookies, err := vkaccount.ParseCDPCookies(result)
			if err != nil {
				log.Printf("[VK Login] %v", err)
				return
			}
			if h := vkaccount.CookieHeader(cookies); h != "" {
				done, header = true, h
				// И браузер, с которого VK видел этот вход, пока страница
				// открыта: от имени аккаунта прокси пойдёт им же (proxy
				// vkAccountIdentity, Android 09d1cd83). Не ответил — вход всё
				// равно сохраняется, прокси возьмёт свою идентичность.
				if err := callDevTools(wv, "Runtime.evaluate", vkaccount.UserAgentQuery, func(ok bool, result string) {
					if ok {
						userAgent = vkaccount.ParseCDPUserAgent(result)
					}
					finish()
				}); err != nil {
					log.Printf("[VK Login] %v", err)
					finish()
				}
			}
		})
		if err != nil {
			asking = false
			log.Printf("[VK Login] %v", err)
		}
	}

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		t := time.NewTicker(vkLoginPoll)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				w.Dispatch(harvest)
			case <-ctx.Done():
				w.Destroy()
				return
			case <-stop:
				return
			}
		}
	}()

	bringToForeground(uintptr(w.Window()))
	w.Navigate(vkaccount.StartURL)
	w.Run() // цикл сообщений до закрытия окна
	return header, userAgent, true
}
