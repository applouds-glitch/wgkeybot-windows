package winbridge

import (
	"fmt"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"
)

// Немного COM WebView2 сверх того, что даёт go-webview2: окну входа в VK нужны
// адрес текущей страницы и куки хранилища, а HttpOnly-куки сессии VK
// (remixsid, p) странице не видны — их отдаёт только браузер. CookieManager
// WebView2 — это пять интерфейсов с асинхронным списком; DevTools Protocol
// (CallDevToolsProtocolMethod, есть в базовом ICoreWebView2) — один обработчик
// с JSON: Network.getCookies, Network.clearBrowserCookies, а заодно
// Runtime.evaluate — User-Agent страницы со значением в ответе, чего
// ExecuteScript go-webview2 (Eval) не отдаёт. Он работает и при
// выключенных DevTools (go-webview2 выключает их окну без Debug): AreDevToolsEnabled
// касается только окна инструментов у пользователя.

// Номера методов в таблицах интерфейсов — по порядку WebView2.h, тому же, что
// в iCoreWebView2Vtbl и _ICoreWebView2ControllerVtbl go-webview2 (версия
// закреплена в go.mod; три первых — IUnknown). IID обработчика нужен только
// QueryInterface, а его WebView2 у обработчиков не зовёт: обработчики самой
// go-webview2 на него отвечают S_OK, ничего не отдавая, и работают.
const (
	slotRelease                    = 2
	slotWebViewGetSource           = 4  // ICoreWebView2::get_Source
	slotWebViewCallDevToolsMethod  = 36 // ICoreWebView2::CallDevToolsProtocolMethod
	slotControllerGetCoreWebView2  = 25 // ICoreWebView2Controller::get_CoreWebView2
	hresultENoInterface            = 0x80004002
	devToolsMethodCompletedHandler = "{5C4889F0-5EF6-4C5A-952C-D8F1B92D0574}"
)

// comObject — COM-интерфейс, полученный от WebView2: первое слово объекта —
// таблица методов. Память не Go, сборщик её не трогает.
type comObject struct{ vtbl *[64]uintptr }

// comCall зовёт метод COM. Указатели аргументов (uintptr(unsafe.Pointer(&x)))
// живут и не двигаются до конца вызова — как ComProc.Call go-webview2.
//
//go:uintptrescapes
func comCall(fn uintptr, args ...uintptr) uintptr {
	r, _, _ := syscall.SyscallN(fn, args...)
	return r
}

func hresultFailed(hr uintptr) bool { return int32(uint32(hr)) < 0 }

func (o *comObject) release() {
	if o != nil {
		comCall(o.vtbl[slotRelease], uintptr(unsafe.Pointer(o)))
	}
}

// coreWebView2Of достаёт ICoreWebView2 окна go-webview2 (со своей ссылкой —
// release по окончании). go-webview2 не отдаёт ни браузер окна, ни его
// ICoreWebView2, поэтому *edge.Chromium берётся из неэкспортированного поля
// browser отражением; поменяется библиотека — nil, и окно входа говорит, что
// WebView2 недоступен, а не падает.
func coreWebView2Of(w webview2.WebView) *comObject {
	v := reflect.ValueOf(w)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return nil
	}
	f := v.Elem().FieldByName("browser")
	if !f.IsValid() || !f.CanAddr() {
		return nil
	}
	f = reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
	chromium, ok := f.Interface().(*edge.Chromium)
	if !ok || chromium == nil {
		return nil
	}
	ctrl := chromium.GetController()
	if ctrl == nil {
		return nil
	}
	co := (*comObject)(unsafe.Pointer(ctrl))
	var wv *comObject
	if hr := comCall(co.vtbl[slotControllerGetCoreWebView2], uintptr(unsafe.Pointer(co)), uintptr(unsafe.Pointer(&wv))); hresultFailed(hr) {
		return nil
	}
	return wv
}

// webViewSource — адрес страницы верхнего фрейма (get_Source), "" при ошибке.
// Только на потоке окна.
func webViewSource(wv *comObject) string {
	var p *uint16
	if hr := comCall(wv.vtbl[slotWebViewGetSource], uintptr(unsafe.Pointer(wv)), uintptr(unsafe.Pointer(&p))); hresultFailed(hr) || p == nil {
		return ""
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(p))
	return windows.UTF16PtrToString(p)
}

// devToolsHandler — ICoreWebView2CallDevToolsProtocolMethodCompletedHandler,
// реализованный в Go: WebView2 зовёт Invoke(HRESULT, LPCWSTR json) на потоке
// окна, когда метод CDP выполнился. Объект — память Go, указатель на которую
// держит только WebView2, поэтому живёт он в devToolsLive, пока счётчик
// ссылок COM не упадёт до нуля: WebView2 зовёт Release уже после Invoke.
type devToolsHandler struct {
	vtbl *devToolsHandlerVtbl
	refs atomic.Int32
	done func(ok bool, result string)
}

type devToolsHandlerVtbl struct{ queryInterface, addRef, release, invoke uintptr }

// Колбэки — один раз на процесс: windows.NewCallback не освобождается.
var (
	devToolsVtblOnce sync.Once
	devToolsVtbl     *devToolsHandlerVtbl

	devToolsLiveMu sync.Mutex
	devToolsLive   = map[*devToolsHandler]struct{}{}
)

func (h *devToolsHandler) addRef() uintptr { return uintptr(h.refs.Add(1)) }

func (h *devToolsHandler) release() uintptr {
	n := h.refs.Add(-1)
	if n == 0 {
		devToolsLiveMu.Lock()
		delete(devToolsLive, h)
		devToolsLiveMu.Unlock()
	}
	return uintptr(n)
}

func devToolsHandlerTable() *devToolsHandlerVtbl {
	devToolsVtblOnce.Do(func() {
		iidUnknown := windows.GUID{Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
		iidHandler, _ := windows.GUIDFromString(devToolsMethodCompletedHandler)
		devToolsVtbl = &devToolsHandlerVtbl{
			queryInterface: windows.NewCallback(func(this *devToolsHandler, riid *windows.GUID, out *uintptr) uintptr {
				if riid != nil && (*riid == iidUnknown || *riid == iidHandler) {
					*out = uintptr(unsafe.Pointer(this))
					return 0
				}
				*out = 0
				return hresultENoInterface
			}),
			addRef:  windows.NewCallback(func(this *devToolsHandler) uintptr { return this.addRef() }),
			release: windows.NewCallback(func(this *devToolsHandler) uintptr { return this.release() }),
			invoke: windows.NewCallback(func(this *devToolsHandler, hr uintptr, result *uint16) uintptr {
				// Один ответ на вызов: повтор (если бы он был) не зовёт done дважды.
				if done := this.done; done != nil {
					this.done = nil
					var json string
					if result != nil {
						json = windows.UTF16PtrToString(result)
					}
					done(!hresultFailed(hr), json)
				}
				return 0
			}),
		}
	})
	return devToolsVtbl
}

// callDevTools вызывает метод DevTools Protocol; done — на потоке окна, когда
// он выполнится. Звать только на потоке окна (WebView.Dispatch).
func callDevTools(wv *comObject, method, params string, done func(ok bool, result string)) error {
	h := &devToolsHandler{vtbl: devToolsHandlerTable(), done: done}
	m, err := windows.UTF16PtrFromString(method)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(params)
	if err != nil {
		return err
	}
	// Своя ссылка на время вызова: WebView2 берёт свою (AddRef), если
	// примет вызов, и отпускает её после Invoke.
	h.refs.Store(1)
	devToolsLiveMu.Lock()
	devToolsLive[h] = struct{}{}
	devToolsLiveMu.Unlock()
	hr := comCall(wv.vtbl[slotWebViewCallDevToolsMethod], uintptr(unsafe.Pointer(wv)),
		uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(h)))
	runtime.KeepAlive(m)
	runtime.KeepAlive(p)
	h.release()
	if hresultFailed(hr) {
		return fmt.Errorf("CallDevToolsProtocolMethod(%s): HRESULT 0x%08X", method, uint32(hr))
	}
	return nil
}
