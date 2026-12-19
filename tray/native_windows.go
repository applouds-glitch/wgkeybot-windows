//go:build windows

package tray

import (
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A small Win32 host shared by the dashboard and token dialog. Callers own a
// locked OS thread; only PostMessage may be used from another goroutine.
const (
	nativeClass     = "WgKeyBot.NativeWindow"
	wmClose         = 0x0010
	wmCommand       = 0x0111
	wmTimer         = 0x0113
	wmShowDashboard = 0x8001
	wmDispose       = 0x8002
	wsTabstop       = 0x00010000
	wsGroup         = 0x00020000
	bsPushbutton    = 0
	bsCheckbox      = 2
	bsRadiobutton   = 4
	bsGroupbox      = 7
)

var (
	pCreateWindow     = user32dll.NewProc("CreateWindowExW")
	pDefWindowProc    = user32dll.NewProc("DefWindowProcW")
	pDestroyWindow    = user32dll.NewProc("DestroyWindow")
	pSendMessage      = user32dll.NewProc("SendMessageW")
	pPostMessage      = user32dll.NewProc("PostMessageW")
	pShowWindow       = user32dll.NewProc("ShowWindow")
	pSetForeground    = user32dll.NewProc("SetForegroundWindow")
	pSetFocus         = user32dll.NewProc("SetFocus")
	pEnableWindow     = user32dll.NewProc("EnableWindow")
	pGetMessage       = user32dll.NewProc("GetMessageW")
	pTranslateMessage = user32dll.NewProc("TranslateMessage")
	pDispatchMessage  = user32dll.NewProc("DispatchMessageW")
	pIsDialogMessage  = user32dll.NewProc("IsDialogMessageW")
	pPostQuitMessage  = user32dll.NewProc("PostQuitMessage")
	pSetWindowText    = user32dll.NewProc("SetWindowTextW")
	pGetWindowText    = user32dll.NewProc("GetWindowTextW")
	pSetWindowPos     = user32dll.NewProc("SetWindowPos")
	pMoveWindow       = user32dll.NewProc("MoveWindow")
	pGetDPI           = user32dll.NewProc("GetDpiForWindow")
	pAdjustWindowRect = user32dll.NewProc("AdjustWindowRectExForDpi")
	pSetTimer         = user32dll.NewProc("SetTimer")
	pKillTimer        = user32dll.NewProc("KillTimer")
	gdi32dll          = windows.NewLazySystemDLL("gdi32.dll")
	pCreateFont       = gdi32dll.NewProc("CreateFontW")
	pDeleteObject     = gdi32dll.NewProc("DeleteObject")
	nativeWindows     sync.Map // HWND -> *nativeWindow; window data stays on its UI thread.
	nativeRegister    sync.Once
	nativeRegisterErr error
)

type nativeRect struct{ Left, Top, Right, Bottom int32 }
type nativeMessage struct {
	Window         uintptr
	Message        uint32
	WParam, LParam uintptr
	Time           uint32
	X, Y           int32
	Private        uint32
}
type nativeWindowClass struct {
	Size, Style                        uint32
	Proc                               uintptr
	ClassExtra, WindowExtra            int32
	Instance, Icon, Cursor, Background uintptr
	MenuName, ClassName                *uint16
	SmallIcon                          uintptr
}
type nativeControl struct {
	hwnd                uintptr
	x, y, width, height int
	font                int
	text                string
	hidden              bool
	w                   *nativeWindow
	kind                controlKind
	tone                tone
	// variant — вид кнопки (variantPrimary…); def — кнопка по умолчанию.
	variant int
	def     bool
	// big — кнопка с крупной подписью (главное действие окна).
	big bool
	// checked — состояние флажка и переключателя: их рисует окно, и
	// BM_SETCHECK у таких кнопок ничего не хранит.
	checked   bool
	multiline bool
	// items — строки списка; numbered — перед каждой её номер.
	items    []string
	numbered bool
}
type nativeWindow struct {
	hwnd     uintptr
	dpi      int
	style    uintptr
	controls []*nativeControl
	fonts    [fontCount]uintptr
	command  func(int)
	selected func(int) // a list's line was picked by the user
	// activated — двойной щелчок по строке списка.
	activated func(int)
	// hover — элемент под курсором (кнопка, переключатель, флажок), 0 — нет;
	// pokes — сколько ещё быстрых опросов после действия пользователя.
	hover uintptr
	pokes int
	tick  func()
	close func()
	err   error
}

func nativeString(s string) *uint16 {
	// Strings from configs may contain NUL; Windows strings cannot.
	runes := []rune(s)
	for i, r := range runes {
		if r == 0 {
			runes[i] = ' '
		}
	}
	p, _ := windows.UTF16PtrFromString(string(runes))
	return p
}

func nativeWndProc(hwnd uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	if value, ok := nativeWindows.Load(hwnd); ok {
		w := value.(*nativeWindow)
		switch msg {
		case wmCommand:
			if wparam>>16 == 0 && w.command != nil {
				w.command(int(wparam & 0xffff))
				w.poke()
			}
			// LBN_DBLCLK: двойной щелчок по строке списка.
			if wparam>>16 == 2 && lparam != 0 && w.activated != nil {
				if c := w.find(lparam); c != nil && c.kind == kindList {
					w.activated(int(wparam & 0xffff))
					w.poke()
				}
			}
			// CBN_SELCHANGE: the user picked a line of a drop-down list. An
			// accelerator has the same code 1, but no control (LPARAM 0).
			if wparam>>16 == 1 && lparam != 0 && w.selected != nil {
				w.selected(int(wparam & 0xffff))
				w.poke()
			}
			// EN_SETFOCUS, EN_KILLFOCUS: рамка поля меняет цвет.
			if code := wparam >> 16; (code == 0x0100 || code == 0x0200) && lparam != 0 {
				w.invalidate()
			}
			return 0
		case 0x0014: // WM_ERASEBKGND
			w.paintBackground(wparam)
			return 1
		case 0x0133, 0x0134, 0x0135, 0x0138: // WM_CTLCOLOREDIT, LISTBOX, BTN, STATIC
			return w.ctlColor(wparam, lparam)
		case 0x002b: // WM_DRAWITEM
			var d drawItem
			pRtlMoveMemory.Call(uintptr(unsafe.Pointer(&d)), lparam, unsafe.Sizeof(d))
			w.draw(&d)
			return 1
		case 0x002c: // WM_MEASUREITEM: высота строки списка
			var m measureItem
			pRtlMoveMemory.Call(uintptr(unsafe.Pointer(&m)), lparam, unsafe.Sizeof(m))
			m.ItemHeight = uint32(w.scale(listRowHeight))
			pRtlMoveMemory.Call(lparam, uintptr(unsafe.Pointer(&m)), unsafe.Sizeof(m))
			return 1
		case wmTimer:
			switch wparam {
			case timerHover:
				w.checkHover()
				return 0
			case timerPoke:
				if w.pokes--; w.pokes <= 0 {
					pKillTimer.Call(hwnd, timerPoke)
				}
			}
			if w.tick != nil {
				w.tick()
			}
			return 0
		case 0x0020: // WM_SETCURSOR: курсор над окном или его элементом
			if w.setHover(wparam) {
				return 1
			}
		case wmClose:
			if w.close != nil {
				w.close()
			} else {
				pDestroyWindow.Call(hwnd)
			}
			return 0
		case wmShowDashboard:
			w.show()
			return 0
		case wmDispose:
			pDestroyWindow.Call(hwnd)
			return 0
		case 0x0002: // WM_DESTROY
			pKillTimer.Call(hwnd, 1)
			pKillTimer.Call(hwnd, timerPoke)
			pKillTimer.Call(hwnd, timerHover)
			pPostQuitMessage.Call(0)
			return 0
		case 0x02e0: // WM_DPICHANGED
			w.dpi = int(wparam & 0xffff)
			w.updateFonts()
			w.setSeasonIcon()
			// LPARAM points to a RECT owned by User32 for this callback. Copy it
			// through the native API instead of keeping an integer-derived Go pointer.
			var r nativeRect
			pRtlMoveMemory.Call(uintptr(unsafe.Pointer(&r)), lparam, unsafe.Sizeof(r))
			pSetWindowPos.Call(hwnd, 0, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), 0x14)
			w.layout()
			return 0
		}
	}
	r, _, _ := pDefWindowProc.Call(hwnd, uintptr(msg), wparam, lparam)
	return r
}

func newNativeWindow(title string, width, height int, owner uintptr) (*nativeWindow, error) {
	instance, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW").Call(0)
	themeInit()
	nativeRegister.Do(func() {
		windows.NewLazySystemDLL("comctl32.dll").NewProc("InitCommonControls").Call()
		cursor, _, _ := user32dll.NewProc("LoadCursorW").Call(0, 32512)
		// With a manifest, goversioninfo assigns icon group ID 2 (manifest ID 1).
		icon, _, _ := user32dll.NewProc("LoadIconW").Call(instance, 2)
		wc := nativeWindowClass{Proc: windows.NewCallback(nativeWndProc), Instance: instance,
			Icon: icon, SmallIcon: icon, Cursor: cursor, Background: brushBg, ClassName: nativeString(nativeClass)}
		wc.Size = uint32(unsafe.Sizeof(wc))
		r, _, err := user32dll.NewProc("RegisterClassExW").Call(uintptr(unsafe.Pointer(&wc)))
		if r == 0 {
			nativeRegisterErr = fmt.Errorf("RegisterClassExW: %w", err)
		}
	})
	if nativeRegisterErr != nil {
		return nil, nativeRegisterErr
	}
	// WS_CLIPCHILDREN: the window paints its whole background itself, group
	// frames included (paintBackground), and must not paint over its controls.
	const style = 0x00c80000 | 0x00020000 | 0x02000000 // caption, system menu, minimize, clip children
	hwnd, _, err := pCreateWindow.Call(0, uintptr(unsafe.Pointer(nativeString(nativeClass))), uintptr(unsafe.Pointer(nativeString(title))),
		style, 0x80000000, 0x80000000, uintptr(width), uintptr(height), owner, 0, instance, 0)
	if hwnd == 0 {
		return nil, fmt.Errorf("CreateWindowExW: %w", err)
	}
	dpi, _, _ := pGetDPI.Call(hwnd)
	if dpi == 0 {
		dpi = 96
	}
	w := &nativeWindow{hwnd: hwnd, dpi: int(dpi), style: style}
	nativeWindows.Store(hwnd, w)
	darkFrame(hwnd)
	w.updateFonts()
	w.setSeasonIcon()
	r := nativeRect{Right: int32(w.scale(width)), Bottom: int32(w.scale(height))}
	pAdjustWindowRect.Call(uintptr(unsafe.Pointer(&r)), style, 0, 0, dpi)
	// Center on the monitor containing the newly created window.
	monitor, _, _ := user32dll.NewProc("MonitorFromWindow").Call(hwnd, 2)
	mi := struct {
		Size          uint32
		Monitor, Work nativeRect
		Flags         uint32
	}{}
	mi.Size = uint32(unsafe.Sizeof(mi))
	if ok, _, _ := user32dll.NewProc("GetMonitorInfoW").Call(monitor, uintptr(unsafe.Pointer(&mi))); ok != 0 {
		x := mi.Work.Left + (mi.Work.Right-mi.Work.Left-(r.Right-r.Left))/2
		y := mi.Work.Top + (mi.Work.Bottom-mi.Work.Top-(r.Bottom-r.Top))/2
		pSetWindowPos.Call(hwnd, 0, uintptr(x), uintptr(y), uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), 0x14)
	}
	return w, nil
}

func (w *nativeWindow) scale(v int) int { return v * w.dpi / 96 }

// Таймеры окна: 1 — опрос состояния (его ставит владелец окна).
const (
	timerPoke  = 2
	timerHover = 3
)

// poke ускоряет опрос на полсекунды: после действия пользователя окно
// показывает его итог сразу, а не со следующим обычным опросом.
func (w *nativeWindow) poke() {
	if w.tick == nil {
		return
	}
	w.pokes = 6
	pSetTimer.Call(w.hwnd, timerPoke, 90, 0)
}

// setHover отмечает элемент под курсором и говорит, поставлен ли курсор-рука
// (тогда WM_SETCURSOR обработан).
func (w *nativeWindow) setHover(under uintptr) bool {
	hot := uintptr(0)
	if c := w.find(under); c != nil && (c.kind == kindPush || c.kind == kindRadio || c.kind == kindCheck) {
		if enabled, _, _ := pIsWindowEnabled.Call(under); enabled != 0 {
			hot = under
		}
	}
	if hot != w.hover {
		old := w.hover
		w.hover = hot
		if old != 0 {
			pInvalidateRect.Call(old, 0, 0)
		}
		if hot != 0 {
			pInvalidateRect.Call(hot, 0, 0)
			// Ушёл ли курсор за окно, сообщений не будет: смотрит таймер.
			pSetTimer.Call(w.hwnd, timerHover, 120, 0)
		} else {
			pKillTimer.Call(w.hwnd, timerHover)
		}
	}
	if hot == 0 {
		return false
	}
	themeHand.Do(func() { handCursor, _, _ = pLoadCursor.Call(0, 32649) }) // IDC_HAND
	pSetCursor.Call(handCursor)
	return true
}

// checkHover снимает отметку, когда курсор ушёл с элемента мимо окна.
func (w *nativeWindow) checkHover() {
	if w.hover == 0 {
		pKillTimer.Call(w.hwnd, timerHover)
		return
	}
	var pt struct{ X, Y int32 }
	var r nativeRect
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pGetWindowRect.Call(w.hover, uintptr(unsafe.Pointer(&r)))
	if pt.X < r.Left || pt.X >= r.Right || pt.Y < r.Top || pt.Y >= r.Bottom {
		w.setHover(0)
	}
}

func (w *nativeWindow) updateFonts() {
	old := w.fonts
	for i, f := range []struct {
		size, weight int
		mono         bool
	}{fontBody: {14, 400, false}, fontTitle: {22, 700, true}, fontValue: {18, 700, true},
		fontMono: {13, 400, true}, fontCaption: {12, 400, true}} {
		face := "Segoe UI"
		if f.mono {
			face = monoFaceName
		}
		w.fonts[i], _, _ = pCreateFont.Call(uintptr(-w.scale(f.size)), 0, 0, 0, uintptr(f.weight), 0, 0, 0, 1, 0, 0, 5, 0,
			uintptr(unsafe.Pointer(nativeString(face))))
	}
	for _, c := range w.controls {
		if c.hwnd == 0 {
			continue
		}
		pSendMessage.Call(c.hwnd, 0x0030, w.fonts[c.font], 1)
		if c.kind == kindList {
			pSendMessage.Call(c.hwnd, 0x01a0, 0, uintptr(w.scale(listRowHeight))) // LB_SETITEMHEIGHT
		}
	}
	for _, font := range old {
		if font != 0 {
			pDeleteObject.Call(font)
		}
	}
}

// add ставит в окно элемент класса class. Кнопки всех видов рисует само окно
// (theme_windows.go): вид берётся из стиля, как его задал бы обычный BUTTON.
// Рамка группы (bsGroupbox) — не окно вовсе: её рисует фон.
func (w *nativeWindow) add(class, text string, style uintptr, id, x, y, width, height, font int) *nativeControl {
	c := &nativeControl{x: x, y: y, width: width, height: height, font: font, text: text, w: w, kind: kindOther}
	switch strings.ToUpper(class) {
	case "STATIC":
		c.kind = kindLabel
	case "EDIT":
		c.kind, c.font = kindEdit, fontMono
		c.multiline = style&0x0004 != 0
		style &^= 0x00800000 // WS_BORDER: рамку рисует фон
	case "LISTBOX":
		c.kind, c.font = kindList, fontMono
		// LBS_NOTIFY, OWNERDRAWFIXED, HASSTRINGS, NOINTEGRALHEIGHT, WS_VSCROLL.
		style = style&^0x00800000 | 0x0001 | 0x0010 | 0x0040 | 0x0100 | 0x00200000
	case "BUTTON":
		c.font = fontMono
		switch style & 0xf {
		case bsGroupbox:
			c.kind = kindPanel
			w.controls = append(w.controls, c)
			return c
		case bsCheckbox, 3:
			c.kind = kindCheck
		case bsRadiobutton, 9:
			c.kind = kindRadio
		default:
			c.kind, c.def = kindPush, style&0xf == 1
		}
		style = style&^0xf | 0xb // BS_OWNERDRAW
	}
	w.controls = append(w.controls, c)
	px, py, pw, ph := w.place(c)
	c.hwnd, _, _ = pCreateWindow.Call(0, uintptr(unsafe.Pointer(nativeString(class))), uintptr(unsafe.Pointer(nativeString(text))),
		0x50000000|style, uintptr(px), uintptr(py), uintptr(pw), uintptr(ph), w.hwnd, uintptr(id), 0, 0)
	if c.hwnd == 0 {
		w.err = fmt.Errorf("не удалось создать элемент %s", class)
	}
	pSendMessage.Call(c.hwnd, 0x0030, w.fonts[c.font], 1) // WM_SETFONT
	if c.kind == kindEdit || c.kind == kindList {
		darkScrollbars(c.hwnd)
	}
	return c
}

func (w *nativeWindow) label(text string, x, y, width, height, font int) *nativeControl {
	return w.add("STATIC", text, 0x80, 0, x, y, width, height, font) // SS_NOPREFIX
}

func (w *nativeWindow) layout() {
	for _, c := range w.controls {
		if c.hwnd == 0 {
			continue
		}
		x, y, cx, cy := w.place(c)
		pMoveWindow.Call(c.hwnd, uintptr(x), uintptr(y), uintptr(cx), uintptr(cy), 1)
	}
	w.invalidate()
}

// resize gives the window a new client size (in 96-dpi units), where it stands.
func (w *nativeWindow) resize(width, height int) {
	r := nativeRect{Right: int32(w.scale(width)), Bottom: int32(w.scale(height))}
	pAdjustWindowRect.Call(uintptr(unsafe.Pointer(&r)), w.style, 0, 0, uintptr(w.dpi))
	pSetWindowPos.Call(w.hwnd, 0, 0, 0, uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), 0x16) // NOMOVE|NOZORDER|NOACTIVATE
}

func (w *nativeWindow) show() {
	pShowWindow.Call(w.hwnd, 9) // SW_RESTORE also reveals a window hidden to tray.
	pSetForeground.Call(w.hwnd)
	if w.tick != nil {
		w.tick()
	}
}

func (w *nativeWindow) dispose() {
	pDestroyWindow.Call(w.hwnd)
	nativeWindows.Delete(w.hwnd)
	for _, font := range w.fonts {
		if font != 0 {
			pDeleteObject.Call(font)
		}
	}
}

func (w *nativeWindow) run() error {
	if w.err != nil {
		return w.err
	}
	w.show()
	var msg nativeMessage
	for {
		r, _, err := pGetMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) == -1 {
			return fmt.Errorf("GetMessageW: %w", err)
		}
		if r == 0 {
			return nil
		}
		// Enter на кнопке нажимает её: кнопка, которую рисует окно, сама себя
		// кнопкой по умолчанию не объявляет, и диалог послал бы IDOK.
		if msg.Message == 0x0100 && msg.WParam == 0x0d {
			focus, _, _ := pGetFocus.Call()
			if c := w.find(focus); c != nil && c.kind == kindPush {
				pSendMessage.Call(focus, 0x00f5, 0, 0) // BM_CLICK
				continue
			}
		}
		if handled, _, _ := pIsDialogMessage.Call(w.hwnd, uintptr(unsafe.Pointer(&msg))); handled == 0 {
			pTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			pDispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
		}
	}
}

func (c *nativeControl) setText(text string) {
	if c.text == text {
		return
	}
	c.text = text
	if c.hwnd == 0 {
		c.w.invalidate()
		return
	}
	pSetWindowText.Call(c.hwnd, uintptr(unsafe.Pointer(nativeString(text))))
	pInvalidateRect.Call(c.hwnd, 0, 1)
}
func (c *nativeControl) enable(enabled bool) {
	if c.hwnd == 0 {
		return
	}
	var v uintptr
	if enabled {
		v = 1
	}
	pEnableWindow.Call(c.hwnd, v)
}
func (c *nativeControl) check(checked bool) {
	if c.checked == checked {
		return
	}
	c.checked = checked
	if c.hwnd != 0 {
		pInvalidateRect.Call(c.hwnd, 0, 1)
	}
}

// setVariant меняет вид кнопки.
func (c *nativeControl) setVariant(v int) {
	if c.variant == v {
		return
	}
	c.variant = v
	if c.hwnd != 0 {
		pInvalidateRect.Call(c.hwnd, 0, 1)
	}
}

// setTone меняет цвет текста подписи.
func (c *nativeControl) setTone(t tone) {
	if c.tone == t {
		return
	}
	c.tone = t
	if c.hwnd != 0 {
		pInvalidateRect.Call(c.hwnd, 0, 1)
	}
}

func (c *nativeControl) show(visible bool) {
	if c.hidden == !visible {
		return
	}
	c.hidden = !visible
	if c.hwnd != 0 {
		var v uintptr
		if visible {
			v = 4 // SW_SHOWNOACTIVATE
		}
		pShowWindow.Call(c.hwnd, v)
	}
	// Рамку элемента рисует фон окна.
	c.w.invalidate()
}

// setItems fills a list and marks line selected (-1: none).
func (c *nativeControl) setItems(items []string, selected int) {
	c.items = items
	pSendMessage.Call(c.hwnd, 0x0184, 0, 0) // LB_RESETCONTENT
	for _, item := range items {
		pSendMessage.Call(c.hwnd, 0x0180, 0, uintptr(unsafe.Pointer(nativeString(item)))) // LB_ADDSTRING
	}
	pSendMessage.Call(c.hwnd, 0x0186, uintptr(selected), 0) // LB_SETCURSEL
}

// selection is the line of a list that is chosen, -1 for none.
func (c *nativeControl) selection() int {
	r, _, _ := pSendMessage.Call(c.hwnd, 0x0188, 0, 0) // LB_GETCURSEL
	return int(int32(r))
}

// FocusWindow brings the existing instance's dashboard back from the tray.
func FocusWindow() bool {
	hwnd, _, _ := pFindWindowW.Call(uintptr(unsafe.Pointer(nativeString(nativeClass))), uintptr(unsafe.Pointer(nativeString("WgKeyBot"))))
	if hwnd == 0 {
		return false
	}
	pSetForeground.Call(hwnd)
	pPostMessage.Call(hwnd, wmShowDashboard, 0, 0)
	return true
}
