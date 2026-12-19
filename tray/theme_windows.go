//go:build windows

package tray

import (
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Вид окон приложения: тёмный, в цветах его иконки (assets/glyph.go), с
// моноширинными показаниями. Кнопки, переключатели, флажки и строки списка
// рисует само окно (WM_DRAWITEM); рамки групп и полей ввода — оно же, по
// своему фону (WM_ERASEBKGND). Системными остаются только поля ввода и
// полосы прокрутки.

// rgb — COLORREF.
func rgb(r, g, b uintptr) uintptr { return r | g<<8 | b<<16 }

var (
	colBg         = rgb(0x0A, 0x14, 0x1D)
	colField      = rgb(0x0D, 0x1A, 0x25)
	colLine       = rgb(0x1E, 0x34, 0x46)
	colLineStrong = rgb(0x33, 0x53, 0x6B)
	colText       = rgb(0xE5, 0xF4, 0xFA)
	colDim        = rgb(0x8C, 0xA3, 0xB5)
	// colMuted — второстепенный текст, который всё же читают: не ниже 4.5:1
	// к фону. colFaint — только выключенное.
	colMuted     = rgb(0x7A, 0x93, 0xA7)
	colFaint     = rgb(0x5A, 0x73, 0x88)
	colAqua      = rgb(0x58, 0xEB, 0xD5)
	colAquaTint  = rgb(0x0F, 0x2C, 0x33)
	colGreen     = rgb(0x55, 0xE0, 0xAC)
	colGreenTint = rgb(0x0E, 0x2B, 0x26)
	colGreenHot  = rgb(0x7D, 0xEB, 0xC2)
	colAquaHot   = rgb(0x86, 0xF2, 0xE2)
	colAmber     = rgb(0xFF, 0xCD, 0x66)
	colCoral     = rgb(0xFF, 0x7A, 0x5C)
	colCoralTint = rgb(0x2C, 0x18, 0x17)
	colPress     = rgb(0x16, 0x2D, 0x3F)
	colHover     = rgb(0x10, 0x20, 0x2D)
	colAmberTint = rgb(0x2B, 0x24, 0x14)
)

// tone — цвет текста подписи.
type tone int

const (
	toneText tone = iota
	toneDim
	toneAqua
	toneGreen
	toneAmber
	toneCoral
)

func (t tone) color() uintptr {
	switch t {
	case toneDim:
		return colDim
	case toneAqua:
		return colAqua
	case toneGreen:
		return colGreen
	case toneAmber:
		return colAmber
	case toneCoral:
		return colCoral
	}
	return colText
}

// controlKind — что за элемент и кто его рисует.
type controlKind int

const (
	kindLabel controlKind = iota
	kindEdit
	kindList  // LISTBOX: строки рисует окно
	kindPush  // кнопка
	kindCheck // флажок
	kindRadio // переключатель: плашка, выбранная — в акцентной рамке
	kindPanel // рамка группы с подписью: не окно, рисуется по фону
	kindOther
)

// Вид кнопки.
const (
	variantPlain   = iota
	variantPrimary // главное действие: зелёная
	variantDanger  // коралловая
	variantAccent  // аква: главное действие, которое ещё не «подключить»
	variantWarn    // янтарная: отмена идущего
)

// Шрифты окна (nativeWindow.fonts): номера, которые знают вызывающие.
const (
	fontBody    = iota // Segoe UI 14: предложения
	fontTitle          // моноширинный 22, жирный
	fontValue          // моноширинный 18, жирный: показания и состояние
	fontMono           // моноширинный 13: кнопки, поля, списки
	fontCaption        // моноширинный 11: подписи
	fontCount
)

var (
	uxthemedll        = windows.NewLazySystemDLL("uxtheme.dll")
	dwmapidll         = windows.NewLazySystemDLL("dwmapi.dll")
	pSetWindowTheme   = uxthemedll.NewProc("SetWindowTheme")
	pDwmSetAttribute  = dwmapidll.NewProc("DwmSetWindowAttribute")
	pSetTextColor     = gdi32dll.NewProc("SetTextColor")
	pSetBkColor       = gdi32dll.NewProc("SetBkColor")
	pSetBkMode        = gdi32dll.NewProc("SetBkMode")
	pSelectObject     = gdi32dll.NewProc("SelectObject")
	pExtTextOut       = gdi32dll.NewProc("ExtTextOutW")
	pCreateSolidBrush = gdi32dll.NewProc("CreateSolidBrush")
	pGetTextFace      = gdi32dll.NewProc("GetTextFaceW")
	pDrawText         = user32dll.NewProc("DrawTextW")
	pGetClientRect    = user32dll.NewProc("GetClientRect")
	pInvalidateRect   = user32dll.NewProc("InvalidateRect")
	pGetFocus         = user32dll.NewProc("GetFocus")
	pIsWindowEnabled  = user32dll.NewProc("IsWindowEnabled")
	pGetDC            = user32dll.NewProc("GetDC")
	pReleaseDC        = user32dll.NewProc("ReleaseDC")
	pRtlMoveMemory    = windows.NewLazySystemDLL("ntdll.dll").NewProc("RtlMoveMemory")
	pLoadCursor       = user32dll.NewProc("LoadCursorW")
	pSetCursor        = user32dll.NewProc("SetCursor")
	pGetCursorPos     = user32dll.NewProc("GetCursorPos")
	pGetWindowRect    = user32dll.NewProc("GetWindowRect")
	themeHand         sync.Once
	handCursor        uintptr

	themeOnce sync.Once
	// Кисти фона окна и поля: их ждут WM_CTLCOLOR*. Живут до выхода.
	brushBg, brushField uintptr
	monoFaceName        string
)

// themeInit создаёт кисти и выбирает моноширинный шрифт: Cascadia Mono, где
// он есть (Windows 11, Windows Terminal), иначе Consolas.
func themeInit() {
	themeOnce.Do(func() {
		brushBg, _, _ = pCreateSolidBrush.Call(colBg)
		brushField, _, _ = pCreateSolidBrush.Call(colField)
		monoFaceName = "Consolas"
		const want = "Cascadia Mono"
		hdc, _, _ := pGetDC.Call(0)
		if hdc == 0 {
			return
		}
		defer pReleaseDC.Call(0, hdc)
		font, _, _ := pCreateFont.Call(^uintptr(13), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(nativeString(want))))
		if font == 0 {
			return
		}
		old, _, _ := pSelectObject.Call(hdc, font)
		var face [64]uint16
		pGetTextFace.Call(hdc, uintptr(len(face)), uintptr(unsafe.Pointer(&face[0])))
		pSelectObject.Call(hdc, old)
		pDeleteObject.Call(font)
		if windows.UTF16ToString(face[:]) == want {
			monoFaceName = want
		}
	})
}

// motionAllowed — можно ли окну двигаться: false, если в Windows выключены
// анимации (Параметры → Специальные возможности → Визуальные эффекты).
func motionAllowed() bool {
	var on uint32 = 1
	user32dll.NewProc("SystemParametersInfoW").Call(0x1042, 0, uintptr(unsafe.Pointer(&on)), 0) // SPI_GETCLIENTAREAANIMATION
	return on != 0
}

// darkFrame красит заголовок окна под его фон (Windows 11; на Windows 10 —
// просто тёмный заголовок; где нет и его, вызовы ничего не делают).
func darkFrame(hwnd uintptr) {
	set := func(attr uintptr, value uint32) {
		pDwmSetAttribute.Call(hwnd, attr, uintptr(unsafe.Pointer(&value)), 4)
	}
	set(20, 1)               // DWMWA_USE_IMMERSIVE_DARK_MODE
	set(34, uint32(colLine)) // DWMWA_BORDER_COLOR
	set(35, uint32(colBg))   // DWMWA_CAPTION_COLOR
	set(36, uint32(colText)) // DWMWA_TEXT_COLOR
}

// darkScrollbars просит у темы тёмные полосы прокрутки.
func darkScrollbars(hwnd uintptr) {
	pSetWindowTheme.Call(hwnd, uintptr(unsafe.Pointer(nativeString("DarkMode_Explorer"))), 0)
}

// drawItem — DRAWITEMSTRUCT.
type drawItem struct {
	CtlType, CtlID, ItemID, ItemAction, ItemState uint32
	Item, DC                                      uintptr
	Rect                                          nativeRect
	ItemData                                      uintptr
}

// measureItem — MEASUREITEMSTRUCT.
type measureItem struct {
	CtlType, CtlID, ItemID, ItemWidth, ItemHeight uint32
	ItemData                                      uintptr
}

const (
	odsSelected = 0x0001
	odsDisabled = 0x0004
	odsFocus    = 0x0010
	// odsNoFocusRect — Windows прячет признаки фокуса, пока пользователь не
	// взялся за клавиатуру.
	odsNoFocusRect = 0x0200

	dtCenter      = 0x0001
	dtVCenter     = 0x0004
	dtSingleLine  = 0x0020
	dtNoPrefix    = 0x0800
	dtEndEllipsis = 0x8000
	dtHidePrefix  = 0x00100000

	// listRowHeight — высота строки списка, в единицах 96 dpi.
	listRowHeight = 26
)

func fillRect(hdc uintptr, r nativeRect, color uintptr) {
	if r.Right <= r.Left || r.Bottom <= r.Top {
		return
	}
	pSetBkColor.Call(hdc, color)
	pExtTextOut.Call(hdc, 0, 0, 2, uintptr(unsafe.Pointer(&r)), 0, 0, 0) // ETO_OPAQUE
}

// frameRect — рамка в один пиксель по краю r.
func frameRect(hdc uintptr, r nativeRect, color uintptr) {
	fillRect(hdc, nativeRect{r.Left, r.Top, r.Right, r.Top + 1}, color)
	fillRect(hdc, nativeRect{r.Left, r.Bottom - 1, r.Right, r.Bottom}, color)
	fillRect(hdc, nativeRect{r.Left, r.Top, r.Left + 1, r.Bottom}, color)
	fillRect(hdc, nativeRect{r.Right - 1, r.Top, r.Right, r.Bottom}, color)
}

// padRect — r без d пикселей слева и справа: место подписи кнопки. По высоте
// не сужается: у строки в невысокой кнопке иначе срезаются нижние выносные.
func padRect(r nativeRect, d int32) nativeRect {
	return nativeRect{r.Left + d, r.Top, r.Right - d, r.Bottom}
}

func insetRect(r nativeRect, d int32) nativeRect {
	return nativeRect{r.Left + d, r.Top + d, r.Right - d, r.Bottom - d}
}

func (w *nativeWindow) drawText(hdc uintptr, text string, r nativeRect, font int, color, flags uintptr) {
	if text == "" {
		return
	}
	old, _, _ := pSelectObject.Call(hdc, w.fonts[font])
	pSetBkMode.Call(hdc, 1) // TRANSPARENT
	pSetTextColor.Call(hdc, color)
	pDrawText.Call(hdc, uintptr(unsafe.Pointer(nativeString(text))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), flags)
	pSelectObject.Call(hdc, old)
}

// find — элемент окна по его HWND.
func (w *nativeWindow) find(hwnd uintptr) *nativeControl {
	if hwnd == 0 {
		return nil
	}
	for _, c := range w.controls {
		if c.hwnd == hwnd {
			return c
		}
	}
	return nil
}

// frameOf — место элемента в окне, как его задал вызывающий, в пикселях.
func (w *nativeWindow) frameOf(c *nativeControl) nativeRect {
	return nativeRect{int32(w.scale(c.x)), int32(w.scale(c.y)), int32(w.scale(c.x + c.width)), int32(w.scale(c.y + c.height))}
}

// place — где стоит окно элемента: поле ввода и список — внутри своей рамки,
// которую рисует paintBackground; текст однострочного поля — по её середине.
func (w *nativeWindow) place(c *nativeControl) (x, y, cx, cy int) {
	x, y, cx, cy = w.scale(c.x), w.scale(c.y), w.scale(c.width), w.scale(c.height)
	switch c.kind {
	case kindEdit:
		if c.multiline {
			return x + w.scale(8), y + w.scale(6), cx - w.scale(10), cy - w.scale(12)
		}
		line := w.scale(18)
		return x + w.scale(8), y + (cy-line)/2, cx - w.scale(16), line
	case kindList:
		return x + 1, y + 1, cx - 2, cy - 2
	}
	return
}

func (w *nativeWindow) invalidate() { pInvalidateRect.Call(w.hwnd, 0, 1) }

// paintBackground — фон окна, рамки групп с подписями и рамки полей.
func (w *nativeWindow) paintBackground(hdc uintptr) {
	var client nativeRect
	pGetClientRect.Call(w.hwnd, uintptr(unsafe.Pointer(&client)))
	fillRect(hdc, client, colBg)
	focus, _, _ := pGetFocus.Call()
	for _, c := range w.controls {
		if c.hidden {
			continue
		}
		r := w.frameOf(c)
		switch c.kind {
		case kindPanel:
			frameRect(hdc, r, colLine)
			if c.text == "" {
				continue
			}
			// Подпись разрывает верхнюю линию рамки.
			caption := " " + strings.ToUpper(c.text) + " "
			h := int32(w.scale(16))
			cr := nativeRect{r.Left + int32(w.scale(12)), r.Top - h/2, r.Right - int32(w.scale(12)), r.Top - h/2 + h}
			old, _, _ := pSelectObject.Call(hdc, w.fonts[fontCaption])
			pSetBkMode.Call(hdc, 2) // OPAQUE: фон подписи закрывает линию
			pSetBkColor.Call(hdc, colBg)
			pSetTextColor.Call(hdc, colDim)
			pDrawText.Call(hdc, uintptr(unsafe.Pointer(nativeString(caption))), ^uintptr(0), uintptr(unsafe.Pointer(&cr)),
				dtSingleLine|dtVCenter|dtNoPrefix|dtEndEllipsis)
			pSelectObject.Call(hdc, old)
		case kindEdit, kindList:
			fillRect(hdc, r, colField)
			line := colLine
			if c.hwnd == focus {
				line = colAqua
			}
			frameRect(hdc, r, line)
		}
	}
}

// ctlColor отвечает на WM_CTLCOLOR*: цвета текста и фона элемента и кисть.
func (w *nativeWindow) ctlColor(hdc, hwnd uintptr) uintptr {
	c := w.find(hwnd)
	if c != nil && (c.kind == kindEdit || c.kind == kindList) {
		pSetTextColor.Call(hdc, colText)
		pSetBkColor.Call(hdc, colField)
		return brushField
	}
	color := colText
	if c != nil {
		color = c.tone.color()
	}
	pSetTextColor.Call(hdc, color)
	pSetBkColor.Call(hdc, colBg)
	return brushBg
}

// draw рисует кнопку, переключатель, флажок или строку списка.
func (w *nativeWindow) draw(d *drawItem) {
	c := w.find(d.Item)
	if c == nil {
		return
	}
	disabled, pressed := d.ItemState&odsDisabled != 0, d.ItemState&odsSelected != 0
	// Кольцо фокуса — светлое, внутри рамки, и только при работе с клавиатуры.
	focus := d.ItemState&odsFocus != 0 && d.ItemState&odsNoFocusRect == 0
	hover := w.hover == c.hwnd && !disabled
	r := d.Rect
	const centered = dtSingleLine | dtVCenter | dtCenter | dtHidePrefix | dtEndEllipsis
	switch c.kind {
	case kindPush:
		border, text, bg := colLineStrong, colText, colBg
		// Главное действие — залитая кнопка: одна такая на окно.
		filled := false
		switch c.variant {
		case variantPrimary:
			border, text, bg, filled = colGreen, colBg, colGreen, true
			if hover {
				border, bg = colGreenHot, colGreenHot
			}
		case variantAccent:
			border, text, bg, filled = colAqua, colBg, colAqua, true
			if hover {
				border, bg = colAquaHot, colAquaHot
			}
		case variantDanger:
			border, text, bg = colCoral, colCoral, colCoralTint
		case variantWarn:
			border, text, bg = colAmber, colAmber, colAmberTint
		}
		if c.def {
			border = colAqua
		}
		if hover && c.variant == variantPlain {
			border, bg = colDim, colHover
		}
		if pressed && !filled {
			bg = colPress
		}
		if disabled {
			border, text, bg, filled = colLine, colFaint, colBg, false
		}
		fillRect(d.DC, r, bg)
		frameRect(d.DC, r, border)
		// Обведённая цветная кнопка под курсором — с двойной рамкой; залитая
		// нажатая — с тёмной внутренней.
		if hover && !filled && c.variant != variantPlain {
			frameRect(d.DC, insetRect(r, 1), border)
		}
		if pressed && filled {
			frameRect(d.DC, insetRect(r, 2), colBg)
		}
		if focus {
			ring := colText
			if filled {
				ring = colBg
			}
			frameRect(d.DC, insetRect(r, 3), ring)
		}
		font := fontMono
		if c.big {
			font = fontValue
		}
		w.drawText(d.DC, c.text, padRect(r, 6), font, text, centered)
	case kindRadio:
		border, text, bg := colLine, colDim, colBg
		if c.checked {
			border, text, bg = colAqua, colAqua, colAquaTint
		}
		if disabled {
			border, text = colLine, colFaint
			if c.checked {
				border, text = colFaint, colDim
			}
		}
		if hover && !c.checked {
			border, text, bg = colDim, colText, colHover
		}
		if pressed {
			bg = colPress
		}
		fillRect(d.DC, r, bg)
		frameRect(d.DC, r, border)
		if focus {
			frameRect(d.DC, insetRect(r, 3), colText)
		}
		// Отметка выбранного — не только цветом: залитый квадрат против пустого.
		side := int32(w.scale(8))
		mark := nativeRect{r.Left + int32(w.scale(9)), r.Top + (r.Bottom-r.Top-side)/2, 0, 0}
		mark.Right, mark.Bottom = mark.Left+side, mark.Top+side
		if c.checked {
			fillRect(d.DC, mark, text)
		} else {
			frameRect(d.DC, mark, text)
		}
		// Подпись — правее отметки: на узкой плашке они иначе наезжают.
		body := nativeRect{mark.Right + int32(w.scale(5)), r.Top, r.Right - int32(w.scale(5)), r.Bottom}
		// Вторая строка, если есть, — пояснение мельче и тусклее.
		title, detail, two := strings.Cut(c.text, "\n")
		if !two {
			w.drawText(d.DC, title, body, fontMono, text, centered)
			break
		}
		sub := colDim
		if disabled {
			sub = colFaint
		}
		mid := r.Top + (r.Bottom-r.Top)/2
		w.drawText(d.DC, title, nativeRect{body.Left, mid - int32(w.scale(17)), body.Right, mid + 1}, fontMono, text, centered)
		w.drawText(d.DC, detail, nativeRect{body.Left, mid + 1, body.Right, mid + int32(w.scale(16))}, fontCaption, sub, centered)
	case kindCheck:
		fillRect(d.DC, r, colBg)
		side := int32(w.scale(14))
		box := nativeRect{r.Left + 2, r.Top + (r.Bottom-r.Top-side)/2, r.Left + 2 + side, r.Top + (r.Bottom-r.Top-side)/2 + side}
		border, mark, text := colLineStrong, colAqua, colText
		if c.checked {
			border = colAqua
		}
		if hover {
			border = colAqua
		}
		if disabled {
			border, mark, text = colLine, colFaint, colFaint
		}
		fillRect(d.DC, box, colField)
		frameRect(d.DC, box, border)
		if c.checked {
			fillRect(d.DC, insetRect(box, 3), mark)
		}
		if focus {
			frameRect(d.DC, nativeRect{box.Left - 1, box.Top - 1, box.Right + 1, box.Bottom + 1}, colText)
		}
		tr := nativeRect{box.Right + int32(w.scale(8)), r.Top, r.Right, r.Bottom}
		w.drawText(d.DC, c.text, tr, fontMono, text, dtSingleLine|dtVCenter|dtHidePrefix|dtEndEllipsis)
	case kindList:
		w.drawListRow(c, d, disabled)
	}
}

// drawListRow — строка списка: номер, код страны (если имя начинается с
// флага: Windows флагов не рисует) и имя; выбранная — с акцентной полосой.
func (w *nativeWindow) drawListRow(c *nativeControl, d *drawItem, disabled bool) {
	r := d.Rect
	selected := d.ItemState&odsSelected != 0
	bg := colField
	if selected {
		bg = colAquaTint
	}
	fillRect(d.DC, r, bg)
	i := int(int32(d.ItemID))
	if i < 0 || i >= len(c.items) {
		return
	}
	name, number, accent := colText, colMuted, colAqua
	if selected {
		name, number = colAqua, colDim
	}
	if disabled {
		name, number, accent = colDim, colFaint, colFaint
	}
	if selected {
		fillRect(d.DC, nativeRect{r.Left, r.Top, r.Left + int32(w.scale(3)), r.Bottom}, accent)
	}
	const left = dtSingleLine | dtVCenter | dtNoPrefix | dtEndEllipsis
	x := r.Left + int32(w.scale(12))
	if c.numbered {
		nr := nativeRect{x, r.Top, x + int32(w.scale(22)), r.Bottom}
		w.drawText(d.DC, twoDigits(i+1), nr, fontMono, number, left)
		x = nr.Right + int32(w.scale(6))
	}
	code, rest := splitFlag(c.items[i])
	if code != "" {
		cr := nativeRect{x, r.Top, x + int32(w.scale(24)), r.Bottom}
		w.drawText(d.DC, code, cr, fontMono, accent, left)
		x = cr.Right + int32(w.scale(6))
	}
	w.drawText(d.DC, rest, nativeRect{x, r.Top, r.Right - int32(w.scale(8)), r.Bottom}, fontMono, name, left)
}

func twoDigits(n int) string {
	if n > 99 {
		n %= 100
	}
	return string([]byte{byte('0' + n/10), byte('0' + n%10)})
}

// splitFlag — код страны из флага-эмодзи в начале имени («🇦🇹 Austria» —
// "AT", "Austria") и имя без него; без флага — "" и имя как есть.
func splitFlag(name string) (code, rest string) {
	const first, last = 0x1F1E6, 0x1F1FF
	r := []rune(name)
	if len(r) < 2 || r[0] < first || r[0] > last || r[1] < first || r[1] > last {
		return "", name
	}
	code = string([]rune{'A' + r[0] - first, 'A' + r[1] - first})
	return code, strings.TrimSpace(string(r[2:]))
}
