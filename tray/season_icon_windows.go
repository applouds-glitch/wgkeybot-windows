//go:build windows

package tray

import (
	"log"
	"sync"
	"time"
	"unsafe"

	"github.com/wgkeybot/windows/assets"
)

// Новогодняя иконка приложения (порт Android b15e4642): с 15 декабря по 14
// января окна приложения — окно состояния, режим эксперта, диалоги — носят
// новогоднюю иконку Android, робота в колпаке (assets/app.go): в заголовке, на кнопке
// панели задач и в Alt+Tab. Вне сезона — иконка класса окна, то есть самого
// exe. Решает дата этой машины при открытии окна, так что иконка уходит в
// январе и без обновления программы. Иконку файла exe — в Проводнике, на
// рабочем столе, в «Пуске» — запущенная программа поменять не может: она в
// ресурсах exe и остаётся обычной. Иконка в трее — та же, что всегда.

var (
	pCreateIconFromResourceEx = user32dll.NewProc("CreateIconFromResourceEx")
	pGetSystemMetricsForDpi   = user32dll.NewProc("GetSystemMetricsForDpi")
	pGetSystemMetrics         = user32dll.NewProc("GetSystemMetrics")
	pDestroyIcon              = user32dll.NewProc("DestroyIcon")
)

// newYearIcons — HICON новогодней иконки по размеру в пикселях: рисуется один
// раз на размер и живёт до выхода.
var newYearIcons sync.Map

// setSeasonIcon даёт окну w новогоднюю иконку, если сейчас её сезон
// (assets.NewYear): большую — для Alt+Tab и панели задач, маленькую — для
// заголовка, под DPI окна.
func (w *nativeWindow) setSeasonIcon() {
	if !assets.NewYear(time.Now()) {
		return
	}
	const (
		wmSetIcon  = 0x0080
		iconSmall  = 0
		iconBig    = 1
		smCxIcon   = 11
		smCxSmIcon = 49
	)
	for _, icon := range []struct {
		which  uintptr
		metric uintptr
	}{{iconBig, smCxIcon}, {iconSmall, smCxSmIcon}} {
		if h := newYearIcon(systemMetric(icon.metric, w.dpi)); h != 0 {
			pSendMessage.Call(w.hwnd, wmSetIcon, icon.which, h)
		}
	}
}

// systemMetric — GetSystemMetricsForDpi(index, dpi), где он есть (Windows 10
// 1607+), иначе GetSystemMetrics.
func systemMetric(index uintptr, dpi int) int {
	if pGetSystemMetricsForDpi.Find() == nil {
		if v, _, _ := pGetSystemMetricsForDpi.Call(index, uintptr(dpi)); v != 0 {
			return int(v)
		}
	}
	v, _, _ := pGetSystemMetrics.Call(index)
	return int(v)
}

// newYearIcon — HICON новогодней иконки size×size, 0 — не вышло.
func newYearIcon(size int) uintptr {
	if size < 16 || size > 256 {
		size = 32
	}
	if h, ok := newYearIcons.Load(size); ok {
		return h.(uintptr)
	}
	res := assets.AppIconFrame(size, true)
	// fIcon TRUE, версия 0x00030000, флаги LR_DEFAULTCOLOR: Windows копирует
	// данные, res после вызова не нужен.
	h, _, err := pCreateIconFromResourceEx.Call(uintptr(unsafe.Pointer(&res[0])), uintptr(len(res)), 1, 0x00030000,
		uintptr(size), uintptr(size), 0)
	if h == 0 {
		log.Printf("[Tray] New Year icon %dpx: %v", size, err)
		return 0
	}
	if prev, loaded := newYearIcons.LoadOrStore(size, h); loaded {
		pDestroyIcon.Call(h)
		return prev.(uintptr)
	}
	return h
}
