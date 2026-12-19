//go:build windows

package tray

import (
	"unsafe"

	"github.com/wgkeybot/windows/pkg/connlink"
	"golang.org/x/sys/windows"
)

var (
	kernel32dll      = windows.NewLazySystemDLL("kernel32.dll")
	pOpenClipboard   = user32dll.NewProc("OpenClipboard")
	pCloseClipboard  = user32dll.NewProc("CloseClipboard")
	pGetClipboard    = user32dll.NewProc("GetClipboardData")
	pClipboardFormat = user32dll.NewProc("IsClipboardFormatAvailable")
	pGlobalLock      = kernel32dll.NewProc("GlobalLock")
	pGlobalUnlock    = kernel32dll.NewProc("GlobalUnlock")
	pGlobalSize      = kernel32dll.NewProc("GlobalSize")
	pMoveMemory      = kernel32dll.NewProc("RtlMoveMemory")
	pEmptyClipboard  = user32dll.NewProc("EmptyClipboard")
	pSetClipboard    = user32dll.NewProc("SetClipboardData")
	pGlobalAlloc     = kernel32dll.NewProc("GlobalAlloc")
	pGlobalFree      = kernel32dll.NewProc("GlobalFree")
)

const cfUnicodeText = 13

// clipboardText — текст из буфера обмена; false, если текста там нет или буфер
// занят другим приложением. Не длиннее connlink.MaxLinkLength символов:
// длиннее ссылка на импорт не бывает, а читать в память чужой мегабайт незачем.
func clipboardText() (string, bool) {
	if ok, _, _ := pClipboardFormat.Call(cfUnicodeText); ok == 0 {
		return "", false
	}
	if ok, _, _ := pOpenClipboard.Call(0); ok == 0 {
		return "", false
	}
	defer pCloseClipboard.Call()
	h, _, _ := pGetClipboard.Call(cfUnicodeText)
	if h == 0 {
		return "", false
	}
	p, _, _ := pGlobalLock.Call(h)
	if p == 0 {
		return "", false
	}
	defer pGlobalUnlock.Call(h)
	size, _, _ := pGlobalSize.Call(h)
	n := int(size / 2)
	if n > connlink.MaxLinkLength+1 {
		return "", false
	}
	if n == 0 {
		return "", false
	}
	// Copied out rather than read in place: the memory is the clipboard's.
	text := make([]uint16, n)
	pMoveMemory.Call(uintptr(unsafe.Pointer(&text[0])), p, uintptr(2*n))
	return windows.UTF16ToString(text), true
}

// importPrefill — что подставить в диалог импорта: ссылку нашего сервиса из
// буфера обмена (connlink.PrefillCandidate) или ничего.
func importPrefill() string {
	text, ok := clipboardText()
	if !ok || !connlink.PrefillCandidate(text) {
		return ""
	}
	return connlink.Normalize(text)
}

// setClipboardText кладёт text в буфер обмена от имени окна owner (без
// владельца EmptyClipboard оставляет буфер ничьим, и SetClipboardData
// отказывает) и говорит, вышло ли.
func setClipboardText(owner uintptr, text string) bool {
	u, err := windows.UTF16FromString(text)
	if err != nil {
		return false
	}
	size := uintptr(len(u) * 2)
	h, _, _ := pGlobalAlloc.Call(0x0002, size) // GMEM_MOVEABLE
	if h == 0 {
		return false
	}
	p, _, _ := pGlobalLock.Call(h)
	if p == 0 {
		pGlobalFree.Call(h)
		return false
	}
	pMoveMemory.Call(p, uintptr(unsafe.Pointer(&u[0])), size)
	pGlobalUnlock.Call(h)
	if ok, _, _ := pOpenClipboard.Call(owner); ok == 0 {
		pGlobalFree.Call(h)
		return false
	}
	defer pCloseClipboard.Call()
	pEmptyClipboard.Call()
	// Принятую память буфер забирает себе.
	if r, _, _ := pSetClipboard.Call(cfUnicodeText, h); r == 0 {
		pGlobalFree.Call(h)
		return false
	}
	return true
}
