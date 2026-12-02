//go:build windows

package tray

import (
	"os/exec"
	"runtime"
	"strings"
	"unsafe"

	"github.com/wgkeybot/windows/pkg/connlink"
	"golang.org/x/sys/windows"
)

// InputDialog uses native controls on its own message thread. Unicode input
// no longer depends on the encoding of a PowerShell child process. initial is
// the text the field opens with, selected, so that typing replaces it.
func InputDialog(title, prompt, initial string) (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w, err := newNativeWindow(title, 472, 152, 0)
	if err != nil {
		return "", err
	}
	defer w.dispose()
	w.label(prompt, 20, 18, 432, 24, 0)
	edit := w.add("EDIT", "", 0x00800000|0x0080|wsTabstop, 0, 20, 50, 432, 28, 0)
	// Ссылка с конфигом намного длиннее токена. Что не влезло, обрежется и
	// получит ошибку «скопировано не полностью».
	pSendMessage.Call(edit.hwnd, 0x00c5, connlink.MaxLinkLength, 0) // EM_SETLIMITTEXT
	if initial != "" {
		// After the limit: the field's default one is 30 000 characters.
		edit.setText(initial)
		pSendMessage.Call(edit.hwnd, 0x00b1, 0, ^uintptr(0)) // EM_SETSEL: all
	}
	w.add("BUTTON", "Импортировать", 1|wsTabstop, 1, 196, 100, 150, 32, 0)
	w.add("BUTTON", "Отмена", wsTabstop, 2, 356, 100, 96, 32, 0)
	var result string
	w.command = func(id int) {
		switch id {
		case 1:
			buf := make([]uint16, connlink.MaxLinkLength+1)
			pGetWindowText.Call(edit.hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
			result = strings.TrimSpace(windows.UTF16ToString(buf))
			pDestroyWindow.Call(w.hwnd)
		case 2:
			pDestroyWindow.Call(w.hwnd)
		}
	}
	w.show()
	pSetFocus.Call(edit.hwnd)
	err = w.run()
	return result, err
}

func ShowError(title, message string) {
	windows.MessageBox(0, nativeString(message), nativeString(title), 0x00000010|0x00010000)
}

func ShowInfo(title, message string) {
	windows.MessageBox(0, nativeString(message), nativeString(title), 0x00000040|0x00010000)
}

// AskYesNo показывает вопрос с кнопками «Да» и «Нет» и говорит, нажали ли «Да».
// Для ошибок, которые сами называют, что делать: кнопка делает это за
// пользователя (actionable.go).
func AskYesNo(title, message string) bool {
	// MB_YESNO | MB_ICONQUESTION | MB_SETFOREGROUND; IDYES = 6.
	ret, _ := windows.MessageBox(0, nativeString(message), nativeString(title), 0x00000004|0x00000020|0x00010000)
	return ret == 6
}

func OpenFile(path string) { exec.Command("notepad.exe", path).Start() }
