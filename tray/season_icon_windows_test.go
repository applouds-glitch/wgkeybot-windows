//go:build windows

package tray

import "testing"

// The New Year icon makes an HICON at each size a window asks for, once.
func TestNewYearIconHandles(t *testing.T) {
	for _, size := range []int{16, 20, 24, 32, 48, 64} {
		h := newYearIcon(size)
		if h == 0 {
			t.Fatalf("%dpx: no icon", size)
		}
		if again := newYearIcon(size); again != h {
			t.Fatalf("%dpx: made twice", size)
		}
	}
	if newYearIcon(0) != newYearIcon(32) {
		t.Error("a size the system did not give is not the 32 px one")
	}
}
