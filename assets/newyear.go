package assets

import (
	"bytes"
	"image"
	"image/png"
	"time"
)

// The New Year application icon (Android b15e4642): Android's own, the robot
// in a Santa hat among snowflakes (app.go), from 15 December to 14 January by
// the machine's own date (NewYear). One release carries both and changes them
// itself, so the icon also goes back in January on a machine nobody updates.
//
// Windows takes an exe's own icon from its resources, which a running program
// cannot change: Explorer, the desktop and Start keep the standard one. What
// the program draws is its own — the windows it opens, their taskbar buttons
// and Alt+Tab (tray/native_windows.go). The tray icon stays as it is.

// NewYear reports whether t falls in the New Year season: 15 December to 14
// January, both days included, by t's own calendar — from the week the trees
// go up to the Old New Year.
func NewYear(t time.Time) bool {
	switch t.Month() {
	case time.December:
		return t.Day() >= 15
	case time.January:
		return t.Day() <= 14
	}
	return false
}

// AppIconFrame is the application icon at size pixels as an icon resource —
// the form of one .ico entry below 256 px: BITMAPINFOHEADER, BGRA and the AND
// mask — which CreateIconFromResourceEx takes. newYear: the New Year one.
func AppIconFrame(size int, newYear bool) []byte {
	return toICOResource(renderAppArt(size, newYear))
}

// BuildNewYearExeICO is BuildExeICO's New Year counterpart, for the preview.
func BuildNewYearExeICO() []byte {
	frames := make([]*image.RGBA, 0, len(exeSizes))
	for _, size := range exeSizes {
		frames = append(frames, renderAppArt(size, true))
	}
	return EncodeICO(frames)
}

// BuildNewYearExePNG is the 512 px master of the New Year icon.
func BuildNewYearExePNG() []byte {
	var buf bytes.Buffer
	if err := png.Encode(&buf, renderAppArt(512, true)); err != nil {
		panic(err)
	}
	return buf.Bytes()
}
