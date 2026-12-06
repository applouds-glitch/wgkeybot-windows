package assets

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

// The cases of Android's SeasonalIconTest (b15e4642).
func TestNewYearFromMidDecemberToTheOldNewYear(t *testing.T) {
	day := func(y int, m time.Month, d, h int) time.Time { return time.Date(y, m, d, h, 0, 0, 0, time.Local) }
	for _, c := range []struct {
		at   time.Time
		want bool
	}{
		{day(2026, time.December, 14, 23), false},
		{day(2026, time.December, 15, 0), true},
		{day(2026, time.December, 31, 12), true},
		{day(2027, time.January, 1, 0), true},
		{day(2027, time.January, 14, 23), true},
		{day(2027, time.January, 15, 0), false},
	} {
		if got := NewYear(c.at); got != c.want {
			t.Errorf("%s: %v, want %v", c.at.Format("2006-01-02 15h"), got, c.want)
		}
	}
}

// Every day of a year outside the season, and the season comes back every
// year without a new release.
func TestNewYearNotTheRestOfTheYear(t *testing.T) {
	for d := time.Date(2027, time.January, 15, 12, 0, 0, 0, time.UTC); d.Before(time.Date(2027, time.December, 15, 0, 0, 0, 0, time.UTC)); d = d.AddDate(0, 0, 1) {
		if NewYear(d) {
			t.Fatalf("%s: in season", d.Format("2006-01-02"))
		}
	}
	if !NewYear(time.Date(2027, time.December, 15, 12, 0, 0, 0, time.UTC)) || !NewYear(time.Date(2028, time.January, 14, 12, 0, 0, 0, time.UTC)) {
		t.Fatal("the season did not come back")
	}
}

// A frame is an icon resource of its size — BITMAPINFOHEADER with the height
// doubled for the AND mask, 32 bpp — and the New Year one is not the standard
// one: the red of the hat sits on the robot's head, where the standard frame
// has the navy between its antennas.
func TestAppIconFrame(t *testing.T) {
	for _, size := range []int{16, 24, 32, 48, 64} {
		for _, ny := range []bool{false, true} {
			res := AppIconFrame(size, ny)
			w, h := int32(binary.LittleEndian.Uint32(res[4:])), int32(binary.LittleEndian.Uint32(res[8:]))
			bpp := binary.LittleEndian.Uint16(res[14:])
			if binary.LittleEndian.Uint32(res[0:]) != 40 || int(w) != size || int(h) != 2*size || bpp != 32 {
				t.Fatalf("%dpx newYear=%v: header %dx%d %dbpp", size, ny, w, h, bpp)
			}
		}
		if bytes.Equal(AppIconFrame(size, true), AppIconFrame(size, false)) {
			t.Errorf("%dpx: the New Year frame is the standard one", size)
		}
	}
	// At 64 px the hat's red, left of the middle, a fifth of the way down:
	// BGRA, rows bottom-up.
	const size = 64
	res := AppIconFrame(size, true)
	x, y := 26, 12
	px := res[40+((size-1-y)*size+x)*4:]
	if r, g, b := px[2], px[1], px[0]; !(r > 150 && g < 100 && b < 100) {
		t.Errorf("no red hat at %d,%d: rgb(%d,%d,%d)", x, y, r, g, b)
	}
	std := AppIconFrame(size, false)
	px = std[40+((size-1-y)*size+x)*4:]
	if r, g := px[2], px[1]; r > 150 && g < 100 {
		t.Error("the standard frame is red there too")
	}
}

// The exe's own icon stays the standard artwork.
func TestExeICOIsStandard(t *testing.T) {
	if bytes.Equal(BuildExeICO(), BuildNewYearExeICO()) {
		t.Fatal("the exe icon is the New Year one")
	}
}
