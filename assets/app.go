package assets

import (
	"bytes"
	_ "embed"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"sync"
)

// The application icon is Android's: the turquoise robot with the gold WG key
// on the navy of its launcher icon (Android ui/src/main/icon_sources). Two
// 512 px squares, as Android's launcher shows them — the 72dp middle of the
// 108dp adaptive canvas:
//
//   - app/standard.png is Android's ic_launcher-playstore.png;
//   - app/newyear.png is the New Year icon (b15e4642): the same robot in a
//     Santa hat among snowflakes, cut from the middle of the master its
//     launcher icons were sliced from.
//
// Here they get Windows' rounded tile and are scaled to each frame size by
// area: every source pixel under a frame pixel counts by the share of it that
// pixel covers. The tray icon is drawn separately (glyph.go): it says the
// connection's state.

//go:embed app/standard.png
var standardPNG []byte

//go:embed app/newyear.png
var newYearPNG []byte

var (
	standardArt = sync.OnceValue(func() *image.RGBA { return decodeArt(standardPNG) })
	newYearArt  = sync.OnceValue(func() *image.RGBA { return decodeArt(newYearPNG) })
)

func decodeArt(data []byte) *image.RGBA {
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		panic(err)
	}
	rgba := image.NewRGBA(img.Bounds())
	draw.Draw(rgba, rgba.Bounds(), img, img.Bounds().Min, draw.Src)
	return rgba
}

// The tile, in sixteenths of the frame as the drawn icon before it had: a
// margin all round and the corner's radius.
const (
	tileMargin = 0.6 / 16
	tileRadius = 3.5 / 16
)

// renderAppArt is the application icon at size pixels: Android's art, the
// New Year one if newYear, in the rounded tile.
func renderAppArt(size int, newYear bool) *image.RGBA {
	src := standardArt()
	if newYear {
		src = newYearArt()
	}
	s := float64(size)
	m, r := tileMargin*s, tileRadius*s
	tile := s - 2*m
	scale := float64(src.Bounds().Dx()) / tile
	dst := image.NewRGBA(image.Rect(0, 0, size, size))
	const ss = 4
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			covered := 0
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					px := float64(x) + (float64(sx)+0.5)/ss
					py := float64(y) + (float64(sy)+0.5)/ss
					if roundedRect(px, py, m, m, s-m, s-m, r) {
						covered++
					}
				}
			}
			if covered == 0 {
				continue
			}
			c := areaAverage(src, (float64(x)-m)*scale, (float64(y)-m)*scale, (float64(x+1)-m)*scale, (float64(y+1)-m)*scale)
			a := float64(covered) / (ss * ss)
			// image.RGBA is premultiplied: the tile's edge darkens with its cover.
			dst.SetRGBA(x, y, color.RGBA{
				R: uint8(float64(c.R)*a + 0.5), G: uint8(float64(c.G)*a + 0.5),
				B: uint8(float64(c.B)*a + 0.5), A: uint8(255*a + 0.5),
			})
		}
	}
	return dst
}

// areaAverage is the colour of src over the box x0,y0 – x1,y1 in its pixels,
// each pixel weighted by how much of it the box covers; the box is clamped to
// src.
func areaAverage(src *image.RGBA, x0, y0, x1, y1 float64) color.RGBA {
	b := src.Bounds()
	clamp := func(v float64, lo, hi int) float64 {
		return min(max(v, float64(lo)), float64(hi))
	}
	x0, x1 = clamp(x0, b.Min.X, b.Max.X), clamp(x1, b.Min.X, b.Max.X)
	y0, y1 = clamp(y0, b.Min.Y, b.Max.Y), clamp(y1, b.Min.Y, b.Max.Y)
	var r, g, bl, w float64
	for py := int(y0); float64(py) < y1 && py < b.Max.Y; py++ {
		wy := min(float64(py+1), y1) - max(float64(py), y0)
		for px := int(x0); float64(px) < x1 && px < b.Max.X; px++ {
			wx := min(float64(px+1), x1) - max(float64(px), x0)
			c := src.RGBAAt(px, py)
			k := wx * wy
			r += float64(c.R) * k
			g += float64(c.G) * k
			bl += float64(c.B) * k
			w += k
		}
	}
	if w == 0 {
		return color.RGBA{}
	}
	return color.RGBA{R: uint8(r/w + 0.5), G: uint8(g/w + 0.5), B: uint8(bl/w + 0.5), A: 255}
}
