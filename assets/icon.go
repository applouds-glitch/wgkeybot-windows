package assets

import (
	"bytes"
	"image"
	"image/png"
	"sync"
)

// Cache each state once; the connection pulse must not rasterise and encode
// seven ICO frames on every timer tick.
var (
	connectedIcon    = sync.OnceValue(func() []byte { return trayICO(connected, false) })
	disconnectedIcon = sync.OnceValue(func() []byte { return trayICO(disconnected, false) })
	connectingIcon   = sync.OnceValue(func() []byte { return trayICO(connecting, false) })
	connectingDim    = sync.OnceValue(func() []byte { return trayICO(connecting, true) })
	troubledIcon     = sync.OnceValue(func() []byte { return trayICO(troubled, false) })
)

// IconConnected returns the bot with a mint check badge.
func IconConnected() []byte { return connectedIcon() }

// IconDisconnected returns the bot with a gray minus badge.
func IconDisconnected() []byte { return disconnectedIcon() }

// IconTroubled returns the bot with a coral exclamation badge: connected, but
// something needs a look.
func IconTroubled() []byte { return troubledIcon() }

// IconConnecting returns the bot with an amber progress badge.
func IconConnecting() []byte { return connectingIcon() }

// IconConnectingDim is the second amber pulse frame, retaining the progress
// symbol so connecting never briefly looks like a disconnected state.
func IconConnectingDim() []byte { return connectingDim() }

var exeSizes = []int{16, 20, 24, 32, 40, 48, 64, 128, 256}

// BuildExeICO is the application icon (app.go) at every size Windows asks an
// exe for.
func BuildExeICO() []byte {
	frames := make([]*image.RGBA, 0, len(exeSizes))
	for _, size := range exeSizes {
		frames = append(frames, renderAppArt(size, false))
	}
	return EncodeICO(frames)
}

// BuildExePNG returns the 512px preview of the same icon.
func BuildExePNG() []byte {
	var buf bytes.Buffer
	if err := png.Encode(&buf, renderAppArt(512, false)); err != nil {
		panic(err)
	}
	return buf.Bytes()
}
