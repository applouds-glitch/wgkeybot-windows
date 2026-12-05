// Package autorefresh says when the tray fetches the config without being
// asked. A port of Android's AutoRefreshPolicy (b2d1d329), kept free of
// Windows so that the host tests run it.
//
// Every 12 hours (Interval), through our tunnel: off it the API's address may
// be out of reach (a DPI block), so a refresh that comes due while
// disconnected waits for the tunnel.
//
// And once for every new version of the app, at its first launch, whatever
// the tunnel's state (the user's call, 2026-12-05): a new version then runs
// with the server's current config, not with the one an older version
// fetched up to 12 hours ago, and the server learns its version
// (X-App-Version) without waiting for that and a connect. The API's mirror
// and the DNS tunnel stand behind the direct request (pkg/proxy APIClient),
// so a fetch off the tunnel usually gets through; when it does not, the
// caller tries it again through the tunnel once that is up, and the next
// launch tries again until a fetch succeeds. Once per process: a fetch that
// gets no answer takes up to a minute.
//
// The user's switch governs both: off, the app fetches nothing on its own.
package autorefresh

import "time"

// Interval is how often the config is fetched through the tunnel.
const Interval = 12 * time.Hour

// Due is what to do about the config now.
type Due int

const (
	// No: nothing to fetch.
	No Due = iota
	// NewVersion: this version has not fetched the config yet — fetch it now,
	// whatever the tunnel's state.
	NewVersion
	// Now: the 12 hours are up and the tunnel is connected — fetch it now,
	// through the tunnel.
	Now
	// WhenConnected: the 12 hours are up, but the tunnel is not — fetch it once
	// it is.
	WhenConnected
)

func (d Due) String() string {
	switch d {
	case NewVersion:
		return "new version"
	case Now:
		return "now"
	case WhenConnected:
		return "when connected"
	}
	return "no"
}

// Policy is what the decision reads.
type Policy struct {
	// Enabled is the user's switch.
	Enabled bool
	// FetchedBy is the version of the app that fetched the config last; ""
	// when none was recorded (versions before this rule kept none).
	FetchedBy string
	// Current is this version.
	Current string
	// NewVersionTried says the fetch for Current was already tried in this
	// process.
	NewVersionTried bool
	// SinceLast is the time since the last fetch; negative when the clock was
	// set back past it.
	SinceLast time.Duration
	// Connected: the tunnel is up, and a fetch goes through it.
	Connected bool
}

// Of decides.
func Of(p Policy) Due {
	switch {
	case !p.Enabled:
		return No
	case p.FetchedBy != p.Current && !p.NewVersionTried:
		return NewVersion
	case p.SinceLast < Interval:
		return No
	case p.Connected:
		return Now
	}
	return WhenConnected
}
