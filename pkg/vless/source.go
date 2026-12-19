package vless

import "time"

// Where a VLESS connect takes its subscription from (Android ConnectSource.kt):
// the saved copy at once, with no network before the tunnel is up, or the
// panel first (bounded by the attempts, the saved copy behind it).
//
// WHY (Android, 2026-12-11, the user: "почему vless так долго подключается?"):
// the panel's host drops connections now and then, and connects waited for
// it — 3 × 4 s of timeouts before falling back to the saved copy anyway —
// against 1–1.4 s on the copy. Asking first bought nothing but the wait.
//
// The owner's rules of 2026-12-13 (Android 4f746b62, iOS Vless.decide): the
// subscription is fetched only after a connect that ran on a copy at least a
// day old (RefreshAfterConnect, through the tunnel, for the next connect), by
// the refresh button, and when there is no copy. So a connect asks the panel
// first only with no saved copy for this URL — not for an old copy, one whose
// last connect failed, or one dated in the future, as before that day. How
// the last connect on the copy ended (Proof) is only logged.

// RefreshMinAge: a connect on a copy at least this old fetches the fresh one
// after it, through the tunnel: a day (Android 769c520a, the user; 5 min
// before), so the panel is asked once a day, not after every connect.
const RefreshMinAge = 24 * time.Hour

// Way is where a connect takes its subscription from.
type Way int

const (
	// SavedNow: the saved copy, at once; the fresh one after the connect if
	// it is old.
	SavedNow Way = iota
	// FetchFirst: no saved copy: the panel first.
	FetchFirst
)

func (w Way) String() string {
	if w == FetchFirst {
		return "the panel first"
	}
	return "the saved copy at once"
}

// Decide is the way for a connect; hasCopy: there is a saved copy for the
// URL.
func Decide(hasCopy bool) Way {
	if hasCopy {
		return SavedNow
	}
	return FetchFirst
}

// RefreshAfterConnect says whether a connect that ran on the saved copy
// fetched at savedAt fetches the fresh one once it is up: unless the copy is
// younger than RefreshMinAge. A copy dated in the future is fetched again
// (its age is unknown). A connect that got a fresh copy has nothing to fetch.
func RefreshAfterConnect(savedAt, now time.Time) bool {
	age := now.Sub(savedAt)
	return age < 0 || age >= RefreshMinAge
}

// Proof is the record of the last connect on a saved copy (Android's prefs
// xray_connect): which copy (CopyID) and whether it got through. Not secret
// (hashes only); written before a connect starts, so that a process killed
// mid-connect leaves "not proven" behind. Only logged since 2026-12-13.
type Proof struct {
	Copy   string `json:"copy,omitempty"`
	Proven bool   `json:"proven,omitempty"`
}

// LastConnect says, for the log line, how the last connect on the copy
// copyID ended.
func (p Proof) LastConnect(copyID string) string {
	switch {
	case p.Copy == "" || p.Copy != copyID:
		return "none yet"
	case p.Proven:
		return "got through"
	}
	return "did not get through"
}
