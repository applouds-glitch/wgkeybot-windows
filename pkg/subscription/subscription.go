// Package subscription reads the subscription date the control plane hands out
// with a config (`subscription_expires_at`, an RFC 3339 instant in UTC) for the
// tray to show: "Подписка до 12 декабря" or "Подписка истекла". A port of
// Android's SubscriptionStatus (801d3777), kept free of Windows so that the host
// tests run it.
package subscription

import (
	"fmt"
	"time"
)

// Expired is what the tray stores when the server refuses the access token for
// a subscription that ran out (401 "subscription expired"): it reads as
// expired, never as "until 1 January 1970". Android writes the same epoch.
const Expired = "1970-01-01T00:00:00Z"

// Kind is what a stored date says.
type Kind int

const (
	// Unknown: no date stored, or one that does not parse — nothing to show.
	Unknown Kind = iota
	// Active: paid for until Status.Until.
	Active
	// Past its date, the moment itself included.
	Lapsed
)

// Status is what the stored date says at a moment.
type Status struct {
	Kind  Kind
	Until time.Time
}

// Of reads raw, the stored date, at now.
func Of(raw string, now time.Time) Status {
	if raw == "" {
		return Status{}
	}
	until, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return Status{}
	}
	if until.After(now) {
		return Status{Kind: Active, Until: until}
	}
	return Status{Kind: Lapsed, Until: until}
}

// genitive is the month in the genitive case, as a Russian date says it.
var genitive = [...]string{"января", "февраля", "марта", "апреля", "мая", "июня",
	"июля", "августа", "сентября", "октября", "ноября", "декабря"}

// Day is the day until as the user reads it in loc: "12 декабря", with the year
// only when it is another one than now's there — "12 января 2027". The year is
// the user's: New Year's Eve in UTC is next year in Moscow already.
func Day(until, now time.Time, loc *time.Location) string {
	u, n := until.In(loc), now.In(loc)
	day := fmt.Sprintf("%d %s", u.Day(), genitive[u.Month()-1])
	if u.Year() != n.Year() {
		day += fmt.Sprintf(" %d", u.Year())
	}
	return day
}

// Line is the tray's words for raw at now in loc: "Подписка до 12 декабря",
// "Подписка истекла", or "" when nothing is known.
func Line(raw string, now time.Time, loc *time.Location) string {
	switch st := Of(raw, now); st.Kind {
	case Active:
		return "Подписка до " + Day(st.Until, now, loc)
	case Lapsed:
		return "Подписка истекла"
	}
	return ""
}
