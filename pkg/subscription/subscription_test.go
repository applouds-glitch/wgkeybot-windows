package subscription

import (
	"testing"
	"time"
)

// The cases of Android's SubscriptionStatusTest (801d3777).

var now = time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)

func TestADateAheadIsActiveUntilThatDate(t *testing.T) {
	st := Of("2027-02-01T00:00:00Z", now)
	if st.Kind != Active || !st.Until.Equal(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("got %+v", st)
	}
}

func TestADateBehindIsExpired(t *testing.T) {
	if st := Of("2026-11-12T23:59:59Z", now); st.Kind != Lapsed {
		t.Fatalf("got %+v", st)
	}
}

// The very moment it runs out is no longer paid for.
func TestTheExpiryMomentItselfIsExpired(t *testing.T) {
	if st := Of("2026-11-13T12:00:00Z", now); st.Kind != Lapsed {
		t.Fatalf("got %+v", st)
	}
}

// What the tray stores for a token refused as expired reads as expired, not as a
// date.
func TestTheEpochReadsAsExpired(t *testing.T) {
	if got := Line(Expired, now, time.UTC); got != "Подписка истекла" {
		t.Fatalf("got %q", got)
	}
}

func TestNothingStoredOrNothingReadableShowsNothing(t *testing.T) {
	for _, raw := range []string{"", "13.12.2026"} {
		if st := Of(raw, now); st.Kind != Unknown {
			t.Fatalf("%q: got %+v", raw, st)
		}
		if got := Line(raw, now, time.UTC); got != "" {
			t.Fatalf("%q: line %q", raw, got)
		}
	}
}

func TestTheYearIsWrittenOnlyForADateInAnotherYear(t *testing.T) {
	if got := Line("2026-12-31T20:00:00Z", now, time.UTC); got != "Подписка до 31 декабря" {
		t.Fatalf("this year: %q", got)
	}
	if got := Line("2027-01-01T00:00:00Z", now, time.UTC); got != "Подписка до 1 января 2027" {
		t.Fatalf("next year: %q", got)
	}
}

// The year and the day are the user's: New Year's Eve in UTC is already next
// year in Moscow.
func TestTheDayIsCountedInTheUsersZone(t *testing.T) {
	msk := time.FixedZone("MSK", 3*60*60)
	if got := Line("2026-12-31T22:00:00Z", now, time.UTC); got != "Подписка до 31 декабря" {
		t.Fatalf("UTC: %q", got)
	}
	if got := Line("2026-12-31T22:00:00Z", now, msk); got != "Подписка до 1 января 2027" {
		t.Fatalf("Moscow: %q", got)
	}
}
