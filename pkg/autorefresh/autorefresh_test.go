package autorefresh

import (
	"testing"
	"time"
)

// The cases of Android's AutoRefreshPolicyTest (b2d1d329).

const hour = time.Hour

// policy is a version that fetched the config an hour ago, the switch on, the
// tunnel down; each case changes what it is about.
func policy(change func(*Policy)) Policy {
	p := Policy{Enabled: true, FetchedBy: "1.9.0", Current: "1.9.0", SinceLast: hour}
	change(&p)
	return p
}

func check(t *testing.T, name string, want Due, change func(*Policy)) {
	t.Helper()
	if got := Of(policy(change)); got != want {
		t.Errorf("%s: %v, want %v", name, got, want)
	}
}

func TestANewVersionFetchesAtOnceConnectedOrNot(t *testing.T) {
	check(t, "down", NewVersion, func(p *Policy) { p.FetchedBy = "1.8.0" })
	check(t, "up", NewVersion, func(p *Policy) { p.FetchedBy, p.Connected = "1.8.0", true })
}

// The config was fetched minutes before the update: the new version still
// fetches its own.
func TestANewVersionDoesNotWaitForThe12Hours(t *testing.T) {
	check(t, "just fetched", NewVersion, func(p *Policy) { p.FetchedBy, p.SinceLast = "1.8.0", 0 })
}

// Every install updated to this rule from a version that kept no record.
func TestNoRecordOfTheFetchingVersionCountsAsNew(t *testing.T) {
	check(t, "no record", NewVersion, func(p *Policy) { p.FetchedBy = "" })
}

func TestAVersionThatFetchedAlreadyDoesNotAgain(t *testing.T) {
	check(t, "fetched", No, func(p *Policy) { p.SinceLast = 0 })
}

// A fetch that got no answer takes up to a minute: not again in this process.
func TestTheNewVersionsFetchIsTriedOncePerProcess(t *testing.T) {
	check(t, "tried", No, func(p *Policy) { p.FetchedBy, p.NewVersionTried = "1.8.0", true })
}

func TestOnceTriedThe12HoursRuleTakesOver(t *testing.T) {
	check(t, "down", WhenConnected, func(p *Policy) {
		p.FetchedBy, p.NewVersionTried, p.SinceLast = "1.8.0", true, 13*hour
	})
	check(t, "up", Now, func(p *Policy) {
		p.FetchedBy, p.NewVersionTried, p.SinceLast, p.Connected = "1.8.0", true, 13*hour, true
	})
}

func TestAnOlderVersionInstalledOverANewerOneFetchesToo(t *testing.T) {
	check(t, "downgrade", NewVersion, func(p *Policy) { p.FetchedBy, p.Current = "2.0.0", "1.9.0" })
}

func TestTheSwitchOffFetchesNothingANewVersionNeither(t *testing.T) {
	check(t, "new version", No, func(p *Policy) { p.Enabled, p.FetchedBy = false, "1.8.0" })
	check(t, "no record", No, func(p *Policy) { p.Enabled, p.FetchedBy = false, "" })
	check(t, "12 hours", No, func(p *Policy) { p.Enabled, p.SinceLast, p.Connected = false, 13*hour, true })
}

func TestAfter12HoursItFetchesThroughTheTunnel(t *testing.T) {
	check(t, "up", Now, func(p *Policy) { p.SinceLast, p.Connected = 12*hour, true })
	check(t, "down", WhenConnected, func(p *Policy) { p.SinceLast = 12 * hour })
}

func TestBefore12HoursItDoesNot(t *testing.T) {
	check(t, "up", No, func(p *Policy) { p.SinceLast, p.Connected = 12*hour-time.Millisecond, true })
}

// A clock set back makes the last refresh look like the future.
func TestARefreshDatedAheadOfTheClockIsNotDue(t *testing.T) {
	check(t, "ahead", No, func(p *Policy) { p.SinceLast, p.Connected = -5*hour, true })
}

// The cases of Android's SilentServerRefreshTest (f0cda74b).

func silent(change func(*SilentServer)) SilentServer {
	p := SilentServer{Enabled: true, HasSession: true, SinceLastFetch: 3 * hour}
	change(&p)
	return p
}

func checkSilent(t *testing.T, name string, want bool, change func(*SilentServer)) {
	t.Helper()
	if got := SilentServerDue(silent(change)); got != want {
		t.Errorf("%s: %v, want %v", name, got, want)
	}
}

func TestSilentServerFetchesAConfigOlderThanTheGap(t *testing.T) {
	checkSilent(t, "three hours old", true, func(*SilentServer) {})
	checkSilent(t, "the gap old", true, func(p *SilentServer) { p.SinceLastFetch = SilentServerGap })
}

// Never fetched: LastRefresh is the zero time, and the age saturates.
func TestSilentServerAConfigNeverFetchedCountsAsOld(t *testing.T) {
	checkSilent(t, "never", true, func(p *SilentServer) { p.SinceLastFetch = time.Since(time.Time{}) })
}

// A fetch minutes ago — the schedule's, a manual one, a new version's —
// already asked the bot.
func TestSilentServerNotWithinTheGapOfTheLastFetch(t *testing.T) {
	checkSilent(t, "just now", false, func(p *SilentServer) { p.SinceLastFetch = 0 })
	checkSilent(t, "a moment short", false, func(p *SilentServer) { p.SinceLastFetch = SilentServerGap - time.Millisecond })
}

// A second connect a minute after the first: the bot has not moved anybody
// since.
func TestSilentServerNotWithinTheGapOfTheLastTry(t *testing.T) {
	checkSilent(t, "tried now", false, func(p *SilentServer) { p.Tried, p.SinceLastTry = true, 0 })
	checkSilent(t, "tried a moment short", false, func(p *SilentServer) { p.Tried, p.SinceLastTry = true, SilentServerGap-time.Millisecond })
	checkSilent(t, "tried the gap ago", true, func(p *SilentServer) { p.Tried, p.SinceLastTry = true, SilentServerGap })
	checkSilent(t, "never tried", true, func(p *SilentServer) { p.Tried, p.SinceLastTry = false, 0 })
}

func TestSilentServerAClockMovedBackDoesNotHoldIt(t *testing.T) {
	checkSilent(t, "fetch ahead", true, func(p *SilentServer) { p.SinceLastFetch = -hour })
	checkSilent(t, "try ahead", true, func(p *SilentServer) { p.Tried, p.SinceLastTry = true, -hour })
}

// The user's switch: off, the app fetches nothing on its own.
func TestSilentServerNotWithAutomaticRefreshOff(t *testing.T) {
	checkSilent(t, "off", false, func(p *SilentServer) { p.Enabled = false })
}

func TestSilentServerNotWithoutASession(t *testing.T) {
	checkSilent(t, "no token", false, func(p *SilentServer) { p.HasSession = false })
}
