/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"testing"
	"time"
)

// judgeClockBench is the loss judge's turn as runRelayLossJudge takes it, over
// TCP, with no rests begun.
type judgeClockBench struct {
	clock  relayJudgeClock
	judge  relayJudge
	ledger relayLedger
}

func (b *judgeClockBench) turn(samples []relayLossSample, at time.Time) []relayVerdict {
	v, _ := b.clock.turn(&b.judge, &b.ledger, samples, true, 0, func(string, uint64) bool { return false }, at)
	return v
}

// The book's minute across a gap in the judge's turns: fifteen lost over five
// windows, then five more. In one minute that is the ledger's twenty; with a
// sleep between them the window after it is not judged at all
// (relayJudgeClock).
func TestRelayLedgerStartsOverAfterAGapInTheTurns(t *testing.T) {
	for name, c := range map[string]struct {
		gap     time.Duration
		verdict bool
	}{
		"the next tick":             {gap: relayJudgeEvery, verdict: true},
		"a late tick, still ours":   {gap: relayJudgeMaxGap, verdict: true},
		"just past the gap":         {gap: relayJudgeMaxGap + time.Second, verdict: false},
		"a night with the lid shut": {gap: 8 * time.Hour, verdict: false},
	} {
		t.Run(name, func(t *testing.T) {
			var b judgeClockBench
			at := time.Now()
			for i := 0; i < 5; i++ {
				at = at.Add(relayJudgeEvery)
				if v := b.turn(fieldWindow(3), at); len(v) != 0 {
					t.Fatalf("rested %+v on 15 lost", v)
				}
			}
			at = at.Add(c.gap)
			v := b.turn(fieldWindow(5), at)
			if got := len(v) == 1 && v[0].relay == "193.203.43.37"; got != c.verdict {
				t.Fatalf("verdict %+v, want one: %v", v, c.verdict)
			}
		})
	}
}

// After a gap the book counts from nothing, from the window after the one that
// took the gap: that one's losses — the tail of the traffic before the sleep —
// are no evidence, and the ledger's own rule brings the verdict on the three
// windows booked after it.
func TestRelayLedgerCountsAfreshAfterAGap(t *testing.T) {
	var b judgeClockBench
	at := time.Now()
	b.turn(fieldWindow(9), at)
	at = at.Add(time.Hour)
	for i, lost := range []int{30, 9, 9} {
		if v := b.turn(fieldWindow(lost), at); len(v) != 0 {
			t.Fatalf("window %d after the gap: rested %+v", i+1, v)
		}
		at = at.Add(relayJudgeEvery)
	}
	if v := b.turn(fieldWindow(2), at); len(v) != 1 || v[0].relay != "193.203.43.37" {
		t.Fatalf("third window booked after the gap: got %+v", v)
	}
}

// A strike of the windows' judge does not outlive a sleep: one bad window before
// it and one after are not two windows in a row.
func TestRelayJudgeStrikeDoesNotOutliveASleep(t *testing.T) {
	var b judgeClockBench
	at := time.Now()
	if v := b.turn(fieldWindow(30), at); len(v) != 0 {
		t.Fatalf("first bad window: rested %+v", v)
	}
	at = at.Add(time.Hour)
	b.turn(nil, at) // the overdue tick that took the sleep
	at = at.Add(relayJudgeEvery)
	if v := b.turn(fieldWindow(30), at); len(v) != 0 {
		t.Fatalf("one bad window before the sleep and one after: rested %+v", v)
	}
	at = at.Add(relayJudgeEvery)
	if v := b.turn(fieldWindow(30), at); len(v) != 1 || v[0].relay != "193.203.43.37" {
		t.Fatalf("two bad windows in a row after the sleep: got %+v", v)
	}
}
