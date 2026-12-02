/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import "time"

// Windows: the loss judges across a sleep (after iOS relay_judge_idle.go,
// relayLedgerClock).
//
// Both judges count in turns of relayJudgeEvery: the windows' judge wants
// relayJudgeStrikes windows in a row, and the ledger's six windows are its
// minute (relay_judge.go). On Android a phone that sleeps is not stepped through
// the sleep only because its Go clock stops with it. Here the laptop sleeps with
// the ticker pending and wakes to one overdue tick: the windows of whatever ran
// up to the lid closing are still in the book, a strike from before it still
// stands — a quiet window keeps the strikes — and the first window after it is
// one more of the same run. Twenty packets lost that way cost a relay half an
// hour's rest, twice that on a relapse, and the rest goes to relay_rest.json
// across restarts.
//
// So a gap in the turns starts both judges over, and the window that took the
// gap is judged by neither: what it settled is the tail of the traffic before
// the sleep — packets in flight when the host stopped, closed only by what came
// after it (relay_loss.go) — not a window of one path. Less than Android keeps
// across a long pause, which is the side to err on: a relay that still loses is
// judged again within a few windows.
//
// now is time.Now(), not the tick's value: an overdue tick carries the time it
// was due (time.sendTime), so the first one after a thaw would show no gap. Go's
// monotonic clock runs through a sleep on Windows (CLAUDE.md, Watchdog), so the
// gap is the sleep.

// relayJudgeMaxGap is how far apart two of the judge's turns may come with its
// windows still being windows in a row.
const relayJudgeMaxGap = 2 * relayJudgeEvery

// relayJudgeClock keeps the judges' windows in a row across a sleep.
type relayJudgeClock struct {
	last time.Time
}

// turn is judgeLossTurn, unless the last turn was more than relayJudgeMaxGap
// ago: then it starts both judges over, judges nothing and reports the gap —
// the return pass calls off what it had in flight (relay_return.go).
func (c *relayJudgeClock) turn(judge *relayJudge, ledger *relayLedger, samples []relayLossSample, overTCP bool, samplesGen uint64, restedAfter func(string, uint64) bool, now time.Time) (verdicts []relayVerdict, slept bool) {
	slept = !c.last.IsZero() && now.Sub(c.last) > relayJudgeMaxGap
	c.last = now
	if slept {
		*judge, *ledger = relayJudge{}, relayLedger{}
		return nil, true
	}
	return judgeLossTurn(judge, ledger, samples, overTCP, samplesGen, restedAfter), false
}
