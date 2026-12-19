/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import "sync/atomic"

// tunable is a setting the host tests change, read by goroutines nothing waits
// for: the watch of a session's relay (runSession) runs on for a moment after
// the session returns, and the losers of an attempt's race after the attempt
// (reapRace). A worker of one test can still be reading it when the next test
// sets it, so it is read and set atomically. In the app it is never set.
type tunable[T any] struct{ v atomic.Pointer[T] }

func newTunable[T any](v T) *tunable[T] {
	t := &tunable[T]{}
	t.v.Store(&v)
	return t
}

func (t *tunable[T]) get() T { return *t.v.Load() }

func (t *tunable[T]) set(v T) { t.v.Store(&v) }
