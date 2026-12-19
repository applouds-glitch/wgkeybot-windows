/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import "testing"

// setTunable sets v for one test.
func setTunable[T any](t *testing.T, v *tunable[T], val T) {
	t.Helper()
	prev := v.get()
	v.set(val)
	t.Cleanup(func() { v.set(prev) })
}
