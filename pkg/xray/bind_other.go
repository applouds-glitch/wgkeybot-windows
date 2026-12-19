//go:build !windows

/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xray

// bindToInterface binds nothing off Windows: the host tests run the package
// on macOS and Linux, where the tests replace bindFD anyway.
func bindToInterface(fd uintptr, network string, ifindex int) error { return nil }
