//go:build !windows

/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"errors"
	"syscall"
)

// bindSocketToInterfaceOS: only Windows sets a bypass router, so only there is
// a socket ever bound to the physical interface (socket_bind_windows.go). The
// package still builds and tests on other hosts, where tests replace it.
func bindSocketToInterfaceOS(syscall.RawConn, string, uint32) error {
	return errors.New("binding a socket to an interface is implemented for Windows only")
}
