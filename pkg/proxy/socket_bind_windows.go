//go:build windows

/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"encoding/binary"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// IP_UNICAST_IF and IPV6_UNICAST_IF (ws2ipdef.h): the outgoing interface of a
// socket's unicast traffic. Set before connect, the stack looks the route up
// on that interface alone, so the physical default route serves the socket
// while 0.0.0.0/0 of our wintun serves everything else — what wireguard-go's
// own bind does to keep its UDP out of the tunnel (conn/bind_windows.go).
const (
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

// bindSocketToInterfaceOS binds c to the interface with index: IPv4 takes it
// in network byte order (MSDN; as wireguard-go's bindSocketToInterface4),
// IPv6 in host order. network is the dialer's ("tcp4", "tcp6", "udp4", ...).
func bindSocketToInterfaceOS(c syscall.RawConn, network string, index uint32) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		if isIPv6Network(network) {
			serr = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf, int(index))
			return
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], index)
		serr = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIf, int(*(*uint32)(unsafe.Pointer(&b[0]))))
	})
	if err != nil {
		return err
	}
	return serr
}
