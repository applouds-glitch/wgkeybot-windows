//go:build windows

/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package xray

import (
	"encoding/binary"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// IP_UNICAST_IF and IPV6_UNICAST_IF (ws2ipdef.h): the outgoing interface of a
// socket's unicast traffic, as pkg/proxy's socket_bind_windows.go sets it for
// the app's API past the tunnel.
const (
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

// bindToInterface binds fd to the interface with index ifindex: IPv4 takes it
// in network byte order (MSDN; as wireguard-go's bindSocketToInterface4),
// IPv6 in host order. network is the dialer's ("tcp4", "udp6", ...).
func bindToInterface(fd uintptr, network string, ifindex int) error {
	h := windows.Handle(fd)
	if strings.HasSuffix(network, "6") {
		return windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf, ifindex)
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(ifindex))
	return windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIf, int(*(*uint32)(unsafe.Pointer(&b[0]))))
}
