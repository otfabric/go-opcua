// SPDX-License-Identifier: MIT

//go:build !linux

package udp

// joinedGroupsOnly needs no option here: IP_MULTICAST_ALL is of Linux, see
// sockopt_linux.go.
func joinedGroupsOnly(uintptr) {}
