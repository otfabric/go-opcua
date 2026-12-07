// SPDX-License-Identifier: MIT

//go:build !linux && !darwin

package uacp

import (
	"net"
	"testing"
)

// requireDeadPeerDetection: the options cannot be read back here.
func requireDeadPeerDetection(*testing.T, *net.TCPConn) {}
