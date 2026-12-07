// SPDX-License-Identifier: MIT

package uacp

import (
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	keepIdleOption    = unix.TCP_KEEPIDLE
	userTimeoutOption = unix.TCP_USER_TIMEOUT
)

// TestSetUserTimeout_NoSocket: a connection without a socket is left alone.
func TestSetUserTimeout_NoSocket(t *testing.T) {
	setUserTimeout(&net.TCPConn{}, time.Second)
}
