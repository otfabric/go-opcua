// SPDX-License-Identifier: MIT

//go:build !linux

package uacp

import (
	"net"
	"time"
)

// setUserTimeout does nothing: the platform has no TCP_USER_TIMEOUT. The
// keep-alive and the write timeouts of the server bound the time instead.
func setUserTimeout(*net.TCPConn, time.Duration) {}
