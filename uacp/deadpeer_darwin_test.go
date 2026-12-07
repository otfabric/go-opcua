// SPDX-License-Identifier: MIT

package uacp

import "golang.org/x/sys/unix"

const (
	keepIdleOption    = unix.TCP_KEEPALIVE
	userTimeoutOption = 0 // none
)
