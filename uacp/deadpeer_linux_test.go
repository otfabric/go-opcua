// SPDX-License-Identifier: MIT

package uacp

import "golang.org/x/sys/unix"

const (
	keepIdleOption    = unix.TCP_KEEPIDLE
	userTimeoutOption = unix.TCP_USER_TIMEOUT
)
