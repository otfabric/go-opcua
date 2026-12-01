// SPDX-License-Identifier: MIT

//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package udp

import (
	"errors"
	"net/netip"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestListenGroupErrors: the errors of the socket, its options and its address.
func TestListenGroupErrors(t *testing.T) {
	none := func(uintptr) error { return nil }
	_, err := bindSocket(-1, &syscall.SockaddrInet4{}, none)
	require.Error(t, err)
	_, err = listenGroup(netip.MustParseAddrPort("192.0.2.1:4840"), nil, none)
	require.ErrorIs(t, err, syscall.EADDRNOTAVAIL)
	failed := errors.New("option")
	_, err = listenGroup(netip.MustParseAddrPort("239.255.42.96:4840"), nil, func(uintptr) error { return failed })
	require.ErrorIs(t, err, failed)
}
