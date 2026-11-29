// SPDX-License-Identifier: MIT

package unreachable

import (
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMark(t *testing.T) {
	err := fmt.Errorf("%w: https", io.EOF)
	dial := fmt.Errorf("post: %w", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED})
	m := Mark(err, dial)
	require.ErrorIs(t, m, Err)
	require.ErrorIs(t, m, io.EOF)
	require.NotErrorIs(t, m, syscall.ECONNREFUSED)
	require.Equal(t, err.Error(), m.Error())

	for _, cause := range []error{io.EOF, nil, &net.OpError{Op: "read", Err: errors.New("reset")}} {
		require.Equal(t, err, Mark(err, cause))
	}
}
