// SPDX-License-Identifier: MIT

package uacp

import (
	"bytes"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/ua"
)

// TestReceive reads each kind of chunk, whole and broken, with the debug log
// on and off.
func TestReceive(t *testing.T) {
	chunk := func(typ string, size int, body []byte) []byte {
		b := append([]byte(typ), 0, 0, 0, 0)
		binary.LittleEndian.PutUint32(b[4:], uint32(size))
		return append(b, body...)
	}
	errBody, err := ua.Encode(&Error{ErrorCode: uint32(ua.StatusBadTCPInternalError), Reason: "no"})
	require.NoError(t, err)

	const bufSize = 8192
	tests := []struct {
		name string
		sent []byte
		want error // nil: the chunk itself is returned
	}{
		{"message", chunk("MSGF", 12, []byte{1, 2, 3, 4}), nil},
		{"header only", chunk("MSGF", 8, nil), nil},
		{"nothing", nil, io.EOF},
		{"end in the header", []byte("MSG"), io.ErrUnexpectedEOF},
		{"end in the body", chunk("MSGF", 12, []byte{1, 2}), io.ErrUnexpectedEOF},
		{"larger than the buffer", chunk("MSGF", bufSize+1, nil), errors.ErrMessageTooLarge},
		{"smaller than the header", chunk("MSGF", 7, nil), errors.ErrMessageTooSmall},
		{"error", chunk("ERRF", 8+len(errBody), errBody), &Error{ErrorCode: uint32(ua.StatusBadTCPInternalError), Reason: "no"}},
		{"error without a body", chunk("ERRF", 8, nil), io.ErrUnexpectedEOF},
	}
	for _, debug := range []bool{false, true} {
		for _, tt := range tests {
			name := tt.name
			if debug {
				name += ", debug log"
			}
			t.Run(name, func(t *testing.T) {
				a, b := net.Pipe()
				defer func() { _ = a.Close() }()
				c := newConn(b, &Acknowledge{ReceiveBufSize: bufSize, SendBufSize: bufSize})
				defer func() { _ = c.Close() }()
				var log bytes.Buffer
				if debug {
					c.SetLogger(slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})}))
				}
				go func() {
					_, _ = a.Write(tt.sent)
					_ = a.Close()
				}()

				got, err := c.Receive()
				if tt.want == nil {
					require.NoError(t, err)
					require.Equal(t, tt.sent, got)
					require.Equal(t, debug, bytes.Contains(log.Bytes(), []byte("received message")))
					return
				}
				require.Nil(t, got)
				var want *Error
				if errors.As(tt.want, &want) {
					require.Equal(t, want, err)
					return
				}
				require.ErrorIs(t, err, tt.want)
			})
		}
	}
}
