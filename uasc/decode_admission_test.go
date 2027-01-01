// SPDX-License-Identifier: MIT

package uasc

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/decodemem"
	"github.com/otfabric/go-opcua/internal/testutil/shaped"
	"github.com/otfabric/go-opcua/ua"
)

// manyDimensions is a request that takes much more memory than its length lets
// expect.
func manyDimensions() *ua.WriteRequest {
	return &ua.WriteRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now()}, NodesToWrite: []*ua.WriteValue{{
		NodeID: ua.NewTwoByteNodeID(1), AttributeID: ua.AttributeIDValue,
		Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: shaped.Booleans(2000)},
	}}}
}

type admission struct {
	messageType string
	reqID       uint32
	length      int
	memory      int
}

// TestDecodeAdmission: every message of a client is admitted before it is
// decoded, with the memory that takes at most; one that took more is admitted
// again, with what it took, and delivered once.
func TestDecodeAdmission(t *testing.T) {
	var mu sync.Mutex
	var asked []admission
	got := make(chan *MessageBody, 4)
	p := newCovPair(t, covNone, covOpts{
		tweakServer: func(c *Config) {
			c.DecodeAdmission = func(messageType string, reqID uint32, message []byte, memory int) error {
				mu.Lock()
				defer mu.Unlock()
				asked = append(asked, admission{messageType, reqID, len(message), memory})
				return nil
			}
		},
		tweakClient: func(c *Config) {
			c.DecodeAdmission = func(string, uint32, []byte, int) error {
				t.Error("asked for a response")
				return nil
			}
		},
		handle: func(p *covPair, msg *MessageBody) bool {
			got <- msg
			return false
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, p.client.SendRequest(ctx, &ua.ReadRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now()}, NodesToRead: []*ua.ReadValueID{}}, nil, func(ua.Response) error { return nil }))
	small := <-got
	go func() {
		_ = p.client.SendRequest(ctx, manyDimensions(), nil, func(ua.Response) error { return nil })
	}()
	large := <-got

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, asked, 4)
	require.Equal(t, "OPN", asked[0].messageType)
	for _, a := range asked[:3] {
		require.Equal(t, decodemem.Bound(a.length), a.memory)
	}
	require.Equal(t, "MSG", asked[1].messageType)
	require.Equal(t, small.RequestID, asked[1].reqID)
	require.LessOrEqual(t, small.Memory(), asked[1].memory)
	require.Equal(t, large.RequestID, asked[2].reqID)
	require.Greater(t, large.Memory(), asked[2].memory)
	require.Equal(t, admission{"MSG", large.RequestID, asked[2].length, large.Memory()}, asked[3])
	require.IsType(t, &ua.WriteRequest{}, large.Request())
}

// TestDecodeAdmission_refused: a message that is not admitted is not decoded;
// Receive returns the error with the id of the request.
func TestDecodeAdmission_refused(t *testing.T) {
	ended := errors.New("ended")
	got := make(chan *MessageBody, 1)
	p := newCovPair(t, covNone, covOpts{noServe: true, noOpen: true, tweakServer: func(c *Config) {
		c.DecodeAdmission = func(messageType string, _ uint32, _ []byte, _ int) error {
			if messageType == "MSG" {
				return ended
			}
			return nil
		}
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go func() {
		_ = p.server.Receive(ctx)
		got <- p.server.Receive(ctx)
	}()
	require.NoError(t, p.client.Open(ctx))
	go func() {
		_ = p.client.SendRequest(ctx, &ua.ReadRequest{RequestHeader: &ua.RequestHeader{Timestamp: time.Now()}}, nil, func(ua.Response) error { return nil })
	}()
	msg := <-got
	require.ErrorIs(t, msg.Err, ended)
	require.NotZero(t, msg.RequestID)
	require.Nil(t, msg.Request())
}
