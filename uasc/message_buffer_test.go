// SPDX-License-Identifier: MIT

package uasc

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// logRecords is a slog.Handler that counts the records of each message.
type logRecords struct {
	mu sync.Mutex
	n  map[string]int
}

func (l *logRecords) Enabled(context.Context, slog.Level) bool { return true }
func (l *logRecords) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *logRecords) WithGroup(string) slog.Handler            { return l }
func (l *logRecords) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.n[r.Message]++
	return nil
}

func (l *logRecords) count(msg string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.n[msg]
}

// Each message that is sent or received has its record at slog.LevelDebug.
func TestSecureChannel_DebugRecords(t *testing.T) {
	logs := &logRecords{n: map[string]int{}}
	p := newCovPair(t, covRSA, covOpts{
		tweakClient: func(c *Config) { c.Logger = slog.New(logs) },
		tweakServer: func(c *Config) { c.Logger = slog.New(logs) },
		handle: func(p *covPair, msg *MessageBody) bool {
			req, ok := msg.Request().(*ua.ReadRequest)
			if !ok || len(req.NodesToRead) != 2 {
				return false
			}
			return p.server.SendMsgWithContext(context.Background(), nil, msg.RequestID, readResponse(req)) == nil
		},
	})
	for _, n := range []int{1, 2} {
		sent, received := logs.count("send"), logs.count("recv")
		p.read(t, n)
		require.Eventually(t, func() bool { return logs.count("send") >= sent+2 && logs.count("recv") >= received+2 },
			10*time.Second, time.Millisecond, "the request and the response")
	}
	require.NotZero(t, logs.count("got sequence number"))
}

// The buffer of a message that was sent is used again: it keeps nothing of the
// message, and what EncodeChunks returned is not part of it.
func TestOutgoingBuffers(t *testing.T) {
	c := newChannelInstance(&SecureChannel{cfg: &Config{SecurityPolicyURI: ua.SecurityPolicyURINone, SecurityMode: ua.MessageSecurityModeNone}})
	secret := bytes.Repeat([]byte("secret"), 100)
	msg := func() *Message {
		return c.newMessage(&ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{Value: &ua.DataValue{
			EncodingMask: ua.DataValueValue, Value: ua.MustVariant(secret)}}}}, id.WriteRequestEncodingDefaultBinary, 1)
	}
	for _, body := range []uint32{100, 4096} {
		m := msg()
		chunks, err := m.EncodeChunks(body)
		require.NoError(t, err)
		want := bytes.Clone(bytes.Join(chunks, nil))

		out, err := m.encode(body, 0, 0)
		require.NoError(t, err)
		require.Equal(t, len(chunks), out.count)
		var got []byte
		for i := range out.count {
			chunk := out.chunk(i)
			require.GreaterOrEqual(t, cap(chunk)-len(chunk), chunkTail)
			got = append(got, chunk...)
		}
		buf, next := (*out.buf)[:cap(*out.buf)], out.next
		out.release()
		require.NotContains(t, string(buf), "secret")
		if next != nil {
			require.NotContains(t, string((*next)[:cap(*next)]), "secret")
		}
		require.Equal(t, want, bytes.Join(chunks, nil))
		require.Equal(t, want, got)
	}
	big := make([]byte, maxChunkBuffer+1)
	big[0] = 1
	putChunkBuffer(&big)
	require.EqualValues(t, 1, big[0], "it is not kept")
}

// Sending does not allocate for each value of a message.
func TestSendAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("sync.Pool drops values at random under the race detector")
	}
	c := newChannelInstance(&SecureChannel{cfg: &Config{SecurityPolicyURI: ua.SecurityPolicyURINone, SecurityMode: ua.MessageSecurityModeNone}})
	resp := publishResponse(1000)
	send := func() {
		out, err := c.newMessage(resp, id.PublishResponseEncodingDefaultBinary, 1).encode(65535, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		for i := range out.count {
			_ = out.chunk(i)
		}
		out.release()
	}
	require.LessOrEqual(t, testing.AllocsPerRun(100, send), 12.0)
}
