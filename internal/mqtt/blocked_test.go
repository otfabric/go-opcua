// SPDX-License-Identifier: MIT

package mqtt

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
)

// blockedConn is a connection whose peer does not read until open is closed.
type blockedConn struct {
	discardConn
	entered chan struct{} // gets an element for every Write
	open    chan struct{}

	mu      sync.Mutex
	written bytes.Buffer
}

func (b *blockedConn) Write(p []byte) (int, error) {
	b.entered <- struct{}{}
	<-b.open
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.written.Write(p)
}

// blockedClient is a client on a connection that takes no packet, as nothing
// reads it, and a write that is blocked on it.
func blockedClient(t *testing.T) (*Client, *blockedConn) {
	t.Helper()
	c, err := newClient(Options{Server: "mqtt://blocked", ProtocolVersion: Version5})
	require.NoError(t, err)
	conn := &blockedConn{entered: make(chan struct{}, 16), open: make(chan struct{})}
	c.conn = &link{conn: conn, version: Version5, maxQoS: 2, quota: 100}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Publish(ctx, "first", nil, 0, false) }()
	<-conn.entered
	cancel()
	require.ErrorIs(t, <-done, context.Canceled, "while it is written")
	return c, conn
}

// TestContextOfABlockedWrite: a call returns when its ctx ends, also when the
// broker does not read. What was not written yet of QoS 0 and SUBSCRIBE is
// dropped; a publication with another QoS and an UNSUBSCRIBE are sent.
func TestContextOfABlockedWrite(t *testing.T) {
	t.Parallel()
	c, conn := blockedClient(t)
	sub := &Subscription{c: c, filter: "old", id: 1}
	c.subs["old"] = &subEntry{tf: TopicFilter{Filter: "old"}, handlers: map[uint64]Handler{1: func(*Message) {}}}

	short := func() context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		cleanup.Register(t, cancel)
		return ctx
	}
	require.ErrorIs(t, c.Publish(short(), "qos0", nil, 0, false), context.DeadlineExceeded)
	_, err := c.Subscribe(short(), "new", 1, func(*Message) {})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NotContains(t, c.subs, "new")
	require.ErrorIs(t, c.Publish(short(), "qos1", nil, 1, false), context.DeadlineExceeded)
	require.ErrorIs(t, sub.Unsubscribe(short()), context.DeadlineExceeded)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, c.Publish(ended, "ended", nil, 0, false), context.Canceled)

	close(conn.open)
	require.NoError(t, c.Publish(context.Background(), "last", nil, 0, false))
	c.wg.Wait()
	r := bufio.NewReader(&conn.written)
	var topics []string
	for range 4 {
		p, err := ReadPacketVersion(r, 0, Version5)
		require.NoError(t, err)
		switch p := p.(type) {
		case *Publish:
			topics = append(topics, p.Topic)
		case *Unsubscribe:
			topics = append(topics, p.Filters...)
		}
	}
	require.ElementsMatch(t, []string{"first", "qos1", "old", "last"}, topics)
	require.Zero(t, r.Buffered())
	require.Len(t, c.inflight, 1, "the publication the broker has to acknowledge")
	require.Empty(t, c.acks)
}

// TestWriteOfAClosedClient: no write begins once the client is closed.
func TestWriteOfAClosedClient(t *testing.T) {
	t.Parallel()
	c, err := newClient(Options{Server: "mqtt://closed"})
	require.NoError(t, err)
	l := &link{conn: &net.TCPConn{}, version: Version5}
	c.closed = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.ErrorIs(t, c.writeContext(ctx, l, &Disconnect{}), ErrClosed)
	require.ErrorIs(t, c.writeContext(ctx, l, &Disconnect{}), ErrClosed, "the first one is over")
}

// TestUnsubscribeTooLarge: an UNSUBSCRIBE above the Maximum Packet Size of the
// broker is not waited for.
func TestUnsubscribeTooLarge(t *testing.T) {
	t.Parallel()
	for _, ctx := range []context.Context{t.Context(), context.Background()} {
		c, err := newClient(Options{Server: "mqtt://large"})
		require.NoError(t, err)
		c.conn = &link{conn: discardConn{}, version: Version5, maxOut: 4}
		c.subs["topic"] = &subEntry{handlers: map[uint64]Handler{1: func(*Message) {}}}
		require.NoError(t, (&Subscription{c: c, filter: "topic", id: 1}).Unsubscribe(ctx))
		require.Empty(t, c.acks)
		c.wg.Wait()
	}
}
