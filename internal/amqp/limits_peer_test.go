// SPDX-License-Identifier: MIT

package amqp_test

import (
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/amqp"
)

// receiver subscribes a client with the credit to p and returns the handle of the
// receiver link.
func (p *peer) receiver(c *amqp.Client, in inbox) uint32 {
	p.t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := c.Subscribe(bg, "q", false, in.handle)
		done <- err
	}()
	a := expect[*amqp.Attach](p)
	p.send(&amqp.Attach{Name: a.Name, Handle: 3, Role: amqp.RoleSender, Source: a.Source, Target: a.Target, InitialDeliveryCount: 0})
	expect[*amqp.Flow](p)
	require.NoError(p.t, <-done)
	return 3
}

// TestRejectedDescription: the answer to a malformed message fits the frames of
// the peer and is valid.
func TestRejectedDescription(t *testing.T) {
	t.Parallel()
	p := newPeer(t)
	c := dialPeerOpen(t, p, amqp.Options{}, &amqp.Open{ContainerID: "peer", MaxFrameSize: 512})
	h := p.receiver(c, make(inbox, 1))
	for i, b := range []string{"a", "\xff", "a\xff", "\xffa", "\u20aca"} {
		payload := make([]byte, 0, 20100)
		payload = append(payload, 0x00, 0xb3, 0, 0, 0x4e, 0x20)
		payload = append(payload, strings.Repeat(b, 20000)[:20000]...)
		p.sendType(amqp.FrameAMQP, 0, &amqp.Transfer{Handle: h, DeliveryID: u32p(uint32(i)), DeliveryTag: []byte{byte(i)}}, append(payload, 0x40))
		f := p.read()
		d, ok := f.Body.(*amqp.Disposition)
		require.True(t, ok, "%T", f.Body)
		enc, err := amqp.AppendFrame(nil, f)
		require.NoError(t, err)
		require.LessOrEqual(t, len(enc), 512)
		r := d.State.(*amqp.Rejected)
		require.Equal(t, amqp.Symbol(amqp.CondDecodeError), r.Error.Condition)
		require.True(t, utf8.ValidString(r.Error.Description))
	}
}

// TestBackoffGrowsWhileConnectionsAreShort: the client waits longer each time
// before it connects again to a broker that ends its connections.
func TestBackoffGrowsWhileConnectionsAreShort(t *testing.T) {
	t.Parallel()
	for _, end := range []amqp.Body{&amqp.Close{Error: &amqp.Error{Condition: "amqp:connection:forced"}}, &amqp.Close{}, &amqp.End{}, &amqp.Begin{}, nil} {
		p := newPeer(t)
		c := make(chan *amqp.Client, 1)
		go func() {
			cl, _ := amqp.Dial(bg, amqp.Options{Server: p.url(), MinReconnectDelay: 50 * time.Millisecond, MaxReconnectDelay: 400 * time.Millisecond})
			c <- cl
		}()
		start := time.Now()
		for range 4 {
			p.handshake(nil)
			if end != nil {
				p.send(end)
			}
			_ = p.conn.(*net.TCPConn).CloseWrite()
			p.closed()
		}
		// After waits of 50, 100 and 200 ms, 20 % sooner at the most.
		require.GreaterOrEqual(t, time.Since(start), 280*time.Millisecond)
		_ = p.ln.Close()
		_ = (<-c).Close()
	}
}
