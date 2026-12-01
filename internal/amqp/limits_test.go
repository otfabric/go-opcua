// SPDX-License-Identifier: MIT

package amqp

import (
	"math"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

// TestClampFrameSize: a peer without max-frame-size gets frames of any size, in
// frames an int has the size of.
func TestClampFrameSize(t *testing.T) {
	t.Parallel()
	require.Equal(t, uint32(MinMaxFrameSize), clampFrameSize(0))
	require.Equal(t, uint32(4096), clampFrameSize(4096))
	require.Equal(t, uint32(math.MaxInt32), clampFrameSize(math.MaxUint32))
	c, cs := fuzzClient(t)
	cs.maxFrame = clampFrameSize(math.MaxUint32)
	d := cs.xfers[0]
	d.l.state, d.l.credit, cs.ctrl = linkAttached, 1, nil
	f, _, last := c.nextFrame(cs)
	require.True(t, last)
	require.Equal(t, d.payload, f.Payload)
	require.False(t, f.Body.(*Transfer).More)
}

// TestCreditTakenBack: a delivery that was chosen waits for credit again if the
// peer takes it back before its first frame, and another link goes first.
func TestCreditTakenBack(t *testing.T) {
	t.Parallel()
	c, cs := fuzzClient(t)
	d := cs.xfers[0]
	d.l.state, d.l.credit, cs.ctrl, cs.remoteIncomingWindow = linkAttached, 1, nil, 0
	f, _, _ := c.nextFrame(cs)
	require.Nil(t, f)
	require.Same(t, d, cs.cur)
	d.l.credit, cs.remoteIncomingWindow = 0, 10
	f, _, _ = c.nextFrame(cs)
	require.Nil(t, f)
	require.Zero(t, d.l.credit)
	require.Equal(t, []*outDelivery{d}, cs.xfers)
	d.l.credit = 1
	f, _, _ = c.nextFrame(cs)
	require.NotNil(t, f)
	require.Zero(t, d.l.credit)
	// A delivery that is under way needs no more.
	f, _, _ = c.nextFrame(cs)
	require.NotNil(t, f)
}

func TestHeartbeatInterval(t *testing.T) {
	t.Parallel()
	require.Equal(t, minHeartbeat, heartbeatInterval(time.Millisecond))
	require.Equal(t, time.Second, heartbeatInterval(2*time.Second))
}

// TestErrorText: the text of an error is bounded and is UTF-8.
func TestErrorText(t *testing.T) {
	t.Parallel()
	for _, b := range []string{"aaaa", "\xff\xff\xff\xff", "a\xffa\xff", "\xffa\xffa", "\u20aca", "a\u20ac"} {
		section := append([]byte{0x00, 0xb3, 0, 1, 0x86, 0xa0}, strings.Repeat(b, 25000)...)
		err := (&Message{}).UnmarshalBinary(append(section, 0x40))
		require.ErrorIs(t, err, ErrProtocol)
		require.LessOrEqual(t, len(err.Error()), len(ErrProtocol.Error())+2+maxErrorText)
		require.True(t, utf8.ValidString(err.Error()))
	}
	require.EqualError(t, protoErr("x %d", 1), ErrProtocol.Error()+": x 1")
	// No character is cut.
	require.EqualError(t, protoErr("%s\u20ac", strings.Repeat("a", maxErrorText-3)), ErrProtocol.Error()+": "+strings.Repeat("a", maxErrorText-3)+"\u20ac")
	require.EqualError(t, protoErr("%s\u20ac", strings.Repeat("a", maxErrorText-2)), ErrProtocol.Error()+": "+strings.Repeat("a", maxErrorText-2))
}

// TestTransfersWithinTheLimits: a peer may send what the link credit and the
// session window it was told allow, and nothing beyond.
func TestTransfersWithinTheLimits(t *testing.T) {
	t.Parallel()
	body := []byte{0, 0x53, 0x75, 0xa0, 1, 'x'}
	attached := func() (*Client, *conn) {
		c, cs := fuzzClient(t)
		cs.ctrl = nil
		_, err := c.handle(cs, &Frame{Body: &Attach{Name: "c-receiver-1", Handle: 7, Role: RoleSender, Source: &Source{Address: "t"}, Target: &Target{}}})
		require.NoError(t, err)
		return c, cs
	}
	id := uint32(0)
	transfer := func(c *Client, cs *conn, more bool) error {
		id++
		_, err := c.handle(cs, &Frame{Body: &Transfer{Handle: 7, DeliveryID: &id, DeliveryTag: []byte{1}, More: more}, Payload: body})
		return err
	}
	write := func(c *Client, cs *conn) (flows int) {
		for len(cs.ctrl) > 0 {
			if f, _, _ := c.nextFrame(cs); f != nil {
				if _, ok := f.Body.(*Flow); ok {
					flows++
				}
			}
		}
		return flows
	}

	c, cs := attached()
	require.ErrorIs(t, transfer(c, cs, false), ErrProtocol, "no credit was given")
	c, cs = attached()
	for range 3 {
		require.Equal(t, 1, write(c, cs))
		for range c.opts.Credit {
			require.NoError(t, transfer(c, cs, false))
		}
	}
	require.ErrorIs(t, transfer(c, cs, false), ErrProtocol)

	c, cs = attached()
	c.opts.SessionWindow = 10
	cs.incomingWindow = 10
	require.Equal(t, 1, write(c, cs))
	for range 3 {
		for range 10 {
			require.NoError(t, transfer(c, cs, true))
		}
		require.ErrorContains(t, func() error { _, err := c.onTransfer(cs, &Transfer{Handle: 7}, nil); return err }(), "session window")
		require.Equal(t, 1, write(c, cs))
	}
}
