// SPDX-License-Identifier: MIT

package mqtt_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/mqtt"
)

// manyProperties is a PUBLISH with one User Property more than a client takes.
func manyProperties(qos byte, retain bool, id uint16) rawPacket {
	body := []byte{0, 1, 'a'}
	if qos > 0 {
		body = binary.BigEndian.AppendUint16(body, id)
	}
	var props []byte
	for range mqtt.MaxUserProperties + 1 {
		props = append(props, 0x26, 0, 0, 0, 0)
	}
	body = append(varint(body, len(props)), props...)
	body = append(body, "x"...)
	h := byte(mqtt.TypePublish<<4) | qos<<1
	if retain {
		h |= 1
	}
	return append(varint([]byte{h}, len(body)), body...)
}

func varint(b []byte, n int) []byte {
	for ; n > 127; n /= 128 {
		b = append(b, byte(n%128)|0x80)
	}
	return append(b, byte(n))
}

// TestTooManyUserPropertiesDropsTheMessage: a message with more User Properties
// than the client takes is acknowledged and dropped, and the connection stays.
func TestTooManyUserPropertiesDropsTheMessage(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	acks := make(chan mqtt.Packet, 16)
	go fakeBroker5(t, l, &mqtt.Connack{}, func(read func() mqtt.Packet, write func(mqtt.Packet)) {
		s, _ := read().(*mqtt.Subscribe)
		if s == nil {
			return
		}
		write(&mqtt.Suback{PacketID: s.PacketID, ReturnCodes: []byte{2}})
		write(manyProperties(0, true, 0))
		write(manyProperties(1, true, 7))
		write(manyProperties(2, true, 8))
		write(manyProperties(2, true, 8))
		write(&mqtt.Ack{Kind: mqtt.TypePubrel, PacketID: 8})
		write(&mqtt.Publish{Topic: "a", Payload: []byte("next")})
		for p := read(); p != nil; p = read() {
			acks <- p
		}
	})
	var connects atomic.Int32
	c := dial5(t, mqtt.Options{Server: "mqtt://" + l.Addr().String(), ClientID: "c", OnConnect: func(bool) { connects.Add(1) }})
	got := make(chan *mqtt.Message, 16)
	_, err = c.Subscribe(bg, "a", 2, func(m *mqtt.Message) { got <- m })
	require.NoError(t, err)
	for _, want := range []mqtt.Ack{{Kind: mqtt.TypePuback, PacketID: 7}, {Kind: mqtt.TypePubrec, PacketID: 8},
		{Kind: mqtt.TypePubrec, PacketID: 8}, {Kind: mqtt.TypePubcomp, PacketID: 8}} {
		select {
		case p := <-acks:
			a, ok := p.(*mqtt.Ack)
			require.True(t, ok, "%T", p)
			require.Equal(t, want, mqtt.Ack{Kind: a.Kind, PacketID: a.PacketID, ReasonCode: a.ReasonCode})
		case <-time.After(5 * time.Second):
			t.Fatal("no acknowledgement")
		}
	}
	select {
	case m := <-got:
		require.Equal(t, "next", string(m.Payload))
	case <-time.After(5 * time.Second):
		t.Fatal("the next message was not delivered")
	}
	require.Equal(t, int32(1), connects.Load())
}

// TestDroppedQoS2WithinReceiveMaximum: the dropped messages count for the Receive
// Maximum too.
func TestDroppedQoS2WithinReceiveMaximum(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	end := make(chan mqtt.Packet, 1)
	go fakeBroker5(t, l, &mqtt.Connack{}, func(read func() mqtt.Packet, write func(mqtt.Packet)) {
		write(manyProperties(2, false, 1))
		write(manyProperties(2, false, 2))
		_ = read() // PUBREC
		end <- read()
	})
	_ = dial5(t, mqtt.Options{Server: "mqtt://" + l.Addr().String(), ClientID: "c", ReceiveMaximum: 1})
	select {
	case p := <-end:
		d, ok := p.(*mqtt.Disconnect)
		require.True(t, ok, "%T", p)
		require.Equal(t, byte(mqtt.ReasonReceiveMaximumExceeded), d.ReasonCode)
	case <-time.After(5 * time.Second):
		t.Fatal("no DISCONNECT")
	}
}

// TestBackoffAfterProtocolErrors: the client waits before it connects again to a
// broker that violates the protocol, longer each time.
func TestBackoffAfterProtocolErrors(t *testing.T) {
	t.Parallel()
	for _, version := range []byte{mqtt.Version311, mqtt.Version5} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = l.Close() }()
		var connects atomic.Int32
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				connects.Add(1)
				br := bufioReader(conn)
				_, _ = mqtt.ReadPacketVersion(br, 0, version)
				b, _ := mqtt.EncodeVersion(&mqtt.Connack{}, version)
				_, _ = conn.Write(append(b, 0xd0, 1, 0)) // a PINGRESP with a body
				for err == nil {
					_, err = mqtt.ReadPacketVersion(br, 0, version)
				}
				_ = conn.Close()
			}
		}()
		_ = dial(t, mqtt.Options{Server: "mqtt://" + l.Addr().String(), ProtocolVersion: version, ClientID: "c",
			MinReconnectDelay: 50 * time.Millisecond, MaxReconnectDelay: 400 * time.Millisecond})
		time.Sleep(time.Second)
		// After 50, 150, 350, 750 ms, 20 % sooner at the most.
		require.LessOrEqual(t, connects.Load(), int32(6))
		require.Greater(t, connects.Load(), int32(2))
	}
}

func TestUserPropertiesError(t *testing.T) {
	t.Parallel()
	b := manyProperties(2, false, 9)
	_, err := mqtt.ReadPacketVersion(bufioReader(bytes.NewReader(b)), 0, mqtt.Version5)
	var up *mqtt.UserPropertiesError
	require.ErrorAs(t, err, &up)
	require.Equal(t, mqtt.UserPropertiesError{QoS: 2, PacketID: 9}, *up)
	require.ErrorIs(t, err, mqtt.ErrProtocol)
	require.ErrorContains(t, err, "more than 1024 user properties")
}

// deadlines notes the latest write deadline of a connection.
type deadlines struct {
	net.Conn
	latest *atomic.Int64
}

func (d deadlines) SetWriteDeadline(t time.Time) error {
	d.latest.Store(max(d.latest.Load(), t.UnixNano()))
	return d.Conn.SetWriteDeadline(t)
}

// TestWriteDeadline: the write deadline is that of the client, whatever Server
// Keep Alive the broker announces.
func TestWriteDeadline(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	go fakeBroker5(t, l, &mqtt.Connack{Props: mqtt.Properties{ServerKeepAlive: mqtt.Ptr(uint16(65535))}}, func(read func() mqtt.Packet, _ func(mqtt.Packet)) {
		for read() != nil {
		}
	})
	var latest atomic.Int64
	c := dial5(t, mqtt.Options{Server: "mqtt://" + l.Addr().String(), ClientID: "c", Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		return deadlines{conn, &latest}, err
	}})
	require.NoError(t, c.Publish(bg, "a", nil, 0, false))
	require.Positive(t, latest.Load())
	require.Less(t, time.Until(time.Unix(0, latest.Load())), 2*time.Minute)
}
