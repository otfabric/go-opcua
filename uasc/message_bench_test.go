// SPDX-License-Identifier: MIT

package uasc

import (
	"fmt"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// publishResponse is the response with the changes of n items.
func publishResponse(n int) *ua.PublishResponse {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	items := make([]*ua.MonitoredItemNotification, n)
	for i := range items {
		items[i] = &ua.MonitoredItemNotification{ClientHandle: uint32(i), Value: &ua.DataValue{
			EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp | ua.DataValueServerTimestamp,
			Value:        ua.MustVariant(float64(i)), SourceTimestamp: now, ServerTimestamp: now,
		}}
	}
	return &ua.PublishResponse{
		ResponseHeader: &ua.ResponseHeader{Timestamp: now},
		NotificationMessage: &ua.NotificationMessage{PublishTime: now, NotificationData: []*ua.ExtensionObject{
			ua.NewExtensionObject(&ua.DataChangeNotification{MonitoredItems: items}),
		}},
	}
}

// BenchmarkMessage measures a message from the response to the bytes that are
// written, and from the bytes that are read to the response.
func BenchmarkMessage(b *testing.B) {
	for _, sec := range []struct {
		name, uri string
		mode      ua.MessageSecurityMode
	}{
		{"None", ua.SecurityPolicyURINone, ua.MessageSecurityModeNone},
		{"Basic256Sha256", ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt},
	} {
		nonce := [2][]byte{make([]byte, 32), make([]byte, 32)}
		nonce[1][0] = 1
		side := func(local, remote []byte) *channelInstance {
			algo, err := uapolicy.Symmetric(sec.uri, local, remote)
			if err != nil {
				b.Fatal(err)
			}
			s := &SecureChannel{cfg: &Config{SecurityPolicyURI: sec.uri, SecurityMode: sec.mode}}
			c := newChannelInstance(s)
			c.algo = algo
			c.SetMaximumBodySize(65535)
			return c
		}
		from, to := side(nonce[0], nonce[1]), side(nonce[1], nonce[0])
		for _, n := range []int{1, 1000, 10000} {
			resp := publishResponse(n)
			var wire [][]byte
			b.Run(fmt.Sprintf("send/%s/%d", sec.name, n), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					wire = wire[:0]
					m := from.newMessage(resp, id.PublishResponseEncodingDefaultBinary, 1)
					benchSend(b, from, m, func(chunk []byte) { wire = append(wire, chunk) })
				}
			})
			// What was collected above is of buffers that are used again.
			wire = nil
			m := from.newMessage(resp, id.PublishResponseEncodingDefaultBinary, 1)
			benchSend(b, from, m, func(chunk []byte) { wire = append(wire, append([]byte(nil), chunk...)) })
			b.Run(fmt.Sprintf("receive/%s/%d", sec.name, n), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					var chunks []*MessageChunk
					for _, w := range wire {
						chunk := new(MessageChunk)
						r := append(make([]byte, 0, len(w)), w...) // as Conn.Receive returns it
						if _, err := chunk.Decode(r); err != nil {
							b.Fatal(err)
						}
						data, err := benchOpen(to, chunk, r)
						if err != nil {
							b.Fatal(err)
						}
						chunk.Data = data[8:]
						chunk.SequenceNumber = uint32(len(chunks)) + 1
						chunks = append(chunks, chunk)
					}
					if _, _, err := ua.DecodeService(mergeChunks(chunks)); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func benchSend(b *testing.B, c *channelInstance, m *Message, write func([]byte)) {
	out, err := m.encode(c.maxBodySize, 0, 0)
	if err != nil {
		b.Fatal(err)
	}
	defer out.release()
	for i := range out.count {
		chunk, err := c.signAndEncrypt(m, out.chunk(i))
		if err != nil {
			b.Fatal(err)
		}
		write(chunk)
	}
}

func benchOpen(c *channelInstance, m *MessageChunk, r []byte) ([]byte, error) {
	return c.openMessage(m, r, true)
}
