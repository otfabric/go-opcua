// SPDX-License-Identifier: MIT

package ua

import (
	"fmt"
	"testing"
	"time"
)

// BenchmarkPublishResponse measures the codec with the message that a server
// sends most: a PublishResponse with the changes of n items.
func BenchmarkPublishResponse(b *testing.B) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, n := range []int{1, 1000} {
		items := make([]*MonitoredItemNotification, n)
		for i := range items {
			items[i] = &MonitoredItemNotification{ClientHandle: uint32(i), Value: &DataValue{
				EncodingMask: DataValueValue | DataValueSourceTimestamp | DataValueServerTimestamp,
				Value:        MustVariant(float64(i)), SourceTimestamp: now, ServerTimestamp: now,
			}}
		}
		msg := &PublishResponse{
			ResponseHeader: &ResponseHeader{Timestamp: now},
			NotificationMessage: &NotificationMessage{PublishTime: now, NotificationData: []*ExtensionObject{
				NewExtensionObject(&DataChangeNotification{MonitoredItems: items}),
			}},
		}
		wire, err := Encode(msg)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(fmt.Sprintf("encode/%d", n), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(wire)))
			for b.Loop() {
				if _, err := Encode(msg); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("decode/%d", n), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(wire)))
			for b.Loop() {
				if _, err := Decode(wire, new(PublishResponse)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
