// SPDX-License-Identifier: MIT

package server

import (
	"runtime"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// benchNotifications is how many notifications a retained message has in the
// benchmarks: about what fits in one MiB of small values.
const benchNotifications = 25000

// benchMessage returns a message of n data change notifications with Int64
// values and both timestamps, made by items of perItem notifications each, and
// what of it needs access rights when it is sent again.
func benchMessage(seq uint32, n, perItem int) (*ua.NotificationMessage, []sentItem) {
	now := time.Now()
	out := make([]*ua.MonitoredItemNotification, n)
	from := make([]*MonitoredItem, n)
	var item *MonitoredItem
	for i := range out {
		if i%perItem == 0 {
			item = &MonitoredItem{}
		}
		out[i] = &ua.MonitoredItemNotification{
			ClientHandle: uint32(i / perItem),
			Value: &ua.DataValue{
				EncodingMask:    ua.DataValueValue | ua.DataValueSourceTimestamp | ua.DataValueServerTimestamp,
				Value:           ua.MustVariant(int64(i)),
				SourceTimestamp: now,
				ServerTimestamp: now,
			},
		}
		from[i] = item
	}
	dcn := ua.NewExtensionObject(&ua.DataChangeNotification{MonitoredItems: out, DiagnosticInfos: []*ua.DiagnosticInfo{}})
	return &ua.NotificationMessage{SequenceNumber: seq, PublishTime: now, NotificationData: []*ua.ExtensionObject{dcn}}, sentValues(out, from)
}

// retransHeapInUse returns the heap in use after the garbage was collected.
func retransHeapInUse() uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return m.HeapInuse
}

// BenchmarkRetransmissionMemory fills the retransmission queue of a session
// with messages that are never acknowledged and reports the heap it keeps.
func BenchmarkRetransmissionMemory(b *testing.B) {
	for b.Loop() {
		b.StopTimer()
		sess := newTestServer().sb.NewSession()
		sub := sessionSub(sess, 1)
		before := retransHeapInUse()
		b.StartTimer()
		for seq := range uint32(sess.retransmission.size()) {
			msg, sent := benchMessage(seq+1, benchNotifications, 100)
			sub.storeSentMessage(msg, sent)
		}
		b.StopTimer()
		kept := retransHeapInUse() - before
		n := float64(sess.retransmission.size() * benchNotifications)
		b.ReportMetric(float64(kept)/(1<<20), "MiB/session")
		b.ReportMetric(float64(kept)/n, "B/notification")
		runtime.KeepAlive(sub)
		b.StartTimer()
	}
}

// BenchmarkRetransmissionPublish is the work of a Publish response that
// depends on the retransmission queue: the message is kept, and the response
// that has it is encoded. The queue is full, so each message pushes out the
// oldest one.
//
// In the sub-benchmark acked, the client acknowledges each message before the
// next one is sent; in unacked it acknowledges none.
func BenchmarkRetransmissionPublish(b *testing.B) {
	b.Run("acked", func(b *testing.B) { benchmarkPublish(b, true) })
	b.Run("unacked", func(b *testing.B) { benchmarkPublish(b, false) })
}

func benchmarkPublish(b *testing.B, acked bool) {
	sess := newTestServer().sb.NewSession()
	sub := sessionSub(sess, 1)
	base, sent := benchMessage(1, benchNotifications, 100)
	seq := uint32(0)
	for b.Loop() {
		seq++
		if acked {
			sub.dropSentMessage(seq - 1)
		}
		msg := *base
		msg.SequenceNumber = seq
		sub.storeSentMessage(&msg, sent)
		resp := &ua.PublishResponse{
			ResponseHeader:      &ua.ResponseHeader{Timestamp: time.Now(), ServiceDiagnostics: &ua.DiagnosticInfo{}, AdditionalHeader: ua.NewExtensionObject(nil)},
			SubscriptionID:      sub.ID,
			NotificationMessage: &msg,
		}
		if _, err := ua.Encode(resp); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkRetransmissionRepublish is what a Republish takes to get a kept
// message back.
func BenchmarkRetransmissionRepublish(b *testing.B) {
	srv := newTestServer()
	_, sub, _ := newTestSubscription(srv)
	msg, _ := benchMessage(1, benchNotifications, 100)
	sub.storeSentMessage(msg, nil)
	for b.Loop() {
		if sub.resendable(1) == nil {
			b.Fatal("not kept")
		}
	}
}

// BenchmarkRetransmissionCompact compares the check that a message decodes
// back with its encoding, the two steps of compacting it, and the decoding of
// a Republish of a compact message.
func BenchmarkRetransmissionCompact(b *testing.B) {
	msg, _ := benchMessage(1, benchNotifications, 100)
	dcn := msg.NotificationData[0].Value.(*ua.DataChangeNotification)
	b.Run("check", func(b *testing.B) {
		for b.Loop() {
			var c decodeCheck
			if !c.dataChanges(dcn) {
				b.Fatal("refused")
			}
		}
	})
	b.Run("encode", func(b *testing.B) {
		for b.Loop() {
			if _, err := ua.Encode(dcn); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("republish", func(b *testing.B) {
		m := sentMessage{seq: 1, data: compactData(msg)}
		for b.Loop() {
			_ = m.message()
		}
	})
}
