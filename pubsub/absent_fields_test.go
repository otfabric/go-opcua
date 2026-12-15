// SPDX-License-Identifier: MIT

package pubsub

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestAbsentFieldsOfANetworkMessage: the fields that the DataSetMessages of one
// NetworkMessage do not carry are bounded; the next message is taken. It does
// not run in parallel: it measures the memory.
func TestAbsentFieldsOfANetworkMessage(t *testing.T) {
	const mdFields = 65000
	url := memURL(t)
	rec := &recorder{}
	sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil),
		ReaderGroup("rg", DataSetReader("r", uint16(7), 0, 1, namedMetaData(mdFields, 1))))), WithDataSetHandler(rec.handler))
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 5*time.Second, time.Millisecond)
	payload := func(n int) []byte {
		return []byte(`{"MessageId":"x","MessageType":"ua-data","PublisherId":"7","Messages":[` +
			strings.TrimSuffix(strings.Repeat(`{"DataSetWriterId":1,"Payload":{}},`, n), ",") + `]}`)
	}
	// taken counts the DataSets the reader took: those of this size can
	// fill its delivery lane (maxLaneBytes) faster than the handler takes
	// them.
	taken := func() uint64 { return uint64(len(rec.dataSets())) + counters(t, sub).DataSetsDropped }
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	bus.inject(url, "", payload(100))
	require.Eventually(t, func() bool { return counters(t, sub).DecodeErrors+taken() == 100 }, 20*time.Second, time.Millisecond)
	runtime.ReadMemStats(&after)
	require.Equal(t, uint64(maxAbsentFields/mdFields), taken())
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(256<<20))
	bus.inject(url, "", payload(1))
	require.Eventually(t, func() bool { return taken() == maxAbsentFields/mdFields+1 }, 20*time.Second, time.Millisecond)

	// A message that carries its fields has no bound.
	dsm := &message.DataSetMessage{DataSetWriterID: 1, Type: message.DataSetMessageKeyFrame, Valid: true}
	for k := range mdFields {
		dsm.Fields = append(dsm.Fields, &message.Field{Name: fmt.Sprintf("f%d", k), Value: int32Value(1)})
	}
	sub.lock()
	sub.processDSM(sub.conns[0].rgs[0].readers[0], &message.NetworkMessage{Type: message.NetworkMessageDataSet}, dsm, encJSON, time.Now(), new(int))
	sub.unlock()
	require.Eventually(t, func() bool { return taken() == maxAbsentFields/mdFields+2 }, 5*time.Second, time.Millisecond)
}

// TestReaderStreamFieldsBound: the fields the streams of a reader keep are
// bounded; the streams heard least recently wait for a key frame.
func TestReaderStreamFieldsBound(t *testing.T) {
	t.Parallel()
	const mdFields = 65000
	rec := &recorder{}
	url := memURL(t)
	sub := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil),
		ReaderGroup("rg", DataSetReader("r", nil, 0, 1, namedMetaData(mdFields, 1))))), WithDataSetHandler(rec.handler))
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 5*time.Second, time.Millisecond)
	r := sub.conns[0].rgs[0].readers[0]
	now := time.Now()
	send := func(pub uint64, typ message.DataSetMessageType) *ReceivedDataSet {
		now = now.Add(time.Millisecond)
		n := len(rec.dataSets())
		sub.lock()
		sub.processDSM(r, &message.NetworkMessage{Type: message.NetworkMessageDataSet, UADPMask: ua.UADPNetworkMessageContentMaskPublisherID, PublisherID: message.NewPublisherID(message.PublisherIDUInt16, pub)},
			&message.DataSetMessage{DataSetWriterID: 1, Type: typ, Valid: true, Fields: []*message.Field{{Value: int32Value(1)}}}, encUADP, now, new(maxAbsentFields))
		sub.unlock()
		ds := rec.wait(t, n+1)
		return ds[n]
	}
	const kept = maxReaderFields / mdFields
	for pub := range uint64(kept + 5) {
		send(pub, message.DataSetMessageKeyFrame)
	}
	sub.lock()
	n := 0
	for _, st := range r.streams {
		n += len(st.fields)
	}
	streams := len(r.streams)
	sub.unlock()
	require.Equal(t, kept+5, streams)
	require.Equal(t, kept*mdFields, n)
	require.True(t, send(kept+4, message.DataSetMessageDeltaFrame).Complete)
	require.True(t, send(5, message.DataSetMessageDeltaFrame).Complete)
	require.False(t, send(0, message.DataSetMessageDeltaFrame).Complete)
	require.True(t, send(0, message.DataSetMessageKeyFrame).Complete)
	require.Equal(t, ua.StatusCode(0), rec.dataSets()[0].Status)
}
