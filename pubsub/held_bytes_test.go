// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// heldBytes counts the memory of a value whatever its type: a text, an array
// or a Structure inside another value is not left out.
func TestHeldBytes(t *testing.T) {
	t.Parallel()
	const n = 100_000
	text := strings.Repeat("x", n)
	type named []byte
	type node struct{ Next *node }
	loop := &node{}
	loop.Next = loop
	for name, v := range map[string]any{
		"String":                    text,
		"ByteString":                []byte(text),
		"named ByteString":          named(text),
		"LocalizedText":             ua.NewLocalizedText(text),
		"QualifiedName":             &ua.QualifiedName{Name: text},
		"array of strings":          []string{"a", text},
		"array of ByteStrings":      [][]byte{nil, []byte(text)},
		"array of arrays":           [][]string{{"a"}, {"b", text}},
		"array of LocalizedTexts":   []*ua.LocalizedText{nil, ua.NewLocalizedText(text)},
		"array of Variants":         []*ua.Variant{ua.MustVariant(text)},
		"array of numbers":          make([]int64, n/8),
		"array of arrays of number": [][]int32{make([]int32, n/4)},
		"Structure":                 ua.NewExtensionObject(&ua.Argument{Name: text}),
		"map":                       map[string]any{"a": []string{text}},
		"fixed array":               [2]string{"a", text},
	} {
		got := heldBytes(v)
		require.GreaterOrEqual(t, got, n, name)
		require.Less(t, got, n+1000, name)
	}
	require.Zero(t, heldBytes(nil))
	require.Equal(t, 16, heldBytes(int32(1)))
	word := int(unsafe.Sizeof(uintptr(0)))
	require.Equal(t, 3*word, heldBytes([]time.Time(nil)))
	require.Equal(t, 3*word+2*int(unsafe.Sizeof(time.Time{})), heldBytes(make([]time.Time, 2)), "the Location is shared")
	require.Equal(t, word, heldBytes((*ua.LocalizedText)(nil)))
	require.Positive(t, heldBytes(loop), "it ends for a value that refers to itself")
	size, values := dataSetSize(&ReceivedDataSet{Changed: []int{0}, Fields: []ReceivedField{{Name: "a", Value: &ua.DataValue{Value: ua.MustVariant(int32(1))}}, {}}})
	require.Equal(t, 256+8+64+1+64+16, size)
	require.Equal(t, 16, values)
}

// TestHeldBytes_Shared: a value of the application whose parts refer to each
// other is counted, each part once, and in little time.
func TestHeldBytes_Shared(t *testing.T) {
	t.Parallel()
	type tree struct {
		Parent   *tree
		Children []*tree
		Names    map[string]*tree
		Text     string
	}
	const n = 10_000
	root := &tree{Text: strings.Repeat("x", n)}
	for range 3 {
		c := &tree{Parent: root, Text: strings.Repeat("y", n)}
		c.Names = map[string]*tree{"root": root, "self": c}
		root.Children = append(root.Children, c)
	}
	got := heldBytes(root)
	require.GreaterOrEqual(t, got, 4*n)
	require.Less(t, got, 4*n+1000)

	// A long chain, and an array that has itself.
	type link struct {
		Next *link
		Text string
	}
	var chain *link
	for range 10 * maxHeldDepth {
		chain = &link{Next: chain, Text: root.Text[:100]}
	}
	got = heldBytes(chain)
	require.GreaterOrEqual(t, got, 10*maxHeldDepth*100)
	require.Less(t, got, 10*maxHeldDepth*150)
	self := make([]any, n)
	for i := range self {
		self[i] = self
	}
	require.Less(t, heldBytes(self), 100*n)
	require.Positive(t, heldBytes(map[string]any{"a": self}))
}

// localizedField is a field with a LocalizedText of n bytes.
func localizedField(n int) *message.Field {
	return &message.Field{Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(ua.NewLocalizedText(strings.Repeat("x", n)))}}
}

// openReader is a running reader without filter with a DataSet of one
// LocalizedText, and a function that gives it a key or delta frame of a
// publisher.
func openReader(t *testing.T, opts ...Option) (*PubSub, *dataSetReader, func(pub uint64, typ message.DataSetMessageType, f *message.Field)) {
	t.Helper()
	url := memURL(t)
	p := newRuntime(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil),
		ReaderGroup("rg", DataSetReader("r", nil, 0, 0, MetaData("pds", Field{Name: "a", Type: ua.TypeIDLocalizedText}))))), opts...)
	require.Eventually(t, func() bool { return bus.subscribers(url) > 0 }, 5*time.Second, time.Millisecond)
	r := p.conns[0].rgs[0].readers[0]
	now := time.Now()
	return p, r, func(pub uint64, typ message.DataSetMessageType, f *message.Field) {
		now = now.Add(time.Millisecond)
		p.lock()
		defer p.unlock()
		p.processDSM(r, &message.NetworkMessage{Type: message.NetworkMessageDataSet, UADPMask: ua.UADPNetworkMessageContentMaskPublisherID, PublisherID: message.NewPublisherID(message.PublisherIDUInt16, pub)},
			&message.DataSetMessage{DataSetWriterID: 1, Type: typ, Valid: true, Fields: []*message.Field{f}}, encUADP, now, new(maxAbsentFields))
	}
}

// The DataSets that wait for a handler are bounded in bytes with values of any
// type.
func TestDeliveryLaneBytes_AnyType(t *testing.T) {
	t.Parallel()
	entered, release := make(chan struct{}, 100), make(chan struct{})
	p, r, send := openReader(t, WithDataSetHandler(func(*ReceivedDataSet) { entered <- struct{}{}; <-release }))
	cleanup.Register(t, func() { close(release) })
	send(1, message.DataSetMessageKeyFrame, localizedField(1))
	<-entered
	for range 40 {
		send(1, message.DataSetMessageKeyFrame, localizedField(1<<20))
	}
	require.Eventually(t, func() bool {
		var n uint64
		p.withLock(func() { n = r.ctr.DataSetsDropped })
		return n == 25
	}, 5*time.Second, time.Millisecond)
	r.lane.mu.Lock()
	defer r.lane.mu.Unlock()
	require.LessOrEqual(t, r.lane.bytes, maxLaneBytes)
	require.Len(t, r.lane.queue, 15)
}

// The values that the streams of a reader without filter keep are bounded in
// bytes: those heard least recently wait for their next key frame.
func TestReaderStreamsBytes(t *testing.T) {
	t.Parallel()
	complete := make(chan bool, 200)
	p, r, send := openReader(t, WithDataSetHandler(func(ds *ReceivedDataSet) { complete <- ds.Complete }))
	const n = 100
	for pub := range uint64(n) {
		send(pub+1, message.DataSetMessageKeyFrame, localizedField(1<<20))
		require.True(t, <-complete)
	}
	p.lock()
	bytes, kept := 0, 0
	for _, st := range r.streams {
		bytes += st.bytes
		if st.key {
			kept++
		}
	}
	require.Len(t, r.streams, n, "the sequence numbers stay")
	p.unlock()
	require.LessOrEqual(t, bytes, maxReaderBytes)
	require.Equal(t, maxReaderBytes>>20-1, kept)
	send(n, message.DataSetMessageDeltaFrame, localizedField(1))
	require.True(t, <-complete)
	send(1, message.DataSetMessageDeltaFrame, localizedField(1))
	require.False(t, <-complete)
}

// The calls of the TargetWriter that wait are bounded in bytes; one alone is
// not refused, whatever its size.
func TestWriteLaneBytes(t *testing.T) {
	t.Parallel()
	p, l := newWriteLane(t)
	w := &writeRecorder{}
	entered, release := make(chan struct{}), make(chan struct{})
	p.submit(l, w.item(0, 1, func(context.Context) { close(entered); <-release }))
	<-entered
	for i := range 3 {
		it := w.item(i+1, 1, nil)
		it.size = maxLaneBytes + 1 - i
		p.submit(l, it)
	}
	it := w.item(4, 1, nil)
	it.override = true
	p.submit(l, it)
	n, err := targetErrorsOf(p, l)
	require.Equal(t, uint64(2), n)
	require.ErrorIs(t, err, ErrTargetWritesBehind)
	close(release)
	require.Eventually(t, func() bool { return fmt.Sprint(w.got()) == "[0 1 4]" }, 5*time.Second, time.Millisecond)
	l.mu.Lock()
	defer l.mu.Unlock()
	require.Zero(t, l.bytes)
}

// The memory of what waits for the ProcessingOffset is bounded like its
// fields.
func TestProcessingOffsetBytesBound(t *testing.T) {
	t.Parallel()
	f := processingReader(t, nil)
	n := 0
	for range 2 {
		f.p.lock()
		f.p.process(f.r, 1, maxProcessingBytes/2, func() { n++ })
		f.p.unlock()
	}
	f.p.lock()
	defer f.p.unlock()
	require.Zero(t, f.r.proc.bytes)
	require.Equal(t, 2, n)
}
