// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func rootCounters(t *testing.T, p *PubSub) Counters {
	t.Helper()
	st, err := p.Status(Root)
	require.NoError(t, err)
	return st.Counters
}

// A panicking DataSetHandler must not take the program down: the panic is
// counted, the other handlers and later messages are still served.
func TestRecoversHandlerPanic(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	f := subscriberOnly(t, nil, WithDataSetHandler(func(*ReceivedDataSet) {
		if calls.Add(1) == 1 {
			panic("application bug")
		}
	}))
	f.sendSync(msg(message.DataSetMessageKeyFrame, 1, 1, 2, 3))
	f.sendSync(msg(message.DataSetMessageKeyFrame, 2, 4, 5, 6))
	require.Eventually(t, func() bool { return len(f.rec.dataSets()) == 2 && calls.Load() == 2 }, 2*time.Second, time.Millisecond)
	require.Equal(t, uint64(1), rootCounters(t, f.p).Panics)
}

// A panicking DataSource yields Bad fields; publishing goes on.
func TestRecoversDataSourcePanic(t *testing.T) {
	t.Parallel()
	f := publisherOnly(t, func(url string) *ua.PubSubConnectionDataType {
		return AttachWriterGroups(memConnection("c", url, uint16(1)), WriterGroup("wg", 1, 20*time.Millisecond, DataSetWriter("w", 1, "pds")))
	}, []*ua.PublishedDataSetDataType{testPDS("pds")},
		WithDataSource(DataSourceFunc(func(context.Context, []*ua.PublishedVariableDataType) []*ua.DataValue {
			panic("data source bug")
		})))
	nms := f.waitSent(3)
	require.NotEmpty(t, nms[0].Msgs)
	require.GreaterOrEqual(t, rootCounters(t, f.p).Panics, uint64(3))
}

// panicCodec panics while decoding.
type panicCodec struct{ fakeCodec }

func (panicCodec) Decode([]byte, *decodeOptions) (*message.NetworkMessage, error) {
	panic("decoder bug")
}

// A decoder that panics on a received message costs that message only.
func TestRecoversDecodePanic(t *testing.T) {
	t.Parallel()
	f := subscriberOnly(t, nil, func(o *options) { o.codecs = func(e encoding) codec { return panicCodec{fakeCodec{enc: e}} } })
	f.send(msg(message.DataSetMessageKeyFrame, 1, 1, 2, 3))
	f.send(msg(message.DataSetMessageKeyFrame, 2, 1, 2, 3))
	require.Eventually(t, func() bool {
		c := rootCounters(t, f.p)
		return c.Panics == 2 && c.DecodeErrors == 2
	}, 2*time.Second, time.Millisecond)
	require.Empty(t, f.rec.dataSets())
}

// panicHandler is a log handler that panics.
type panicHandler struct{}

func (panicHandler) Enabled(context.Context, slog.Level) bool  { panic("log") }
func (panicHandler) Handle(context.Context, slog.Record) error { panic("log") }
func (panicHandler) WithAttrs([]slog.Attr) slog.Handler        { panic("log") }
func (panicHandler) WithGroup(string) slog.Handler             { panic("log") }

// within fails the test if f, which takes the lock of a runtime, hangs.
func within(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("deadlock")
	}
}

// A log handler that panics, which the runtime calls under its lock, neither
// ends the program nor leaves the lock taken.
func TestRecoversLogPanic(t *testing.T) {
	t.Parallel()
	l := slog.New(panicHandler{})
	s := safeHandler{h: panicHandler{}, panics: new(atomic.Uint64)}
	require.Equal(t, s, s.WithAttrs(nil))
	require.Equal(t, s, s.WithGroup("g"))
	require.NoError(t, s.Handle(context.Background(), slog.Record{}))
	require.False(t, s.Enabled(context.Background(), slog.LevelError))
	require.Equal(t, uint64(4), s.panics.Load())
	inner := slog.DiscardHandler
	require.Equal(t, safeHandler{h: inner}, safeHandler{h: inner}.WithAttrs(nil))
	require.Equal(t, safeHandler{h: inner}, safeHandler{h: inner}.WithGroup("g"))

	f := publisherOnly(t, func(url string) *ua.PubSubConnectionDataType {
		return AttachWriterGroups(memConnection("c", url, uint16(1)), WriterGroup("wg", 1, 20*time.Millisecond, DataSetWriter("w", 1, "pds")))
	}, []*ua.PublishedDataSetDataType{testPDS("pds")}, WithLogger(l),
		WithDataSource(DataSourceFunc(func(context.Context, []*ua.PublishedVariableDataType) []*ua.DataValue { panic("data source bug") })))
	f.waitSent(1)
	within(t, func() {
		require.Positive(t, rootCounters(t, f.p).Panics)
		require.NoError(t, f.p.Disable(Root))
	})
}

type panicResolver struct{ *MemoryDataSource }

func (panicResolver) FieldMetaData(*ua.PublishedVariableDataType) *ua.FieldMetaData {
	panic("resolver bug")
}

// A FieldMetaDataResolver that panics under the lock of the runtime leaves the
// fields as without one.
func TestRecoversResolverPanic(t *testing.T) {
	t.Parallel()
	p, err := New(nil, WithDataSource(panicResolver{NewMemoryDataSource()}))
	require.NoError(t, err)
	within(t, func() {
		pds := PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDInt32))
		pds.DataSetMetaData = nil
		id, err := p.AddPublishedDataSet(pds)
		require.NoError(t, err)
		require.Equal(t, uint64(1), rootCounters(t, p).Panics)
		md := p.comps[id].(*publishedDataSet).md
		require.Equal(t, uint8(ua.TypeIDVariant), md.Fields[0].BuiltInType)
	})
}

// A WithTransportConfig hook that panics leaves its connection in Error, not
// opened with half a configuration, until it works.
func TestRecoversTransportConfigPanic(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	url := memURL(t)
	p, err := New(NewConfiguration(nil, memConnection("c", url, uint16(1))), withFakeCodec(), WithRetryInterval(50*time.Millisecond),
		WithTransportConfig(func(*ua.PubSubConnectionDataType, *transport.Config) {
			if n := calls.Add(1); n < 3 || n == 4 {
				panic("hook bug")
			}
		}))
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background()))
	cleanup.Register(t, func() { _ = p.Close() })
	id := firstOf(t, p, KindConnection)
	failed := false
	require.Eventually(t, func() bool {
		st, err := p.Status(id)
		require.NoError(t, err)
		if st.State == ua.PubSubStateError {
			failed = true
			require.ErrorIs(t, st.LastError, errTransportConfig)
		}
		return st.State == ua.PubSubStateOperational
	}, 10*time.Second, time.Millisecond)
	require.True(t, failed)
	require.Equal(t, uint64(2), rootCounters(t, p).Panics)
	require.Equal(t, int32(3), calls.Load())
	// The sender of an action message to another address.
	p.lock()
	c := p.comps[id].(*connection)
	gen := c.gen
	p.unlock()
	_, err = p.actionTransport(context.Background(), c, gen, brokerAuth{}, "mem://other")
	require.ErrorIs(t, err, errTransportConfig)
}

// DiscoveryOptions.Application that panics costs the description only.
func TestRecoversApplicationPanic(t *testing.T) {
	t.Parallel()
	p, err := New(nil, WithDiscovery(DiscoveryOptions{Application: func() *ua.ApplicationDescription { panic("application bug") }}))
	require.NoError(t, err)
	within(t, func() {
		p.lock()
		d := &message.Discovery{Application: p.applicationStatus(time.Now())}
		p.unlock()
		p.describeApplication(d)
		require.Equal(t, message.ApplicationInformationStatus, d.Application.Type)
		require.Equal(t, uint64(1), rootCounters(t, p).Panics)
	})
}
