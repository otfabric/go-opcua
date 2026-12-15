// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// failure is what a callback does when it fails: panic or end its goroutine.
type failure int

const (
	failPanic failure = iota
	failGoexit
)

func (f failure) String() string { return [...]string{"panic", "Goexit"}[f] }

// once fails the first time it is called, with f.
func (f failure) once() func() {
	var n atomic.Int32
	return func() {
		if n.Add(1) != 1 {
			return
		}
		if f == failPanic {
			panic("callback bug")
		}
		runtime.Goexit()
	}
}

// exitEvent reports whether one of evs is the transition of the component
// named name to Error with ErrCallbackExited.
func exitEvent(evs []Event, name string) bool {
	for _, ev := range evs {
		if ev.Type == EventStateChanged && ev.Component.Name == name && ev.Component.State == ua.PubSubStateError && errors.Is(ev.Err, ErrCallbackExited) {
			return true
		}
	}
	return false
}

// A callback of the delivery of a DataSet that panics is counted, one that
// ends the goroutine of the transport too, and its connection starts again
// with a new transport: the next message is delivered either way. A
// DataSetHandler and a TargetWriter run on lanes of their reader: one that
// ends that goroutine leaves the connection running.
func TestCallbackFailureDelivery(t *testing.T) {
	t.Parallel()
	for _, f := range []failure{failPanic, failGoexit} {
		for _, class := range []string{"DataSetHandler", "TargetWriter", "event handler"} {
			t.Run(f.String()+"/"+class, func(t *testing.T) {
				t.Parallel()
				fail := f.once()
				var opts []Option
				var targets bool
				switch class {
				case "DataSetHandler":
					opts = append(opts, WithDataSetHandler(func(*ReceivedDataSet) { fail() }))
				case "TargetWriter":
					targets = true
					opts = append(opts, WithTargetWriter(targetWriterFunc(func() { fail() })))
				case "event handler":
					// The reader becomes Operational with the first message.
					opts = append(opts, WithEventHandler(func(ev Event) {
						if ev.Component.Kind == KindDataSetReader && ev.Component.State == ua.PubSubStateOperational {
							fail()
						}
					}))
				}
				fx := subscriberOnly(t, func(r *ua.DataSetReaderDataType) {
					if targets {
						SetTargetVariables(r, &ua.FieldTargetDataType{TargetNodeID: nodeA, AttributeID: ua.AttributeIDValue})
					}
				}, opts...)
				fx.send(msg(message.DataSetMessageKeyFrame, 1, 1, 2, 3))
				if f == failGoexit {
					require.Eventually(t, func() bool { return counters(t, fx.p).CallbackExits == 1 }, 5*time.Second, time.Millisecond)
					if class == "event handler" {
						require.Eventually(t, func() bool { return exitEvent(fx.rec.events(), "sub") }, 5*time.Second, time.Millisecond)
					}
					require.Zero(t, counters(t, fx.p).Panics)
				} else {
					require.Eventually(t, func() bool { return counters(t, fx.p).Panics == 1 }, 5*time.Second, time.Millisecond)
				}
				if class == "event handler" {
					// The callbacks after the one that ended the goroutine
					// still ran: the DataSet of the message.
					require.Eventually(t, func() bool { return len(fx.rec.dataSets()) == 1 }, 5*time.Second, time.Millisecond)
				}
				waitState(t, fx.p, mustID(t, fx.p, KindConnection, Root, "sub"), ua.PubSubStateOperational)
				require.Eventually(t, func() bool { return bus.subscribers(fx.url) == 1 }, 5*time.Second, time.Millisecond)
				// The next message is received and delivered.
				before := len(fx.rec.dataSets())
				seq := uint32(1)
				require.Eventually(t, func() bool {
					seq++
					fx.send(msg(message.DataSetMessageKeyFrame, seq, 4, 5, 6))
					return len(fx.rec.dataSets()) > before
				}, 5*time.Second, 20*time.Millisecond)
				if f == failGoexit {
					require.Equal(t, uint64(1), counters(t, fx.p).CallbackExits)
					require.Equal(t, class == "event handler", exitEvent(fx.rec.events(), "sub"))
				}
			})
		}
	}
}

// targetWriterFunc is a TargetWriter that calls f.
type targetWriterFunc func()

func (f targetWriterFunc) WriteTargets(_ context.Context, w []TargetWrite) []error {
	f()
	return make([]error, len(w))
}

// The same over UDP: an event handler ends the receive goroutine of the
// transport, the connection opens a new one.
func TestCallbackGoexitUDP(t *testing.T) {
	t.Parallel()
	port := freeUDPPort(t)
	url := fmt.Sprintf("opc.udp://127.0.0.1:%d", port)
	md, _ := clone(testMD)
	fail := failGoexit.once()
	rec := &recorder{}
	p := startReal(t, NewConfiguration(nil, AttachReaderGroups(UDPConnection("sub", url, nil), ReaderGroup("rg", DataSetReader("r", uint16(7), 10, 20, md)))),
		WithEventHandler(func(ev Event) {
			if ev.Component.Kind == KindDataSetReader && ev.Component.State == ua.PubSubStateOperational {
				fail()
			}
		}), WithDataSetHandler(rec.handler), WithEventHandler(rec.event))
	waitRunning(t, p, "sub")
	conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", port))
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	b, err := uadp.Encode(msg(message.DataSetMessageKeyFrame, 1, 1, 2, 3), nil)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		_, _ = conn.Write(b)
		return counters(t, p).CallbackExits == 1
	}, 5*time.Second, 20*time.Millisecond)
	require.Eventually(t, func() bool { return exitEvent(rec.events(), "sub") }, 5*time.Second, time.Millisecond)
	waitRunning(t, p, "sub")
	require.Eventually(t, func() bool {
		_, _ = conn.Write(b)
		return len(rec.dataSets()) > 0
	}, 5*time.Second, 20*time.Millisecond)
}

// An ActionHandler that ends its goroutine is answered Bad_InternalError, and
// its exchange ends: MaxConcurrent 1 takes the next request.
func TestActionHandlerGoexit(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	var calls atomic.Int32
	h := func(ctx context.Context, in []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		if calls.Add(1) == 1 {
			runtime.Goexit()
		}
		return addHandler(ctx, in)
	}
	resp := startReal(t, responderConfig(url, 0, ua.MessageSecurityModeNone), WithActionHandler("Calc", 1, h),
		WithActionOptions(ActionOptions{MaxTimeout: time.Minute, MaxConcurrent: 1}))
	waitRunning(t, resp, "Responder")
	waitResponder(t, resp)
	bus.inject(url, "", rawRequest(t, 1, 1, 1, ua.ActionStateExecuting, "c1", 2, 3))
	require.Eventually(t, func() bool {
		for _, r := range responses(url) {
			if r.reqID == 1 && r.state == ua.ActionStateDone && r.status == ua.StatusBadInternalError {
				return true
			}
		}
		return false
	}, 5*time.Second, time.Millisecond)
	require.Equal(t, uint64(1), counters(t, resp).CallbackExits)
	// Without its Idle acknowledgement the exchange ends at its deadline;
	// with it at once.
	bus.inject(url, "", rawRequest(t, 1, 1, 1, ua.ActionStateIdle, "c1"))
	require.Eventually(t, func() bool { return exchanges(resp) == 0 }, 5*time.Second, time.Millisecond)
	bus.inject(url, "", rawRequest(t, 1, 1, 2, ua.ActionStateExecuting, "c2", 2, 3))
	require.Eventually(t, func() bool {
		for _, r := range responses(url) {
			if r.reqID == 2 && r.state == ua.ActionStateDone && r.status == ua.StatusGood {
				return true
			}
		}
		return false
	}, 5*time.Second, time.Millisecond)
	require.Equal(t, int32(2), calls.Load())
}

// goexitSource is a DataSource that ends its goroutine once.
type goexitSource struct {
	*MemoryDataSource
	fail func()
}

func (s goexitSource) ReadPublishedData(ctx context.Context, items []*ua.PublishedVariableDataType) []*ua.DataValue {
	s.fail()
	return s.MemoryDataSource.ReadPublishedData(ctx, items)
}

// A DataSource that ends its goroutine (it reads on one of its own): the
// fields of that cycle are Bad, the group goes on publishing.
func TestDataSourceGoexit(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	ds := NewMemoryDataSource()
	require.NoError(t, ds.Set(nodeA, int32(1)))
	pds := PublishedDataItems("pds", Var("a", nodeA, ua.TypeIDInt32))
	rec := &recorder{}
	sub := start(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil),
		ReaderGroup("rg", DataSetReader("r", uint16(7), 10, 20, DataSetMetaDataOf(pds))))), WithDataSetHandler(rec.handler))
	waitRunning(t, sub, "sub")
	pubEvents := &recorder{}
	pub := start(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds},
		AttachWriterGroups(memConnection("pub", url, uint16(7)), WriterGroup("wg", 10, 10*time.Millisecond, DataSetWriter("w", 20, "pds")))),
		WithDataSource(goexitSource{MemoryDataSource: ds, fail: failGoexit.once()}), WithEventHandler(pubEvents.event))
	require.Eventually(t, func() bool { return counters(t, pub).CallbackExits == 1 }, 5*time.Second, time.Millisecond)
	require.Eventually(t, func() bool {
		for _, d := range rec.dataSets() {
			if d.Fields[0].Value.Status == ua.StatusOK {
				return true
			}
		}
		return false
	}, 5*time.Second, time.Millisecond)
	require.False(t, exitEvent(pubEvents.events(), "wg"))
}

// A hook of the transport configuration that ends the goroutine of its
// connection leaves the runtime unlocked; the connection opens after the
// RetryInterval.
func TestTransportConfigGoexit(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	fail := failGoexit.once()
	rec := &recorder{}
	p := start(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil), ReaderGroup("rg", DataSetReader("r", uint16(7), 10, 20, testMD)))),
		WithTransportConfig(func(*ua.PubSubConnectionDataType, *transport.Config) { fail() }), WithEventHandler(rec.event))
	require.Eventually(t, func() bool { return exitEvent(rec.events(), "sub") }, 5*time.Second, time.Millisecond)
	waitRunning(t, p, "sub")
	require.Equal(t, uint64(1), counters(t, p).CallbackExits)
}

// A DataSetHandler that ends the goroutine processing a reader's DataSets
// at their ProcessingOffset: the DataSets that wait are processed by the
// timer.
func TestProcessingGoexit(t *testing.T) {
	t.Parallel()
	fail := failGoexit.once()
	f := processingReader(t, nil, WithDataSetHandler(func(*ReceivedDataSet) { fail() }))
	f.sendSync(msg(message.DataSetMessageKeyFrame, 1, 1, 2, 3))
	f.sendSync(msg(message.DataSetMessageKeyFrame, 2, 4, 5, 6))
	ref := f.timer()
	require.NotNil(t, ref)
	f.now.Store(30 * int64(time.Millisecond))
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.p.processingTimer(f.r, ref)
	}()
	<-done
	require.Eventually(t, func() bool { return len(f.rec.dataSets()) == 2 }, 5*time.Second, time.Millisecond)
	require.Equal(t, uint64(1), counters(t, f.p).CallbackExits)
	f.p.lock()
	defer f.p.unlock()
	require.False(t, f.r.proc.running)
	require.Empty(t, f.r.proc.queue)
}

// The handler that guards a connection adds nothing to the receive path: the
// allocations per received message are those of the runtime (37 for a UADP
// key frame with one field with Go 1.27, without a handler).
func TestReceiveGuardAllocs(t *testing.T) {
	for _, withHandler := range []bool{false, true} {
		t.Run(fmt.Sprint("handler=", withHandler), func(t *testing.T) {
			url := memURL(t)
			var opts []Option
			if withHandler {
				opts = append(opts, WithDataSetHandler(func(*ReceivedDataSet) {}))
			}
			md, _ := clone(testMD)
			sub := startReal(t, NewConfiguration(nil, AttachReaderGroups(memConnection("sub", url, nil),
				ReaderGroup("rg", DataSetReader("r", uint16(7), 10, 20, md)))), opts...)
			waitRunning(t, sub, "sub")
			sub.lock()
			c := sub.conns[0]
			gen := c.gen
			sub.unlock()
			payloads := make([][]byte, 0, 4002)
			for i := range 4002 {
				b, err := uadp.Encode(msg(message.DataSetMessageKeyFrame, uint32(i+10), 1, 2, 3), nil)
				require.NoError(t, err)
				payloads = append(payloads, b)
			}
			i := 0
			direct := testing.AllocsPerRun(2000, func() {
				sub.receive(c, gen, &transport.Message{Payload: payloads[i], Received: time.Now()})
				i++
			})
			h := sub.connectionHandler(c, gen, func(m *transport.Message) { sub.receive(c, gen, m) })
			guarded := testing.AllocsPerRun(2000, func() {
				h(&transport.Message{Payload: payloads[i], Received: time.Now()})
				i++
			})
			t.Logf("allocations per received message: %.1f direct, %.1f guarded", direct, guarded)
			require.Equal(t, direct, guarded)
			require.Zero(t, counters(t, sub).DecodeErrors)
		})
	}
}

// Outputs that do not match the response DataSetMetaData are answered
// Bad_InternalError.
func TestActionHandlerOutputsMismatch(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	h := func(context.Context, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return []*ua.Variant{ua.MustVariant(int32(1)), ua.MustVariant(int32(2))}, ua.StatusGood
	}
	resp := startReal(t, responderConfig(url, 0, ua.MessageSecurityModeNone), WithActionHandler("Calc", 1, h))
	waitRunning(t, resp, "Responder")
	waitResponder(t, resp)
	bus.inject(url, "", rawRequest(t, 1, 1, 1, ua.ActionStateExecuting, "c1", 2, 3))
	require.Eventually(t, func() bool {
		for _, r := range responses(url) {
			if r.reqID == 1 && r.state == ua.ActionStateDone && r.status == ua.StatusBadInternalError {
				return true
			}
		}
		return false
	}, 5*time.Second, time.Millisecond)
}

// The end of a goroutine of a run that is over changes nothing.
func TestExitedStale(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	p := start(t, NewConfiguration([]*ua.PublishedDataSetDataType{testPDS("pds")},
		AttachWriterGroups(memConnection("pub", url, uint16(5)), WriterGroup("wg", 7, time.Hour, DataSetWriter("w", 1, "pds")))))
	waitState(t, p, wgID(t, p), ua.PubSubStateOperational)
	p.lock()
	c := p.conns[0]
	g := c.wgs[0]
	cgen, ggen := c.gen, g.gen
	p.unlock()
	p.connectionExited(c, cgen-1)
	p.writerGroupExited(g, ggen-1)
	p.lock()
	exited := c.exited || g.exited
	p.unlock()
	require.False(t, exited)
	require.Zero(t, counters(t, p).CallbackExits)
	waitState(t, p, wgID(t, p), ua.PubSubStateOperational)
}
