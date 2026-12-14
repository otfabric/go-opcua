// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestNamespaceArrayFailsUnderLock: the NamespaceArray of the application
// (WithNamespaceArray), called while the runtime encodes the ActionMetaData
// of a JSON Responder (without its lock since v1.78.1), panics or ends the
// goroutine (runtime.Goexit). The Responder still announces its
// ActionMetaData, without the NamespaceArray, answers a call, and Close
// returns.
func TestNamespaceArrayFailsUnderLock(t *testing.T) {
	for _, f := range []failure{failPanic, failGoexit} {
		t.Run(f.String(), func(t *testing.T) {
			url := memURL(t)
			rcfg, qcfg, queue := brokerActionConfigs(url, MappingJSON)
			meta := ActionMetaDataTopic("opcua", MappingJSON, "1", "Actions", "CalcWriter")
			SetWriterQueue(rcfg.Connections[0].WriterGroups[0].DataSetWriters[0], "", meta)
			// The transport opens after Start, which calls the
			// NamespaceArray too: it fails on a goroutine of the runtime.
			hold := make(chan struct{})
			bus.mu.Lock()
			bus.holdOpen[url] = hold
			bus.mu.Unlock()
			fail := f.once()
			var armed atomic.Bool
			var calls atomic.Int32
			resp := startReal(t, rcfg, WithActionHandler("Calc", 1, addHandler), WithNamespaceArray(func() []string {
				if armed.Load() {
					calls.Add(1)
					fail()
				}
				return []string{"http://opcfoundation.org/UA/"}
			}))
			armed.Store(true)
			bus.mu.Lock()
			delete(bus.holdOpen, url)
			bus.mu.Unlock()
			close(hold)
			req := startReal(t, qcfg)
			within(t, func() {
				require.Eventually(t, func() bool { return calls.Load() > 0 }, 5*time.Second, time.Millisecond)
				waitRunning(t, resp, "Responder")
				waitRunning(t, req, "Requestor")
				waitResponder(t, resp)
				require.Eventually(t, func() bool {
					for _, s := range bus.sentTo(url) {
						if s.Topic == meta {
							return true
						}
					}
					return false
				}, 5*time.Second, time.Millisecond)
				tg := calcTarget()
				tg.RequestAddress = queue
				tg.RequestMetaData = MetaData("CalcRequest", Field{Name: "A", Type: ua.TypeIDInt32}, Field{Name: "B", Type: ua.TypeIDInt32})
				res, err := req.CallAction(context.Background(), tg, int32s(2, 3))
				require.NoError(t, err)
				require.Equal(t, int32(5), res.Outputs[0].Value())
				if f == failGoexit {
					require.Equal(t, uint64(1), counters(t, resp).CallbackExits)
				} else {
					require.Equal(t, uint64(1), resp.panics.Load())
				}
				require.NoError(t, resp.Close())
				require.False(t, resp.Running())
			})
		})
	}
}

// qosFails holds, per URL, what MaximumQoS of a "memqos" transport does before
// it answers.
var qosFails sync.Map

func init() {
	transport.Register("memqos", func(ctx context.Context, cfg transport.Config) (transport.Connection, error) {
		tc, err := memOpen(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return qosConn{tc.(*memConn)}, nil
	})
}

// qosConn is a transport of the bus with a QoSLimiter, which the runtime
// calls under its lock.
type qosConn struct{ *memConn }

func (c qosConn) MaximumQoS() byte {
	if f, ok := qosFails.Load(c.url); ok {
		f.(func())()
	}
	return 2
}

func (qosConn) GrantedQoS(string) byte { return 2 }

// calledFrom reports whether a function of the stack of the caller is named
// fn.
func calledFrom(fn string) bool {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	for {
		f, more := frames.Next()
		if strings.HasSuffix(f.Function, "."+fn) || strings.Contains(f.Function, "."+fn+".") {
			return true
		}
		if !more {
			return false
		}
	}
}

// TestTransportQoSFailsUnderLock: the QoSLimiter of a transport, which the
// runtime consults with its lock held when a goroutine of a connection, of a
// writer group or of a reader reports that its transport opened or failed to
// open, panics or ends the goroutine (runtime.Goexit). The lock is released,
// the goroutine is started again, and the runtime goes on: every component
// becomes Operational, and Close returns.
func TestTransportQoSFailsUnderLock(t *testing.T) {
	type site struct {
		// in is the function of the runtime whose call fails.
		in string
		// other is the connection whose goroutine fails, besides "qos".
		other func(t *testing.T, url string) (*ua.PubSubConnectionDataType, []*ua.PublishedDataSetDataType, []Option)
		// held is the URL of the transport of other that opens, or fails to
		// open with fails, once "qos" is Operational and the failure is
		// armed.
		held  string
		fails bool
	}
	readers := func(t *testing.T, url string) (*ua.PubSubConnectionDataType, []*ua.PublishedDataSetDataType, []Option) {
		return AttachReaderGroups(memConnection("other", url, nil), ReaderGroup("rg", DataSetReader("r", uint16(7), 10, 20, testMD))), nil, nil
	}
	for name, s := range map[string]site{
		"connection opens":      {in: "runConnectionLoop"},
		"connection open fails": {in: "runConnectionLoop", other: readers, held: "-other", fails: true},
		"writer group address opens": {in: "openGroup", held: "-other-group", other: func(t *testing.T, url string) (*ua.PubSubConnectionDataType, []*ua.PublishedDataSetDataType, []Option) {
			ds, pds := e2eData(t)
			g := WriterGroup("other-wg", 7, 20*time.Millisecond, DataSetWriter("w", 1, "pds"))
			g.TransportSettings = groupAddress(url + "-group")
			return AttachWriterGroups(memConnection("other", url, uint16(5)), g), []*ua.PublishedDataSetDataType{pds}, []Option{WithDataSource(ds)}
		}},
		"reader address opens": {in: "runReceiverLoop", held: "-other-reader", other: func(t *testing.T, url string) (*ua.PubSubConnectionDataType, []*ua.PublishedDataSetDataType, []Option) {
			return AttachReaderGroups(memConnection("other", url, nil), ReaderGroup("rg", addressReader("r", url+"-reader", nil))), nil, nil
		}},
	} {
		for _, f := range []failure{failPanic, failGoexit} {
			t.Run(name+"/"+f.String(), func(t *testing.T) {
				qosURL := "memqos" + strings.TrimPrefix(memURL(t), "mem")
				otherURL := memURL(t) + "-other"
				wg := JSONWriterGroup("wg", 1, 10*time.Millisecond, "/queues/data", DataSetWriter("w", 1, ""))
				wg.TransportSettings.Value.(*ua.BrokerWriterGroupTransportDataType).RequestedDeliveryGuarantee = ua.BrokerTransportQoSAtLeastOnce
				conns := []*ua.PubSubConnectionDataType{AttachWriterGroups(brokerConnection("qos", qosURL, "p", MappingJSON), wg)}
				var pdss []*ua.PublishedDataSetDataType
				var opts []Option
				if s.other != nil {
					c, p, o := s.other(t, otherURL)
					conns, pdss, opts = append(conns, c), p, o
				}
				fail := f.once()
				armed := func() {
					if calledFrom(s.in) {
						fail()
					}
				}
				hold, heldURL := make(chan struct{}), memURL(t)+s.held
				if s.held != "" {
					bus.mu.Lock()
					bus.holdOpen[heldURL] = hold
					if s.fails {
						bus.failOpen[heldURL] = 1
					}
					bus.mu.Unlock()
				} else {
					qosFails.Store(qosURL, armed)
				}
				defer qosFails.Delete(qosURL)
				p := start(t, NewConfiguration(pdss, conns...), opts...)
				within(t, func() {
					if s.held != "" {
						waitRunning(t, p, "qos")
						eventuallyState(t, p, KindWriterGroup, "wg", ua.PubSubStateOperational)
						require.Eventually(t, func() bool {
							bus.mu.Lock()
							defer bus.mu.Unlock()
							return bus.held[heldURL] == 1
						}, 5*time.Second, time.Millisecond)
						qosFails.Store(qosURL, armed)
						bus.mu.Lock()
						delete(bus.holdOpen, heldURL)
						bus.mu.Unlock()
						close(hold)
					}
					require.Eventually(t, func() bool {
						if f == failGoexit {
							return counters(t, p).CallbackExits == 1
						}
						return p.panics.Load() == 1
					}, 5*time.Second, time.Millisecond)
					waitRunning(t, p, "qos")
					eventuallyState(t, p, KindWriterGroup, "wg", ua.PubSubStateOperational)
					if s.other != nil {
						waitRunning(t, p, "other")
					}
					require.NoError(t, p.Close())
					require.False(t, p.Running())
				})
			})
		}
	}
}
