// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	imqtt "github.com/otfabric/go-opcua/internal/mqtt"
	"github.com/otfabric/go-opcua/internal/testutil/amqpbroker"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/mqttbroker"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/ua"
)

// guaranteeConfig has a WriterGroup with a writer of its queue and one with its
// own, and two readers, on one connection.
func guaranteeConfig(conn *ua.PubSubConnectionDataType, group, writer, reader ua.BrokerTransportQoS) *ua.PubSubConfigurationDataType {
	own := SetWriterQueue(DataSetWriter("own", 2, ""), "/queues/own", "")
	own.TransportSettings.Value.(*ua.BrokerDataSetWriterTransportDataType).RequestedDeliveryGuarantee = writer
	wg := JSONWriterGroup("wg", 1, 10*time.Millisecond, "/queues/data", DataSetWriter("shared", 1, ""), own)
	wg.TransportSettings.Value.(*ua.BrokerWriterGroupTransportDataType).RequestedDeliveryGuarantee = group
	r := SetReaderQueue(DataSetReader("r", "p", 1, 1, nil), "/queues/data", "")
	r.TransportSettings.Value.(*ua.BrokerDataSetReaderTransportDataType).RequestedDeliveryGuarantee = reader
	other := SetReaderQueue(DataSetReader("other", "p", 1, 2, nil), "/queues/other", "")
	return NewConfiguration(nil, AttachReaderGroups(AttachWriterGroups(conn, wg), ReaderGroup("rg", r, other)))
}

// TestDeliveryGuaranteeInvalid: "The value NotSpecified is not allowed on the
// WriterGroup" (Part 14 §6.4.2.3.4) and "on the DataSetReader" (§6.4.2.6.4),
// and a writer without a queue does not override that of its group (§6.4.2.5.4).
func TestDeliveryGuaranteeInvalid(t *testing.T) {
	t.Parallel()
	const none, one = ua.BrokerTransportQoSNotSpecified, ua.BrokerTransportQoSAtLeastOnce
	for _, tc := range []struct {
		name                  string
		group, writer, reader ua.BrokerTransportQoS
		queue, path           string
	}{
		{"valid", one, one, one, "q", ""},
		{"writer of the group", one, none, one, "", ""},
		{"group without", none, one, one, "q", `connection "c": writer group "wg": TransportSettings.RequestedDeliveryGuarantee`},
		{"reader without", one, one, none, "q", `connection "c": reader group "rg": reader "r": TransportSettings.RequestedDeliveryGuarantee`},
		{"writer without queue", one, one, one, "", `connection "c": writer group "wg": writer "own": TransportSettings.RequestedDeliveryGuarantee`},
		{"unknown of group", 5, one, one, "q", `connection "c": writer group "wg": TransportSettings.RequestedDeliveryGuarantee`},
		{"unknown of writer", one, 5, one, "q", `connection "c": writer group "wg": writer "own": TransportSettings.RequestedDeliveryGuarantee`},
		{"unknown of reader", one, one, 0xff, "q", `connection "c": reader group "rg": reader "r": TransportSettings.RequestedDeliveryGuarantee`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := guaranteeConfig(brokerConnection("c", memURL(t), "p", MappingJSON), tc.group, tc.writer, tc.reader)
			cfg.Connections[0].WriterGroups[0].DataSetWriters[1].TransportSettings.Value.(*ua.BrokerDataSetWriterTransportDataType).QueueName = tc.queue
			err := Validate(cfg)
			if tc.path == "" {
				require.NoError(t, err)
				require.NoError(t, newErr(cfg))
				return
			}
			var ce *ConfigError
			require.ErrorAs(t, err, &ce)
			require.Equal(t, tc.path, ce.Path)
			require.Error(t, newErr(cfg))
		})
	}
}

// TestDeliveryGuaranteeNotApplied: "If the selected delivery guarantee cannot
// be applied, the WriterGroup shall set the state to Error" (Part 14
// §6.4.2.3.4), the DataSetWriter (§6.4.2.5.4) and the DataSetReader (§6.4.2.6.4)
// as well: ExactlyOnce on AMQP, which was sent AtLeastOnce.
func TestDeliveryGuaranteeNotApplied(t *testing.T) {
	t.Parallel()
	const one, exact = ua.BrokerTransportQoSAtLeastOnce, ua.BrokerTransportQoSExactlyOnce
	b := amqpbroker.New(amqpbroker.Options{})
	require.NoError(t, b.Start())
	cleanup.Register(t, b.Close)
	for _, tc := range []struct {
		name                  string
		group, writer, reader ua.BrokerTransportQoS
		states                map[string]ua.PubSubState
	}{
		{"applied", one, one, one, map[string]ua.PubSubState{
			"wg": ua.PubSubStateOperational, "shared": ua.PubSubStateOperational, "own": ua.PubSubStateOperational, "r": ua.PubSubStatePreOperational,
		}},
		{"writer and reader", one, exact, exact, map[string]ua.PubSubState{
			"wg": ua.PubSubStateOperational, "shared": ua.PubSubStateOperational, "own": ua.PubSubStateError, "r": ua.PubSubStateError,
			"other": ua.PubSubStatePreOperational,
		}},
		{"group", exact, one, one, map[string]ua.PubSubState{
			"wg": ua.PubSubStateError, "shared": ua.PubSubStatePaused, "own": ua.PubSubStatePaused, "r": ua.PubSubStatePreOperational,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := guaranteeConfig(AMQPConnection("c", b.URL(), "p", MappingJSON), tc.group, tc.writer, tc.reader)
			for _, r := range cfg.Connections[0].ReaderGroups[0].DataSetReaders {
				r.PublisherID = mustPublisherID("another")
			}
			var mu sync.Mutex
			errs := map[string]error{}
			p := start(t, cfg, WithEventHandler(func(e Event) {
				mu.Lock()
				defer mu.Unlock()
				errs[e.Component.Name] = e.Err
			}))
			state := map[string]ComponentInfo{}
			require.Eventually(t, func() bool {
				for _, c := range p.Components() {
					state[c.Name] = c
				}
				for n, s := range tc.states {
					if state[n].State != s {
						return false
					}
				}
				return true
			}, 20*time.Second, 5*time.Millisecond, "%v", state)
			for n, s := range tc.states {
				if s == ua.PubSubStateError {
					require.Eventually(t, func() bool {
						mu.Lock()
						defer mu.Unlock()
						return errors.Is(errs[n], ua.StatusBadNotSupported)
					}, 20*time.Second, time.Millisecond, n)
				}
			}
		})
	}
}

// TestMaximumQoS: the components whose delivery guarantee the MQTT broker cannot
// provide are in the Error state, and those it can provide run, as the Maximum QoS
// of an MQTT 5.0 broker and the QoS granted to subscriptions change.
func TestMaximumQoS(t *testing.T) {
	t.Parallel()
	const least, exact = ua.BrokerTransportQoSAtLeastOnce, ua.BrokerTransportQoSExactlyOnce
	for _, tc := range []struct {
		name, version string
		links         bool
	}{
		{"5.0", MQTTVersion5, false},
		{"3.1.1", "3.1.1", false},
		{"queues with credentials", MQTTVersion5, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ab := newAuthBroker(t)
			b := ab.Broker
			b.Stop()
			b.SetMaximumQoS(1)
			require.NoError(t, b.Start())
			cfg := guaranteeConfig(SetMQTTVersion(ab.connection("c", "conn"), tc.version), least, exact, exact)
			c := cfg.Connections[0]
			c.PublisherID = mustPublisherID("p")
			if tc.links {
				c.WriterGroups[0].DataSetWriters[1].TransportSettings.Value.(*ua.BrokerDataSetWriterTransportDataType).ResourceURI = "w"
				c.ReaderGroups[0].DataSetReaders[0].TransportSettings.Value.(*ua.BrokerDataSetReaderTransportDataType).ResourceURI = "r"
			}
			for _, r := range c.ReaderGroups[0].DataSetReaders {
				r.PublisherID = mustPublisherID("another")
			}
			p := start(t, cfg, ab.credentials(), WithRetryInterval(10*time.Millisecond))
			state := func(kind ComponentKind, name string, want ua.PubSubState) {
				t.Helper()
				eventuallyState(t, p, kind, name, want)
			}
			limit := func(q byte) {
				b.Stop()
				b.SetMaximumQoS(q)
				require.NoError(t, b.Start())
			}
			// MQTT 3.1.1 has no Maximum QoS: the broker takes every message.
			limited := ua.PubSubStateError
			if tc.version != MQTTVersion5 {
				limited = ua.PubSubStateOperational
			}
			state(KindWriterGroup, "wg", ua.PubSubStateOperational)
			state(KindDataSetWriter, "shared", ua.PubSubStateOperational)
			state(KindDataSetWriter, "own", limited)
			state(KindDataSetReader, "r", ua.PubSubStateError)
			state(KindDataSetReader, "other", ua.PubSubStatePreOperational)
			limit(2)
			state(KindDataSetWriter, "own", ua.PubSubStateOperational)
			state(KindDataSetReader, "r", ua.PubSubStatePreOperational)
			limit(0)
			state(KindDataSetReader, "other", ua.PubSubStateError)
			state(KindDataSetReader, "r", ua.PubSubStateError)
			state(KindWriterGroup, "wg", limited)
			limit(2)
			state(KindWriterGroup, "wg", ua.PubSubStateOperational)
			state(KindDataSetWriter, "own", ua.PubSubStateOperational)
			state(KindDataSetReader, "r", ua.PubSubStatePreOperational)
			state(KindDataSetReader, "other", ua.PubSubStatePreOperational)
		})
	}
}

// TestMaximumQoSMetaData: retained DataSetMetaData is sent with the QoS that the
// broker has, for a writer whose guarantee it can provide.
func TestMaximumQoSMetaData(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	qos := map[string]byte{}
	b := mqttbroker.New(mqttbroker.Options{MaximumQoS: imqtt.Ptr(byte(0)), OnPublish: func(_ string, p *imqtt.Publish) {
		mu.Lock()
		defer mu.Unlock()
		qos[p.Topic] = p.QoS
	}})
	require.NoError(t, b.Start())
	cleanup.Register(t, b.Close)
	ds, pds := e2eData(t)
	w := SetWriterQueue(DataSetWriter("w", 1, "pds"), "q/data", "q/meta")
	w.TransportSettings.Value.(*ua.BrokerDataSetWriterTransportDataType).RequestedDeliveryGuarantee = ua.BrokerTransportQoSAtMostOnce
	wg := JSONWriterGroup("wg", 1, 10*time.Millisecond, "q/data", w)
	wg.TransportSettings.Value.(*ua.BrokerWriterGroupTransportDataType).RequestedDeliveryGuarantee = ua.BrokerTransportQoSBestEffort
	conn := SetMQTTVersion(MQTTConnection("pub", b.URL(), uint16(5), MappingJSON), MQTTVersion5)
	start(t, NewConfiguration([]*ua.PublishedDataSetDataType{pds}, AttachWriterGroups(conn, wg)), WithDataSource(ds))
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(qos) == 2
	}, 10*time.Second, time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, map[string]byte{"q/data": 0, "q/meta": 0}, qos)
}

// TestMaximumQoSAction: the queue of an Action is subscribed to with AtLeastOnce
// or better (Part 14 §6.2.11.2.3 Table 85), which the group needs whatever its own
// guarantee is.
func TestMaximumQoSAction(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"3.1.1", MQTTVersion5} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			b := mqttbroker.New(mqttbroker.Options{MaximumQoS: imqtt.Ptr(byte(0))})
			require.NoError(t, b.Start())
			cleanup.Register(t, b.Close)
			conn := func(name string, id uint16) *ua.PubSubConnectionDataType {
				return SetMQTTVersion(MQTTConnection(name, b.URL(), id, MappingJSON), version)
			}
			rcfg, _ := brokerActionPair(conn("Responder", 1), conn("Requestor", 2), MappingJSON, "queue/action")
			rcfg.Connections[0].WriterGroups[0].TransportSettings.Value.(*ua.BrokerWriterGroupTransportDataType).RequestedDeliveryGuarantee = ua.BrokerTransportQoSAtMostOnce
			p := start(t, rcfg, WithActionHandler("Calc", 1, addHandler), WithRetryInterval(10*time.Millisecond))
			eventuallyState(t, p, KindWriterGroup, "Actions", ua.PubSubStateError)
			b.Stop()
			b.SetMaximumQoS(1)
			require.NoError(t, b.Start())
			eventuallyState(t, p, KindWriterGroup, "Actions", ua.PubSubStateOperational)
		})
	}
}

// limitConn counts its subscriptions. The limits of one with panics panic.
type limitConn struct {
	idleConn
	panics bool

	active map[byte]int
	ends   int
}

func (c *limitConn) Subscribe(_ context.Context, _ string, qos byte, h transport.Handler) (func() error, error) {
	h(&transport.Message{})
	c.active[qos]++
	return func() error { c.active[qos]--; c.ends++; return nil }, nil
}

func (c *limitConn) MaximumQoS() byte {
	if c.panics {
		panic("bug")
	}
	return 1
}

func (c *limitConn) GrantedQoS(string) byte {
	if c.panics {
		panic("bug")
	}
	return 2
}

// plainConn has no limits.
type plainConn struct{ c *limitConn }

func (c plainConn) Send(context.Context, []byte, transport.PublishOptions) error { return nil }
func (c plainConn) Subscribe(ctx context.Context, topic string, qos byte, h transport.Handler) (func() error, error) {
	return c.c.Subscribe(ctx, topic, qos, h)
}
func (c plainConn) MaxMessageSize() int { return 0 }
func (c plainConn) Close() error        { return nil }

func TestLimiter(t *testing.T) {
	t.Parallel()
	p, err := New(nil)
	require.NoError(t, err)
	cleanup.Register(t, func() { require.NoError(t, p.Close()) })
	require.Nil(t, limiter(nil))
	require.Nil(t, limiter(idleConn{}))
	require.Nil(t, limiter(&safeConn{p: p, tc: idleConn{}}))
	require.Equal(t, byte(1), metaDataQoS(idleConn{}))
	for panics, want := range map[bool][2]byte{false: {1, 2}, true: {0, 0}} {
		l := limiter(&safeConn{p: p, tc: &limitConn{panics: panics}})
		require.Equal(t, want, [2]byte{l.MaximumQoS(), l.GrantedQoS("q")})
	}
	// After the end of the context nothing is reconciled.
	ctx, cancel := context.WithCancel(context.Background())
	p.checkLimits(ctx)
	cancel()
	p.checkLimits(ctx)
}

// TestRaiseSubscription: a reader that needs a higher QoS than the subscription of
// its queue has raises it. Where a second subscription does not raise that of the
// first one it is replaced.
func TestRaiseSubscription(t *testing.T) {
	t.Parallel()
	p, err := New(nil)
	require.NoError(t, err)
	cleanup.Register(t, func() { require.NoError(t, p.Close()) })
	for _, limits := range []bool{true, false} {
		c := &limitConn{active: map[byte]int{}}
		var tc transport.Connection = c
		if !limits {
			tc = plainConn{c}
		}
		delivered := 0
		s := p.newTopicSubs(&connection{}, &safeConn{p: p, tc: tc}, make(chan struct{}, 1), func(*transport.Message) { delivered++ })
		sync := func(qos byte) { require.True(t, s.sync(context.Background(), map[string]byte{"q": qos})) }
		sync(1)
		sync(0)
		require.Equal(t, map[byte]int{1: 1}, c.active)
		sync(2)
		sync(2)
		if limits {
			require.Equal(t, map[byte]int{1: 1, 2: 1}, c.active)
			require.Equal(t, 1, delivered, "a message arrives once")
		} else {
			require.Equal(t, map[byte]int{1: 0, 2: 1}, c.active)
			require.Equal(t, 2, delivered)
		}
		require.True(t, s.sync(context.Background(), nil))
		require.Equal(t, map[byte]int{1: 0, 2: 0}, c.active)
		require.Equal(t, 2, c.ends)
		sync(0)
		require.Equal(t, 1, c.active[0])
	}
}
