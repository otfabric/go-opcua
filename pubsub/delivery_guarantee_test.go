// SPDX-License-Identifier: MIT

package pubsub

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/amqpbroker"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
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
