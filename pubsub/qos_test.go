// SPDX-License-Identifier: MIT

package pubsub

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/qos"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

func txPriority(label string) *ua.ExtensionObject {
	return ua.NewExtensionObject(&ua.TransmitQosPriorityDataType{PriorityLabel: label})
}

func rxPriority(label string) *ua.ExtensionObject {
	return ua.NewExtensionObject(&ua.ReceiveQosPriorityDataType{PriorityLabel: label})
}

// withGroupQos sets the QoS of a WriterGroup.
func withGroupQos(g *ua.WriterGroupDataType, cat string, q ...*ua.ExtensionObject) *ua.WriterGroupDataType {
	g.TransportSettings = ua.NewExtensionObject(&ua.DatagramWriterGroupTransport2DataType{QosCategory: cat, DatagramQos: q})
	return g
}

// withConnectionQos sets the QoS of a PubSubConnection.
func withConnectionQos(c *ua.PubSubConnectionDataType, cat string, q ...*ua.ExtensionObject) *ua.PubSubConnectionDataType {
	c.TransportSettings = ua.NewExtensionObject(&ua.DatagramConnectionTransport2DataType{QosCategory: cat, DatagramQos: q})
	return c
}

// TestDatagramQos: the QosCategory and DatagramQos of the datagram
// TransportSettings of a WriterGroup (Part 14 §6.4.1.3.5, §6.4.1.3.6) and of
// a PubSubConnection (§6.4.1.2.5, §6.4.1.2.6) are checked against Table 118,
// and a QoS the runtime cannot provide is refused (§5.4.6.4). The error names
// the connection, the group and the field.
func TestDatagramQos(t *testing.T) {
	t.Parallel()
	group := func(cat string, q ...*ua.ExtensionObject) func(*ua.PubSubConfigurationDataType) {
		return func(c *ua.PubSubConfigurationDataType) { withGroupQos(c.Connections[0].WriterGroups[0], cat, q...) }
	}
	conn := func(cat string, q ...*ua.ExtensionObject) func(*ua.PubSubConfigurationDataType) {
		return func(c *ua.PubSubConfigurationDataType) { withConnectionQos(c.Connections[0], cat, q...) }
	}
	further := &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: ua.NewNumericExpandedNodeID(7, 1), RawBody: []byte{1}}
	const gpath, cpath = `connection "c": writer group "wg": TransportSettings.`, `connection "c": TransportSettings.`
	for name, tc := range map[string]struct {
		adjust    func(*ua.PubSubConfigurationDataType)
		path, msg string
	}{
		"group best effort":               {adjust: group("")},
		"group best effort with qos":      {group("", txPriority("a")), gpath + "DatagramQos", "must be empty"},
		"group priority":                  {group(qos.CategoryPriority, txPriority("a")), gpath + "QosCategory", "cannot be provided"},
		"group priority as in Table 118":  {group("Opc.qos.cat://priority", txPriority("a")), gpath + "QosCategory", "cannot be provided"},
		"group priority, further element": {group(qos.CategoryPriority, txPriority("a"), further), gpath + "QosCategory", "cannot be provided"},
		"group priority without element":  {group(qos.CategoryPriority), gpath + "DatagramQos", "needs a priority element"},
		"group receive element":           {group(qos.CategoryPriority, txPriority("a"), rxPriority("a")), gpath + "DatagramQos[1]", "not a TransmitQosDataType"},
		"group unknown category":          {group("opc.qos.cat://deadline"), gpath + "QosCategory", `"opc.qos.cat://deadline" is not supported`},
		"connection best effort":          {adjust: conn("")},
		"connection priority":             {conn(qos.CategoryPriority, txPriority("a"), rxPriority("a")), cpath + "QosCategory", "cannot be provided"},
		"connection duplicate":            {conn(qos.CategoryPriority, rxPriority("a"), rxPriority("b")), cpath + "DatagramQos[1]", "a second ReceiveQosPriorityDataType"},
		"connection null element":         {conn(qos.CategoryPriority, nil), cpath + "DatagramQos[0]", "an element without a type"},
		"connection unknown category":     {conn("x"), cpath + "QosCategory", `"x" is not supported`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := NewConfiguration(nil, AttachWriterGroups(UDPConnection("c", "opc.udp://239.0.0.1:4840", uint16(1)), WriterGroup("wg", 1, time.Second)))
			tc.adjust(cfg)
			err := Validate(cfg)
			if tc.path == "" {
				require.NoError(t, err)
				return
			}
			var ce *ConfigError
			require.ErrorAs(t, err, &ce)
			require.Equal(t, tc.path, ce.Path)
			require.ErrorContains(t, err, tc.msg)
			require.ErrorIs(t, err, ua.StatusBadConfigurationError)
		})
	}
}

// TestDatagramQosRejectedUpdate: a WriterGroup or a PubSubConnection added
// with a QoS that cannot be provided is refused with its path and changes
// nothing: the components and the configuration are the same, and the
// DataSets of the runtime keep flowing. A best-effort one is added then.
func TestDatagramQosRejectedUpdate(t *testing.T) {
	t.Parallel()
	pub, _, ds, rec := pubSubPair(t, 10*time.Millisecond, nil)
	flow := func() {
		t.Helper()
		n := len(rec.dataSets())
		require.Eventually(t, func() bool { return len(rec.dataSets()) > n+2 }, 5*time.Second, time.Millisecond)
	}
	flow()
	conn := mustID(t, pub, KindConnection, Root, "pub")
	components, before := pub.Components(), pub.Configuration()
	group := func() *ua.WriterGroupDataType { return WriterGroup("wg2", 11, 10*time.Millisecond) }
	for i := range 20 {
		require.NoError(t, ds.Set(nodeA, int32(100+i)))
		_, err := pub.AddWriterGroup(conn, withGroupQos(group(), "Opc.qos.cat://priority", txPriority("opc.qos.lbl://high")))
		require.ErrorIs(t, err, ua.StatusBadConfigurationError)
		require.ErrorContains(t, err, `connection "pub": writer group "wg2": TransportSettings.QosCategory: `)
		require.ErrorContains(t, err, "§5.4.6.4")
		c := memConnection("c2", memURL(t), uint16(8))
		_, err = pub.AddConnection(withConnectionQos(c, qos.CategoryPriority, txPriority("a")))
		require.ErrorContains(t, err, `connection "c2": TransportSettings.QosCategory: `)
		_, err = pub.AddConnection(AttachWriterGroups(memConnection("c2", memURL(t), uint16(8)), withGroupQos(group(), "x")))
		require.ErrorContains(t, err, `connection "c2": writer group "wg2": TransportSettings.QosCategory: `)
	}
	require.Equal(t, components, pub.Components())
	require.Equal(t, before, pub.Configuration())
	require.Eventually(t, func() bool {
		s := rec.dataSets()
		return int32Values(s[len(s)-1])[0] == 119
	}, 5*time.Second, time.Millisecond)
	flow()

	_, err := pub.AddWriterGroup(conn, withGroupQos(group(), ""))
	require.NoError(t, err)
	flow()
}

// TestDatagramQosAddBestEffort: a WriterGroup with best effort keeps its
// TransportSettings.
func TestDatagramQosAddBestEffort(t *testing.T) {
	t.Parallel()
	p, err := New(NewConfiguration(nil, UDPConnection("c", "opc.udp://239.0.0.1:4840", uint16(1))))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	g := WriterGroup("wg", 1, time.Second)
	g.TransportSettings = ua.NewExtensionObject(&ua.DatagramWriterGroupTransport2DataType{MessageRepeatCount: 1})
	id, err := p.AddWriterGroup(p.Components()[0].ID, g)
	require.NoError(t, err)
	got, err := p.WriterGroupConfig(id)
	require.NoError(t, err)
	ts, ok := got.TransportSettings.Value.(*ua.DatagramWriterGroupTransport2DataType)
	require.True(t, ok)
	require.Empty(t, ts.QosCategory)
	require.EqualValues(t, 1, ts.MessageRepeatCount)
}

// TestBrokerDeliveryGuarantee: the RequestedDeliveryGuarantee of broker
// WriterGroups and DataSetWriters (Part 14 §6.4.2) is no datagram QoS: each
// value is accepted, and reaches the transport.
func TestBrokerDeliveryGuarantee(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		group, writer ua.BrokerTransportQoS
		// The MQTT QoS of a message of the group and of the writer.
		groupQoS, writerQoS byte
	}{
		{ua.BrokerTransportQoSNotSpecified, ua.BrokerTransportQoSNotSpecified, 0, 0},
		{ua.BrokerTransportQoSBestEffort, ua.BrokerTransportQoSAtLeastOnce, 0, 1},
		{ua.BrokerTransportQoSAtLeastOnce, ua.BrokerTransportQoSNotSpecified, 1, 1},
		{ua.BrokerTransportQoSAtMostOnce, ua.BrokerTransportQoSExactlyOnce, 0, 2},
		{ua.BrokerTransportQoSExactlyOnce, ua.BrokerTransportQoSBestEffort, 2, 0},
	} {
		t.Run(fmt.Sprint(tc.group, tc.writer), func(t *testing.T) {
			t.Parallel()
			url := memURL(t)
			ds := NewMemoryDataSource()
			require.NoError(t, ds.Set(nodeA, int32(1)))
			require.NoError(t, ds.Set(nodeB, int32(2)))
			require.NoError(t, ds.Set(nodeC, int32(3)))
			own := SetWriterQueue(DataSetWriter("own", 2, "pds"), "plant/own", "")
			own.TransportSettings.Value.(*ua.BrokerDataSetWriterTransportDataType).RequestedDeliveryGuarantee = tc.writer
			wg := JSONWriterGroup("wg", 1, 10*time.Millisecond, "plant/data", DataSetWriter("shared", 1, "pds"), own)
			wg.TransportSettings.Value.(*ua.BrokerWriterGroupTransportDataType).RequestedDeliveryGuarantee = tc.group
			cfg := NewConfiguration([]*ua.PublishedDataSetDataType{testPDS("pds")}, AttachWriterGroups(brokerConnection("pub", url, "publisher-1", MappingJSON), wg))
			require.NoError(t, Validate(cfg))
			start(t, cfg, WithDataSource(ds))
			got := map[string]byte{}
			require.Eventually(t, func() bool {
				for _, s := range bus.sentTo(url) {
					got[s.Topic] = s.QoS
				}
				return len(got) == 2
			}, 5*time.Second, time.Millisecond)
			require.Equal(t, map[string]byte{"plant/data": tc.groupQoS, "plant/own": tc.writerQoS}, got)
		})
	}
}
