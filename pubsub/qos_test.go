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

// withReaderQos sets the QoS of a DataSetReader.
func withReaderQos(r *ua.DataSetReaderDataType, cat string, q ...*ua.ExtensionObject) *ua.DataSetReaderDataType {
	r.TransportSettings = ua.NewExtensionObject(&ua.DatagramDataSetReaderTransportDataType{QosCategory: cat, DatagramQos: q})
	return r
}

// TestDatagramQos: the QosCategory and DatagramQos of the datagram
// TransportSettings of a WriterGroup (Part 14 §6.4.1.3.5, §6.4.1.3.6), of a
// DataSetReader (§6.4.1.6.2, §6.4.1.6.3) and of a PubSubConnection
// (§6.4.1.2.5, §6.4.1.2.6) are checked against Table 118, and a QoS the
// runtime cannot provide is refused (§5.4.6.4). The error names the
// connection, the group, the reader and the field. A QoS where it has no
// place, as in a ReaderGroup (§6.4.1.4), is refused too.
func TestDatagramQos(t *testing.T) {
	t.Parallel()
	group := func(cat string, q ...*ua.ExtensionObject) func(*ua.PubSubConfigurationDataType) {
		return func(c *ua.PubSubConfigurationDataType) { withGroupQos(c.Connections[0].WriterGroups[0], cat, q...) }
	}
	conn := func(cat string, q ...*ua.ExtensionObject) func(*ua.PubSubConfigurationDataType) {
		return func(c *ua.PubSubConfigurationDataType) { withConnectionQos(c.Connections[0], cat, q...) }
	}
	reader := func(cat string, q ...*ua.ExtensionObject) func(*ua.PubSubConfigurationDataType) {
		return func(c *ua.PubSubConfigurationDataType) {
			withReaderQos(c.Connections[0].ReaderGroups[0].DataSetReaders[0], cat, q...)
		}
	}
	readerTS := func(ts ua.DatagramDataSetReaderTransportDataType) func(*ua.PubSubConfigurationDataType) {
		return func(c *ua.PubSubConfigurationDataType) {
			c.Connections[0].ReaderGroups[0].DataSetReaders[0].TransportSettings = ua.NewExtensionObject(&ts)
		}
	}
	readerGroup := func(ts any) func(*ua.PubSubConfigurationDataType) {
		return func(c *ua.PubSubConfigurationDataType) {
			c.Connections[0].ReaderGroups[0].TransportSettings = ua.NewExtensionObject(ts)
		}
	}
	connTS := func(ts any) func(*ua.PubSubConfigurationDataType) {
		return func(c *ua.PubSubConfigurationDataType) {
			c.Connections[0].TransportSettings = ua.NewExtensionObject(ts)
		}
	}
	further := &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: ua.NewNumericExpandedNodeID(7, 1), RawBody: []byte{1}}
	const gpath, cpath = `connection "c": writer group "wg": TransportSettings.`, `connection "c": TransportSettings.`
	const rgpath, cts = `connection "c": reader group "rg": TransportSettings`, `connection "c": TransportSettings`
	const rpath = `connection "c": reader group "rg": reader "r"`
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
		"reader best effort":              {adjust: reader("")},
		"reader best effort with qos":     {reader("", rxPriority("a")), rpath + ": TransportSettings.DatagramQos", "must be empty"},
		"reader priority":                 {reader(qos.CategoryPriority, rxPriority("a")), rpath + ": TransportSettings.QosCategory", "cannot be provided"},
		"reader priority, Table 118":      {reader("Opc.qos.cat://priority", rxPriority("a"), further), rpath + ": TransportSettings.QosCategory", "cannot be provided"},
		"reader priority, no element":     {reader(qos.CategoryPriority), rpath + ": TransportSettings.DatagramQos", "needs a priority element"},
		"reader transmit element":         {reader(qos.CategoryPriority, rxPriority("a"), txPriority("a")), rpath + ": TransportSettings.DatagramQos[1]", "not a ReceiveQosDataType"},
		"reader duplicate":                {reader(qos.CategoryPriority, rxPriority("a"), rxPriority("b")), rpath + ": TransportSettings.DatagramQos[1]", "a second ReceiveQosPriorityDataType"},
		"reader null element":             {reader("x", nil), rpath + ": TransportSettings.DatagramQos[0]", "an element without a type"},
		"reader unknown category":         {reader("opc.qos.cat://deadline"), rpath + ": TransportSettings.QosCategory", `"opc.qos.cat://deadline" is not supported`},
		"reader null address":             {adjust: readerTS(ua.DatagramDataSetReaderTransportDataType{Address: &ua.ExtensionObject{TypeID: ua.NewTwoByteExpandedNodeID(0)}})},
		"reader address":                  {readerTS(ua.DatagramDataSetReaderTransportDataType{Address: ua.NewExtensionObject(&ua.NetworkAddressURLDataType{})}), rpath + ": TransportSettings", "an Address of the reader is not supported"},
		"reader unknown address":          {readerTS(ua.DatagramDataSetReaderTransportDataType{Address: further}), rpath + ": TransportSettings", "an Address of the reader is not supported"},
		"reader topic":                    {readerTS(ua.DatagramDataSetReaderTransportDataType{Topic: "t"}), rpath + ": TransportSettings", "a Topic is not supported"},
		"reader on a broker connection": {func(c *ua.PubSubConfigurationDataType) {
			r := withReaderQos(c.Connections[0].ReaderGroups[0].DataSetReaders[0], "")
			c.Connections[0] = AttachReaderGroups(MQTTConnection("c", "mqtt://localhost:1883", uint16(1), MappingUADP), ReaderGroup("rg", r))
		}, rpath + ": TransportSettings", "a DatagramDataSetReaderTransportDataType on a broker connection"},
		"reader group":                          {readerGroup(&ua.ReaderGroupTransportDataType{}), rgpath, "a *ua.ReaderGroupTransportDataType is not supported for a ReaderGroup"},
		"reader group, best effort of a reader": {readerGroup(&ua.DatagramDataSetReaderTransportDataType{}), rgpath, "a *ua.DatagramDataSetReaderTransportDataType is not supported for a ReaderGroup"},
		"reader group, QoS of a reader":         {readerGroup(&ua.DatagramDataSetReaderTransportDataType{QosCategory: "x"}), rgpath, "a *ua.DatagramDataSetReaderTransportDataType is not supported for a ReaderGroup"},
		"reader group, QoS of a writer group":   {readerGroup(&ua.DatagramWriterGroupTransport2DataType{DatagramQos: []*ua.ExtensionObject{further}}), rgpath, "is not supported for a ReaderGroup"},
		"reader group, QoS of a connection":     {readerGroup(&ua.DatagramConnectionTransport2DataType{QosCategory: "x"}), rgpath, "is not supported for a ReaderGroup"},
		"connection, QoS of a reader":           {connTS(&ua.DatagramDataSetReaderTransportDataType{QosCategory: "x"}), cts, "is not supported for a Connection"},
		"connection, QoS of a writer group":     {connTS(&ua.DatagramWriterGroupTransport2DataType{QosCategory: "x"}), cts, "is not supported for a Connection"},
		"writer group, QoS of a reader": {func(c *ua.PubSubConfigurationDataType) {
			c.Connections[0].WriterGroups[0].TransportSettings = ua.NewExtensionObject(&ua.DatagramDataSetReaderTransportDataType{QosCategory: "x"})
		}, gpath[:len(gpath)-1], "is not supported for a WriterGroup"},
		"reader, QoS of a writer group": {func(c *ua.PubSubConfigurationDataType) {
			c.Connections[0].ReaderGroups[0].DataSetReaders[0].TransportSettings = ua.NewExtensionObject(&ua.DatagramWriterGroupTransport2DataType{QosCategory: "x"})
		}, rpath + ": TransportSettings", "is not supported for a DataSetReader"},
		"connection best effort":      {adjust: conn("")},
		"connection priority":         {conn(qos.CategoryPriority, txPriority("a"), rxPriority("a")), cpath + "QosCategory", "cannot be provided"},
		"connection duplicate":        {conn(qos.CategoryPriority, rxPriority("a"), rxPriority("b")), cpath + "DatagramQos[1]", "a second ReceiveQosPriorityDataType"},
		"connection null element":     {conn(qos.CategoryPriority, nil), cpath + "DatagramQos[0]", "an element without a type"},
		"connection unknown category": {conn("x"), cpath + "QosCategory", `"x" is not supported`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := NewConfiguration(nil, AttachReaderGroups(AttachWriterGroups(UDPConnection("c", "opc.udp://239.0.0.1:4840", uint16(1)), WriterGroup("wg", 1, time.Second)),
				ReaderGroup("rg", DataSetReader("r", uint16(2), 1, 1, nil))))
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

// TestDatagramReaderQosRejectedUpdate is TestDatagramQosRejectedUpdate for a
// DataSetReader, added to a ReaderGroup, with a ReaderGroup or with a
// PubSubConnection. A best-effort one is added then, keeps its
// TransportSettings and receives.
func TestDatagramReaderQosRejectedUpdate(t *testing.T) {
	t.Parallel()
	_, sub, ds, rec := pubSubPair(t, 10*time.Millisecond, nil)
	flow := func(reader string) {
		t.Helper()
		n := len(rec.dataSets())
		require.Eventually(t, func() bool {
			got := 0
			for _, d := range rec.dataSets()[n:] {
				if d.ReaderName == reader {
					got++
				}
			}
			return got > 2
		}, 5*time.Second, time.Millisecond)
	}
	flow("r")
	conn := mustID(t, sub, KindConnection, Root, "sub")
	group := mustID(t, sub, KindReaderGroup, conn, "rg")
	components, before := sub.Components(), sub.Configuration()
	reader := func() *ua.DataSetReaderDataType { return DataSetReader("r2", uint16(7), 10, 20, nil) }
	for i := range 20 {
		require.NoError(t, ds.Set(nodeA, int32(100+i)))
		_, err := sub.AddDataSetReader(group, withReaderQos(reader(), "Opc.qos.cat://priority", rxPriority("opc.qos.lbl://high")))
		require.ErrorIs(t, err, ua.StatusBadConfigurationError)
		require.ErrorContains(t, err, `connection "sub": reader group "rg": reader "r2": TransportSettings.QosCategory: `)
		require.ErrorContains(t, err, "§5.4.6.4")
		_, err = sub.AddDataSetReader(group, withReaderQos(reader(), qos.CategoryPriority, txPriority("a")))
		require.ErrorContains(t, err, `connection "sub": reader group "rg": reader "r2": TransportSettings.DatagramQos[0]: `)
		_, err = sub.AddReaderGroup(conn, ReaderGroup("rg2", reader(), withReaderQos(DataSetReader("r3", nil, 0, 0, nil), "x")))
		require.ErrorContains(t, err, `connection "sub": reader group "rg2": reader "r3": TransportSettings.QosCategory: `)
		_, err = sub.AddConnection(AttachReaderGroups(memConnection("c2", memURL(t), nil), ReaderGroup("rg2", withReaderQos(reader(), "x"))))
		require.ErrorContains(t, err, `connection "c2": reader group "rg2": reader "r2": TransportSettings.QosCategory: `)
	}
	require.Equal(t, components, sub.Components())
	require.Equal(t, before, sub.Configuration())
	require.Eventually(t, func() bool {
		s := rec.dataSets()
		return int32Values(s[len(s)-1])[0] == 119
	}, 5*time.Second, time.Millisecond)
	flow("r")

	_, err := sub.AddDataSetReader(group, nil)
	require.ErrorContains(t, err, `connection "sub": reader group "rg": reader: nil reader`)
	r := withReaderQos(reader(), "")
	r.DataSetMetaData = before.Connections[0].ReaderGroups[0].DataSetReaders[0].DataSetMetaData
	rid, err := sub.AddDataSetReader(group, r)
	require.NoError(t, err)
	got, err := sub.DataSetReaderConfig(rid)
	require.NoError(t, err)
	require.IsType(t, &ua.DatagramDataSetReaderTransportDataType{}, got.TransportSettings.Value)
	flow("r2")
	flow("r")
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
