// SPDX-License-Identifier: MIT

package pubsub

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// TestDatagramQos: the QosCategory and DatagramQos of the datagram
// TransportSettings of a WriterGroup (Part 14 §6.4.1.3.5, §6.4.1.3.6) and of
// a PubSubConnection (§6.4.1.2.5, §6.4.1.2.6) are checked against Table 118,
// and a QoS the runtime cannot provide is refused (§5.4.6.4).
func TestDatagramQos(t *testing.T) {
	t.Parallel()
	eo := func(v any) *ua.ExtensionObject { return ua.NewExtensionObject(v) }
	tx := func(l string) *ua.ExtensionObject { return eo(&ua.TransmitQosPriorityDataType{PriorityLabel: l}) }
	rx := func(l string) *ua.ExtensionObject { return eo(&ua.ReceiveQosPriorityDataType{PriorityLabel: l}) }
	group := func(cat string, qos ...*ua.ExtensionObject) func(*ua.PubSubConfigurationDataType) {
		return func(c *ua.PubSubConfigurationDataType) {
			c.Connections[0].WriterGroups[0].TransportSettings = eo(&ua.DatagramWriterGroupTransport2DataType{QosCategory: cat, DatagramQos: qos})
		}
	}
	conn := func(cat string, qos ...*ua.ExtensionObject) func(*ua.PubSubConfigurationDataType) {
		return func(c *ua.PubSubConfigurationDataType) {
			c.Connections[0].TransportSettings = eo(&ua.DatagramConnectionTransport2DataType{QosCategory: cat, DatagramQos: qos})
		}
	}
	for name, tc := range map[string]struct {
		adjust func(*ua.PubSubConfigurationDataType)
		err    string
	}{
		"group best effort":              {group(""), ""},
		"group best effort with qos":     {group("", tx("opc.qos.lbl://high")), "DatagramQos must be empty"},
		"group priority":                 {group(qosCategoryPriority, tx("opc.qos.lbl://high")), "cannot be provided"},
		"group priority without element": {group(qosCategoryPriority), "needs a priority element"},
		"group receive element":          {group(qosCategoryPriority, rx("opc.qos.lbl://high")), "not a TransmitQosDataType"},
		"group abstract element":         {group(qosCategoryPriority, eo(&ua.TransmitQosDataType{})), "not a concrete QosDataType"},
		"group null element":             {group(qosCategoryPriority, nil), "<nil> is not a concrete QosDataType"},
		"group duplicate":                {group(qosCategoryPriority, tx("a"), tx("b")), "a second TransmitQosPriorityDataType"},
		"group priority as in Table 118": {group("Opc.qos.cat://priority", tx("a")), "cannot be provided"},
		"group unknown category":         {group("opc.qos.cat://deadline"), `QosCategory "opc.qos.cat://deadline" is not supported`},
		"connection best effort":         {conn(""), ""},
		"connection priority":            {conn(qosCategoryPriority, tx("a"), rx("a")), "cannot be provided"},
		"connection duplicate":           {conn(qosCategoryPriority, rx("a"), rx("b")), "a second ReceiveQosPriorityDataType"},
		"connection unknown category":    {conn("x"), "TransportSettings: QosCategory"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := NewConfiguration(nil, AttachWriterGroups(UDPConnection("c", "opc.udp://239.0.0.1:4840", uint16(1)), WriterGroup("wg", 1, time.Second)))
			tc.adjust(cfg)
			err := Validate(cfg)
			if tc.err == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.err)
			require.ErrorIs(t, err, ua.StatusBadConfigurationError)
		})
	}
}

// TestDatagramQosAddWriterGroup: a WriterGroup added to a running runtime
// is checked as well, and a best-effort one keeps its TransportSettings.
func TestDatagramQosAddWriterGroup(t *testing.T) {
	t.Parallel()
	p, err := New(NewConfiguration(nil, UDPConnection("c", "opc.udp://239.0.0.1:4840", uint16(1))))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	conn := p.Components()[0].ID
	g := WriterGroup("wg", 1, time.Second)
	g.TransportSettings = ua.NewExtensionObject(&ua.DatagramWriterGroupTransport2DataType{QosCategory: qosCategoryPriority,
		DatagramQos: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.TransmitQosPriorityDataType{PriorityLabel: "opc.qos.lbl://high"})}})
	_, err = p.AddWriterGroup(conn, g)
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	require.ErrorContains(t, err, "§5.4.6.4")

	g.TransportSettings = ua.NewExtensionObject(&ua.DatagramWriterGroupTransport2DataType{MessageRepeatCount: 1})
	id, err := p.AddWriterGroup(conn, g)
	require.NoError(t, err)
	got, err := p.WriterGroupConfig(id)
	require.NoError(t, err)
	ts, ok := got.TransportSettings.Value.(*ua.DatagramWriterGroupTransport2DataType)
	require.True(t, ok)
	require.Empty(t, ts.QosCategory)
	require.EqualValues(t, 1, ts.MessageRepeatCount)
}
