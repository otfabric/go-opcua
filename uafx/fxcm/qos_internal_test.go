// SPDX-License-Identifier: MIT

package fxcm

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/extobj"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

const priority = "opc.qos.cat://priority"

func transmitLabel(l string) []*ua.ExtensionObject {
	return []*ua.ExtensionObject{ua.NewExtensionObject(&ua.TransmitQosPriorityDataType{PriorityLabel: l})}
}

func receiveLabel(l string) []*ua.ExtensionObject {
	return []*ua.ExtensionObject{ua.NewExtensionObject(&ua.ReceiveQosPriorityDataType{PriorityLabel: l})}
}

// commitQos commits an edit of conf.
func commitQos(t *testing.T, conf *uafx.ConnectionConfigurationSetConf, edit func(*uafx.ConnectionConfigurationSetConf)) (*Config, error) {
	t.Helper()
	var s EditSlot
	e, err := s.Start(mustConfig(t, conf), "a")
	require.NoError(t, err)
	edit(e.Conf())
	cfg, _, err := s.Commit("a")
	return cfg, err
}

// qosConf is reflectConf with the Qos best effort in its first flow.
func qosConf(edit func(conn *ua.PubSubConnectionDataType)) *uafx.ConnectionConfigurationSetConf {
	c := reflectConf()
	flowOf(c, 0).Qos = &uafx.CommunicationFlowQos{}
	for _, ac := range c.AutomationComponentConfigurations {
		edit(ac.CommunicationModelConfig.(*uafx.PubSubCommunicationModelConfiguration).PubSubConfiguration.Connections[0])
	}
	return c
}

func noEdit(*ua.PubSubConnectionDataType) {}

func priorityQos(l string) *uafx.CommunicationFlowQos {
	return &uafx.CommunicationFlowQos{QosCategory: priority, TransmitQos: transmitLabel(l), ReceiveQos: receiveLabel(l)}
}

// TestReflectQos: the Qos of a flow reaches the TransportSettings of the
// WriterGroup (Part 81 E.6.2) and, unless the ReceiveQos of its
// SubscriberConfiguration overrides it (§6.13.3.3), of the DataSetReader
// (E.6.5), with their other fields as they were.
func TestReflectQos(t *testing.T) {
	// No TransportSettings: those with the QoS, and a null Address.
	cfg, err := commitQos(t, qosConf(noEdit), func(c *uafx.ConnectionConfigurationSetConf) { flowOf(c, 0).Qos = priorityQos("gold") })
	require.NoError(t, err)
	writer := func(c *Config) any { return pubsubConn(c, 0).WriterGroups[0].TransportSettings.Value }
	reader := func(c *Config) any {
		return pubsubConn(c, 1).ReaderGroups[0].DataSetReaders[0].TransportSettings.Value
	}
	w, ok := writer(cfg).(*ua.DatagramWriterGroupTransport2DataType)
	require.True(t, ok)
	assert.Equal(t, priority, w.QosCategory)
	assert.Equal(t, "gold", w.DatagramQos[0].Value.(*ua.TransmitQosPriorityDataType).PriorityLabel)
	r, ok := reader(cfg).(*ua.DatagramDataSetReaderTransportDataType)
	require.True(t, ok)
	assert.Equal(t, priority, r.QosCategory)
	assert.Equal(t, "gold", r.DatagramQos[0].Value.(*ua.ReceiveQosPriorityDataType).PriorityLabel)
	assert.Nil(t, r.Address)
	// The other components are untouched.
	assert.True(t, extobj.Absent(pubsubConn(cfg, 0).ReaderGroups[0].DataSetReaders[0].TransportSettings))
	assert.True(t, extobj.Absent(pubsubConn(cfg, 1).WriterGroups[0].TransportSettings))

	// ReceiveQos overrides; a change of it alone reaches the reader only.
	again, err := commitQos(t, cfg.Conf(), func(c *uafx.ConnectionConfigurationSetConf) {
		flowOf(c, 0).SubscriberConfigurations[0].ReceiveQos = &uafx.ReceiveQosSelection{ReceiveQos: receiveLabel("silver")}
	})
	require.NoError(t, err)
	assert.Equal(t, "gold", writer(again).(*ua.DatagramWriterGroupTransport2DataType).DatagramQos[0].Value.(*ua.TransmitQosPriorityDataType).PriorityLabel)
	assert.Equal(t, "silver", reader(again).(*ua.DatagramDataSetReaderTransportDataType).DatagramQos[0].Value.(*ua.ReceiveQosPriorityDataType).PriorityLabel)
	// Then the ReceiveQos of the flow has no effect.
	again, err = commitQos(t, again.Conf(), func(c *uafx.ConnectionConfigurationSetConf) { flowOf(c, 0).Qos.ReceiveQos = receiveLabel("lead") })
	require.NoError(t, err)
	assert.Equal(t, "silver", reader(again).(*ua.DatagramDataSetReaderTransportDataType).DatagramQos[0].Value.(*ua.ReceiveQosPriorityDataType).PriorityLabel)

	// Back to best effort.
	again, err = commitQos(t, again.Conf(), func(c *uafx.ConnectionConfigurationSetConf) {
		flowOf(c, 0).Qos = &uafx.CommunicationFlowQos{}
		flowOf(c, 0).SubscriberConfigurations[0].ReceiveQos.ReceiveQos = nil
	})
	require.NoError(t, err)
	w, r = writer(again).(*ua.DatagramWriterGroupTransport2DataType), reader(again).(*ua.DatagramDataSetReaderTransportDataType)
	assert.Empty(t, w.QosCategory+r.QosCategory)
	assert.Empty(t, append(w.DatagramQos, r.DatagramQos...))

	// The other fields of the TransportSettings stay, also those of
	// DatagramWriterGroupTransportDataType.
	for _, ts := range []any{
		&ua.DatagramWriterGroupTransportDataType{MessageRepeatCount: 2, MessageRepeatDelay: 5},
		&ua.DatagramWriterGroupTransport2DataType{MessageRepeatCount: 2, MessageRepeatDelay: 5, Address: urlAddress("opc.udp://239.0.0.9:4840"), DiscoveryAnnounceRate: 3, Topic: "t"},
	} {
		cfg, err := commitQos(t, qosConf(func(c *ua.PubSubConnectionDataType) {
			c.TransportProfileURI = ethUADP
			c.WriterGroups[0].TransportSettings = ua.NewExtensionObject(ts)
			c.ReaderGroups[0].DataSetReaders[0].TransportSettings = ua.NewExtensionObject(&ua.DatagramDataSetReaderTransportDataType{Topic: "r"})
		}), func(c *uafx.ConnectionConfigurationSetConf) { flowOf(c, 0).Qos = priorityQos("gold") })
		require.NoError(t, err)
		w := writer(cfg).(*ua.DatagramWriterGroupTransport2DataType)
		assert.Equal(t, uint8(2), w.MessageRepeatCount)
		assert.Equal(t, 5.0, w.MessageRepeatDelay)
		if v2, ok := ts.(*ua.DatagramWriterGroupTransport2DataType); ok {
			assert.Equal(t, v2.Address, w.Address)
			assert.Equal(t, v2.Topic, w.Topic)
			assert.Equal(t, v2.DiscoveryAnnounceRate, w.DiscoveryAnnounceRate)
		}
		assert.Equal(t, priority, w.QosCategory)
		assert.Equal(t, "r", reader(cfg).(*ua.DatagramDataSetReaderTransportDataType).Topic)
		assert.Equal(t, priority, reader(cfg).(*ua.DatagramDataSetReaderTransportDataType).QosCategory)
	}
}

// TestReflectQosNothing: best effort where the TransportSettings cannot ask
// for anything else leaves them as they are, as does a Qos that is not in
// both Versions.
func TestReflectQosNothing(t *testing.T) {
	// An equal Qos in other words: null and empty arrays.
	bestEffort := func(c *uafx.ConnectionConfigurationSetConf) {
		flowOf(c, 0).Qos = &uafx.CommunicationFlowQos{TransmitQos: []*ua.ExtensionObject{}, ReceiveQos: []*ua.ExtensionObject{}}
	}
	for _, ts := range [][2]any{
		{nil, nil},
		{&ua.DatagramWriterGroupTransportDataType{MessageRepeatCount: 2}, nil},
		{&ua.BrokerWriterGroupTransportDataType{QueueName: "q"}, &ua.BrokerDataSetReaderTransportDataType{QueueName: "q"}},
	} {
		conf := qosConf(func(c *ua.PubSubConnectionDataType) {
			if ts[0] != nil {
				c.WriterGroups[0].TransportSettings = ua.NewExtensionObject(ts[0])
			}
			if ts[1] != nil {
				c.ReaderGroups[0].DataSetReaders[0].TransportSettings = ua.NewExtensionObject(ts[1])
			}
		})
		base := mustConfig(t, conf)
		cfg, err := commitQos(t, conf, bestEffort)
		require.NoError(t, err)
		assert.Equal(t, pubsubConn(base, 0).WriterGroups, pubsubConn(cfg, 0).WriterGroups)
		assert.Equal(t, pubsubConn(base, 1).ReaderGroups, pubsubConn(cfg, 1).ReaderGroups)
	}
	conf := reflectConf()
	base := mustConfig(t, conf)
	cfg, err := commitQos(t, conf, func(c *uafx.ConnectionConfigurationSetConf) { flowOf(c, 0).Qos = priorityQos("gold") })
	require.NoError(t, err)
	assert.Equal(t, pubsubConn(base, 0), pubsubConn(cfg, 0))
	cfg, err = commitQos(t, cfg.Conf(), func(c *uafx.ConnectionConfigurationSetConf) { flowOf(c, 0).Qos = nil })
	require.NoError(t, err)
	assert.Equal(t, pubsubConn(base, 0), pubsubConn(cfg, 0))
}

// TestReflectQosRefused: a Qos that Part 14 does not allow, that the
// transport has no place for, or that two flows ask of one component, is not
// committed; nothing is reflected as best effort instead.
func TestReflectQosRefused(t *testing.T) {
	broker := func(c *ua.PubSubConnectionDataType) {
		c.TransportProfileURI = "http://opcfoundation.org/UA-Profile/Transport/pubsub-mqtt-uadp"
	}
	unknown := &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: ua.NewFourByteExpandedNodeID(2, 99), RawBody: []byte{1}}
	settings := func(w, r *ua.ExtensionObject) func(*ua.PubSubConnectionDataType) {
		return func(c *ua.PubSubConnectionDataType) {
			c.WriterGroups[0].TransportSettings, c.ReaderGroups[0].DataSetReaders[0].TransportSettings = w, r
		}
	}
	for name, f := range map[string]struct {
		conn func(*ua.PubSubConnectionDataType)
		qos  *uafx.CommunicationFlowQos
		n    int
	}{
		"priority without elements": {noEdit, &uafx.CommunicationFlowQos{QosCategory: priority}, 2},
		"best effort with elements": {noEdit, &uafx.CommunicationFlowQos{TransmitQos: transmitLabel("x")}, 1},
		"the wrong direction":       {noEdit, &uafx.CommunicationFlowQos{QosCategory: priority, TransmitQos: receiveLabel("x"), ReceiveQos: receiveLabel("x")}, 1},
		"a broker":                  {broker, priorityQos("x"), 2},
		"broker settings": {settings(ua.NewExtensionObject(&ua.BrokerWriterGroupTransportDataType{}), ua.NewExtensionObject(&ua.BrokerDataSetReaderTransportDataType{})),
			priorityQos("x"), 2},
		"unknown settings":  {settings(unknown, unknown), priorityQos("x"), 2},
		"swapped settings":  {settings(ua.NewExtensionObject(&ua.DatagramDataSetReaderTransportDataType{}), ua.NewExtensionObject(&ua.DatagramWriterGroupTransport2DataType{})), priorityQos("x"), 2},
		"unknown, unasked":  {settings(unknown, unknown), &uafx.CommunicationFlowQos{TransmitQos: []*ua.ExtensionObject{}, ReceiveQos: []*ua.ExtensionObject{}}, 2},
		"a custom category": {broker, &uafx.CommunicationFlowQos{QosCategory: "urn:vendor"}, 2},
	} {
		_, err := commitQos(t, qosConf(f.conn), func(c *uafx.ConnectionConfigurationSetConf) { flowOf(c, 0).Qos = f.qos })
		var ce *ConfigError
		if !assert.ErrorAs(t, err, &ce, name) {
			continue
		}
		assert.Len(t, ce.Findings, f.n, "%s: %v", name, ce.Findings)
		assert.Equal(t, "CommunicationFlows[0].Qos", ce.Findings[0].Path, name)
	}

	// The path of an override.
	_, err := commitQos(t, qosConf(noEdit), func(c *uafx.ConnectionConfigurationSetConf) {
		flowOf(c, 0).SubscriberConfigurations[0].ReceiveQos = &uafx.ReceiveQosSelection{ReceiveQos: receiveLabel("x")}
	})
	var ce *ConfigError
	require.ErrorAs(t, err, &ce)
	assert.Equal(t, "CommunicationFlows[0].SubscriberConfigurations[0].ReceiveQos", ce.Findings[0].Path)

	// Two flows of one WriterGroup with another Qos.
	conf := qosConf(noEdit)
	flowOf(conf, 1).Qos = &uafx.CommunicationFlowQos{}
	conf.Connections[1].Endpoint1.AutomationComponentIndex = 0
	conf.Connections[1].Endpoint2.AutomationComponentIndex = 1
	_, err = commitQos(t, conf, func(c *uafx.ConnectionConfigurationSetConf) {
		flowOf(c, 0).Qos, flowOf(c, 1).Qos = priorityQos("gold"), priorityQos("silver")
	})
	require.ErrorAs(t, err, &ce)
	require.Len(t, ce.Findings, 2, "the writer and the reader")
	assert.Contains(t, ce.Findings[0].Problem, "another flow sets")
}

// TestReflectQosRenamedSubscriber: the ReceiveQos of a SubscriberConfiguration
// the edit renamed is compared with the Qos of the flow before.
func TestReflectQosRenamedSubscriber(t *testing.T) {
	cfg, err := commitQos(t, qosConf(noEdit), func(c *uafx.ConnectionConfigurationSetConf) {
		flowOf(c, 0).Qos = priorityQos("gold")
		flowOf(c, 0).SubscriberConfigurations[0].BrowseName = "New"
		flowOf(c, 0).SubscriberConfigurations[0].ReceiveQos = &uafx.ReceiveQosSelection{ReceiveQos: receiveLabel("silver")}
	})
	require.NoError(t, err)
	ts := pubsubConn(cfg, 1).ReaderGroups[0].DataSetReaders[0].TransportSettings.Value.(*ua.DatagramDataSetReaderTransportDataType)
	assert.Equal(t, "silver", ts.DatagramQos[0].Value.(*ua.ReceiveQosPriorityDataType).PriorityLabel)
}
