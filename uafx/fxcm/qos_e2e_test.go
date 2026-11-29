// SPDX-License-Identifier: MIT

package fxcm_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcm"
	"github.com/otfabric/go-opcua/uafx/fxserver"
)

// TestQosE2E: a client reads and writes the Qos of a flow and the ReceiveQos
// of its SubscriberConfiguration (Part 81 §6.13.3.2, §6.13.3.3); the commit
// reflects them onto the WriterGroup and DataSetReader (E.6.2, E.6.5), and an
// AutomationComponent that cannot provide the QoS refuses the Connection with
// Bad_ConfigurationError (§6.2.4.3.9.2): it is never best effort instead. Back
// to best effort the Connection is established.
func TestQosE2E(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	a, b := newAC(t, "qos-a", fxserver.ConnectionOptions{}), newAC(t, "qos-b", fxserver.ConnectionOptions{})
	m := newManager(t, fxcm.Options{})
	s := newCMServer(t, m)
	label := func(l string) []*ua.ExtensionObject {
		return []*ua.ExtensionObject{ua.NewExtensionObject(&ua.ReceiveQosPriorityDataType{PriorityLabel: l})}
	}
	best := &uafx.CommunicationFlowQos{}
	gold := &uafx.CommunicationFlowQos{QosCategory: "opc.qos.cat://priority", ReceiveQos: label("gold"),
		TransmitQos: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.TransmitQosPriorityDataType{PriorityLabel: "gold"})}}
	conf := e2eConf(t, "Qos", a, b)
	ab := conf.CommunicationFlows[0].(*uafx.PubSubCommunicationFlowConfigurationConf)
	ab.Qos, ab.QosSelection = best, []*uafx.CommunicationFlowQos{best, gold}
	ab.SubscriberConfigurations[0].ReceiveQos = &uafx.ReceiveQosSelection{
		ReceiveQosSelection: ua.MustVariant([][]*ua.ExtensionObject{{label("silver")[0]}, {{TypeID: ua.NewTwoByteExpandedNodeID(0)}}}),
	}
	cfg, err := m.Add(conf)
	require.NoError(t, err)
	s.cm.Flush()
	set, ok := s.cm.SetNode(cfg.Key())
	require.True(t, ok)

	idx := uafx.NamespaceIndexes{Data: s.ns.Data, AC: s.ns.AC, CM: s.ns.CM}
	enc := func(q *uafx.CommunicationFlowQos) *ua.ExtensionObject {
		eo, err := uafx.EncodeStructure(q, idx)
		require.NoError(t, err)
		return eo
	}
	node := func(suffix string) *ua.NodeID { return ua.NewStringNodeID(s.ns.CM, "cm.set:Qos"+suffix) }
	const qos, recv = ".Flow[AB].Qos", ".Flow[AB].Sub[S].ReceiveQos"
	attr := func(n *ua.NodeID, a ua.AttributeID) any {
		dv, err := s.c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: n, AttributeID: a}}})
		require.NoError(t, err)
		return dv.Results[0].Value.Value()
	}
	read := func() *uafx.CommunicationFlowQos {
		got, err := uafx.DecodeStructure(attr(node(qos), ua.AttributeIDValue).(*ua.ExtensionObject), idx)
		require.NoError(t, err)
		return got.(*uafx.CommunicationFlowQos)
	}
	write := func(suffix string, v any) ua.StatusCode {
		wr, err := s.c.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: node(suffix), AttributeID: ua.AttributeIDValue,
			Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}}}})
		require.NoError(t, err)
		return wr.Results[0]
	}
	edit := func(a uafx.FxEdit) (ua.StatusCode, []ua.StatusCode) {
		sc, rs, err := uafx.EditConnectionConfigurationSets(ctx, s.c, a, []*ua.NodeID{set})
		require.NoError(t, err)
		return sc, rs
	}

	assert.Empty(t, read().QosCategory)
	assert.Len(t, s.value(t, "Qos", qos+".Selections"), 2)
	assert.Equal(t, true, s.value(t, "Qos", qos+".RestrictToList"))
	assert.Len(t, s.value(t, "Qos", recv+".Selections"), 2, "a matrix, a row for each value")
	for _, n := range []*ua.NodeID{node(recv), node(recv + ".Selections")} {
		assert.Equal(t, uint32(id.ReceiveQosDataType), attr(n, ua.AttributeIDDataType).(*ua.NodeID).IntID())
	}
	assert.Equal(t, int32(1), attr(node(recv), ua.AttributeIDValueRank))
	assert.Equal(t, int32(0), attr(node(recv+".Selections"), ua.AttributeIDValueRank))
	assert.Equal(t, ua.StatusBadLocked, write(qos, enc(gold)), "not in edit")

	sc, rs := edit(uafx.StartEditing)
	require.Equal(t, ua.StatusGood, sc, "%v", rs)
	assert.Equal(t, ua.StatusBadOutOfRange, write(qos, enc(&uafx.CommunicationFlowQos{QosCategory: "urn:other"})))
	assert.Equal(t, ua.StatusBadTypeMismatch, write(qos, "gold"))
	assert.Equal(t, ua.StatusBadOutOfRange, write(recv, label("gold")))
	require.Equal(t, ua.StatusOK, write(qos, enc(gold)))
	// The Subscriber overrides with no element: the working copy cannot be
	// committed (Part 14 §6.4.1.1.1 Table 118).
	_, rs = edit(uafx.CommitUpdates)
	assert.Equal(t, []ua.StatusCode{ua.StatusBadInvalidState}, rs)
	require.Equal(t, ua.StatusOK, write(recv, label("silver")))
	sc, rs = edit(uafx.CommitUpdates)
	require.Equal(t, ua.StatusGood, sc, "%v", rs)
	assert.Equal(t, gold.QosCategory, read().QosCategory)
	assert.Len(t, s.value(t, "Qos", recv), 1)

	conn := func(ac, i int) *ua.PubSubConnectionDataType {
		cfg, _ := m.Config(cfg.Key())
		return cfg.Conf().AutomationComponentConfigurations[ac].CommunicationModelConfig.(*uafx.PubSubCommunicationModelConfiguration).PubSubConfiguration.Connections[i]
	}
	w := conn(0, 0).WriterGroups[0].TransportSettings.Value.(*ua.DatagramWriterGroupTransport2DataType)
	assert.Equal(t, gold.QosCategory, w.QosCategory)
	assert.Equal(t, "gold", w.DatagramQos[0].Value.(*ua.TransmitQosPriorityDataType).PriorityLabel)
	r := conn(1, 1).ReaderGroups[0].DataSetReaders[0].TransportSettings.Value.(*ua.DatagramDataSetReaderTransportDataType)
	assert.Equal(t, "silver", r.DatagramQos[0].Value.(*ua.ReceiveQosPriorityDataType).PriorityLabel)

	res := process(t, m, uafx.ActionEstablishConnectionsEnabled, cfg.Key())
	require.Equal(t, fxcm.StateError, res.State)
	require.NotEmpty(t, res.Failures)
	for _, f := range res.Failures {
		assert.Equal(t, ua.StatusBadConfigurationError, f.Status, "%+v", f)
	}
	assert.Empty(t, a.endpoints())
	assert.Empty(t, b.endpoints())

	sc, rs = edit(uafx.StartEditing)
	require.Equal(t, ua.StatusGood, sc, "%v", rs)
	require.Equal(t, ua.StatusOK, write(qos, enc(best)))
	require.Equal(t, ua.StatusOK, write(recv, []*ua.ExtensionObject{}))
	sc, rs = edit(uafx.CommitUpdates)
	require.Equal(t, ua.StatusGood, sc, "%v", rs)
	res = process(t, m, uafx.ActionEstablishConnectionsEnabled, cfg.Key())
	require.Equal(t, fxcm.StateReady, res.State, "%+v", res.Failures)
	require.Eventually(t, func() bool { return b.value(t, fxtest.ConnSetpoint) == 42.5 }, 10*time.Second, 10*time.Millisecond)
}
