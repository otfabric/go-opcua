// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
)

var (
	qosHigh = ua.NewExtensionObject(&ua.TransmitQosPriorityDataType{PriorityLabel: "opc.qos.lbl://high"})
	qosLow  = ua.NewExtensionObject(&ua.TransmitQosPriorityDataType{PriorityLabel: "opc.qos.lbl://low"})
)

// addNode adds n below the node parent of the test namespace with a
// HasComponent Reference and the BrowseName name in the AC namespace.
func (f *fx) addNode(t *testing.T, parent *ua.NodeID, n *server.Node, name string) *server.Node {
	t.Helper()
	require.NoError(t, n.SetAttribute(ua.AttributeIDBrowseName, server.DataValueFromValue(&ua.QualifiedName{NamespaceIndex: f.ns.AC, Name: name})))
	nsp, err := f.srv.Namespace(int(f.test))
	require.NoError(t, err)
	nsp.AddNode(n)
	f.srv.Node(parent).AddRef(n, server.RefTypeIDHasComponent, true)
	return n
}

// addPublisherCapabilities adds a PublisherCapabilities Object below parent
// (Part 81 §6.2.7) with a SupportedQos of the entries qos, or with value as
// the value of SupportedQos when it is not nil.
func (f *fx) addPublisherCapabilities(t *testing.T, parent *ua.NodeID, key string, value any, qos ...*uafx.PublisherQos) {
	t.Helper()
	caps := f.addNode(t, parent, server.NewFolderNode(ua.NewStringNodeID(f.test, key), "PublisherCapabilities"), "PublisherCapabilities")
	if value == nil {
		eos := []*ua.ExtensionObject{}
		for _, q := range qos {
			eo, err := uafx.EncodeStructure(q, uafx.NamespaceIndexes{Data: f.ns.Data, AC: f.ns.AC, CM: f.ns.CM})
			require.NoError(t, err)
			eos = append(eos, eo)
		}
		value = eos
	}
	f.addNode(t, caps.ID(), server.NewVariableNode(ua.NewStringNodeID(f.test, key+".SupportedQos"), "SupportedQos", value), "SupportedQos")
}

// withQos sets the QosCategory and DatagramQos of the WriterGroup of r.
func withQos(r *uafx.EstablishConnectionsRequest, category string, qos ...*ua.ExtensionObject) *uafx.EstablishConnectionsRequest {
	g := r.CommunicationConfigurations[0].PubSubConfiguration.Connections[0].WriterGroups[0]
	g.TransportSettings = ua.NewExtensionObject(&ua.DatagramWriterGroupTransport2DataType{QosCategory: category, DatagramQos: qos})
	return r
}

// updates counts the PubSub updates of SetCommunicationConfigurationCmd.
func updates(f *fx) *atomic.Int32 {
	var n atomic.Int32
	fxserver.SetBeforeUpdate(f.conns, func() { n.Add(1) })
	return &n
}

// TestPublisherQos: SetCommunicationConfigurationCmd refuses a WriterGroup
// QoS that the SupportedQos of the PublisherCapabilities of the
// AutomationComponent, the FunctionalEntity or its OutputData do not have,
// with Bad_ConfigurationError in the Result, before the configuration is
// applied (Part 81 §6.2.4.3.9.2, §6.2.7, §6.4.2, §6.4.5); a QoS they allow
// reaches the runtime, which refuses priority as it cannot provide it (Part
// 14 §5.4.6.4), with the same code. Best effort needs no capability.
func TestPublisherQos(t *testing.T) {
	t.Parallel()
	pq := func(cat string, qos ...*ua.ExtensionObject) *uafx.PublisherQos {
		return &uafx.PublisherQos{QosCategory: cat, DatagramQos: qos}
	}
	refused := func(t *testing.T, f *fx, r *uafx.EstablishConnectionsRequest, applied int32) {
		t.Helper()
		n := updates(f)
		before := pubsubIDs(f)
		endpoints := len(f.conns.Endpoints())
		res := f.establish(t, r)
		require.Equal(t, ua.StatusUncertain, res.Status)
		assert.Equal(t, ua.StatusBadConfigurationError, res.CommunicationConfigurationResults[0].Result)
		if r.CommandMask&uafx.EnableCommunicationCmd != 0 {
			assert.Equal(t, ua.StatusBadNothingToDo, res.ConnectionEndpointConfigurationResults[0].EnableCommunicationResult)
		}
		assert.Equal(t, applied, n.Load(), "PubSub updates")
		assert.Equal(t, before, pubsubIDs(f))
		assert.Len(t, f.conns.Endpoints(), endpoints)
	}
	ctl, motion := func(f *fx) *ua.NodeID { return f.id(ctlID) }, func(f *fx) *ua.NodeID { return f.id(motionID) }

	t.Run("no capabilities", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		refused(t, f, withQos(f.fullRequest("Q"), pubsub.QosCategoryPriority, qosHigh), 1)
	})
	t.Run("AutomationComponent", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addPublisherCapabilities(t, ctl(f), "ac.pc", nil, pq("opc.qos.cat://other", qosHigh), pq(pubsub.QosCategoryPriority, qosLow))
		refused(t, f, withQos(f.fullRequest("Q"), pubsub.QosCategoryPriority, qosHigh), 0)
	})
	t.Run("FunctionalEntity", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addPublisherCapabilities(t, ctl(f), "ac.pc", nil, pq(pubsub.QosCategoryPriority, qosHigh, qosLow))
		f.addPublisherCapabilities(t, motion(f), "fe.pc", nil)
		refused(t, f, withQos(f.fullRequest("Q"), pubsub.QosCategoryPriority, qosHigh), 0)
	})
	t.Run("OutputData", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addPublisherCapabilities(t, motion(f), "fe.pc", nil, pq(pubsub.QosCategoryPriority, qosHigh))
		f.addPublisherCapabilities(t, f.id(1230), "out.pc", nil, pq(pubsub.QosCategoryPriority, qosLow))
		refused(t, f, withQos(f.fullRequest("Q"), pubsub.QosCategoryPriority, qosHigh), 0)
	})
	t.Run("undecodable entry", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addPublisherCapabilities(t, ctl(f), "ac.pc", []*ua.ExtensionObject{qosHigh})
		refused(t, f, withQos(f.fullRequest("Q"), pubsub.QosCategoryPriority, qosHigh), 0)
	})
	t.Run("allowed", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addPublisherCapabilities(t, ctl(f), "ac.pc", nil, pq(pubsub.QosCategoryPriority, qosHigh, qosLow))
		f.addPublisherCapabilities(t, motion(f), "fe.pc", nil, pq(pubsub.QosCategoryPriority, qosHigh))
		f.addPublisherCapabilities(t, f.id(1230), "out.pc", nil, pq(pubsub.QosCategoryPriority, qosHigh))
		// SupportedQos of a SubFunctionalEntity whose OutputData the
		// Connection does not publish do not apply (§6.4.2).
		f.addPublisherCapabilities(t, f.id(axisID), "axis.pc", nil)
		refused(t, f, withQos(f.fullRequest("Q"), pubsub.QosCategoryPriority, qosHigh), 1)
	})
	t.Run("null SupportedQos", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addPublisherCapabilities(t, ctl(f), "ac.pc", ua.MustVariant(nil))
		refused(t, f, withQos(f.fullRequest("Q"), pubsub.QosCategoryPriority, qosHigh), 1)
	})
	t.Run("best effort", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addPublisherCapabilities(t, ctl(f), "ac.pc", nil)
		res := f.establish(t, withQos(f.fullRequest("Q"), ""))
		require.Equal(t, ua.StatusOK, res.Status)
		assert.Equal(t, ua.StatusOK, res.CommunicationConfigurationResults[0].Result)
	})
	t.Run("SubFunctionalEntity", func(t *testing.T) {
		t.Parallel()
		// An endpoint of Axis publishes its OutputData: the capabilities
		// of Motion, which Axis is a SubFunctionalEntity of, apply.
		f := newFX(t, fxserver.ConnectionOptions{})
		out := f.addNode(t, f.id(axisID), server.NewFolderNode(ua.NewStringNodeID(f.test, "axis.out"), "OutputData"), "OutputData")
		v := f.addNode(t, out.ID(), server.NewVariableNode(ua.NewStringNodeID(f.test, "axis.out.v"), "AxisOut", 1.5), "AxisOut")
		f.addPublisherCapabilities(t, motion(f), "fe.pc", nil)
		r := withQos(f.fullRequest("Q"), pubsub.QosCategoryPriority, qosHigh)
		r.CommandMask = uafx.CreateConnectionEndpointCmd | uafx.SetCommunicationConfigurationCmd
		el := r.ConnectionEndpointConfigurations[0]
		el.FunctionalEntityNode = f.id(axisID)
		el.ExpectedVerificationVariables, el.ConfigurationData = nil, nil
		p := el.ConnectionEndpoint.Parameter
		p.Mode, p.InputVariableIDs, p.OutputVariableIDs = uafx.PubSubPublisher, nil, []*ua.NodeID{v.ID()}
		el.CommunicationLinks.DataSetReaderRef = nil
		r.ReserveCommunicationIDs = nil
		refused(t, f, r, 0)
	})
}
