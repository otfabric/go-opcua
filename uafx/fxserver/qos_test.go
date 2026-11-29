// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// The priority QosCategory as Part 82 §5.6.4.2 and as Part 14 §6.4.1.1.1
// Table 118 print it.
const (
	qosPriority    = "opc.qos.cat://priority"
	qosPriority118 = "Opc.qos.cat://priority"
)

var (
	qosHigh = ua.NewExtensionObject(&ua.TransmitQosPriorityDataType{PriorityLabel: "opc.qos.lbl://high"})
	qosLow  = ua.NewExtensionObject(&ua.TransmitQosPriorityDataType{PriorityLabel: "opc.qos.lbl://low"})
)

var (
	qosReceiveHigh = ua.NewExtensionObject(&ua.ReceiveQosPriorityDataType{PriorityLabel: "opc.qos.lbl://high"})
	qosReceiveLow  = ua.NewExtensionObject(&ua.ReceiveQosPriorityDataType{PriorityLabel: "opc.qos.lbl://low"})
)

func subQos(cat string, qos ...*ua.ExtensionObject) *uafx.SubscriberQos {
	return &uafx.SubscriberQos{QosCategory: cat, DatagramQos: qos}
}

func pubQos(cat string, qos ...*ua.ExtensionObject) *uafx.PublisherQos {
	return &uafx.PublisherQos{QosCategory: cat, DatagramQos: qos}
}

// addNode adds n below the node parent of the test namespace with a
// HasComponent Reference and the BrowseName name in the AC namespace.
func (f *fx) addNode(t *testing.T, parent *ua.NodeID, n *server.Node, name string) *server.Node {
	t.Helper()
	f.addReference(t, parent, n, name)
	nsp, err := f.srv.Namespace(int(f.test))
	require.NoError(t, err)
	nsp.AddNode(n)
	return n
}

// addReference is addNode without the node.
func (f *fx) addReference(t *testing.T, parent *ua.NodeID, n *server.Node, name string) {
	t.Helper()
	require.NoError(t, n.SetAttribute(ua.AttributeIDBrowseName, server.DataValueFromValue(&ua.QualifiedName{NamespaceIndex: f.ns.AC, Name: name})))
	f.srv.Node(parent).AddRef(n, server.RefTypeIDHasComponent, true)
}

// publisherQos encodes SupportedQos entries.
func (f *fx) publisherQos(t *testing.T, qos ...*uafx.PublisherQos) []*ua.ExtensionObject {
	t.Helper()
	return encodeQos(t, f, qos...)
}

// encodeQos encodes SupportedQos entries of either side.
func encodeQos[T uafx.Structure](t *testing.T, f *fx, qos ...T) []*ua.ExtensionObject {
	t.Helper()
	eos := []*ua.ExtensionObject{}
	for _, q := range qos {
		eo, err := uafx.EncodeStructure(q, uafx.NamespaceIndexes{Data: f.ns.Data, AC: f.ns.AC, CM: f.ns.CM})
		require.NoError(t, err)
		eos = append(eos, eo)
	}
	return eos
}

// addPublisherCapabilities adds a PublisherCapabilities Object below parent
// (Part 81 §6.2.7) with a SupportedQos of the entries qos.
func (f *fx) addPublisherCapabilities(t *testing.T, parent *ua.NodeID, key string, qos ...*uafx.PublisherQos) {
	t.Helper()
	f.addSupportedQos(t, parent, key, f.publisherQos(t, qos...))
}

// addSupportedQos is addPublisherCapabilities with the value, or the
// function of the value, of SupportedQos.
func (f *fx) addSupportedQos(t *testing.T, parent *ua.NodeID, key string, value any) {
	t.Helper()
	f.addCapabilities(t, "PublisherCapabilities", parent, key, value)
}

// addSubscriberCapabilities adds a SubscriberCapabilities Object below parent
// (Part 81 §6.2.8) with a SupportedQos of the entries qos.
func (f *fx) addSubscriberCapabilities(t *testing.T, parent *ua.NodeID, key string, qos ...*uafx.SubscriberQos) {
	t.Helper()
	f.addCapabilities(t, "SubscriberCapabilities", parent, key, encodeQos(t, f, qos...))
}

// addCapabilities adds the capabilities Object name with a SupportedQos.
func (f *fx) addCapabilities(t *testing.T, name string, parent *ua.NodeID, key string, value any) {
	t.Helper()
	caps := f.addNode(t, parent, server.NewFolderNode(ua.NewStringNodeID(f.test, key), name), name)
	f.addNode(t, caps.ID(), server.NewVariableNode(ua.NewStringNodeID(f.test, key+".SupportedQos"), "SupportedQos", value), "SupportedQos")
}

// withQos sets the QosCategory and DatagramQos of the WriterGroup of r.
func withQos(r *uafx.EstablishConnectionsRequest, category string, qos ...*ua.ExtensionObject) *uafx.EstablishConnectionsRequest {
	g := r.CommunicationConfigurations[0].PubSubConfiguration.Connections[0].WriterGroups[0]
	g.TransportSettings = ua.NewExtensionObject(&ua.DatagramWriterGroupTransport2DataType{QosCategory: category, DatagramQos: qos})
	return r
}

// withReaderQos sets the QosCategory and DatagramQos of the DataSetReader of
// the endpoint of r.
func withReaderQos(r *uafx.EstablishConnectionsRequest, category string, qos ...*ua.ExtensionObject) *uafx.EstablishConnectionsRequest {
	l := r.ConnectionEndpointConfigurations[0].CommunicationLinks.DataSetReaderRef
	rd := r.CommunicationConfigurations[0].PubSubConfiguration.Connections[l.ConnectionIndex].ReaderGroups[l.GroupIndex].DataSetReaders[l.ElementIndex]
	rd.TransportSettings = ua.NewExtensionObject(&ua.DatagramDataSetReaderTransportDataType{QosCategory: category, DatagramQos: qos})
	return r
}

// updates counts the PubSub updates of SetCommunicationConfigurationCmd.
func updates(f *fx) *atomic.Int32 {
	var n atomic.Int32
	fxserver.SetBeforeUpdate(f.conns, func() { n.Add(1) })
	return &n
}

// refuseQos establishes r and checks that its communication configuration is
// refused with Bad_ConfigurationError (Part 81 §6.2.4.3.9.2), after applied
// PubSub updates, and that no endpoint and no PubSub component are left.
func refuseQos(t *testing.T, f *fx, r *uafx.EstablishConnectionsRequest, applied int32, msg ...any) {
	t.Helper()
	n := updates(f)
	before := pubsubIDs(f)
	endpoints := len(f.conns.Endpoints())
	res := f.establish(t, r)
	require.Equal(t, ua.StatusUncertain, res.Status, msg...)
	assert.Equal(t, ua.StatusBadConfigurationError, res.CommunicationConfigurationResults[0].Result, msg...)
	if r.CommandMask&uafx.EnableCommunicationCmd != 0 {
		assert.Equal(t, ua.StatusBadNothingToDo, res.ConnectionEndpointConfigurationResults[0].EnableCommunicationResult, msg...)
	}
	assert.Equal(t, applied, n.Load(), msg...)
	assert.Equal(t, before, pubsubIDs(f), msg...)
	assert.Len(t, f.conns.Endpoints(), endpoints, msg...)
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
	ctl, motion := func(f *fx) *ua.NodeID { return f.id(ctlID) }, func(f *fx) *ua.NodeID { return f.id(motionID) }

	t.Run("no capabilities", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		refuseQos(t, f, withQos(f.fullRequest("Q"), qosPriority, qosHigh), 1)
		// An Object without the Variable is no restriction (§6.2.7).
		f.addNode(t, ctl(f), server.NewFolderNode(ua.NewStringNodeID(f.test, "ac.pc"), "PublisherCapabilities"), "PublisherCapabilities")
		refuseQos(t, f, withQos(f.fullRequest("Q"), qosPriority, qosHigh), 1)
		// What is malformed is for the validation of the runtime.
		refuseQos(t, f, withQos(f.fullRequest("Q"), qosPriority), 1)
		refuseQos(t, f, withQos(f.fullRequest("Q"), "", qosHigh), 1)
	})
	t.Run("AutomationComponent", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addPublisherCapabilities(t, ctl(f), "ac.pc", pubQos("opc.qos.cat://other", qosHigh), pubQos(qosPriority, qosLow))
		refuseQos(t, f, withQos(f.fullRequest("Q"), qosPriority, qosHigh), 0)
		// Malformed: refused as such, not as beyond the capabilities.
		refuseQos(t, f, withQos(f.fullRequest("Q"), qosPriority), 1)
	})
	t.Run("FunctionalEntity", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addPublisherCapabilities(t, ctl(f), "ac.pc", pubQos(qosPriority, qosHigh), pubQos(qosPriority, qosLow))
		f.addPublisherCapabilities(t, motion(f), "fe.pc")
		refuseQos(t, f, withQos(f.fullRequest("Q"), qosPriority, qosHigh), 0)
	})
	t.Run("OutputData", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addPublisherCapabilities(t, motion(f), "fe.pc", pubQos(qosPriority, qosHigh))
		f.addPublisherCapabilities(t, f.id(1230), "out.pc", pubQos(qosPriority, qosLow))
		refuseQos(t, f, withQos(f.fullRequest("Q"), qosPriority, qosHigh), 0)
	})
	t.Run("allowed", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addPublisherCapabilities(t, ctl(f), "ac.pc", pubQos(qosPriority, qosLow), pubQos(qosPriority118, qosHigh))
		f.addPublisherCapabilities(t, motion(f), "fe.pc", pubQos(qosPriority, qosHigh))
		f.addPublisherCapabilities(t, f.id(1230), "out.pc", pubQos(qosPriority, qosHigh))
		// SupportedQos of a SubFunctionalEntity whose OutputData the
		// Connection does not publish do not apply (§6.4.2).
		f.addPublisherCapabilities(t, f.id(axisID), "axis.pc")
		// Both forms of the category are the same one.
		refuseQos(t, f, withQos(f.fullRequest("Q"), qosPriority, qosHigh), 1)
		refuseQos(t, f, withQos(f.fullRequest("Q"), qosPriority118, qosHigh), 1)
	})
	t.Run("SubFunctionalEntity", func(t *testing.T) {
		t.Parallel()
		// An endpoint of Axis publishes its OutputData: the capabilities
		// of Motion, which Axis is a SubFunctionalEntity of, apply.
		f := newFX(t, fxserver.ConnectionOptions{})
		out := f.addNode(t, f.id(axisID), server.NewFolderNode(ua.NewStringNodeID(f.test, "axis.out"), "OutputData"), "OutputData")
		v := f.addNode(t, out.ID(), server.NewVariableNode(ua.NewStringNodeID(f.test, "axis.out.v"), "AxisOut", 1.5), "AxisOut")
		f.addPublisherCapabilities(t, motion(f), "fe.pc")
		r := withQos(f.fullRequest("Q"), qosPriority, qosHigh)
		r.CommandMask = uafx.CreateConnectionEndpointCmd | uafx.SetCommunicationConfigurationCmd
		el := r.ConnectionEndpointConfigurations[0]
		el.FunctionalEntityNode = f.id(axisID)
		el.ExpectedVerificationVariables, el.ConfigurationData = nil, nil
		p := el.ConnectionEndpoint.Parameter
		p.Mode, p.InputVariableIDs, p.OutputVariableIDs = uafx.PubSubPublisher, nil, []*ua.NodeID{v.ID()}
		el.CommunicationLinks.DataSetReaderRef = nil
		r.ReserveCommunicationIDs = nil
		refuseQos(t, f, r, 0)
	})
}

// TestSubscriberQos is TestPublisherQos for the QoS of the DataSetReader of a
// subscribing endpoint against the SubscriberCapabilities of the
// AutomationComponent, the FunctionalEntity or its InputData (Part 81
// §6.2.4.3.9.2, §6.2.8, §6.4.2, §6.4.4).
func TestSubscriberQos(t *testing.T) {
	t.Parallel()
	ctl, motion := func(f *fx) *ua.NodeID { return f.id(ctlID) }, func(f *fx) *ua.NodeID { return f.id(motionID) }
	const inputDataID = 1220

	t.Run("no capabilities", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		refuseQos(t, f, withReaderQos(f.fullRequest("Q"), qosPriority, qosReceiveHigh), 1)
		f.addNode(t, ctl(f), server.NewFolderNode(ua.NewStringNodeID(f.test, "ac.sc"), "SubscriberCapabilities"), "SubscriberCapabilities")
		// The PublisherCapabilities are not for it.
		f.addPublisherCapabilities(t, ctl(f), "ac.pc")
		refuseQos(t, f, withReaderQos(f.fullRequest("Q"), qosPriority, qosReceiveHigh), 1)
		// What is malformed is for the validation of the runtime.
		refuseQos(t, f, withReaderQos(f.fullRequest("Q"), qosPriority), 1)
		refuseQos(t, f, withReaderQos(f.fullRequest("Q"), qosPriority, qosHigh), 1)
		refuseQos(t, f, withReaderQos(f.fullRequest("Q"), "", qosReceiveHigh), 1)
		res := f.establish(t, withReaderQos(f.fullRequest("Q"), ""))
		require.Equal(t, ua.StatusOK, res.Status)
		require.Eventually(t, func() bool { return f.value(t, setpointID) == 42.5 }, 5*time.Second, 5*time.Millisecond)
	})
	t.Run("AutomationComponent", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addSubscriberCapabilities(t, ctl(f), "ac.sc", subQos("opc.qos.cat://other", qosReceiveHigh), subQos(qosPriority, qosReceiveLow))
		refuseQos(t, f, withReaderQos(f.fullRequest("Q"), qosPriority, qosReceiveHigh), 0)
		// Malformed: refused as such, not as beyond the capabilities.
		refuseQos(t, f, withReaderQos(f.fullRequest("Q"), qosPriority, qosHigh), 1)
		// The WriterGroup of the endpoint is not restricted by them.
		refuseQos(t, f, withQos(f.fullRequest("Q"), qosPriority, qosHigh), 1)
		// Best effort needs no capability.
		res := f.establish(t, withReaderQos(f.fullRequest("Q"), ""))
		require.Equal(t, ua.StatusOK, res.Status)
	})
	t.Run("FunctionalEntity", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addSubscriberCapabilities(t, ctl(f), "ac.sc", subQos(qosPriority, qosReceiveHigh), subQos(qosPriority, qosReceiveLow))
		f.addSubscriberCapabilities(t, motion(f), "fe.sc")
		refuseQos(t, f, withReaderQos(f.fullRequest("Q"), qosPriority, qosReceiveHigh), 0)
	})
	t.Run("InputData", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addSubscriberCapabilities(t, motion(f), "fe.sc", subQos(qosPriority, qosReceiveHigh))
		f.addSubscriberCapabilities(t, f.id(inputDataID), "in.sc", subQos(qosPriority, qosReceiveLow))
		refuseQos(t, f, withReaderQos(f.fullRequest("Q"), qosPriority, qosReceiveHigh), 0)
	})
	t.Run("allowed", func(t *testing.T) {
		t.Parallel()
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addSubscriberCapabilities(t, ctl(f), "ac.sc", subQos(qosPriority, qosReceiveLow), subQos(qosPriority118, qosReceiveHigh))
		f.addSubscriberCapabilities(t, motion(f), "fe.sc", subQos(qosPriority, qosReceiveHigh))
		f.addSubscriberCapabilities(t, f.id(inputDataID), "in.sc", subQos(qosPriority, qosReceiveHigh))
		// Those of a SubFunctionalEntity whose InputData the Connection
		// does not receive do not apply (§6.4.2).
		f.addSubscriberCapabilities(t, f.id(axisID), "axis.sc")
		refuseQos(t, f, withReaderQos(f.fullRequest("Q"), qosPriority, qosReceiveHigh), 1)
		refuseQos(t, f, withReaderQos(f.fullRequest("Q"), qosPriority118, qosReceiveHigh), 1)
	})
	t.Run("SubFunctionalEntity", func(t *testing.T) {
		t.Parallel()
		// An endpoint of Motion receives the InputData of Axis: both the
		// capabilities of Axis and of its InputData apply.
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addSubscriberCapabilities(t, f.id(axisID), "axis.sc", subQos(qosPriority, qosReceiveHigh))
		request := func() *uafx.EstablishConnectionsRequest {
			r := withReaderQos(f.subscriberRequest("Q", 10, 11), qosPriority, qosReceiveHigh)
			r.ConnectionEndpointConfigurations[0].ConnectionEndpoint.Parameter.IsPersistent = false
			return r
		}
		refuseQos(t, f, request(), 1)
		f.addSubscriberCapabilities(t, f.id(1261), "axis.in.sc")
		refuseQos(t, f, request(), 0)
		// Not with a Connection that does not receive them.
		refuseQos(t, f, withReaderQos(f.fullRequest("Q"), qosPriority, qosReceiveHigh), 1)
	})
	t.Run("another endpoint direction", func(t *testing.T) {
		t.Parallel()
		// A publisher has no DataSetReader of its own: that of the same
		// configuration is for the runtime.
		f := newFX(t, fxserver.ConnectionOptions{})
		f.addSubscriberCapabilities(t, ctl(f), "ac.sc")
		r := withReaderQos(f.fullRequest("Q"), qosPriority, qosReceiveHigh)
		el := r.ConnectionEndpointConfigurations[0]
		el.ConnectionEndpoint.Parameter.Mode, el.ConnectionEndpoint.Parameter.InputVariableIDs = uafx.PubSubPublisher, nil
		el.CommunicationLinks.DataSetReaderRef = nil
		refuseQos(t, f, r, 1)
	})
}

// TestSubscriberSupportedQosValues is TestSupportedQosValues for what is
// particular to SubscriberQosDataType: the elements are ReceiveQosDataTypes
// (Part 81 §10.48), and an entry of the other side is another structure.
func TestSubscriberSupportedQosValues(t *testing.T) {
	t.Parallel()
	f := newFX(t, fxserver.ConnectionOptions{})
	var v atomic.Pointer[ua.DataValue]
	f.addCapabilities(t, "SubscriberCapabilities", f.id(ctlID), "ac.sc", v.Load)
	var p atomic.Pointer[ua.DataValue]
	f.addCapabilities(t, "PublisherCapabilities", f.id(ctlID), "ac.pc", p.Load)
	good := encodeQos(t, f, subQos(qosPriority, qosReceiveHigh))
	transmit := f.publisherQos(t, pubQos(qosPriority, qosHigh))
	value := func(v any) *ua.DataValue { return server.DataValueFromValue(v) }
	entries := func(q ...*uafx.SubscriberQos) any { return append(encodeQos(t, f, q...), good...) }
	for _, s := range []struct {
		name    string
		value   *ua.DataValue
		allowed bool
	}{
		{"match", value(good), true},
		{"one of several", value(entries(subQos(""), subQos("opc.qos.cat://other"), subQos(qosPriority, qosReceiveLow))), true},
		{"another PriorityLabel", value(encodeQos(t, f, subQos(qosPriority, qosReceiveLow))), false},
		{"null", value(ua.MustVariant(nil)), false},
		{"empty array", value([]*ua.ExtensionObject{}), false},
		{"another type", value("opc.qos.cat://priority"), false},
		{"valid and the structure of the publisher", value([]*ua.ExtensionObject{good[0], transmit[0]}), false},
		{"valid and a transmit element", value(entries(subQos(qosPriority, qosHigh))), false},
		{"valid and a type twice", value(entries(subQos(qosPriority, qosReceiveHigh, qosReceiveLow))), false},
		{"valid and best effort with an element", value(entries(subQos("", qosReceiveHigh))), false},
		{"valid and priority without an element", value(entries(subQos(qosPriority))), false},
	} {
		v.Store(s.value)
		var applied int32
		if s.allowed {
			applied = 1
		}
		refuseQos(t, f, withReaderQos(f.fullRequest("Q"), qosPriority118, qosReceiveHigh), applied, s.name)
	}
	// A SubscriberQosDataType is no entry of the publisher.
	p.Store(value(append(transmit, good...)))
	refuseQos(t, f, withQos(f.fullRequest("Q"), qosPriority, qosHigh), 0)
}

// TestSupportedQosValues: a SupportedQos Variable that is there allows what
// its entries have: a null value as an empty array (Part 6 §5.1.11) has
// none, and one that cannot be read as an array of well-formed
// PublisherQosDataTypes is never taken for a missing one ("If this capability
// is not present, it indicates that no restrictions are defined", Part 81
// §6.2.7). Best effort needs no capability, whatever the value is.
func TestSupportedQosValues(t *testing.T) {
	t.Parallel()
	f := newFX(t, fxserver.ConnectionOptions{})
	var v atomic.Pointer[ua.DataValue]
	f.addSupportedQos(t, f.id(ctlID), "ac.pc", v.Load)
	good := f.publisherQos(t, pubQos(qosPriority, qosHigh))
	entries := func(q ...*uafx.PublisherQos) any { return append(f.publisherQos(t, q...), good...) }
	value := func(v any) *ua.DataValue { return server.DataValueFromValue(v) }
	status := func(sc ua.StatusCode) *ua.DataValue {
		return &ua.DataValue{EncodingMask: ua.DataValueValue | ua.DataValueStatusCode, Value: ua.MustVariant(good), Status: sc}
	}
	for _, s := range []struct {
		name  string
		value *ua.DataValue
		// allowed: the request reaches the runtime.
		allowed bool
	}{
		{"match", value(good), true},
		{"Good StatusCode", status(ua.StatusGoodLocalOverride), true},
		{"one of several", value(entries(pubQos(""), pubQos("opc.qos.cat://other"), pubQos(qosPriority, qosLow))), true},
		{"another PriorityLabel", value(f.publisherQos(t, pubQos(qosPriority, qosLow))), false},
		{"another QosCategory", value(f.publisherQos(t, pubQos("opc.qos.cat://other", qosHigh))), false},
		{"null", value(ua.MustVariant(nil)), false},
		{"no Value", &ua.DataValue{}, false},
		{"no DataValue", nil, false},
		{"empty array", value([]*ua.ExtensionObject{}), false},
		{"another type", value("opc.qos.cat://priority"), false},
		{"an empty array of another type", value([]int32{}), false},
		{"a scalar", value(good[0]), false},
		{"Bad StatusCode", status(ua.StatusBadWaitingForInitialData), false},
		{"Uncertain StatusCode", status(ua.StatusUncertainLastUsableValue), false},
		{"another structure", value([]*ua.ExtensionObject{qosHigh}), false},
		{"valid and another structure", value([]*ua.ExtensionObject{good[0], qosHigh}), false},
		{"valid and a null element", value([]*ua.ExtensionObject{good[0], {TypeID: ua.NewTwoByteExpandedNodeID(0)}}), false},
		{"valid and one that does not decode", value([]*ua.ExtensionObject{good[0],
			{EncodingMask: good[0].EncodingMask, TypeID: good[0].TypeID, Value: []byte{1}}}), false},
		{"valid and priority without an element", value(entries(pubQos(qosPriority))), false},
		{"valid and a type twice", value(entries(pubQos(qosPriority, qosHigh, qosLow))), false},
		{"valid and best effort with an element", value(entries(pubQos("", qosHigh))), false},
	} {
		v.Store(s.value)
		var applied int32
		if s.allowed {
			applied = 1
		}
		refuseQos(t, f, withQos(f.fullRequest("Q"), qosPriority118, qosHigh), applied, s.name)
	}

	// A Reference to a node that is not there.
	v.Store(value(good))
	caps := f.addNode(t, f.id(motionID), server.NewFolderNode(ua.NewStringNodeID(f.test, "fe.pc"), "PublisherCapabilities"), "PublisherCapabilities")
	refuseQos(t, f, withQos(f.fullRequest("Q"), qosPriority, qosHigh), 1, "no Variable")
	f.addReference(t, caps.ID(), server.NewFolderNode(ua.NewStringNodeID(f.test, "fe.pc.SupportedQos"), "SupportedQos"), "SupportedQos")
	refuseQos(t, f, withQos(f.fullRequest("Q"), qosPriority, qosHigh), 0, "no node")

	res := f.establish(t, withQos(f.fullRequest("Q"), ""))
	require.Equal(t, ua.StatusOK, res.Status)
	assert.Equal(t, ua.StatusOK, res.CommunicationConfigurationResults[0].Result)
}

// publisherRequest is a request for a persistent endpoint name that
// publishes Actual with its own PubSub components.
func (f *fx) publisherRequest(name string, gid, wid uint16) *uafx.EstablishConnectionsRequest {
	r := withoutConfiguration(f.persistentRequest(name))
	r.CommandMask = uafx.CreateConnectionEndpointCmd | uafx.SetCommunicationConfigurationCmd | uafx.EnableCommunicationCmd
	r.ReserveCommunicationIDs = nil
	el := r.ConnectionEndpointConfigurations[0]
	el.ExpectedVerificationVariables = nil
	p := el.ConnectionEndpoint.Parameter
	p.Mode, p.InputVariableIDs = uafx.PubSubPublisher, nil
	el.CommunicationLinks.DataSetReaderRef = nil
	w := pubsub.DataSetWriter(name+"W", wid, name+"PDS")
	w.Enabled = false
	r.CommunicationConfigurations[0] = &uafx.PubSubCommunicationConfiguration{
		PubSubConfiguration: &ua.PubSubConfiguration2DataType{Enabled: true,
			PublishedDataSets: []*ua.PublishedDataSetDataType{pubsub.PublishedDataItems(name+"PDS", pubsub.Var("x", f.id(actualID), ua.TypeIDDouble))},
			Connections:       []*ua.PubSubConnectionDataType{pubsub.AttachWriterGroups(pubsub.UDPConnection(name+"Pub", f.udp, uint16(79)), pubsub.WriterGroup(name+"WG", gid, time.Second, w))}},
		ConfigurationReferences: []*ua.PubSubConfigurationRefDataType{ref(refAdd|refPDS, 0, 0, 0), ref(refAdd|refConn, 0, 0, 0), ref(refAdd|refWG, 0, 0, 0), ref(refAdd|refWriter, 0, 0, 0)},
	}
	return r
}

// subscriberRequest is a request for a persistent endpoint name that receives
// into AxisIn with its own PubSub components.
func (f *fx) subscriberRequest(name string, gid, wid uint16) *uafx.EstablishConnectionsRequest {
	r := f.publisherRequest(name, gid, wid)
	el := r.ConnectionEndpointConfigurations[0]
	p := el.ConnectionEndpoint.Parameter
	p.Mode, p.InputVariableIDs, p.OutputVariableIDs = uafx.PubSubSubscriber, []*ua.NodeID{f.id(fxtest.ConnAxisIn)}, nil
	el.CommunicationLinks.DataSetReaderRef, el.CommunicationLinks.DataSetWriterRef = ref(refReader, 0, 0, 0), nil
	rd := f.pubsubConfig(0).Connections[1].ReaderGroups[0].DataSetReaders[0]
	rd = pubsub.SetTargetVariables(rd, pubsub.Target(f.id(fxtest.ConnAxisIn)))
	rd.Name, rd.PublisherID, rd.WriterGroupID, rd.DataSetWriterID = name+"R", ua.MustVariant(uint16(79)), gid, wid
	r.CommunicationConfigurations[0] = &uafx.PubSubCommunicationConfiguration{
		PubSubConfiguration: &ua.PubSubConfiguration2DataType{Enabled: true,
			Connections: []*ua.PubSubConnectionDataType{pubsub.AttachReaderGroups(pubsub.UDPConnection(name+"Sub", f.udp, nil), pubsub.ReaderGroup(name+"RG", rd))}},
		ConfigurationReferences: []*ua.PubSubConfigurationRefDataType{ref(refAdd|refConn, 0, 0, 0), ref(refAdd|refRG, 0, 0, 0), ref(refAdd|refReader, 0, 0, 0)},
	}
	return r
}

// TestPublisherQosRejected: EstablishConnections that asks for a QoS that
// the capabilities or the runtime refuse leaves the established endpoints,
// the PubSub configuration with the ids and states of its components, the
// reserved ids and the store as they were, with and without a store, and
// the DataSets keep flowing (Part 81 §6.2.4.3.11, Table 21). The ids the
// call itself reserves stay reserved (Table 21: ReserveCommunicationIdsCmd
// has no rollback).
func TestPublisherQosRejected(t *testing.T) {
	t.Parallel()
	testQosRejected(t, false)
}

// TestSubscriberQosRejected is TestPublisherQosRejected for the QoS of the
// DataSetReader of a subscribing endpoint.
func TestSubscriberQosRejected(t *testing.T) {
	t.Parallel()
	testQosRejected(t, true)
}

func testQosRejected(t *testing.T, subscriber bool) {
	for name, mem := range map[string]*fxstore.MemoryStore{"no store": nil, "store": {}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			opts := fxserver.ConnectionOptions{}
			if mem != nil {
				opts.Store = mem
			}
			f := newFX(t, opts)
			r := f.fullRequest("Flow")
			r.ConnectionEndpointConfigurations[0].ConnectionEndpoint.Parameter.IsPersistent = mem != nil
			res := f.establish(t, r)
			require.Equal(t, ua.StatusOK, res.Status)
			ep := res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID
			f.waitStatus(t, ep, uafx.ConnectionEndpointOperational)
			ids, sc := f.reserve(t)
			require.Equal(t, ua.StatusOK, sc)

			rt := f.srv.PubSub()
			components, cfg, endpoints := rt.Components(), rt.Configuration(), f.conns.Endpoints()
			var stored map[string][]byte
			var err error
			if mem != nil {
				stored, err = mem.Load(ctx)
				require.NoError(t, err)
			}
			sent := 100.0
			unchanged := func(what string) {
				t.Helper()
				require.Equal(t, components, rt.Components(), what)
				require.Equal(t, cfg, rt.Configuration(), what)
				require.ElementsMatch(t, endpoints, f.conns.Endpoints(), what)
				st, ok := f.conns.Status(ep)
				require.True(t, ok, what)
				require.Equal(t, uafx.ConnectionEndpointOperational, st, what)
				if mem != nil {
					now, err := mem.Load(ctx)
					require.NoError(t, err)
					require.Equal(t, stored, now, what)
				}
				sent++
				setValue(t, f.srv, f.id(actualID), sent)
				require.Eventually(t, func() bool { return f.value(t, setpointID) == sent }, 5*time.Second, 5*time.Millisecond, what)
			}
			bestEffort := func(r *uafx.EstablishConnectionsRequest) *uafx.EstablishConnectionsRequest {
				if subscriber {
					return withReaderQos(r, "")
				}
				return withQos(r, "")
			}
			request := func(name string) *uafx.EstablishConnectionsRequest {
				var r *uafx.EstablishConnectionsRequest
				if subscriber {
					r = withReaderQos(f.subscriberRequest(name, ids.WriterGroupIDs[0], ids.DataSetWriterIDs[0]), qosPriority118, qosReceiveHigh)
				} else {
					r = withQos(f.publisherRequest(name, ids.WriterGroupIDs[0], ids.DataSetWriterIDs[0]), qosPriority118, qosHigh)
				}
				r.ConnectionEndpointConfigurations[0].ConnectionEndpoint.Parameter.IsPersistent = mem != nil
				return r
			}
			// modify asks for QoS of the WriterGroup that publishes, or of the
			// DataSetReader that receives.
			modify := func() *uafx.EstablishConnectionsRequest {
				r := request("Q")
				if subscriber {
					c := r.CommunicationConfigurations[0].PubSubConfiguration.Connections[0]
					c.Name, c.ReaderGroups[0].Name, c.ReaderGroups[0].DataSetReaders[0].Name = subConn, rgName, readerName
					r.CommunicationConfigurations[0].ConfigurationReferences = []*ua.PubSubConfigurationRefDataType{
						ref(ua.PubSubConfigurationRefMaskElementModify|refReader, 0, 0, 0)}
					return r
				}
				r.CommunicationConfigurations[0].PubSubConfiguration.Connections[0].Name = pubConn
				r.CommunicationConfigurations[0].PubSubConfiguration.Connections[0].WriterGroups[0].Name = wgName
				r.CommunicationConfigurations[0].ConfigurationReferences = []*ua.PubSubConfigurationRefDataType{
					ref(refAdd|refPDS, 0, 0, 0), ref(ua.PubSubConfigurationRefMaskElementModify|refWG, 0, 0, 0), ref(refAdd|refWriter, 0, 0, 0)}
				return r
			}
			// The runtime refuses it.
			refuseQos(t, f, request("Q"), 1)
			unchanged("runtime, add")
			refuseQos(t, f, modify(), 1)
			unchanged("runtime, modify")
			// The capabilities refuse it, before the runtime.
			if subscriber {
				f.addSubscriberCapabilities(t, f.id(ctlID), "ac.sc", subQos(qosPriority, qosReceiveLow))
			} else {
				f.addPublisherCapabilities(t, f.id(ctlID), "ac.pc", pubQos(qosPriority, qosLow))
			}
			refuseQos(t, f, request("Q"), 0)
			unchanged("capabilities, add")
			refuseQos(t, f, modify(), 0)
			unchanged("capabilities, modify")

			// What the call reserves stays reserved.
			r = request("Q")
			r.CommandMask |= uafx.ReserveCommunicationIDsCmd
			r.ReserveCommunicationIDs = f.fullRequest("Q").ReserveCommunicationIDs
			res = f.establish(t, r)
			require.Equal(t, ua.StatusBadConfigurationError, res.CommunicationConfigurationResults[0].Result)
			own := res.ReserveCommunicationIDsResults[0]
			require.Equal(t, ua.StatusOK, own.Result)
			unchanged("reservation")
			other, err := remote.New(testutil.NewTestClient(t, fmt.Sprintf("opc.tcp://localhost:%d", f.srv.Port()))).ReserveIDs(ctx, "http://opcfoundation.org/UA-Profile/Transport/pubsub-udp-uadp", 1, 1)
			require.NoError(t, err)
			for _, g := range [][]uint16{ids.WriterGroupIDs, own.WriterGroupIDs} {
				require.NotContains(t, g, other.WriterGroupIDs[0])
			}
			for _, w := range [][]uint16{ids.DataSetWriterIDs, own.DataSetWriterIDs} {
				require.NotContains(t, w, other.DataSetWriterIDs[0])
			}

			// In best effort the reserved ids can be used.
			res = f.establish(t, bestEffort(request("Q")))
			require.Equal(t, ua.StatusOK, res.Status, "%+v", res.ConnectionEndpointConfigurationResults[0])
			require.Eventually(t, func() bool { return f.value(t, setpointID) == sent }, 5*time.Second, 5*time.Millisecond)
		})
	}
}

// TestQosRestoreV142: a server starts on a store of v1.42.1
// (testdata/v1.42.1-qos: what the generator in it wrote with v1.42.1) with a
// persistent endpoint whose WriterGroup asks for priority. The endpoint is
// not restored and not deleted: its record is quarantined as retryable, with
// the connection, the group and the field in the reason, and holds its bytes
// as v1.42.1 wrote them; the other endpoint is restored. Discard makes room
// for an endpoint without the QoS.
func TestQosRestoreV142(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	state, err := os.ReadFile(filepath.Join("testdata", "v1.42.1-qos", "state"))
	require.NoError(t, err)
	dir := filepath.Join(t.TempDir(), "store")
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "state"), state, 0o600))
	store, err := fxstore.OpenFile(dir, fxstore.Limits{})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = store.Close() })
	before, err := store.Load(ctx)
	require.NoError(t, err)

	opts := fxserver.ConnectionOptions{Store: store}
	f := newFX(t, opts)
	written := false // the records, after the start
	check := func() {
		t.Helper()
		plain := f.endpointNamed("Plain")
		require.NotNil(t, plain)
		f.waitStatus(t, plain, uafx.ConnectionEndpointOperational)
		require.Nil(t, f.endpointNamed("Priority"))
		_, ok := f.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, pubConn)
		require.False(t, ok)
		q := f.conns.Quarantined()
		require.Len(t, q, 1)
		require.Equal(t, "Priority", q[0].Name)
		require.True(t, q[0].Retryable)
		require.False(t, q[0].Fences)
		require.Equal(t, []uint16{10}, q[0].WriterGroupIDs)
		require.Contains(t, q[0].Reason, `connection "`+pubConn+`": writer group "`+wgName+`": TransportSettings.QosCategory: `)
		require.Contains(t, q[0].Reason, "§5.4.6.4")

		// Every record of v1.42.1 is there; that of the endpoint under q/.
		now, err := store.Load(ctx)
		require.NoError(t, err)
		moved := 0
		for k, v := range before {
			if got, ok := now[k]; ok {
				switch {
				case k == "ac/meta":
				case written:
					require.Equal(t, f.filled(t, k, v), got, k)
				default:
					require.Equal(t, v, got, k)
				}
				continue
			}
			moved++
			require.Equal(t, 1, countValues(now, v), k)
		}
		require.Equal(t, 1, moved)
	}
	check()
	err = f.conns.RetryRestore(ctx, f.conns.Quarantined()[0].ID)
	require.ErrorIs(t, err, fxserver.ErrQuarantine)
	require.ErrorContains(t, err, "TransportSettings.QosCategory")
	written = true
	check()
	f = f.restart(t, opts)
	check()

	// The recovery of docs/uafx.md: discard the record and establish the
	// endpoint again without the QoS.
	res := f.establish(t, withoutConfiguration(f.persistentRequest("Priority")))
	require.Equal(t, ua.StatusBadBrowseNameDuplicated, res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointResult)
	require.NoError(t, f.conns.Discard(ctx, f.conns.Quarantined()[0].ID))
	require.Empty(t, f.conns.Quarantined())
	f.persistent(t, "Priority")
	f = f.restart(t, opts)
	require.Empty(t, f.conns.Quarantined())
	require.NotNil(t, f.endpointNamed("Priority"))
	require.NotNil(t, f.endpointNamed("Plain"))
}

// filled is the record v with the Namespaces that the runtime gave the
// DataSetMetaData of the PublishedDataSet of the restored endpoint (Part 14
// §6.2.3.2.2), the NamespaceArray of the server when it started.
func (f *fx) filled(t *testing.T, key string, v []byte) []byte {
	t.Helper()
	if !strings.HasPrefix(key, "ac/pc/") {
		return v
	}
	rt := f.srv.PubSub()
	cid, ok := rt.Lookup(pubsub.KindPublishedDataSet, pubsub.Root, "PlainPDS")
	require.True(t, ok)
	cfg, err := rt.PublishedDataSetConfig(cid)
	require.NoError(t, err)
	uris := cfg.DataSetMetaData.Namespaces
	require.NotEmpty(t, uris)
	for i, u := range uris {
		ns, err := f.srv.Namespace(i + 1)
		require.NoError(t, err)
		require.Equal(t, ns.Name(), u)
	}
	v, err = fxserver.WithNamespaces(v, "PlainPDS", uris)
	require.NoError(t, err)
	return v
}

// countValues counts the values of state that contain v.
func countValues(state map[string][]byte, v []byte) int {
	n := 0
	for x := range maps.Values(state) {
		if bytes.Contains(x, v) {
			n++
		}
	}
	return n
}
