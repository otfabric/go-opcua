package fxserver_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

func TestGenQos(t *testing.T) {
	dir := os.Getenv("GEN_QOS_DIR")
	store, err := fxstore.OpenFile(dir, fxstore.Limits{})
	require.NoError(t, err)
	f := newFX(t, fxserver.ConnectionOptions{Store: store})

	// A publisher without QoS.
	f.udp = "opc.udp://127.0.0.1:47401"
	r := f.persistentRequest("Plain")
	r.CommandMask = uafx.CreateConnectionEndpointCmd | uafx.SetCommunicationConfigurationCmd | uafx.EnableCommunicationCmd
	r.ReserveCommunicationIDs = nil
	el := r.ConnectionEndpointConfigurations[0]
	el.ExpectedVerificationVariables, el.ConfigurationData = nil, nil
	p := el.ConnectionEndpoint.Parameter
	p.Mode, p.InputVariableIDs = uafx.PubSubPublisher, nil
	el.CommunicationLinks.DataSetReaderRef = nil
	pds := pubsub.PublishedDataItems("PlainPDS", pubsub.Var("x", f.id(actualID), ua.TypeIDDouble))
	w := pubsub.DataSetWriter("PlainW", 21, "PlainPDS")
	w.Enabled = false
	cfg := &ua.PubSubConfiguration2DataType{PublishedDataSets: []*ua.PublishedDataSetDataType{pds}, Enabled: true,
		Connections: []*ua.PubSubConnectionDataType{pubsub.AttachWriterGroups(pubsub.UDPConnection("PlainPub", f.udp, uint16(78)), pubsub.WriterGroup("PlainWG", 20, 10_000_000, w))}}
	r.CommunicationConfigurations = []*uafx.PubSubCommunicationConfiguration{{PubSubConfiguration: cfg,
		ConfigurationReferences: []*ua.PubSubConfigurationRefDataType{ref(refAdd|refPDS, 0, 0, 0), ref(refAdd|refConn, 0, 0, 0), ref(refAdd|refWG, 0, 0, 0), ref(refAdd|refWriter, 0, 0, 0)}}}
	res := f.establish(t, r)
	require.Equal(t, ua.StatusOK, res.Status, "%+v %+v", res.ConnectionEndpointConfigurationResults[0], res.CommunicationConfigurationResults[0])
	f.waitStatus(t, res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID, uafx.ConnectionEndpointOperational)

	// One whose WriterGroup asks for priority.
	f.udp = "opc.udp://127.0.0.1:47402"
	r = f.persistentRequest("Priority")
	g := r.CommunicationConfigurations[0].PubSubConfiguration.Connections[0].WriterGroups[0]
	g.TransportSettings = ua.NewExtensionObject(&ua.DatagramWriterGroupTransport2DataType{QosCategory: "opc.qos.cat://priority",
		DatagramQos: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.TransmitQosPriorityDataType{PriorityLabel: "opc.qos.lbl://high"})}})
	res = f.establish(t, r)
	require.Equal(t, ua.StatusOK, res.Status, "%+v %+v", res.ConnectionEndpointConfigurationResults[0], res.CommunicationConfigurationResults[0])
	f.waitStatus(t, res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID, uafx.ConnectionEndpointOperational)

	f.stop(t)
	require.NoError(t, store.Close())
}
