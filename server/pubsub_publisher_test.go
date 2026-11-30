// SPDX-License-Identifier: MIT

package server

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/ua"
)

// The default PublisherId of a server has the MAC address of a network interface
// and the port of the server (Part 14 §6.2.7.1), or comes from its ApplicationUri.
func TestServerDefaultPublisherID(t *testing.T) {
	t.Parallel()
	ifs := []net.Interface{{HardwareAddr: net.HardwareAddr{0x00, 0x1b, 0x21, 1, 2, 3}}}
	const fromMAC = uint64(0x12e8_0302_0121_1b00)
	of := func(uri string, ifs []net.Interface, endpoints ...string) uint64 {
		return (&serverConfig{applicationURI: uri, endpoints: endpoints}).defaultPublisherID(ifs)
	}
	require.Equal(t, fromMAC, of("urn:a", ifs, "opc.tcp://host:4840"))
	require.Equal(t, fromMAC, of("", ifs, "opc.tcp://host:x", "opc.tcp://host:0", "opc.tcp://host", "opc.tcp://host:4840"))
	uri := of("urn:a", ifs, "opc.tcp://host:0")
	require.NotZero(t, uri)
	require.Equal(t, uri, of("urn:a", nil, "opc.tcp://host:4840"))
	require.NotEqual(t, uri, of("urn:b", nil))
	require.Zero(t, of("", nil, "opc.tcp://host:4840"), "the runtime creates it")
}

// The default PublisherId is that of the configured endpoints, whether the runtime
// is created before or after Start has bound their ports.
func TestServerDefaultPublisherIDBound(t *testing.T) {
	t.Parallel()
	s, err := New(EndPoint("localhost", 0), ApplicationURI("urn:a"), WithPubSub(nil))
	require.NoError(t, err)
	want := s.cfg.pubsubPublisherID()
	require.NotZero(t, want)
	s.applyBoundPort(4840)
	require.Equal(t, want, s.PubSub().DefaultPublisherID("").Value())
}

// A connection that a client adds without a PublisherId gets the default one
// (§9.1.3.2), as a String for the JSON message mapping.
func TestAddedConnectionDefaultPublisherID(t *testing.T) {
	t.Parallel()
	add := []*ua.PubSubConfigurationRefDataType{{ConfigurationMask: ua.PubSubConfigurationRefMaskElementAdd | ua.PubSubConfigurationRefMaskReferenceConnection}}
	for want, c := range map[string]*ua.PubSubConnectionDataType{
		transport.ProfileUDPUADP:  pubsub.UDPConnection("c", "opc.udp://239.0.0.2:4840", nil),
		transport.ProfileMQTTJSON: pubsub.MQTTConnection("c", "mqtt://localhost:1883", nil, pubsub.MappingJSON),
	} {
		u := newConfigUpdate(&ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{c}},
			pubsub.NewConfiguration(nil, pubsub.UDPConnection("first", "opc.udp://239.0.0.1:4840", uint16(4))),
			func(profile string) *ua.Variant { return ua.MustVariant(profile) }, map[uint16]bool{}, map[uint16]bool{})
		require.Equal(t, []ua.StatusCode{ua.StatusOK}, u.run(add))
		require.Len(t, u.cfg.Connections, 2)
		require.Equal(t, want, u.cfg.Connections[1].PublisherID.Value())
	}
}
