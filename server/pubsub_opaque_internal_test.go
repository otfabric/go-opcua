// SPDX-License-Identifier: MIT

package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// TestCloneConfigOpaque: the copy of a PubSub configuration keeps the
// ExtensionObjects the library has no Go type for, and takes one without a
// TypeId.
func TestCloneConfigOpaque(t *testing.T) {
	typ := ua.NewNumericExpandedNodeID(7, 0xfffffff0)
	c := pubsub.UDPConnection("c", "opc.udp://239.0.0.1:4840", uint16(1))
	c.TransportSettings = &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: typ, RawBody: []byte{1, 2}}
	c.ConnectionProperties = []*ua.KeyValuePair{
		{Key: &ua.QualifiedName{Name: "raw"}, Value: ua.MustVariant(&ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: typ, RawBody: []byte{3}})},
		{Key: &ua.QualifiedName{Name: "zero"}, Value: ua.MustVariant(&ua.ExtensionObject{})},
	}
	cfg := &ua.PubSubConfigurationDataType{Connections: []*ua.PubSubConnectionDataType{c}}
	cp := cloneConfig(cloneConfig(cfg))
	require.True(t, sameEncoding(cfg, cp))
	require.Equal(t, []byte{1, 2}, cp.Connections[0].TransportSettings.RawBody)
	require.Equal(t, []byte{3}, cp.Connections[0].ConnectionProperties[0].Value.ExtensionObject().RawBody)

	// A body that differs is a different configuration.
	cp.Connections[0].TransportSettings.RawBody[1] = 9
	require.False(t, sameEncoding(cfg, cp))
	require.Equal(t, []byte{1, 2}, c.TransportSettings.RawBody, "a copy")
}
