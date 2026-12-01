// SPDX-License-Identifier: MIT

package fxredact

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

const data = 4

func request(value any) *uafx.EstablishConnectionsRequest {
	return &uafx.EstablishConnectionsRequest{
		CommandMask: uafx.SetCommunicationConfigurationCmd,
		CommunicationConfigurations: []*uafx.PubSubCommunicationConfiguration{{PubSubConfiguration: &ua.PubSubConfiguration2DataType{
			Connections: []*ua.PubSubConnectionDataType{{
				Name:                 "broker",
				ConnectionProperties: []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "password"}, Value: ua.MustVariant(value)}},
			}},
		}}},
	}
}

func encoded(t *testing.T, args []*ua.Variant) string {
	t.Helper()
	b, err := ua.Encode(ua.MustVariant(args))
	require.NoError(t, err)
	return string(b)
}

func TestEstablish(t *testing.T) {
	t.Parallel()
	args := func(value any) []*ua.Variant {
		in, err := uafx.EncodeEstablishConnectionsRequest(request(value), data)
		require.NoError(t, err)
		return in
	}
	none := args(nil)
	require.Equal(t, none, Establish(none, data))

	in := args("hunter2")
	before := encoded(t, in)
	require.Contains(t, before, "hunter2")
	out := Establish(in, data)
	require.Equal(t, before, encoded(t, in), "the arguments of the call stay")
	require.NotContains(t, encoded(t, out), "hunter2")
	req, err := uafx.DecodeEstablishConnectionsRequest(out, data)
	require.NoError(t, err)
	conn := req.CommunicationConfigurations[0].PubSubConfiguration.Connections[0]
	require.Equal(t, "broker", conn.Name)
	require.Equal(t, "password", conn.ConnectionProperties[0].Key.Name)
	require.Nil(t, conn.ConnectionProperties[0].Value.Value())

	// Of another namespace, or too few: not decoded.
	for _, wrong := range [][]*ua.Variant{in[:4:4], append(in[:4:4], in[4], in[4]), append([]*ua.Variant{ua.MustVariant("mask")}, in[1:]...)} {
		out := Establish(wrong, data)
		require.Len(t, out, len(wrong))
		require.NotContains(t, encoded(t, out), "hunter2")
		for i, a := range wrong {
			if i < 4 {
				require.Same(t, a, out[i])
			}
		}
	}
	require.Empty(t, Establish(nil, data))
}
