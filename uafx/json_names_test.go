// SPDX-License-Identifier: MIT

package uafx

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestFieldNames: the JSON and XML encodings have the names of the fields of the
// NodeSets (OPC 10000-6 §5.3.5, §5.4.6), not those of the Go structs.
func TestFieldNames(t *testing.T) {
	n := 0
	for _, s := range generatedSchema {
		if s.value == nil {
			continue
		}
		n++
		rt := reflect.TypeOf(s.value).Elem()
		require.Equal(t, len(s.fields), rt.NumField(), s.name)
		for i, f := range s.fields {
			name := rt.Field(i).Name
			if tag := rt.Field(i).Tag.Get("opcua"); tag != "" {
				name = tag
			}
			require.Equal(t, f.name, name, s.name)
		}
	}
	require.Len(t, structures, n)
}

func TestJSONFieldNames(t *testing.T) {
	v := &ServerAddress{Address: "opc.tcp://a", SecurityMode: ua.MessageSecurityModeSign, SecurityPolicyURI: "urn:policy", ServerURI: "urn:server"}
	b, err := ua.EncodeJSON(v)
	require.NoError(t, err)
	require.JSONEq(t, `{"Address":"opc.tcp://a","SecurityMode":2,"SecurityPolicyUri":"urn:policy","ServerUri":"urn:server"}`, string(b))
	got := new(ServerAddress)
	require.NoError(t, ua.DecodeJSON(b, got))
	require.Equal(t, v.SecurityPolicyURI, got.SecurityPolicyURI)
	require.Equal(t, v.ServerURI, got.ServerURI)

	x, err := ua.EncodeXML([]*ServerAddress{v})
	require.NoError(t, err)
	require.Contains(t, string(x), "<SecurityPolicyUri>urn:policy</SecurityPolicyUri>")
	require.Contains(t, string(x), "<ServerAddressDataType")
}
