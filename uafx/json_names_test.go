// SPDX-License-Identifier: MIT

package uafx

import (
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestFieldNames: the JSON and XML encodings have the names of the fields of the
// NodeSets (OPC 10000-6 §5.3.5, §5.4.6), not those of the Go structs, and know the
// optional ones (§5.3.6, §5.4.7).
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
			name, optional := strings.CutSuffix(rt.Field(i).Tag.Get("opcua"), ",optional")
			if name == "" {
				name = rt.Field(i).Name
			}
			require.Equal(t, f.name, name, s.name)
			require.Equal(t, f.optional, optional, "%s.%s", s.name, name)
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

// decodable reports whether t holds no field of an abstract DataType, which the
// JSON and XML decoders cannot know the subtype of.
func decodable(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice:
		return decodable(t.Elem())
	case reflect.Interface:
		return false
	case reflect.Struct:
		if t.PkgPath() != reflect.TypeOf(FxVersion{}).PkgPath() {
			return true // of package ua
		}
		for i := range t.NumField() {
			if !decodable(t.Field(i).Type) {
				return false
			}
		}
	default:
	}
	return true
}

// TestStructuresJSONXML: the generated structures keep their values in the JSON
// and XML encodings: which optional fields are present and the field of a union
// as well (OPC 10000-6 §5.3.6, §5.3.7, §5.4.7, §5.4.8).
func TestStructuresJSONXML(t *testing.T) {
	schema := schemaOf()
	n := 0
	for _, g := range generatedSchema {
		if g.value == nil || !decodable(reflect.TypeOf(g.value)) {
			continue
		}
		n++
		rt := reflect.TypeOf(g.value).Elem()
		for pick := range 4 {
			for _, f := range []filler{{optional: false}, {optional: true}, {optional: true, empty: true}} {
				f.schema, f.pick = schema, pick
				v := reflect.New(rt)
				f.fill(v.Elem())
				want, err := ua.EncodeJSON(v.Interface(), ua.WithJSONForm(ua.JSONCompact))
				require.NoError(t, err, g.name)
				same := func(doc []byte, decode func([]byte, any, ...ua.CodecOption) error) {
					t.Helper()
					got := reflect.New(rt)
					require.NoError(t, decode(doc, got.Interface()), "%s %s", g.name, doc)
					b, err := ua.EncodeJSON(got.Interface(), ua.WithJSONForm(ua.JSONCompact))
					require.NoError(t, err, g.name)
					require.Equal(t, string(want), string(b), "%s %s", g.name, doc)
				}
				for _, form := range []ua.JSONForm{ua.JSONCompact, ua.JSONVerbose, ua.JSONLegacyReversible} {
					doc, err := ua.EncodeJSON(v.Interface(), ua.WithJSONForm(form))
					require.NoError(t, err, g.name)
					same(doc, ua.DecodeJSON)
				}
				doc, err := ua.EncodeXML(v.Interface())
				require.NoError(t, err, g.name)
				same(doc, ua.DecodeXML)
			}
		}
	}
	require.Equal(t, 46, n) // of 48
}

func TestUnionJSON(t *testing.T) {
	b, err := ua.EncodeJSON(&ApplicationID{IDString: ptr("a")})
	require.NoError(t, err)
	require.JSONEq(t, `{"SwitchField":2,"IdString":"a"}`, string(b))
	b, err = ua.EncodeXML(&ApplicationID{IDByteString: []byte{}}, ua.WithoutXMLNamespace())
	require.NoError(t, err)
	require.Equal(t, `<ApplicationId><SwitchField>4</SwitchField><IdByteString></IdByteString></ApplicationId>`, string(b))
	got := new(ApplicationID)
	require.NoError(t, ua.DecodeXML(b, got))
	require.Equal(t, &ApplicationID{IDByteString: []byte{}}, got)
}
