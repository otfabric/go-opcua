// SPDX-License-Identifier: MIT

package uafx

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

var jsonForms = []ua.JSONForm{ua.JSONCompact, ua.JSONVerbose, ua.JSONLegacyReversible, ua.JSONLegacyNonReversible}

// plain reports whether t neither is nor holds a union or a structure with
// optional fields.
func plain(schema map[reflect.Type]schemaType, t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice:
		return plain(schema, t.Elem())
	case reflect.Interface:
		for _, c := range concreteOf(t) {
			if !plain(schema, c) {
				return false
			}
		}
		return true
	case reflect.Struct:
	default:
		return true
	}
	g, ok := schema[t]
	if !ok {
		return true
	}
	if g.union {
		return false
	}
	for i, f := range g.fields {
		if f.optional || !plain(schema, t.Field(i).Type) {
			return false
		}
	}
	return true
}

// TestEncodingsUnchanged: the JSON and XML encodings of the structures without
// optional fields and unions stay what they are. UPDATE_GOLDEN=1 writes the
// digests again after a NodeSet changed a type.
func TestEncodingsUnchanged(t *testing.T) {
	const file = "testdata/encodings.golden"
	schema := schemaOf()
	var got bytes.Buffer
	n := 0
	for _, g := range generatedSchema {
		if g.value == nil || !plain(schema, reflect.TypeOf(g.value)) {
			continue
		}
		n++
		v := reflect.New(reflect.TypeOf(g.value).Elem())
		h := sha256.New()
		for range 2 {
			for _, form := range jsonForms {
				b, err := ua.EncodeJSON(v.Interface(), ua.WithJSONForm(form))
				require.NoError(t, err, g.name)
				h.Write(b)
			}
			b, err := ua.EncodeXML(v.Interface())
			require.NoError(t, err, g.name)
			h.Write(b)
			filler{schema: schema}.fill(v.Elem())
		}
		fmt.Fprintf(&got, "%s %x\n", g.name, h.Sum(nil)[:8])
	}
	require.Positive(t, n)
	if os.Getenv("UPDATE_GOLDEN") != "" {
		require.NoError(t, os.WriteFile(file, got.Bytes(), 0o600))
	}
	want, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Equal(t, string(want), got.String())
}
