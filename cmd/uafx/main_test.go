// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var modelDir = filepath.Join("..", "..", "uafx", "internal", "model")

// TestGenerated: the files written are the committed ones (make check-gen holds
// that too).
func TestGenerated(t *testing.T) {
	out := t.TempDir()
	require.NoError(t, run(modelDir, out))
	files, err := os.ReadDir(out)
	require.NoError(t, err)
	require.Len(t, files, 5)
	for _, f := range files {
		got, err := os.ReadFile(filepath.Join(out, f.Name()))
		require.NoError(t, err)
		want, err := os.ReadFile(filepath.Join("..", "..", "uafx", f.Name()))
		require.NoError(t, err)
		require.Equal(t, string(want), string(got), f.Name())
	}
	require.Error(t, run(modelDir, filepath.Join(out, "none")))
	require.Error(t, run(out, out))
}

// TestStructInfo: the names of the structures and, in the tags of the Go
// fields, those of the fields are those of the NodeSet (Part 6 §5.4.6).
func TestStructInfo(t *testing.T) {
	str := ref{uaURI, 12}
	m := &model{types: map[ref]*dataType{}, byName: map[string]*dataType{}, order: []*dataType{
		{ns: "ac", name: "BaseDataType1", kind: kStruct, abstract: true, goName: "Base"},
		{ns: "ac", id: 3, xml: 5, json: 6, name: "ThingDataType", kind: kStruct, goName: "Thing", own: []*field{{name: "ServerUri", dt: str}, {name: "Name", dt: str}}},
		{ns: "ac", name: "ChoiceUnion", kind: kUnion, goName: "Choice", own: []*field{{name: "IdString", dt: str}}},
		{ns: "ac", name: "KindEnum", kind: kEnum, goName: "Kind"},
	}}
	e := &emitter{m: m}
	e.structInfo()
	src, err := e.source()
	require.NoError(t, err)
	require.Equal(t, header+`package uafx

import "github.com/otfabric/go-opcua/ua"

func init() {
	ua.RegisterDataTypeInfo(new(Thing), ua.DataTypeInfo{Name: "ThingDataType", NamespaceURI: "http://opcfoundation.org/UA/FX/AC/", DataTypeID: ua.NewNumericNodeID(0, 3), XMLEncodingID: ua.NewNumericNodeID(0, 5), JSONEncodingID: ua.NewNumericNodeID(0, 6)})
	ua.RegisterDataTypeInfo(new(Choice), ua.DataTypeInfo{Name: "ChoiceUnion", NamespaceURI: "http://opcfoundation.org/UA/FX/AC/", Union: true})
}
`, string(src))

	e = &emitter{m: m}
	e.p("package uafx\n")
	e.structType(m.order[1])
	e.structType(m.order[2])
	src, err = e.source()
	require.NoError(t, err)
	require.Contains(t, string(src), "\tServerURI string `opcua:\"ServerUri\"`\n\tName      string\n")
	require.Contains(t, string(src), "\tIDString *string `opcua:\"IdString\"`\n")

	e.p("}")
	_, err = e.source()
	require.Error(t, err)
}

// TestReservedNames: a Structure with a field that the JSON encoding has a
// meaning for is refused (Part 6 §5.4.6).
func TestReservedNames(t *testing.T) {
	for _, name := range []string{"UaType", "UaTypeId", "EncodingMask", "Other"} {
		m := &model{types: map[ref]*dataType{}, byName: map[string]*dataType{}, order: []*dataType{{ns: "ac", name: "ThingDataType", kind: kStruct,
			base: ref{uaURI, 22}, binary: 1, own: []*field{{name: name, dt: ref{uaURI, 12}}}}}}
		err := m.link()
		if name == "Other" {
			require.NoError(t, err)
			continue
		}
		require.ErrorContains(t, err, "ac:ThingDataType."+name)
		require.True(t, strings.HasSuffix(err.Error(), "not permitted in Structures"))
	}
}
