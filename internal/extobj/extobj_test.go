// SPDX-License-Identifier: MIT

package extobj

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

var known = ua.ExtensionObjectTypeID(&ua.BrokerWriterGroupTransportDataType{})

// TestStates: each state of an ExtensionObject, as the binary decoder leaves
// it and as Go code can build it, is absent, a structure, or a problem.
func TestStates(t *testing.T) {
	t.Parallel()
	null := ua.NewTwoByteExpandedNodeID(0)
	vendor := ua.NewNumericExpandedNodeID(7, 1)
	xml := ua.XMLElement("<a/>")
	st := &ua.BrokerWriterGroupTransportDataType{QueueName: "q"}
	for name, tc := range map[string]struct {
		eo      *ua.ExtensionObject
		absent  bool
		problem string
	}{
		"nil":                            {eo: nil, absent: true},
		"zero":                           {eo: &ua.ExtensionObject{}, absent: true},
		"null":                           {eo: ua.NewExtensionObject(nil), absent: true},
		"null NodeId":                    {eo: &ua.ExtensionObject{TypeID: &ua.ExpandedNodeID{}}, absent: true},
		"null, numeric":                  {eo: &ua.ExtensionObject{TypeID: ua.NewNumericExpandedNodeID(0, 0)}, absent: true},
		"structure":                      {eo: ua.NewExtensionObject(st)},
		"null type, binary, no body":     {eo: &ua.ExtensionObject{TypeID: null, EncodingMask: ua.ExtensionObjectBinary}, problem: "an encoding without a type"},
		"null type, XML, no body":        {eo: &ua.ExtensionObject{TypeID: null, EncodingMask: ua.ExtensionObjectXML}, problem: "an encoding without a type"},
		"null type, body":                {eo: &ua.ExtensionObject{TypeID: null, EncodingMask: ua.ExtensionObjectBinary, RawBody: []byte{1}}, problem: "a body that was not decoded"},
		"null type, body, no encoding":   {eo: &ua.ExtensionObject{TypeID: null, RawBody: []byte{1}}, problem: "a body that was not decoded"},
		"null type in a namespace URI":   {eo: &ua.ExtensionObject{TypeID: &ua.ExpandedNodeID{NodeID: ua.NewTwoByteNodeID(0), NamespaceURI: "urn:v"}}, problem: "a type without a body"},
		"null type on a server":          {eo: &ua.ExtensionObject{TypeID: &ua.ExpandedNodeID{NodeID: ua.NewTwoByteNodeID(0), ServerIndex: 1}}, problem: "a type without a body"},
		"unknown type, body":             {eo: &ua.ExtensionObject{TypeID: vendor, EncodingMask: ua.ExtensionObjectBinary, RawBody: []byte{1}}, problem: "a body that was not decoded"},
		"unknown type, opaque body":      {eo: &ua.ExtensionObject{TypeID: vendor, EncodingMask: ua.ExtensionObjectBinary, Value: []byte{1}}, problem: "a body that was not decoded"},
		"unknown type, empty opaque":     {eo: &ua.ExtensionObject{TypeID: vendor, EncodingMask: ua.ExtensionObjectBinary, Value: []byte{}}, problem: "a body that was not decoded"},
		"unknown type, zero-length body": {eo: &ua.ExtensionObject{TypeID: vendor, EncodingMask: ua.ExtensionObjectBinary}, problem: "a type without a body"},
		"unknown type, no body":          {eo: &ua.ExtensionObject{TypeID: vendor}, problem: "a type without a body"},
		"known type, no body":            {eo: &ua.ExtensionObject{TypeID: known}, problem: "a type without a body"},
		"known type, nil structure":      {eo: ua.NewExtensionObject((*ua.BrokerWriterGroupTransportDataType)(nil)), problem: "a type without a body"},
		"known type, XML by value":       {eo: &ua.ExtensionObject{TypeID: known, EncodingMask: ua.ExtensionObjectXML, Value: xml}, problem: "an XML body"},
		"known type, XML":                {eo: &ua.ExtensionObject{TypeID: known, EncodingMask: ua.ExtensionObjectXML, Value: &xml}, problem: "an XML body"},
		"dynamic":                        {eo: &ua.ExtensionObject{TypeID: vendor, EncodingMask: ua.ExtensionObjectBinary, Value: &ua.DynamicStructure{}}, problem: "by its DataTypeDefinition only"},
		"structure, no encoding":         {eo: &ua.ExtensionObject{TypeID: known, Value: st}, problem: "with the encoding 0"},
		"structure, XML encoding":        {eo: &ua.ExtensionObject{TypeID: known, EncodingMask: ua.ExtensionObjectXML, Value: st}, problem: "with the encoding 2"},
		"structure, no TypeId":           {eo: &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, Value: st}, problem: "the TypeId of another type"},
		"structure, no NodeId":           {eo: &ua.ExtensionObject{TypeID: &ua.ExpandedNodeID{}, EncodingMask: ua.ExtensionObjectBinary, Value: st}, problem: "the TypeId of another type"},
		"structure, other TypeId":        {eo: &ua.ExtensionObject{TypeID: vendor, EncodingMask: ua.ExtensionObjectBinary, Value: st}, problem: "the TypeId of another type"},
		"structure, namespace URI":       {eo: &ua.ExtensionObject{TypeID: &ua.ExpandedNodeID{NodeID: known.NodeID, NamespaceURI: "urn:v"}, EncodingMask: ua.ExtensionObjectBinary, Value: st}, problem: "the TypeId of another type"},
		"structure, other server":        {eo: &ua.ExtensionObject{TypeID: &ua.ExpandedNodeID{NodeID: known.NodeID, ServerIndex: 1}, EncodingMask: ua.ExtensionObjectBinary, Value: st}, problem: "the TypeId of another type"},
		"not registered":                 {eo: &ua.ExtensionObject{TypeID: vendor, EncodingMask: ua.ExtensionObjectBinary, Value: &struct{ A int32 }{}}, problem: "not registered"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.absent, Absent(tc.eo))
			if tc.absent {
				return
			}
			v, problem := Structure(tc.eo)
			if tc.problem == "" {
				require.Empty(t, problem)
				require.Same(t, st, v)
				return
			}
			require.Nil(t, v)
			require.Contains(t, problem, tc.problem)
		})
	}
}

func TestTypeID(t *testing.T) {
	t.Parallel()
	require.Equal(t, "no encoding TypeId", TypeID(nil))
	require.Equal(t, "no encoding TypeId", TypeID(&ua.ExtensionObject{}))
	require.Equal(t, "no encoding TypeId", TypeID(&ua.ExtensionObject{TypeID: &ua.ExpandedNodeID{}}))
	require.Equal(t, "encoding TypeId i=0", TypeID(ua.NewExtensionObject(nil)))
	require.Equal(t, "encoding TypeId ns=7;i=1", TypeID(&ua.ExtensionObject{TypeID: ua.NewNumericExpandedNodeID(7, 1)}))
	require.Equal(t, "encoding TypeId svr=2;nsu=urn:v;i=1",
		TypeID(&ua.ExtensionObject{TypeID: &ua.ExpandedNodeID{NodeID: ua.NewNumericNodeID(0, 1), NamespaceURI: "urn:v", ServerIndex: 2}}))
}

// TestRows: the rows of a matrix, without the null ExtensionObjects at the
// end of the shorter ones.
func TestRows(t *testing.T) {
	a, b := ua.NewExtensionObject(&ua.Argument{Name: "a"}), ua.NewExtensionObject(&ua.Argument{Name: "b"})
	null := &ua.ExtensionObject{TypeID: ua.NewTwoByteExpandedNodeID(0)}
	require.Nil(t, Rows(nil))
	require.Empty(t, Rows(ua.MustVariant([]*ua.ExtensionObject{a})), "an array is no matrix")
	require.Equal(t, [][]*ua.ExtensionObject{{a, b}, {b}, nil}, Rows(ua.MustVariant([][]*ua.ExtensionObject{{a, b}, {b, null}, {nil, null}})))
}
