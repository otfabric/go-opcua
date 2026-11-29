// SPDX-License-Identifier: MIT

package server

import (
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

const variableTypeNodeSet = `<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd"
           xmlns:uax="http://opcfoundation.org/UA/2008/02/Types.xsd">
  <NamespaceUris><Uri>urn:test:vartypes</Uri></NamespaceUris>
  <Aliases>
    <Alias Alias="Int32">i=6</Alias>
    <Alias Alias="HasSubtype">i=45</Alias>
  </Aliases>
  <UAVariableType NodeId="ns=1;i=1" BrowseName="1:AbstractVT" IsAbstract="true">
    <DisplayName>AbstractVT</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">i=63</Reference></References>
  </UAVariableType>
  <UAVariableType NodeId="ns=1;i=2" BrowseName="1:ArrayVT" DataType="Int32" ValueRank="1" ArrayDimensions="2">
    <DisplayName>ArrayVT</DisplayName>
    <References><Reference ReferenceType="HasSubtype" IsForward="false">ns=1;i=1</Reference></References>
    <Value><uax:ListOfInt32><uax:Int32>7</uax:Int32><uax:Int32>8</uax:Int32></uax:ListOfInt32></Value>
  </UAVariableType>
</UANodeSet>`

// TestImportNodeSetXML_VariableTypes: a VariableType has the Attributes of Part 3
// §5.6.5 that the NodeSet gives it (Part 6 Annex F), and those are the defaults
// of the Variables that AddNodes adds (Part 4 §5.8.2.2).
func TestImportNodeSetXML_VariableTypes(t *testing.T) {
	f := newInstanceFixture(t)
	require.NoError(t, f.srv.ImportNodeSetXML([]byte(variableTypeNodeSet)))
	var ns uint16
	for _, n := range f.srv.Namespaces() {
		if n.Name() == "urn:test:vartypes" {
			ns = n.ID()
		}
	}
	require.NotZero(t, ns)
	read := func(n *ua.NodeID, a ua.AttributeID) any {
		t.Helper()
		dv := f.srv.Node(n).ns.Attribute(n, a)
		require.Equal(t, ua.StatusOK, dv.Status, "%v %v", n, a)
		return dv.Value.Value()
	}

	abstract, array := ua.NewNumericNodeID(ns, 1), ua.NewNumericNodeID(ns, 2)
	require.Equal(t, true, read(abstract, ua.AttributeIDIsAbstract))
	require.Equal(t, "i=24", read(abstract, ua.AttributeIDDataType).(*ua.NodeID).String(), "the default")
	require.Equal(t, int32(-1), read(abstract, ua.AttributeIDValueRank), "the default")
	for _, a := range []ua.AttributeID{ua.AttributeIDAccessLevel, ua.AttributeIDUserAccessLevel, ua.AttributeIDArrayDimensions, ua.AttributeIDValue} {
		dv := f.ns.Attribute(abstract, a)
		require.NotEqual(t, ua.StatusOK, dv.Status, "%v", a)
	}

	require.Equal(t, false, read(array, ua.AttributeIDIsAbstract))
	require.Equal(t, "i=6", read(array, ua.AttributeIDDataType).(*ua.NodeID).String())
	require.Equal(t, int32(1), read(array, ua.AttributeIDValueRank))
	require.Equal(t, []uint32{2}, read(array, ua.AttributeIDArrayDimensions))
	require.Equal(t, []int32{7, 8}, read(array, ua.AttributeIDValue))

	// "no Variable of this type shall exist" (Part 3 §5.6.5).
	add := func(name string, typ *ua.NodeID) (*Node, ua.StatusCode) {
		return f.add(t, name, ua.NodeClassVariable, nil, func(i *ua.AddNodesItem) {
			i.TypeDefinition = ua.NewExpandedNodeID(typ, "", 0)
		})
	}
	for _, typ := range []*ua.NodeID{abstract, ua.NewNumericNodeID(0, id.BaseVariableType)} {
		_, st := add("abstract", typ)
		require.Equal(t, ua.StatusBadTypeDefinitionInvalid, st, "%v", typ)
	}
	n, st := add("array", array)
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, "i=6", read(n.ID(), ua.AttributeIDDataType).(*ua.NodeID).String())
	require.Equal(t, int32(1), read(n.ID(), ua.AttributeIDValueRank))
	require.Equal(t, []uint32{2}, read(n.ID(), ua.AttributeIDArrayDimensions))
	require.Equal(t, []int32{7, 8}, read(n.ID(), ua.AttributeIDValue))

	// The types of namespace 0 as well.
	analog := ua.NewNumericNodeID(0, id.AnalogItemType)
	require.Equal(t, "i=26", read(analog, ua.AttributeIDDataType).(*ua.NodeID).String())
	require.Equal(t, true, read(ua.NewNumericNodeID(0, id.BaseVariableType), ua.AttributeIDIsAbstract))
}
