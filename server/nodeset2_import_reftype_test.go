// SPDX-License-Identifier: MIT

package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// The ReferenceType of a Reference of a node set is a NodeId that "can be
// replaced by an Alias" (Part 6 §F.4): one without, of the node set, of another
// or of namespace 0.
func TestImportNodeSetXML_ReferenceTypeWithoutAlias(t *testing.T) {
	s := newTestServer()
	require.NoError(t, s.ImportNodeSetXML(nodeSetDoc(
		nodeSetElem("UAReferenceType", `IsAbstract="false" Symmetric="true"`, "ns=1;i=1", "Peers",
			`<References><Reference ReferenceType="i=45" IsForward="false">i=32</Reference></References>`)+
			nodeSetElem("UAObject", "", "ns=1;i=2", "A", `<References><Reference ReferenceType="i=35">ns=1;i=3</Reference>
<Reference ReferenceType="ns=1;i=1">ns=1;i=3</Reference></References>`)+
			nodeSetElem("UAObject", "", "ns=1;i=3", "B", "")+
			nodeSetElem("UAVariable", `DataType="i=6"`, "ns=1;i=4", "V", `<References><Reference ReferenceType="i=46" IsForward="false">ns=1;i=2</Reference></References>`))))
	node := func(i uint32) *Node { return s.Node(ua.NewNumericNodeID(1, i)) }
	require.True(t, hasRef(node(2), node(3).ID(), id.Organizes, true))
	require.True(t, hasRef(node(3), node(2).ID(), id.Organizes, false))
	require.True(t, node(2).hasRefTo(node(3).ID(), node(1).ID(), true))
	require.True(t, hasRef(node(2), node(4).ID(), id.HasProperty, true))

	// The ReferenceType of another node set.
	require.NoError(t, s.ImportNodeSetXML([]byte(`<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:test:other</Uri><Uri>urn:test:refs</Uri></NamespaceUris>
`+nodeSetElem("UAObject", "", "ns=1;i=2", "A", `<References><Reference ReferenceType="ns=2;i=1">ns=2;i=3</Reference>
<Reference ReferenceType="ns=2;i=1" IsForward="false">ns=2;i=3</Reference></References>`)+`
</UANodeSet>`)))
	other := s.Node(ua.NewNumericNodeID(2, 2))
	require.NotNil(t, other)
	require.True(t, other.hasRefTo(node(3).ID(), node(1).ID(), true))
	// It is Symmetric: the other direction is the same Reference.
	require.False(t, other.hasRefTo(node(3).ID(), node(1).ID(), false))

	// A NodeId that is no ReferenceType, and one that is none.
	for _, typ := range []string{"i=61", "i=999999", "ns=1;x=1"} {
		require.ErrorContains(t, newTestServer().ImportNodeSetXML(nodeSetDoc(
			nodeSetElem("UAObject", "", "ns=1;i=2", "A", `<References><Reference ReferenceType="`+typ+`">i=85</Reference></References>`))),
			"unknown reference type", typ)
	}
}
