// SPDX-License-Identifier: MIT

package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// A Reference of an application that lacks parts is left out of a Browse and
// of the subtypes of a ReferenceType; it ends neither.
func TestBrowseMalformedReferences(t *testing.T) {
	srv := newTestServer()
	ns := NewNodeNameSpace(srv, "malformed")
	typ, subtype := ua.NewNumericNodeID(ns.ID(), 1), ua.NewNumericNodeID(ns.ID(), 2)
	name, text := &ua.QualifiedName{Name: "x"}, &ua.LocalizedText{}
	def := ua.NewTwoByteExpandedNodeID(0)
	target := ua.NewExpandedNodeID(subtype, "", 0)
	refs := func(good *ua.NodeID) References {
		return References{
			nil,
			{IsForward: true, NodeID: target, BrowseName: name, DisplayName: text, TypeDefinition: def},
			{IsForward: true, ReferenceTypeID: good, BrowseName: name, DisplayName: text, TypeDefinition: def},
			{IsForward: true, ReferenceTypeID: good, NodeID: &ua.ExpandedNodeID{}, BrowseName: name, DisplayName: text, TypeDefinition: def},
			{IsForward: true, ReferenceTypeID: good, NodeID: target, BrowseName: name, DisplayName: text, TypeDefinition: def},
		}
	}
	class := Attributes{ua.AttributeIDNodeClass: DataValueFromValue(uint32(ua.NodeClassReferenceType))}
	ns.AddNode(NewNode(typ, class, refs(hasSubtype), nil))
	require.Len(t, getSubRefs(srv, typ), 1)
	require.True(t, (&refFilter{srv: srv, desc: &ua.BrowseDescription{ReferenceTypeID: typ, IncludeSubtypes: true}}).suitableType(subtype))

	n := ns.AddNode(NewNode(ua.NewNumericNodeID(ns.ID(), 3), nil, refs(subtype), nil))
	res := ns.Browse(&ua.BrowseDescription{NodeID: n.ID(), ReferenceTypeID: typ, IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll)})
	require.Equal(t, ua.StatusGood, res.StatusCode)
	require.Len(t, res.References, 1)
	_, err := ua.Encode(res)
	require.NoError(t, err)
}
