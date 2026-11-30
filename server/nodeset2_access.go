// SPDX-License-Identifier: MIT

package server

import (
	"math"
	"strings"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/nodeset"
	"github.com/otfabric/go-opcua/ua"
)

// The UserAccessLevel, UserWriteMask and UserExecutable of a NodeSet are "Not
// used. Kept in schema for backward compatibility" (Part 6 Tables F.2, F.8 and
// F.9): the Attributes of the Nodes are the AccessLevel, WriteMask and
// Executable, which the rights of the user restrict (user_attributes.go).
//
// This server deviates from it, in the restrictive direction only:
//
//   - One that the document has restricts the Attribute beneath it, bit by bit,
//     and never grants. A UserAccessLevel that is no Byte is CurrentRead at
//     most.
//   - Without one, a Node that is not the application's own stays closed to
//     Clients, as the schema default of UserAccessLevel (CurrentRead) and
//     UserWriteMask (0) have it: the document does not tell who may write it,
//     and the server does not know the semantics of its model. Server code
//     opens it with Node.SetAttribute or takes the Writes with
//     Node.SetValueWriter.

// importedUserAccessLevel returns the UserAccessLevel a Variable of a NodeSet
// begins with: without one in the document CurrentRead, which importAccess
// opens where nothing speaks against it.
func importedUserAccessLevel(v *nodeset.Node, accessLevel byte) byte {
	if v.HasUserAccessLevel && v.UserAccessLevel <= math.MaxUint8 {
		return accessLevel & byte(v.UserAccessLevel)
	}
	return accessLevel & byte(ua.AccessLevelTypeCurrentRead)
}

// importedUserWriteMask is importedUserAccessLevel for the UserWriteMask.
func importedUserWriteMask(x *nodeset.Node) uint32 {
	if x.HasUserWriteMask {
		return x.WriteMask & x.UserWriteMask
	}
	return 0
}

// importExecutable applies the Executable and UserExecutable of a UAMethod,
// which are true by default, what a Node without the Attribute is (mayExecute).
func importExecutable(attrs Attributes, m *nodeset.Node) {
	if !m.Executable {
		attrs[ua.AttributeIDExecutable] = DataValueFromValue(false)
	}
	if !m.Executable || m.HasUserExecutable && !m.UserExecutable {
		attrs[ua.AttributeIDUserExecutable] = DataValueFromValue(false)
	}
}

// accessWriteMask has the bits of the Attributes that decide about the access
// to a Node. A UserWriteMask that a NodeSet does not state has none of them.
const accessWriteMask = uint32(ua.AttributeWriteMaskWriteMask | ua.AttributeWriteMaskUserWriteMask |
	ua.AttributeWriteMaskAccessLevel | ua.AttributeWriteMaskUserAccessLevel | ua.AttributeWriteMaskAccessLevelEx |
	ua.AttributeWriteMaskExecutable | ua.AttributeWriteMaskUserExecutable |
	ua.AttributeWriteMaskRolePermissions | ua.AttributeWriteMaskAccessRestrictions)

// importAccess gives the Nodes of nodes that have no UserAccessLevel or
// UserWriteMask in the document their AccessLevel and WriteMask, unless they
// are protected. It comes last: a Node is closed until then.
func (s *Server) importAccess(nodes *nodeset.Set) {
	for _, x := range nodes.Nodes {
		level := x.Class == nodeset.Variable && !x.HasUserAccessLevel && x.AccessLevel&^uint32(ua.AccessLevelTypeCurrentRead) != 0
		mask := x.WriteMask &^ accessWriteMask
		if x.HasUserWriteMask {
			mask = 0
		}
		if !level && mask == 0 {
			continue
		}
		nid, _ := ua.ParseNodeID(x.NodeID)
		n := s.Node(nid)
		if n == nil || s.protectedNode(n, x) {
			continue
		}
		if level {
			if dv := n.getAttr(ua.AttributeIDAccessLevel); dv != nil {
				n.setAttr(ua.AttributeIDUserAccessLevel, dv)
			}
		}
		if mask != 0 {
			n.setAttr(ua.AttributeIDUserWriteMask, DataValueFromValue(mask))
		}
	}
}

// protectedNode reports whether the node n, x of a NodeSet, stays closed to
// Clients where the document does not state the access of users:
//
//   - a Node of namespace 0, and one with a BrowseName of namespace 0 or of
//     another model of the OPC Foundation: a Node that has an
//     InstanceDeclaration has its BrowseName (Part 3 §6.4.1), and the semantics of these, such as
//     "writeable by authorized administrators only" for the Properties of a
//     Role (Part 18 §4.4.1), are those of their specification;
//   - a type, and a Node of a type definition: what AddNodes makes of an
//     InstanceDeclaration begins with its Attributes (Part 3 §6.4.2);
//   - a SelectionListType Variable, whose RestrictToList (Part 5 §7.18) is
//     the application's to enforce;
//   - a Node with RolePermissions, its own or the default ones, under the
//     DefaultAccessController, also one that another type embeds: the
//     application opens it.
func (s *Server) protectedNode(n *Node, x *nodeset.Node) bool {
	if n.ID().Namespace() == 0 || s.namespaceOfFoundation(n.BrowseName().NamespaceIndex) {
		return true
	}
	if ac, ok := s.cfg.accessController.(interface{ isPermissive() bool }); ok && ac.isPermissive() {
		if _, restricted := s.effectiveRolePermissions(n); restricted {
			return true
		}
	}
	if s.isSubtypeOf(nodeTypeDefinition(n), ua.NewNumericNodeID(0, id.SelectionListType)) || s.ofTypeDefinition(n) {
		return true
	}
	// A parent that the server does not have may be a type of a document that
	// is imported later.
	for _, r := range x.References {
		if target, _ := ua.ParseNodeID(r.Target); !r.IsForward && s.Node(target) == nil {
			return true
		}
	}
	// A child may name its parent without a Reference to it (Part 6 §F.7).
	if x.ParentNodeID == "" {
		return false
	}
	parent, _ := ua.ParseNodeID(x.ParentNodeID)
	p := s.Node(parent)
	return p == nil || s.ofTypeDefinition(p)
}

// namespaceOfFoundation reports whether the namespace idx is namespace 0 or a
// model of the OPC Foundation.
func (s *Server) namespaceOfFoundation(idx uint16) bool {
	ns, err := s.Namespace(int(idx))
	return err != nil || strings.HasPrefix(ns.Name(), uaNamespaceURI)
}

// ofTypeDefinition reports whether n is a type or a Node that a type has by
// hierarchical References.
func (s *Server) ofTypeDefinition(n *Node) bool {
	hierarchical := ua.NewNumericNodeID(0, id.HierarchicalReferences)
	seen := map[*Node]bool{nil: true}
	for next := []*Node{n}; len(next) > 0; next = next[1:] {
		n := next[0]
		if seen[n] {
			continue
		}
		seen[n] = true
		switch n.NodeClass() {
		case ua.NodeClassObjectType, ua.NodeClassVariableType, ua.NodeClassDataType, ua.NodeClassReferenceType:
			return true
		default:
		}
		for _, r := range n.allRefs() {
			if r != nil && !r.IsForward && r.NodeID != nil && r.NodeID.ServerIndex == 0 && s.isSubtypeOf(r.ReferenceTypeID, hierarchical) {
				next = append(next, s.Node(r.NodeID.NodeID))
			}
		}
	}
	return false
}
