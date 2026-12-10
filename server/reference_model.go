// SPDX-License-Identifier: MIT

package server

import (
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// referenceModelStatus checks a Reference of type typ that AddReferences is to
// add between two Nodes of this server against the constraints of Part 3 §7
// on the NodeClasses of its SourceNode and TargetNode. A Reference that
// violates them "violates constraints imposed by the data model on this
// Server": Bad_ReferenceNotAllowed (Part 4 §5.8.3.4); a hierarchical Reference
// of a Node to itself is Bad_InvalidSelfReference. The constraints of a
// ReferenceType hold for its subtypes too.
func (s *Server) referenceModelStatus(from, to *Node, typ *ua.NodeID, forward bool) ua.StatusCode {
	src, tgt := from, to
	if !forward {
		src, tgt = to, from
	}
	is := func(t uint32) bool { return s.isSubtypeOf(typ, ua.NewNumericNodeID(0, t)) }
	sc, tc := src.NodeClass(), tgt.NodeClass()

	if is(id.HierarchicalReferences) {
		// "It is not permitted to have a Property as SourceNode of a
		// Reference of any subtype of this abstract ReferenceType", nor a
		// Node as its own target (§7.3).
		if src == tgt {
			return ua.StatusBadInvalidSelfReference
		}
		if s.isPropertyNode(src) {
			return ua.StatusBadReferenceNotAllowed
		}
	}
	allowed := true
	switch {
	case is(id.HasProperty):
		// "The TargetNode shall be a Variable" (§7.8).
		allowed = tc == ua.NodeClassVariable
	case is(id.HasComponent):
		// "The TargetNode of this ReferenceType shall be a Variable, an
		// Object or a Method. If the TargetNode is a Variable, the
		// SourceNode shall be an Object, an ObjectType, a DataVariable or
		// a VariableType. If the TargetNode is an Object or a Method, the
		// SourceNode shall be an Object or ObjectType" (§7.7).
		switch tc {
		case ua.NodeClassVariable:
			allowed = sc == ua.NodeClassObject || sc == ua.NodeClassObjectType || sc == ua.NodeClassVariableType || sc == ua.NodeClassVariable
		case ua.NodeClassObject, ua.NodeClassMethod:
			allowed = sc == ua.NodeClassObject || sc == ua.NodeClassObjectType
		default:
			allowed = false
		}
	case is(id.HasSubtype):
		// "The SourceNode of References of this type shall be an
		// ObjectType, a VariableType, a DataType or a ReferenceType and the
		// TargetNode shall be of the same NodeClass as the SourceNode", and
		// "Each ReferenceType shall be the TargetNode of at most one
		// Reference of type HasSubtype" (§7.10).
		switch sc {
		case ua.NodeClassObjectType, ua.NodeClassVariableType, ua.NodeClassDataType, ua.NodeClassReferenceType:
			allowed = tc == sc && (tc != ua.NodeClassReferenceType || !hasStandardRef(tgt, id.HasSubtype, false))
		default:
			allowed = false
		}
	case is(id.HasModellingRule):
		// "The SourceNode of this ReferenceType shall be an Object,
		// Variable or Method. The TargetNode shall be an Object of the
		// ObjectType "ModellingRule" or one of its subtypes. Each Node
		// shall be the SourceNode of at most one HasModellingRule
		// Reference" (§7.12).
		allowed = (sc == ua.NodeClassObject || sc == ua.NodeClassVariable || sc == ua.NodeClassMethod) &&
			tc == ua.NodeClassObject && s.hasTypeDefinition(tgt, id.ModellingRuleType) && !hasStandardRef(src, id.HasModellingRule, true)
	case is(id.HasTypeDefinition):
		// "The SourceNode of this ReferenceType shall be an Object or
		// Variable. If the SourceNode is an Object, then the TargetNode
		// shall be an ObjectType; if the SourceNode is a Variable, then the
		// TargetNode shall be a VariableType", and "Each Variable and each
		// Object shall be the SourceNode of exactly one HasTypeDefinition
		// Reference" (§7.13). The type definition that NewFolderNode and
		// NewVariableNode give a Node until another is added is replaced.
		allowed = (sc == ua.NodeClassObject && tc == ua.NodeClassObjectType || sc == ua.NodeClassVariable && tc == ua.NodeClassVariableType) &&
			(src.hasDefaultType() || !hasStandardRef(src, id.HasTypeDefinition, true))
	}
	if !allowed {
		return ua.StatusBadReferenceNotAllowed
	}
	return ua.StatusOK
}

// isPropertyNode reports whether n is a Property: a Variable of the
// VariableType PropertyType (Part 3 §5.6.2).
func (s *Server) isPropertyNode(n *Node) bool {
	return n.NodeClass() == ua.NodeClassVariable && s.hasTypeDefinition(n, id.PropertyType)
}

// hasTypeDefinition reports whether the type definition of n is typ or one
// of its subtypes.
func (s *Server) hasTypeDefinition(n *Node, typ uint32) bool {
	td := n.typeDefinition()
	return td != nil && td.ServerIndex == 0 && s.isSubtypeOf(td.NodeID, ua.NewNumericNodeID(0, typ))
}

// hasStandardRef reports whether n holds a Reference of the standard type typ
// in the direction forward.
func hasStandardRef(n *Node, typ uint32, forward bool) bool {
	for _, r := range n.refsSnapshot() {
		if r != nil && r.ReferenceTypeID != nil && r.IsForward == forward && standardID(r.ReferenceTypeID) == typ {
			return true
		}
	}
	return false
}
