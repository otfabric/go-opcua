// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// The instances of TypeDefinitionNodes that AddNodes adds (Part 3 §6.4, Part 4
// §5.8.2.1).

// maxInstanceNodes limits the Nodes that AddNodes adds beneath one Node.
const maxInstanceNodes = 1000

// instance is a Node of the hierarchy beneath an instance.
type instance struct {
	// decl is the InstanceDeclaration, the nearest one of those overridden.
	decl *Node
	// typ is its TypeDefinitionNode, nil for a Method.
	typ *Node
	// refs are the ReferenceTypes by which the Node above has it.
	refs     []*ua.NodeID
	children []*instance
}

// instancePlan plans the hierarchy beneath an instance.
type instancePlan struct {
	srv *Server
	// hierarchical are the hierarchical ReferenceTypes but HasSubtype.
	hierarchical map[string]bool
	left         int
}

// planInstance returns the Nodes of the instance of typ: "All Nodes with a
// ModellingRule of Mandatory shall be created or an existing Node shall be
// referenced that conforms to the InstanceDeclaration. The creation of Nodes
// with other ModellingRules is Server specific" (Part 4 §5.8.2.1): there are
// none. It returns false for more than maxInstanceNodes.
func (s *Server) planInstance(typ *Node) ([]*instance, bool) {
	p := &instancePlan{srv: s, hierarchical: make(map[string]bool), left: maxInstanceNodes}
	for _, t := range getSubRefs(s, ua.NewNumericNodeID(0, id.HierarchicalReferences)) {
		p.hierarchical[t.String()] = true
	}
	p.hierarchical[ua.NewNumericNodeID(0, id.HasSubtype).String()] = false
	return p.plan(p.types(typ))
}

// types returns typ and its supertypes, whose InstanceDeclarations it inherits
// (Part 3 §6.3.3).
func (p *instancePlan) types(typ *Node) []*Node {
	var out []*Node
	for typ != nil && !slices.Contains(out, typ) {
		out = append(out, typ)
		typ = p.srv.Node(p.srv.superType(typ.ID()))
	}
	return out
}

// declaration is what the fully-inherited InstanceDeclarationHierarchy has at a
// BrowsePath: the InstanceDeclaration and those it overrides.
type declaration struct {
	nodes     []*Node
	refs      []*ua.NodeID
	mandatory bool
}

// plan returns the Mandatory Nodes that sources declare. Those of the first one
// override those of the others with the same BrowseName (Part 3 §6.3.3.3).
// "Nodes referenced by the TypeDefinitionNode without a ModellingRule do not
// appear in the instance" (§6.4.2).
func (p *instancePlan) plan(sources []*Node) ([]*instance, bool) {
	byName := make(map[ua.QualifiedName]*declaration)
	var order []*declaration
	for _, src := range sources {
		here := make(map[*declaration]bool)
		for _, r := range src.refsSnapshot() {
			if r == nil || !r.IsForward || r.ReferenceTypeID == nil || r.NodeID == nil || r.NodeID.ServerIndex != 0 || !p.hierarchical[r.ReferenceTypeID.String()] {
				continue
			}
			n := p.srv.Node(r.NodeID.NodeID)
			rule := modellingRule(n)
			if rule == nil {
				continue
			}
			name := *n.BrowseName()
			d := byName[name]
			if d == nil {
				d = &declaration{}
				byName[name], here[d] = d, true
				order = append(order, d)
			}
			if !slices.Contains(d.nodes, n) {
				d.nodes = append(d.nodes, n)
			}
			// "If two InstanceDeclarations [...] have been connected directly
			// with several References, all those References shall connect the
			// same Nodes" (Part 3 §6.4.3).
			if here[d] && !slices.ContainsFunc(d.refs, r.ReferenceTypeID.Equal) {
				d.refs = append(d.refs, r.ReferenceTypeID)
			}
			d.mandatory = d.mandatory || standardID(rule) == id.ModellingRuleMandatory
		}
	}
	var out []*instance
	for _, d := range order {
		if !d.mandatory {
			continue
		}
		if p.left--; p.left < 0 {
			return nil, false
		}
		in := &instance{decl: d.nodes[0], refs: d.refs}
		if in.decl.NodeClass() != ua.NodeClassMethod {
			in.typ = p.srv.Node(nodeTypeDefinition(in.decl))
			var ok bool
			if in.children, ok = p.plan(append(d.nodes, p.types(in.typ)...)); !ok {
				return nil, false
			}
		}
		out = append(out, in)
	}
	return out, true
}

// modellingRule returns the ModellingRule of n, nil if it has none.
func modellingRule(n *Node) *ua.NodeID {
	if n == nil {
		return nil
	}
	for _, r := range n.refsSnapshot() {
		if r != nil && r.IsForward && r.NodeID != nil && r.ReferenceTypeID != nil && standardID(r.ReferenceTypeID) == id.HasModellingRule {
			return r.NodeID.NodeID
		}
	}
	return nil
}

// addInstances adds the Nodes of children beneath parent, in the namespace ns.
// "The Nodes within the newly created hierarchy may be copies of the
// InstanceDeclarations, the InstanceDeclaration itself or another Node" (Part 3
// §6.4.2): a Method is the InstanceDeclaration, the others are copies, with the
// Values that initialOf returns.
func (s *Server) addInstances(parent *Node, ns *NodeNameSpace, children []*instance, mc *modelChanges, initialOf func(*Node) ValueFunc) {
	for _, c := range children {
		n := c.decl
		if n.NodeClass() != ua.NodeClassMethod {
			n = copyDeclaration(ns.freeNodeID(), c.decl, initialOf(c.decl))
			ns.addNode(n)
			mc.noteAdded(n)
			if c.typ != nil {
				mc.addRef(n, c.typ, ua.NewNumericNodeID(0, id.HasTypeDefinition))
			}
			parent.mu.Lock()
			parent.instances = append(parent.instances, n)
			parent.mu.Unlock()
			s.addInstances(n, ns, c.children, mc, initialOf)
		}
		for _, typ := range c.refs {
			mc.addRef(parent, n, typ)
		}
	}
}

// copyDeclaration returns a copy of decl with the NodeId nid: "the Attribute
// values of the InstanceDeclarations are used as the initial values" (Part 3
// §6.4.2). A Variable has the Value value, null for nil.
func copyDeclaration(nid *ua.NodeID, decl *Node, value ValueFunc) *Node {
	attributes := decl.cloneAttr()
	delete(attributes, ua.AttributeIDNodeID)
	if value == nil && decl.NodeClass() == ua.NodeClassVariable {
		null := DataValueFromValue(nil)
		value = func() *ua.DataValue { return null }
	}
	n := NewNode(nid, attributes, nil, value).serverValue()
	decl.mu.RLock()
	defer decl.mu.RUnlock()
	n.rolePermissions = decl.rolePermissions
	n.noDefaultPermissions, n.inheritRestrictions = decl.noDefaultPermissions, decl.inheritRestrictions
	n.minPermissions, n.minRestrictions = decl.minPermissions, decl.minRestrictions
	return n
}

// readableValues returns initialValue for a Node whose Value sess may read over sc,
// nil for another one: the user of an instance reads the Value that it begins with.
func (s *Server) readableValues(ctx context.Context, sc *uasc.SecureChannel, sess *session) func(*Node) ValueFunc {
	return func(n *Node) ValueFunc {
		v := initialValue(n)
		if v == nil || s.checkRead(ctx, sess, n.ID()) != ua.StatusOK || s.checkAccessRestrictions(sc, n) != ua.StatusOK ||
			n.AccessStatus(ua.AccessLevelTypeCurrentRead) != ua.StatusOK {
			return nil
		}
		return v
	}
}

// initialValue returns the Value an instance of the declaration or type n
// begins with, nil if n is no Variable or VariableType that has one. A value
// function of the application is not asked for it.
func initialValue(n *Node) ValueFunc {
	if n.appValue() {
		return nil
	}
	dv := n.Value()
	if dv == nil {
		return nil
	}
	return func() *ua.DataValue { return dv }
}

// freeNodeID returns a NodeId that no Node of the namespace has.
func (as *NodeNameSpace) freeNodeID() *ua.NodeID {
	for {
		nid := ua.NewNumericNodeID(as.ID(), as.GetNextNodeID())
		if as.Node(nid) == nil {
			return nid
		}
	}
}

// addRef adds the forward Reference from -typ-> to and notes it.
func (mc *modelChanges) addRef(from, to *Node, typ *ua.NodeID) {
	if from.addRef(to, typ, true) {
		mc.note(from, ua.ModelChangeStructureVerbMaskReferenceAdded)
		mc.note(to, ua.ModelChangeStructureVerbMaskReferenceAdded)
	}
}

// takeInstances returns the Nodes that AddNodes added beneath n.
func (n *Node) takeInstances() []*Node {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := n.instances
	n.instances = nil
	return out
}

// hasParent reports whether a Node of this or another server has n by a
// hierarchical Reference.
func (s *Server) hasParent(n *Node) bool {
	for _, r := range n.allRefs() {
		if r == nil || r.IsForward || r.NodeID == nil || !s.isSubtypeOf(r.ReferenceTypeID, ua.NewNumericNodeID(0, id.HierarchicalReferences)) {
			continue
		}
		if r.NodeID.ServerIndex != 0 || s.Node(r.NodeID.NodeID) != nil {
			return true
		}
	}
	return false
}
