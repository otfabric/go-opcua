// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"math"
	"slices"

	"github.com/otfabric/go-opcua/ua"
)

// Following a RelativePath (Part 4 §7.30): "each element in the sequence is
// processed by finding the targets and then using those targets as the starting
// nodes for the next element". TranslateBrowsePathsToNodeIds returns all the
// targets of the final element; the Query service and the filters, which read
// one value, take the first.

const (
	// maxPathTargets is the most targets of a browse path: "Servers should
	// allow at least 10 matches before returning" Bad_TooManyMatches (Part 4
	// §5.9.4.4).
	maxPathTargets = 1000
	// maxPathReferences is the most References that the server looks at to
	// follow a path; more are Bad_QueryTooComplex (Part 4 §5.9.4.4).
	maxPathReferences = 200_000
	// maxPathTypeReferences is the same for the References of the types, which
	// also have one from each of their instances.
	maxPathTypeReferences = 2_000_000
	// allElementsProcessed is the RemainingPathIndex of a target that was
	// reached with the whole path (Part 4 §5.9.4.2).
	allElementsProcessed = math.MaxUint32
)

// pathWalk follows one RelativePath.
type pathWalk struct {
	srv *Server
	// visible, if set, tells the Nodes that may be followed and returned.
	visible func(*ua.NodeID) bool
	// seen, if set, does so for a Node of this server as the walk found it:
	// one that another Node took the NodeId of meanwhile is not followed.
	seen func(*ua.NodeID, *Node) bool
	// start, if set, is the starting Node as the decision about it found it.
	start *Node
	// left is the number of References that may still be looked at, typesLeft
	// that of the References of types and InstanceDeclarations.
	left, typesLeft int
	// declared caches the InstanceDeclarations below a Node of the type system.
	declared map[declaredBy]*Node
	// supertypes caches the supertypes of types.
	supertypes map[*Node]*ua.NodeID
	// symmetric tells the Symmetric ReferenceTypes.
	symmetric symmetricTypes
}

// declaredBy is an element of a path from a Node of the type system.
type declaredBy struct {
	from    *Node
	element *ua.RelativePathElement
}

// pathElement is an element of a path with the ReferenceTypes that it follows;
// nil are all of them.
type pathElement struct {
	*ua.RelativePathElement
	types map[string]bool
}

// pathNode is a match of an element: a Node of this server that was reached
// from another, or the NodeId of a Node of another server. A Node of a
// NameSpace without Nodes, as a [MapNamespace], has an id only.
type pathNode struct {
	id     *ua.NodeID
	node   *Node
	remote *ua.ExpandedNodeID
	// from and by are the Node and the element that led to it, nil for the
	// starting Node.
	from *pathNode
	by   pathElement
	// decl is the InstanceDeclaration of the Node, once declKnown is set.
	decl      *Node
	declKnown bool
}

// resolveRelativePath follows a RelativePath from the start node and returns
// the NodeId of its first target in this server. It follows the References to
// the Nodes that visible, if set, accepts.
func (s *Server) resolveRelativePath(start *ua.NodeID, rp *ua.RelativePath, visible func(*ua.NodeID) bool) (*ua.NodeID, ua.StatusCode) {
	if start == nil || rp == nil || len(rp.Elements) == 0 {
		return nil, ua.StatusBadBrowseNameInvalid
	}
	return s.newPathWalk(visible).resolve(start, rp)
}

// resolve returns the NodeId of the first target in this server.
func (w *pathWalk) resolve(start *ua.NodeID, rp *ua.RelativePath) (*ua.NodeID, ua.StatusCode) {
	targets, st := w.targets(start, rp)
	if len(targets) == 0 {
		return nil, st
	}
	if targets[0].TargetID.ServerIndex != 0 {
		return nil, ua.StatusBadNoMatch
	}
	return targets[0].TargetID.NodeID, ua.StatusGood
}

// relativePathTargets returns the targets of a RelativePath, which all its
// elements name, and the StatusCode of it (Part 4 §5.9.4.4). The targets in
// this server come first and before them the one that the type definition of
// the starting Node leads to.
func (s *Server) relativePathTargets(start *ua.NodeID, rp *ua.RelativePath, visible func(*ua.NodeID) bool) ([]*ua.BrowsePathTarget, ua.StatusCode) {
	return s.newPathWalk(visible).targets(start, rp)
}

// newPathWalk returns the walk of a path.
func (s *Server) newPathWalk(visible func(*ua.NodeID) bool) *pathWalk {
	return &pathWalk{
		srv: s, visible: visible,
		left: maxPathReferences, typesLeft: maxPathTypeReferences,
		declared: map[declaredBy]*Node{}, supertypes: map[*Node]*ua.NodeID{},
		symmetric: symmetricTypes{srv: s},
	}
}

// looked returns how many References w looked at; those of types count less, as
// more of them are allowed.
func (w *pathWalk) looked() int {
	return maxPathReferences - w.left + (maxPathTypeReferences-w.typesLeft)/(maxPathTypeReferences/maxPathReferences)
}

// targets is relativePathTargets for the walk w.
func (w *pathWalk) targets(start *ua.NodeID, rp *ua.RelativePath) ([]*ua.BrowsePathTarget, ua.StatusCode) {
	for _, e := range rp.Elements {
		if e == nil || e.TargetName == nil || e.TargetName.Name == "" {
			return nil, ua.StatusBadBrowseNameInvalid
		}
	}
	first := w.srv.pathNode(start)
	if w.start != nil && sameNodeID(start, w.start.ID()) {
		first = &pathNode{id: w.start.ID(), node: w.start}
	}
	if first == nil {
		return nil, ua.StatusBadNodeIDUnknown
	}

	nodes := []*pathNode{first}
	var remote []*ua.BrowsePathTarget
	for i, e := range rp.Elements {
		// "The index of the first unprocessed element" of a Node that this
		// server cannot follow (Part 4 §5.9.4.2).
		remaining := uint32(i + 1)
		if i == len(rp.Elements)-1 {
			remaining = allElementsProcessed
		}
		found, st := w.follow(nodes, w.element(e))
		if st != ua.StatusGood {
			return nil, st
		}
		nodes = nil
		for _, f := range found {
			if f.remote != nil {
				remote = append(remote, &ua.BrowsePathTarget{TargetID: f.remote, RemainingPathIndex: remaining})
			} else {
				nodes = append(nodes, f)
			}
		}
		if len(nodes) == 0 {
			break
		}
	}

	switch n := len(nodes) + len(remote); {
	case n == 0:
		return nil, ua.StatusBadNoMatch
	case n > maxPathTargets:
		return nil, ua.StatusBadTooManyMatches
	}
	targets := make([]*ua.BrowsePathTarget, 0, len(nodes)+len(remote))
	for _, n := range nodes {
		targets = append(targets, &ua.BrowsePathTarget{
			TargetID:           ua.NewExpandedNodeID(n.id, "", 0),
			RemainingPathIndex: allElementsProcessed,
		})
	}
	if len(remote) > 0 {
		return append(targets, remote...), ua.StatusUncertainReferenceOutOfServer
	}
	return targets, ua.StatusGood
}

// element returns e with the ReferenceTypes it follows: "if the referenceTypeId
// is null then all References are included and the parameter includeSubtypes
// is ignored" (Part 4 §7.30).
func (w *pathWalk) element(e *ua.RelativePathElement) pathElement {
	if e.ReferenceTypeID == nil || e.ReferenceTypeID.Equal(ua.NewTwoByteNodeID(0)) {
		return pathElement{RelativePathElement: e}
	}
	types := map[string]bool{e.ReferenceTypeID.String(): true}
	if e.IncludeSubtypes {
		for _, t := range getSubRefs(w.srv, e.ReferenceTypeID) {
			types[t.String()] = true
		}
		w.left -= len(types)
	}
	return pathElement{RelativePathElement: e, types: types}
}

// follow returns the targets of an element from nodes, each once.
func (w *pathWalk) follow(nodes []*pathNode, e pathElement) ([]*pathNode, ua.StatusCode) {
	var found []*pathNode
	seen := map[string]bool{}
	for _, n := range nodes {
		refs := w.matches(n, e)
		var of []*pathNode
		for _, r := range refs {
			t := w.target(r)
			if t == nil || seen[t.key()] {
				continue
			}
			seen[t.key()] = true
			t.from, t.by = n, e
			of = append(of, t)
		}
		if len(of) > 1 && !e.IsInverse {
			w.declaredFirst(n, e, of)
		}
		if w.left < 0 || w.typesLeft < 0 {
			return nil, ua.StatusBadQueryTooComplex
		}
		found = append(found, of...)
	}
	return found, ua.StatusGood
}

// key tells the Nodes of a path apart.
func (n *pathNode) key() string {
	if n.remote != nil {
		return remoteKey(n.remote)
	}
	return n.id.String()
}

// remoteKey tells the Nodes of other servers apart.
func remoteKey(e *ua.ExpandedNodeID) string {
	return fmt.Sprintf("svr=%d;nsu=%q;%s", e.ServerIndex, e.NamespaceURI, e.NodeID)
}

// pathNode returns the Node n of this server, nil if it has none.
func (s *Server) pathNode(n *ua.NodeID) *pathNode {
	if node := s.Node(n); node != nil {
		return &pathNode{id: node.ID(), node: node}
	}
	if s.nodeClass(n) == ua.NodeClassUnspecified {
		return nil
	}
	return &pathNode{id: n}
}

// nodeClass returns the NodeClass of a Node, also of a NameSpace without
// Nodes, Unspecified if there is no such Node.
func (s *Server) nodeClass(n *ua.NodeID) ua.NodeClass {
	if node := s.Node(n); node != nil {
		return node.NodeClass()
	}
	ns, err := s.Namespace(int(n.Namespace()))
	if err != nil {
		return ua.NodeClassUnspecified
	}
	dv := ns.Attribute(n, ua.AttributeIDNodeClass)
	if dv == nil || dv.Value == nil {
		return ua.NodeClassUnspecified
	}
	class, _ := dv.Value.Value().(int32)
	return ua.NodeClass(class)
}

// matches returns the References of n that an element follows.
func (w *pathWalk) matches(n *pathNode, e pathElement) []*ua.ReferenceDescription {
	if n.node != nil {
		return w.nodeMatches(n.node, e, &w.left)
	}
	refs := w.srv.references(n.id)
	if w.left -= len(refs) + 1; w.left < 0 {
		return nil
	}
	return w.directed(matching(refs, e), e)
}

// nodeMatches returns the References of n that an element follows. It takes
// the References it looks at from left; none of them match when it is used up.
func (w *pathWalk) nodeMatches(n *Node, e pathElement, left *int) []*ua.ReferenceDescription {
	n.mu.RLock()
	if *left -= len(n.refs) + len(n.remoteRefs) + 1; *left < 0 {
		n.mu.RUnlock()
		return nil
	}
	refs := slices.Concat(n.refs, n.remoteRefs)
	n.mu.RUnlock()
	// Without n.mu: the ReferenceTypes are Nodes too, as n may be, and the
	// targets. A Reference is followed by the BrowseName of its target as it
	// is now: a Node put in place of the one the Reference was made to has
	// its own.
	return w.directed(matchingNow(w.srv, refs, e), e)
}

// matchingNow is matching by the BrowseName that the Nodes of this server the
// References lead to have now.
func matchingNow(s *Server, refs References, e pathElement) []*ua.ReferenceDescription {
	var out []*ua.ReferenceDescription
	for _, r := range refs {
		if r == nil || r.NodeID == nil || r.NodeID.NodeID == nil || r.BrowseName == nil {
			continue
		}
		name := r.BrowseName
		if r.NodeID.ServerIndex == 0 {
			if t := s.Node(r.NodeID.NodeID); t != nil {
				if bn := t.BrowseName(); bn != nil && bn.Name != "" {
					name = bn
				}
			}
		}
		if name.Name != e.TargetName.Name || name.NamespaceIndex != e.TargetName.NamespaceIndex {
			continue
		}
		if e.types != nil && (r.ReferenceTypeID == nil || !e.types[r.ReferenceTypeID.String()]) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// matching returns those of refs with the BrowseName and a ReferenceType of an
// element.
func matching(refs References, e pathElement) []*ua.ReferenceDescription {
	var out []*ua.ReferenceDescription
	for _, r := range refs {
		if r == nil || r.NodeID == nil || r.NodeID.NodeID == nil || r.BrowseName == nil {
			continue
		}
		if r.BrowseName.Name != e.TargetName.Name || r.BrowseName.NamespaceIndex != e.TargetName.NamespaceIndex {
			continue
		}
		if e.types != nil && (r.ReferenceTypeID == nil || !e.types[r.ReferenceTypeID.String()]) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// directed returns those of refs in the direction of an element: "only inverse
// references shall be followed if this value is TRUE. Only forward references
// shall be followed if this value is FALSE" (Part 4 §7.30), and "Symmetric
// References are always considered to be in forward direction" (§5.9.2.2).
func (w *pathWalk) directed(refs []*ua.ReferenceDescription, e pathElement) []*ua.ReferenceDescription {
	return slices.DeleteFunc(refs, func(r *ua.ReferenceDescription) bool {
		return (r.IsForward || w.symmetric.has(r.ReferenceTypeID)) == e.IsInverse
	})
}

// target returns what a Reference leads to, nil for a Node that does not exist
// or that is not visible. A Node of another server has no access check here, as
// in Browse (see seesReference).
func (w *pathWalk) target(r *ua.ReferenceDescription) *pathNode {
	if r.NodeID.ServerIndex != 0 {
		return &pathNode{remote: w.srv.absolute(r.NodeID)}
	}
	e, ok := w.srv.resolve(r.NodeID)
	if !ok {
		return nil
	}
	n := w.srv.pathNode(e.NodeID)
	if n == nil || w.visible != nil && !w.visible(n.id) {
		return nil
	}
	if w.seen != nil && !w.seen(n.id, n.node) {
		return nil
	}
	return n
}

// absolute returns the ExpandedNodeId of a Node of another server: "if the
// server Index indicates that the target Node is a remote Node, then the nodeId
// shall contain the absolute namespace URI" (Part 4 §5.9.4.2) and the
// NamespaceIndex 0 (§7.16).
func (s *Server) absolute(e *ua.ExpandedNodeID) *ua.ExpandedNodeID {
	if e.NamespaceURI != "" {
		return e
	}
	ns, err := s.Namespace(int(e.NodeID.Namespace()))
	if err != nil {
		return e
	}
	return ua.NewExpandedNodeID(nodeIDIn(e.NodeID, 0), ns.Name(), e.ServerIndex)
}

// canonical returns absolute, always with the NamespaceIndex 0: "If it is
// specified, then the NamespaceIndex inside the NodeId shall be ignored"
// (Part 6 §5.2.2.10).
func (s *Server) canonical(e *ua.ExpandedNodeID) *ua.ExpandedNodeID {
	if e = s.absolute(e); e.NamespaceURI == "" {
		return e
	}
	return ua.NewExpandedNodeID(nodeIDIn(e.NodeID, 0), e.NamespaceURI, e.ServerIndex)
}

// declaredFirst puts the Node that is based on the type definition of n first:
// "the NodeId of the Node based on the type definition of the starting Node is
// returned as the first NodeId in the list" (Part 4 §5.9.4.1). "Instances may
// have children with duplicate BrowseNames; however, only one of those children
// will correspond to the InstanceDeclaration" (Part 3 §6.4.2).
func (w *pathWalk) declaredFirst(n *pathNode, e pathElement, found []*pathNode) {
	decl := w.declaration(n, e)
	if decl == nil {
		return
	}
	i := slices.IndexFunc(found, func(f *pathNode) bool { return f.node != nil && w.similar(f.node, decl) })
	if i > 0 {
		first := found[i]
		copy(found[1:i+1], found[:i])
		found[0] = first
	}
}

// instanceDeclaration returns the InstanceDeclaration of n, nil for the starting
// Node and for a Node that is based on none.
func (w *pathWalk) instanceDeclaration(n *pathNode) *Node {
	if n.from != nil && !n.declKnown {
		n.declKnown = true
		if d := w.declaration(n.from, n.by); d != nil && n.node != nil && w.similar(n.node, d) {
			n.decl = d
		}
	}
	return n.decl
}

// declaration returns the InstanceDeclaration of an element from n: that below
// the InstanceDeclaration of n, or else that of its type or of the nearest
// supertype which has one, nil if there is none.
func (w *pathWalk) declaration(n *pathNode, e pathElement) *Node {
	if decl := w.instanceDeclaration(n); decl != nil {
		if d := w.declaredBelow(decl, e); d != nil {
			return d
		}
	}
	if n.node == nil {
		return nil
	}
	typ := nodeTypeDefinition(n.node)
	for range maxTypeDepth {
		t := w.typeNode(typ)
		if t == nil {
			return nil
		}
		if d := w.declaredBelow(t, e); d != nil {
			return d
		}
		typ = w.supertype(t)
	}
	return nil
}

// typeNode returns the Node of a type, nil for none.
func (w *pathWalk) typeNode(typ *ua.NodeID) *Node {
	if typ == nil {
		return nil
	}
	return w.srv.Node(typ)
}

// supertype returns the type that t is a subtype of, nil if it is of none.
func (w *pathWalk) supertype(t *Node) *ua.NodeID {
	super, ok := w.supertypes[t]
	if !ok {
		w.typesLeft -= t.refCount()
		super = supertypeOf(t)
		w.supertypes[t] = super
	}
	return super
}

// declaredBelow returns the Node that an element leads to from a Node of the
// type system, where "a BrowsePath ... shall have a BrowseName that is unique"
// (Part 3 §6.2.6), nil if there is none.
func (w *pathWalk) declaredBelow(from *Node, e pathElement) *Node {
	key := declaredBy{from, e.RelativePathElement}
	d, ok := w.declared[key]
	if ok {
		return d
	}
	for _, r := range w.nodeMatches(from, e, &w.typesLeft) {
		if d = w.srv.Node(r.NodeID.NodeID); d != nil {
			break
		}
	}
	w.declared[key] = d
	return d
}

// similar reports whether n, which has the BrowseName of the
// InstanceDeclaration decl, is a similar Node of it: one of the same NodeClass
// "and in cases of Variables and Objects the same TypeDefinitionNode or a
// subtype of it" (Part 3 §6.2.4).
func (w *pathWalk) similar(n, decl *Node) bool {
	if n.NodeClass() != decl.NodeClass() {
		return false
	}
	want := nodeTypeDefinition(decl)
	if want == nil {
		return true
	}
	t := w.typeNode(nodeTypeDefinition(n))
	for range maxTypeDepth {
		if t == nil || t.ID().Equal(want) {
			return t != nil
		}
		t = w.typeNode(w.supertype(t))
	}
	return false
}
