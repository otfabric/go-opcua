// SPDX-License-Identifier: MIT

package server

import (
	"slices"
	"sync"
	"sync/atomic"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// nodeEnumerator is an optional interface implemented by namespaces that can
// enumerate their nodes. The Query service uses it to scan candidate nodes;
// namespaces that do not implement it are skipped.
type nodeEnumerator interface {
	// Nodes returns a snapshot of the nodes managed by the namespace.
	Nodes() []*Node
}

// Nodes returns a snapshot of the nodes in the namespace.
func (as *NodeNameSpace) Nodes() []*Node {
	as.mu.RLock()
	defer as.mu.RUnlock()
	out := make([]*Node, len(as.nodes))
	copy(out, as.nodes)
	return out
}

// Nodes synthesizes variable nodes for every key in the map namespace so the
// Query service can enumerate and type-match them. Each node is typed as a
// BaseDataVariableType via a HasTypeDefinition reference.
func (ns *MapNamespace) Nodes() []*Node {
	ns.Mu.RLock()
	keys := make([]string, 0, len(ns.Data))
	for k := range ns.Data {
		keys = append(keys, k)
	}
	ns.Mu.RUnlock()

	typedef := ua.NewNumericExpandedNodeID(0, id.BaseDataVariableType)
	out := make([]*Node, 0, len(keys))
	for _, k := range keys {
		nid := ua.NewStringNodeID(ns.ID(), k)
		n := NewNode(
			nid,
			map[ua.AttributeID]*ua.DataValue{
				ua.AttributeIDNodeClass: DataValueFromValue(uint32(ua.NodeClassVariable)),
			},
			[]*ua.ReferenceDescription{{
				ReferenceTypeID: ua.NewNumericNodeID(0, id.HasTypeDefinition),
				IsForward:       true,
				NodeID:          typedef,
			}},
			nil,
		)
		out = append(out, n)
	}
	return out
}

// nodeTypeDefinition returns the TypeDefinition NodeID of a node, i.e. the
// target of its forward HasTypeDefinition reference, or nil if it has none.
func nodeTypeDefinition(n *Node) *ua.NodeID {
	if n == nil {
		return nil
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	for _, r := range n.refs {
		if r == nil || r.NodeID == nil || r.ReferenceTypeID == nil {
			continue
		}
		if r.IsForward && standardID(r.ReferenceTypeID) == id.HasTypeDefinition {
			return r.NodeID.NodeID
		}
	}
	return nil
}

// isSubtypeOf reports whether sub is super or a (transitive) subtype of super,
// following forward HasSubtype references from super down the type tree.
func (s *Server) isSubtypeOf(sub, super *ua.NodeID) bool {
	if sub == nil || super == nil {
		return false
	}
	if sub.Equal(super) {
		return true
	}
	return s.subtypesOf(super).set[sub.String()]
}

// maxIndexedSubtypes is how many NodeIds the index of the subtypes holds.
const maxIndexedSubtypes = 1 << 17

// typeIndex are the subtypes of types, found once for each state of the type
// tree.
type typeIndex struct {
	// changes counts the changes of the type tree.
	changes atomic.Uint64

	mu sync.RWMutex
	// of is the state the sets are of, size the number of their NodeIds.
	of   uint64
	sets map[string]*subtypeSet
	size int
}

// subtypeSet are the direct and indirect subtypes of a type.
type subtypeSet struct {
	ids []*ua.NodeID
	set map[string]bool
}

// getSubRefs returns the direct and indirect subtypes of the type nid.
func getSubRefs(srv *Server, nid *ua.NodeID) []*ua.NodeID {
	return slices.Clip(srv.subtypesOf(nid).ids)
}

// subtypesOf returns the subtypes of the type nid, which are not to be changed.
func (s *Server) subtypesOf(nid *ua.NodeID) *subtypeSet {
	x := &s.types
	key := nid.String()
	state := x.changes.Load()
	x.mu.RLock()
	set := x.sets[key]
	known := set != nil && x.of == state
	x.mu.RUnlock()
	if known {
		return set
	}

	w := subtypeWalk{srv: s, visited: map[string]bool{}, set: &subtypeSet{set: map[string]bool{}}, indexed: s.Node(nid) != nil}
	w.add(nid)
	if w.indexed {
		x.keep(key, w.set, state)
	}
	return w.set
}

// keep keeps the subtypes of key that were found with the type tree in state.
func (x *typeIndex) keep(key string, set *subtypeSet, state uint64) {
	x.mu.Lock()
	defer x.mu.Unlock()
	n := 1 + len(set.ids)
	if n > maxIndexedSubtypes || x.changes.Load() != state {
		return
	}
	if x.sets == nil || x.of != state || x.size+n > maxIndexedSubtypes {
		x.sets, x.size, x.of = map[string]*subtypeSet{}, 0, state
	}
	if x.sets[key] == nil {
		x.sets[key] = set
		x.size += n
	}
}

// subtypeWalk finds the subtypes of a type.
type subtypeWalk struct {
	srv     *Server
	visited map[string]bool
	set     *subtypeSet
	// indexed is set when every change of what was visited is counted in
	// typeIndex.changes.
	indexed bool
}

// add adds the subtypes of nid.
func (w *subtypeWalk) add(nid *ua.NodeID) {
	key := nid.String()
	if w.visited[key] {
		return
	}
	w.visited[key] = true

	ns, err := w.srv.Namespace(int(nid.Namespace()))
	if err != nil {
		// The caller asks for types that are known: none is an answer.
		return
	}
	switch ns.(type) {
	case *NodeNameSpace, *MapNamespace:
	default:
		w.indexed = false
	}
	node := ns.Node(nid)
	if node == nil {
		return
	}
	for _, ref := range node.refsSnapshot() {
		if isSubtypeRef(ref) {
			w.set.ids = append(w.set.ids, ref.NodeID.NodeID)
			w.set.set[ref.NodeID.NodeID.String()] = true
			w.add(ref.NodeID.NodeID)
		}
	}
}

// isSubtypeRef reports whether ref leads to a subtype.
func isSubtypeRef(ref *ua.ReferenceDescription) bool {
	return ref != nil && ref.IsForward && hasSubtype.Equal(ref.ReferenceTypeID) && ref.NodeID != nil && ref.NodeID.NodeID != nil
}

// noteSubtypeRef counts a change of the type tree if ref, which n got or lost,
// leads to a subtype.
func (n *Node) noteSubtypeRef(ref *ua.ReferenceDescription) {
	if isSubtypeRef(ref) {
		n.server().noteTypes()
	}
}

// hasSubtypes reports whether n, which may be nil, has references to subtypes.
func (n *Node) hasSubtypes() bool {
	if n == nil {
		return false
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	return slices.ContainsFunc(n.refs, isSubtypeRef)
}

// noteTypes counts a change of the type tree.
func (s *Server) noteTypes() {
	if s != nil {
		s.types.changes.Add(1)
	}
}
