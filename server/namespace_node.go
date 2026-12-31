// SPDX-License-Identifier: MIT

package server

import (
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
)

// NodeNameSpace is the base "node-centric" namespace.
type NodeNameSpace struct {
	srv            *Server
	name           string
	mu             sync.RWMutex
	nodes          []*Node
	m              map[string]*Node
	id             uint16
	nodeidSequence uint32

	// constant is set once a Variable of the namespace had the Constant
	// bit (configuration_version.go).
	constant atomic.Bool

	ExternalNotification chan *ua.NodeID
}

func (as *NodeNameSpace) GetNextNodeID() uint32 {
	// The sequence starts at 101. A compare-and-swap, not a plain store,
	// so that concurrent callers (AddNodes requests, AddNodeVersion) do not
	// race on it.
	for {
		cur := atomic.LoadUint32(&as.nodeidSequence)
		if cur >= 100 || atomic.CompareAndSwapUint32(&as.nodeidSequence, cur, 100) {
			break
		}
	}
	return atomic.AddUint32(&(as.nodeidSequence), 1)
}

// NewNodeNameSpace creates a namespace named name (its URI) on srv, with
// an Objects folder. Once srv has started, the namespace gets its
// NamespaceMetadata Object under Server.Namespaces (Part 5 §6.3.13);
// before, Start gives it one.
func NewNodeNameSpace(srv *Server, name string) *NodeNameSpace {
	ns := newNodeNameSpace(srv, name)
	srv.namespaceAdded(ns.ID())
	return ns
}

// newNodeNameSpace is NewNodeNameSpace without the NamespaceMetadata
// Object, for an import, which brings or adds its own.
func newNodeNameSpace(srv *Server, name string) *NodeNameSpace {
	ns := &NodeNameSpace{
		srv:                  srv,
		name:                 name,
		nodes:                make([]*Node, 0),
		m:                    make(map[string]*Node),
		ExternalNotification: make(chan *ua.NodeID),
	}
	srv.AddNamespace(ns)

	//objectsNode := NewFolderNode(ua.NewNumericNodeID(ns.id, id.ObjectsFolder), ns.name)
	oid := ua.NewNumericNodeID(ns.ID(), id.ObjectsFolder)
	//eoid := ua.NewNumericExpandedNodeID(ns.ID(), id.ObjectsFolder)
	//reftype := ua.NewTwoByteNodeID(uint8(id.HasComponent)) // folder
	objectsNode := NewNode(
		oid,
		map[ua.AttributeID]*ua.DataValue{
			ua.AttributeIDNodeClass:     DataValueFromValue(uint32(ua.NodeClassObject)),
			ua.AttributeIDBrowseName:    DataValueFromValue(&ua.QualifiedName{NamespaceIndex: ns.id, Name: ns.name}),
			ua.AttributeIDDisplayName:   DataValueFromValue(attrs.DisplayName(ns.name, ns.name)),
			ua.AttributeIDDescription:   DataValueFromValue(&ua.LocalizedText{}),
			ua.AttributeIDEventNotifier: DataValueFromValue(byte(0)),
		},
		[]*ua.ReferenceDescription{},
		nil,
	)

	ns.AddNode(objectsNode)
	// "Each Object shall have exactly one type definition" (Part 3 §5.5.1).
	if t := srv.Node(ua.NewNumericNodeID(0, id.FolderType)); t != nil {
		objectsNode.AddRef(t, RefType(id.HasTypeDefinition), true)
	}

	return ns

}

// ChangeNotification notifies OPC UA subscribers if a node was changed
// without using the SetAttribute method.
func (as *NodeNameSpace) ChangeNotification(nodeid *ua.NodeID) {
	as.srv.ChangeNotification(nodeid)
}

func (as *NodeNameSpace) Name() string {
	return as.name
}

// NewNameSpace creates a bare NodeNameSpace with no server back-reference.
// It is intended only for the ns:0 bootstrap path inside New(); the server
// patches srv immediately afterwards. For user-defined namespaces always use
// NewNodeNameSpace(srv, name), which sets srv correctly from the start.
func NewNameSpace(name string) *NodeNameSpace {
	return &NodeNameSpace{name: name, m: map[string]*Node{}}
}

// AddNode adds n to the namespace, in place of a node with the same NodeId.
// When n has a NodeVersion Property, a GeneralModelChangeEvent reports it
// (Part 3 §9.32; see [WithModelChangeEvents]).
func (as *NodeNameSpace) AddNode(n *Node) *Node {
	as.addNode(n)
	as.srv.historyNodeAdded(n.ID())
	as.srv.constantAdded(n)
	if mc := as.srv.modelChanges(); mc != nil {
		mc.noteAdded(n)
		mc.flush()
	}
	return n
}

// addNode is AddNode without the model change report.
func (as *NodeNameSpace) addNode(n *Node) *Node {
	as.mu.Lock()
	defer as.mu.Unlock()

	k := n.ID().String()

	// If a node with the same ID already exists, replace it in the slice.
	old, exists := as.m[k]
	if exists {
		for i, node := range as.nodes {
			if node == old {
				as.nodes[i] = n
				break
			}
		}
	} else {
		as.nodes = append(as.nodes, n)
	}

	as.m[k] = n
	n.ns = as
	if as.srv != nil {
		n.logger.Store(as.srv.cfg.logger)
	}
	n.incarnation.Store(nodeIncarnations.Add(1))
	as.srv.noteView(n)
	if n.hasSubtypes() || old.hasSubtypes() {
		as.srv.noteTypes()
	}
	return n
}

// DeleteNode removes the node nid and the references it is the source of,
// also from the targets that hold their inverse direction (Part 4 §5.8.4:
// deleting a Node deletes its References; AddRef records both ends). The
// references of which it is the target stay with their source nodes, as with
// DeleteNodes and deleteTargetReferences FALSE.
//
// The node, and the targets whose references go, report the change when
// they have a NodeVersion Property (see [WithModelChangeEvents]).
func (as *NodeNameSpace) DeleteNode(nid *ua.NodeID) ua.StatusCode {
	mc := as.srv.modelChanges()
	var keys []string
	if as.srv != nil {
		keys = as.srv.methodKeysOf(as.Node(nid))
	}
	st := as.deleteNode(nid, nil, mc)
	if st == ua.StatusGood && as.srv != nil {
		as.srv.unregisterMethodsOf(nid, keys)
	}
	mc.flush()
	return st
}

// deleteNode is DeleteNode; it notes the changes in mc. Unless want is nil, it
// deletes the node nid only if it is want, not another put in its place, and
// returns Bad_NodeIdUnknown otherwise.
func (as *NodeNameSpace) deleteNode(nid *ua.NodeID, want *Node, mc *modelChanges) ua.StatusCode {
	as.mu.Lock()
	k := nid.String()
	n, ok := as.m[k]
	if !ok || want != nil && n != want {
		as.mu.Unlock()
		return ua.StatusBadNodeIDUnknown
	}
	delete(as.m, k)
	nodeIncarnations.Add(1) // the NodeId has no incarnation now

	// Remove from slice.
	for i, node := range slices.Backward(as.nodes) {
		if node == n {
			as.nodes = append(as.nodes[:i], as.nodes[i+1:]...)
			break
		}
	}
	as.mu.Unlock()
	as.srv.historyNodeDeleted(nid)
	if n.hasSubtypes() {
		as.srv.noteTypes()
	}

	mc.note(n, ua.ModelChangeStructureVerbMaskNodeDeleted)
	// Without as.mu: the targets may be nodes of this namespace.
	as.unlinkTargets(n, mc)
	return ua.StatusGood
}

// unlinkTargets removes the inverse direction of the forward references of
// the deleted node n from their targets.
func (as *NodeNameSpace) unlinkTargets(n *Node, mc *modelChanges) {
	if as.srv == nil {
		return
	}
	self := ua.NewExpandedNodeID(n.ID(), "", 0)
	for _, r := range n.refsSnapshot() {
		if r == nil || !r.IsForward || r.NodeID == nil || r.NodeID.NodeID == nil || r.NodeID.ServerIndex != 0 || r.ReferenceTypeID == nil {
			continue
		}
		if t := as.srv.Node(r.NodeID.NodeID); t != nil && t != n {
			if t.removeRefEnd(self, r.ReferenceTypeID, false) {
				mc.note(t, ua.ModelChangeStructureVerbMaskReferenceDeleted)
			}
		}
	}
}

func (as *NodeNameSpace) AddNewVariableNode(name string, value any) *Node {
	n := NewVariableNode(ua.NewNumericNodeID(as.id, as.GetNextNodeID()), name, value)
	as.AddNode(n)
	return n
}
func (as *NodeNameSpace) AddNewVariableStringNode(name string, value any) *Node {
	n := NewVariableNode(ua.NewStringNodeID(as.id, name), name, value)
	as.AddNode(n)
	return n
}

func (as *NodeNameSpace) Attribute(id *ua.NodeID, attr ua.AttributeID) *ua.DataValue {
	return as.attributeOf(as.Node(id), id, attr)
}

// attributeOf is Attribute of the node n, which an operation found for id
// (nil for none).
func (as *NodeNameSpace) attributeOf(n *Node, id *ua.NodeID, attr ua.AttributeID) *ua.DataValue {
	return as.attributeWith(n, id, attr, valueOf{})
}

// ownAttributeOf is attributeOf when the Value and the DataType of n come from
// a value function of the server, which returns at once. ok is false, and
// nothing is called, when the function is the application's: it is then read
// without the locks of the server (readAttribute, lockValue).
func (as *NodeNameSpace) ownAttributeOf(n *Node, id *ua.NodeID, attr ua.AttributeID) (dv *ua.DataValue, ok bool) {
	if n == nil {
		return as.attributeWith(n, id, attr, valueOf{}), true
	}
	val, app := n.valueFunc()
	if app {
		return nil, false
	}
	return as.attributeWith(n, id, attr, valueOf{val: val, pinned: true}), true
}

// attributeWith is attributeOf with the Value of n from value.
func (as *NodeNameSpace) attributeWith(n *Node, id *ua.NodeID, attr ua.AttributeID, value valueOf) *ua.DataValue {
	if n == nil {
		return &ua.DataValue{
			EncodingMask:    ua.DataValueServerTimestamp | ua.DataValueStatusCode,
			ServerTimestamp: time.Now(),
			Status:          ua.StatusBadNodeIDUnknown,
		}
	}

	// AccessLevel and UserAccessLevel govern the Value Attribute only: they
	// indicate "how the Value of a Variable can be accessed" (Part 3 §5.6.2,
	// §8.57).
	if attr == ua.AttributeIDValue {
		if st := n.AccessStatus(ua.AccessLevelTypeCurrentRead); st != ua.StatusOK {
			return &ua.DataValue{
				EncodingMask:    ua.DataValueServerTimestamp | ua.DataValueStatusCode,
				ServerTimestamp: time.Now(),
				Status:          st,
			}
		}
	}

	var err error
	var a *AttrValue

	switch attr {
	case ua.AttributeIDNodeID:
		a = &AttrValue{Value: DataValueFromValue(id)}
	case ua.AttributeIDEventNotifier:
		if !hasEventNotifier(n) {
			return &ua.DataValue{
				EncodingMask:    ua.DataValueServerTimestamp | ua.DataValueStatusCode,
				ServerTimestamp: time.Now(),
				Status:          ua.StatusBadAttributeIDInvalid,
			}
		}
		a, err = n.Attribute(attr)
		if err != nil {
			// Default to EventNotifier=0 (no events) if not set.
			a = &AttrValue{Value: DataValueFromValue(byte(0))}
			err = nil
		} else if bits := eventNotifierBits(a.Value); bits&^eventNotifierMask != 0 {
			// The reserved bits "Shall always be zero" (Part 3 §8.59); the
			// others are those of the application.
			cp := *a.Value
			cp.Value = ua.MustVariant(bits & eventNotifierMask)
			a = &AttrValue{Value: &cp}
		}
	case ua.AttributeIDNodeClass:
		a, err = n.Attribute(attr)
		if err != nil {
			return &ua.DataValue{
				EncodingMask:    ua.DataValueServerTimestamp | ua.DataValueStatusCode,
				ServerTimestamp: time.Now(),
				Status:          ua.StatusBadAttributeIDInvalid,
			}
		}
		// NodeClass attribute is spec'd as Int32 (Part 3 §5.2.1) but stored as uint32
		// due to the ua.NodeClass type. Convert at read time until the root type is fixed.
		x, ok := a.Value.Value.Value().(uint32)
		if ok {
			// The stored DataValue is shared: the reader gets a copy.
			cp := *a.Value
			cp.Value = ua.MustVariant(int32(x))
			a = &AttrValue{Value: &cp}
		}
	case ua.AttributeIDValue:
		a, err = n.attributeValue(value.of(n))
	case ua.AttributeIDDataType:
		a, err = n.Attribute(attr)
		if err == nil {
			if dt := variableDataTypeOf(n, a.Value, value); dt != nil {
				a = &AttrValue{Value: DataValueFromValue(dt)}
			}
		}
	case ua.AttributeIDAccessLevel, ua.AttributeIDUserAccessLevel, ua.AttributeIDHistorizing, ua.AttributeIDAccessLevelEx:
		// The Mandatory Attributes of a Variable, with the values the
		// server applies when the Node stores none (variable_attributes.go).
		if dv, ok := variableAttribute(n, attr); ok {
			return dv
		}
		a, err = n.Attribute(attr)
	case ua.AttributeIDExecutable, ua.AttributeIDUserExecutable:
		// Mandatory for a Method (Part 3 §5.7): UserExecutable "shall be set
		// to FALSE if the Executable Attribute is set to FALSE".
		if n.NodeClass() == ua.NodeClassMethod {
			return DataValueFromValue(n.mayExecute(ua.AttributeIDExecutable) && n.mayExecute(attr))
		}
		a, err = n.Attribute(attr)
	default:
		a, err = n.Attribute(attr)
	}

	if err != nil {
		st := ua.StatusBadAttributeIDInvalid
		if err == error(ua.StatusBadNoValue) {
			st = ua.StatusBadNoValue
		}
		return &ua.DataValue{
			EncodingMask:    ua.DataValueServerTimestamp | ua.DataValueStatusCode,
			ServerTimestamp: time.Now(),
			Status:          st,
		}
	}
	return a.Value
}

// variableDataType returns the NodeId to report for the DataType attribute of
// a Variable node, or nil to report the stored attribute unchanged.
//
// The DataType attribute is a NodeId (Part 3 §5.6.2). Nodes built with
// NewVariableNode for a value function store an ExpandedNodeId placeholder
// (i=267, which is not a data type): their data type is derived from the
// current value, the same way MapNamespace does. Other stored
// ExpandedNodeIds are reported as the plain NodeId they wrap.
func variableDataType(n *Node, stored *ua.DataValue) *ua.NodeID {
	return variableDataTypeOf(n, stored, valueOf{})
}

// variableDataTypeOf is variableDataType with the Value of n from value.
func variableDataTypeOf(n *Node, stored *ua.DataValue, value valueOf) *ua.NodeID {
	if n.NodeClass() != ua.NodeClassVariable || stored == nil || stored.Value == nil {
		return nil
	}
	en, ok := stored.Value.Value().(*ua.ExpandedNodeID)
	if !ok || en == nil || en.NodeID == nil {
		return nil
	}
	if en.NodeID.Namespace() != 0 || en.NodeID.IntID() != id.VariableNode {
		return en.NodeID
	}
	if dv := value.of(n); dv != nil {
		return variantDataType(dv.Value)
	}
	return ua.NewNumericNodeID(0, id.BaseDataType)
}

func (as *NodeNameSpace) Node(id *ua.NodeID) *Node {
	as.mu.RLock()
	defer as.mu.RUnlock()
	if id == nil {
		return nil
	}
	return as.lookup(id)
}

// lookup returns the node id, nil if there is none; as.mu must be held. The
// key is put together without an allocation.
func (as *NodeNameSpace) lookup(id *ua.NodeID) *Node {
	switch id.Type() {
	case ua.NodeIDTypeTwoByte, ua.NodeIDTypeFourByte, ua.NodeIDTypeNumeric:
		var buf [32]byte
		return as.m[string(numericKey(buf[:0], id))]
	default:
		var buf [nodeKeySize]byte
		return as.m[string(nodeKey(buf[:0], id))]
	}
}

// nodeKeySize is the room for the key of a NodeId on the stack; a longer one is
// allocated.
const nodeKeySize = 96

// nodeKey appends the key of the NodeId id, id.String(), to b.
func nodeKey(b []byte, id *ua.NodeID) []byte {
	b, _ = id.AppendText(b) // a NodeId has a type
	return b
}

// numericKey appends the key of the numeric NodeId id, id.String(), to b.
func numericKey(b []byte, id *ua.NodeID) []byte {
	if ns := id.Namespace(); ns != 0 {
		b = append(b, "ns="...)
		b = strconv.AppendUint(b, uint64(ns), 10)
		b = append(b, ';')
	}
	b = append(b, "i="...)
	return strconv.AppendUint(b, uint64(id.IntID()), 10)
}

// incarnation returns the node id and the number of its incarnation
// (decision_binding.go), read together; nil and 0 if there is none.
func (as *NodeNameSpace) incarnation(id *ua.NodeID) (*Node, uint64) {
	as.mu.RLock()
	defer as.mu.RUnlock()
	n := as.lookup(id)
	if n == nil {
		return nil, 0
	}
	return n, n.incarnation.Load()
}

func (as *NodeNameSpace) Objects() *Node {
	of := ua.NewNumericNodeID(as.id, id.ObjectsFolder)
	return as.Node(of)
}

func (as *NodeNameSpace) Root() *Node {
	return as.Node(RootFolder)
}

func (as *NodeNameSpace) Browse(bd *ua.BrowseDescription) *ua.BrowseResult {
	// as.mu must not be held here: as.Node (and Server.Node for the type
	// definitions below) take the read lock themselves, and a recursive
	// RLock deadlocks as soon as a writer (AddNode/DeleteNode) is waiting.
	as.srv.cfg.logger.Debug("browse request", "node_id", bd.NodeID, "result_mask", bd.ResultMask)
	as.srv.cfg.stopAt("browse request", bd.NodeID)
	return as.browseOf(as.Node(bd.NodeID), bd)
}

// browseOf is Browse of the node n, which an operation found for bd.NodeID
// (nil for none).
func (as *NodeNameSpace) browseOf(n *Node, bd *ua.BrowseDescription) *ua.BrowseResult {
	if n == nil {
		return &ua.BrowseResult{StatusCode: ua.StatusBadNodeIDUnknown}
	}

	nodeRefs := n.allRefs()
	refs := make([]*ua.ReferenceDescription, 0, len(nodeRefs))
	sym := symmetricTypes{srv: as.srv}
	filter := refFilter{srv: as.srv, desc: bd}

	for _, r := range nodeRefs {
		// we can't have nils in these or the encoder will fail.
		if r == nil || r.ReferenceTypeID == nil || r.NodeID == nil || r.NodeID.NodeID == nil ||
			r.BrowseName == nil || r.DisplayName == nil || r.TypeDefinition == nil {
			continue
		}

		// "Symmetric References are always considered to be in forward
		// direction" (Part 4 §5.9.2.2).
		if sym.has(r.ReferenceTypeID) {
			if r = sym.forward(r); r == nil {
				continue
			}
		}

		// see if this is a ref the client was interested in.
		if !filter.suitable(r) {
			continue
		}

		target, typeDefinition := r.NodeID, r.TypeDefinition
		if target.ServerIndex != 0 {
			// What is known of a Node of another server, whose NodeId "shall
			// contain the absolute namespace URI" (Part 4 §7.29).
			target = as.srv.absolute(target)
		} else {
			// The target may be gone (deleted concurrently, or a dangling
			// reference left behind by DeleteNode): its TypeDefinition is
			// the null NodeId.
			typeDefinition = browseTypeDefinition(as.srv.Node(target.NodeID))
		}

		isTypeDef := r.ReferenceTypeID != nil && standardID(r.ReferenceTypeID) == id.HasTypeDefinition && r.IsForward
		rf := applyBrowseResultMask(&ua.ReferenceDescription{
			ReferenceTypeID: r.ReferenceTypeID,
			IsForward:       r.IsForward,
			NodeID:          target,
			BrowseName:      r.BrowseName,
			DisplayName:     r.DisplayName,
			NodeClass:       r.NodeClass,
			TypeDefinition:  typeDefinition,
		}, bd.ResultMask)

		if isTypeDef {
			// this one has to be first!
			refs = append([]*ua.ReferenceDescription{rf}, refs...)
		} else {
			refs = append(refs, rf)
		}
	}

	return &ua.BrowseResult{
		StatusCode: ua.StatusGood,
		References: refs,
	}

}

func (as *NodeNameSpace) ID() uint16 {
	return as.id
}

func (as *NodeNameSpace) SetID(id uint16) {
	as.id = id
}
func (as *NodeNameSpace) SetAttribute(id *ua.NodeID, attr ua.AttributeID, val *ua.DataValue) ua.StatusCode {
	return as.setAttributeOf(as.Node(id), id, attr, val)
}

// setAttributeOf is SetAttribute of the node n, which an operation found for
// id (nil for none).
func (as *NodeNameSpace) setAttributeOf(n *Node, id *ua.NodeID, attr ua.AttributeID, val *ua.DataValue) ua.StatusCode {
	if n == nil {
		return ua.StatusBadNodeIDUnknown
	}
	return as.setAttributeKnowing(n, id, attr, val, valueOf{})
}

// setAttributeKnowing is setAttributeOf with the Value before from before
// (Node.setAttributeKnowing).
func (as *NodeNameSpace) setAttributeKnowing(n *Node, id *ua.NodeID, attr ua.AttributeID, val *ua.DataValue, before valueOf) ua.StatusCode {
	if n == nil {
		return ua.StatusBadNodeIDUnknown
	}

	// AccessLevel and UserAccessLevel govern the Value Attribute only (Part 3
	// §5.6.2, §8.57). The other Attributes are governed by the WriteMask
	// (Part 3 §5.2.7), which the Write service checks before it gets here
	// (checkAttributeWrite); server-internal callers set them directly.
	if attr == ua.AttributeIDValue {
		if st := n.AccessStatus(ua.AccessLevelTypeCurrentWrite); st != ua.StatusOK {
			return st
		}
	}

	err := n.setAttributeKnowing(attr, val, before)
	if attr == ua.AttributeIDValue && err == error(ua.StatusBadTypeMismatch) && n.takesOtherValue(val.Value) {
		n.setOtherValue(val, before)
		err = nil
	}
	if err != nil {
		// Propagate StatusCode errors (e.g. BadTypeMismatch) so clients see
		// the Part 4 status rather than a collapsed BadAttributeIDInvalid.
		if sc, ok := err.(ua.StatusCode); ok {
			return sc
		}
		return ua.StatusBadAttributeIDInvalid
	}
	as.srv.ChangeNotification(id)
	select {
	case as.ExternalNotification <- id:
	default:
	}

	return ua.StatusOK
}

// symmetricTypes tells the Symmetric ReferenceTypes (Part 3 §5.3.2) of the
// References of one Node.
type symmetricTypes struct {
	srv   *Server
	types []symmetricType
	seen  References
}

type symmetricType struct {
	id        *ua.NodeID
	symmetric bool
}

// has reports whether typ is a Symmetric ReferenceType.
func (t *symmetricTypes) has(typ *ua.NodeID) bool {
	for _, k := range t.types {
		if sameNodeID(k.id, typ) {
			return k.symmetric
		}
	}
	k := symmetricType{id: typ, symmetric: t.srv.isSymmetric(typ)}
	t.types = append(t.types, k)
	return k.symmetric
}

// forward returns the Reference r of a Symmetric ReferenceType as a forward
// one, nil if it was returned already: both of its Nodes may have added it.
func (t *symmetricTypes) forward(r *ua.ReferenceDescription) *ua.ReferenceDescription {
	for _, s := range t.seen {
		if sameNodeID(s.ReferenceTypeID, r.ReferenceTypeID) && s.NodeID.ServerIndex == r.NodeID.ServerIndex &&
			s.NodeID.NamespaceURI == r.NodeID.NamespaceURI && sameNodeID(s.NodeID.NodeID, r.NodeID.NodeID) {
			return nil
		}
	}
	f := *r
	f.IsForward = true
	t.seen = append(t.seen, &f)
	return &f
}

// isSymmetric reports whether typ is a Symmetric ReferenceType.
func (s *Server) isSymmetric(typ *ua.NodeID) bool {
	return s.isReferenceType(typ) && s.Node(typ).boolAttr(ua.AttributeIDSymmetric)
}

// isAbstract reports whether typ is an abstract ReferenceType.
func (s *Server) isAbstract(typ *ua.NodeID) bool {
	return s.isReferenceType(typ) && s.Node(typ).boolAttr(ua.AttributeIDIsAbstract)
}

// mayExecute returns the Executable or UserExecutable Attribute a of a Method,
// true for one that stores none.
func (n *Node) mayExecute(a ua.AttributeID) bool {
	return n.getAttr(a) == nil || n.boolAttr(a)
}

// boolAttr returns a Boolean Attribute, false if n has none.
func (n *Node) boolAttr(a ua.AttributeID) bool {
	dv := n.getAttr(a)
	if dv == nil || dv.Value == nil {
		return false
	}
	v, _ := dv.Value.Value().(bool)
	return v
}

// browseTypeDefinition is the TypeDefinition of a ReferenceDescription to n:
// the target of its HasTypeDefinition reference if n is an Object or a
// Variable, the null NodeId otherwise (Part 4 §7.29).
func browseTypeDefinition(n *Node) *ua.ExpandedNodeID {
	if n == nil {
		return ua.NewTwoByteExpandedNodeID(0)
	}
	switch n.NodeClass() {
	case ua.NodeClassObject, ua.NodeClassVariable:
		if td := n.typeDefinition(); td != nil {
			return td
		}
	default:
	}
	return ua.NewTwoByteExpandedNodeID(0)
}
