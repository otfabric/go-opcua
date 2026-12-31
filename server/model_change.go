// SPDX-License-Identifier: MIT

package server

import (
	"reflect"
	"strconv"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
)

// ModelChangeEvents and SemanticChangeEvents (Part 3 §9.32, §9.33).
//
// "There is a correlation between ModelChangeEvents and the NodeVersion
// Property of Nodes": the NodeVersion of a Node changes with each
// ModelChangeEvent issued for it, and "only those Nodes of the AddressSpace
// having a NodeVersion shall trigger a ModelChangeEvent" (Part 3 §9.32.2).
// The server keeps that rule: a node that has a NodeVersion Property (from a
// NodeSet, from [NodeNameSpace.AddNodeVersion], or from AddNodes with
// [WithNodeVersionOnAddNodes]) gets a new NodeVersion and is reported in a
// GeneralModelChangeEvent when a reference of it is added or deleted, when it
// is added or deleted, and when the DataType of a Variable or VariableType
// changes (Part 3 §5.5.1, §5.6.2, §9.32.1; Part 5 §12.16). Other nodes are
// not reported.
//
// Our choices, where the specification leaves one:
//
//   - One service request is one update: AddNodes, DeleteNodes,
//     AddReferences and DeleteReferences report all of their changes in one
//     GeneralModelChangeEvent, each node once with the verbs ORed (the
//     compression of Part 3 §9.32.4 and "exactly one ModelChangeEvent for an
//     update or series of updates", §9.32.7). A call of the Go API (AddRef,
//     RemoveRef, AddNode, DeleteNode, SetAttribute) is one update.
//   - A node that is added or deleted keeps the NodeVersion it has: the
//     NodeVersion of a new node is the version after the change, and a
//     deleted node has none to change.
//   - A NodeVersion is a decimal counter: "0" for a NodeVersion the server
//     creates, one more for each change; a value that is not a number becomes
//     "1".
//   - A change of the ValueRank or ArrayDimensions of a Variable changes its
//     NodeVersion (Part 3 §5.6.2), and every NodeVersion change needs a
//     ModelChangeEvent (§9.32.2), but Part 5 §12.16 has no verb for it: the
//     server reports it with a BaseModelChangeEvent, which "does not contain
//     information about the changes" (Part 5 §6.4.31).
//   - The events in the context of the whole AddressSpace go to the Server
//     Object, the notifier of the default View (Part 3 §9.32.3). SourceNode is
//     the Server Object and SourceName "Server" (Part 5 §6.4.31); Severity is 1.
//     view_events.go has those in the context of other Views. A session gets the
//     Changes of the Nodes it may browse (event_changes.go).
//   - ImportNodeSetXML reports nothing: the import is not a change of nodes
//     that existed, and the nodes it brings carry the NodeVersion of the
//     NodeSet.
//
// A Property whose AccessLevel has the SemanticChange bit "is used for
// Properties that may change" and define the semantic of the parent Node;
// "Servers that support Event Subscriptions shall generate a
// SemanticChangeEvent whenever a Property with SemanticChange flag set
// changes", and the data change Notification of a MonitoredItem of the
// Variable carries the SemanticsChanged bit (Part 3 §5.6.2, §9.33; Part 4
// §7.38.1). The server does that when the Value of such a Property is set
// with SetAttribute, by the server or by a client's Write, to a value other
// than the one it had, and when a data source (a ValueFunc) announces a
// change with ChangeNotification and the Value differs from the one the
// server last saw; NodeVersion does not change (Part 3 §9.33.2). The
// program or the NodeSet sets the bit: the server does not set it on
// EngineeringUnits, EURange or any other Property.

// addressSpaceConfig holds the options of model change. The zero value is the default.
type addressSpaceConfig struct {
	// modelChangeOff: WithModelChangeEvents(false).
	modelChangeOff bool
	// nodeVersionOnAdd: WithNodeVersionOnAddNodes(true).
	nodeVersionOnAdd bool
}

// WithModelChangeEvents sets whether the server maintains the NodeVersion
// Property of the nodes that have one and reports their changes in
// GeneralModelChangeEvents, and whether it reports SemanticChangeEvents and
// the SemanticsChanged bit of data change Notifications (Part 3 §9.32,
// §9.33, §5.6.2), and updates the ViewVersion Property of the Views that have
// one (§5.4). It is on by default. WithModelChangeEvents(false)
// restores the behaviour of v1.42 and earlier: no NodeVersion or ViewVersion
// changes, no GeneralModelChangeEvent, no SemanticChangeEvent and no
// SemanticsChanged bit. A server whose address space has no NodeVersion or
// ViewVersion Property and no Property with the SemanticChange bit behaves the
// same either way.
func WithModelChangeEvents(enabled bool) Option {
	return func(s *serverConfig) error {
		s.addrSpace.modelChangeOff = !enabled
		return nil
	}
}

// WithNodeVersionOnAddNodes sets whether every node the AddNodes service
// adds gets a NodeVersion Property, so that the changes of the nodes that
// clients add are reported in GeneralModelChangeEvents (see
// [WithModelChangeEvents]); DeleteNodes deletes the Property with its node.
// A Property gets none (Part 3 §5.6.2), and neither do the nodes that AddNodes
// adds beneath a node from its TypeDefinition: NodeVersion is an optional
// Property. It is off by default.
func WithNodeVersionOnAddNodes(enabled bool) Option {
	return func(s *serverConfig) error {
		s.addrSpace.nodeVersionOnAdd = enabled
		return nil
	}
}

const (
	// nodeVersionName is the BrowseName of the NodeVersion Property, in
	// namespace 0 (Part 3 §5.5.1 Table 11, §5.6.2 Table 13).
	nodeVersionName = "NodeVersion"
	// statusSemanticsChanged is the SemanticsChanged bit of a StatusCode
	// (Part 4 §7.38.1, bit 14).
	statusSemanticsChanged ua.StatusCode = 1 << 14
)

// isNodeVersionRef reports whether ref is the HasProperty reference of a
// node to its NodeVersion Property.
func isNodeVersionRef(ref *ua.ReferenceDescription) bool {
	return ref != nil && ref.IsForward &&
		ref.ReferenceTypeID != nil && ref.ReferenceTypeID.Namespace() == 0 && ref.ReferenceTypeID.IntID() == id.HasProperty &&
		ref.BrowseName != nil && ref.BrowseName.NamespaceIndex == 0 && ref.BrowseName.Name == nodeVersionName &&
		ref.NodeID != nil && ref.NodeID.NodeID != nil && ref.NodeID.ServerIndex == 0
}

// nodeVersionID returns the NodeId of the NodeVersion Property of n, nil if
// it has none. The answer is cached, as the type definition is.
func (n *Node) nodeVersionID() *ua.NodeID {
	n.mu.RLock()
	if n.nodeVersionKnown {
		v := n.nodeVersion
		n.mu.RUnlock()
		return v
	}
	n.mu.RUnlock()

	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.nodeVersionKnown {
		n.nodeVersion = nil
		for _, r := range n.refs {
			if isNodeVersionRef(r) {
				n.nodeVersion = r.NodeID.NodeID
				break
			}
		}
		n.nodeVersionKnown = true
	}
	return n.nodeVersion
}

// server returns the server of the namespace of n, nil if n is in no
// namespace of a server.
func (n *Node) server() *Server {
	ns, ok := n.nodeNamespace()
	if !ok {
		return nil
	}
	return ns.srv
}

// nodeNamespace returns the NodeNameSpace of n; false if n is nil or in
// no NodeNameSpace.
func (n *Node) nodeNamespace() (*NodeNameSpace, bool) {
	if n == nil {
		return nil, false
	}
	ns, ok := n.ns.(*NodeNameSpace)
	return ns, ok && ns != nil
}

// reportModelChange reports a change verb of the nodes as one update of the
// Go API.
func (n *Node) reportModelChange(verb ua.ModelChangeStructureVerbMask, nodes ...*Node) {
	mc := n.server().modelChanges()
	if mc == nil {
		return
	}
	// The update is committed also when a note panics or ends the goroutine.
	defer mc.flush()
	for _, o := range nodes {
		mc.note(o, verb)
	}
}

// modelChanges collects the changes of one update. A nil *modelChanges
// (model change events are off, or there is no server) ignores them.
type modelChanges struct {
	s     *Server
	nodes []*Node
	verbs map[*Node]ua.ModelChangeStructureVerbMask
	// base marks a change that is reported in a BaseModelChangeEvent.
	base bool
}

// modelChanges returns a new collector, nil when model change events are
// off.
func (s *Server) modelChanges() *modelChanges {
	if s == nil || s.cfg == nil || s.cfg.addrSpace.modelChangeOff {
		return nil
	}
	return &modelChanges{s: s}
}

// note records verb for n.
func (mc *modelChanges) note(n *Node, verb ua.ModelChangeStructureVerbMask) {
	if mc == nil || n == nil {
		return
	}
	if mc.verbs == nil {
		mc.verbs = make(map[*Node]ua.ModelChangeStructureVerbMask)
	}
	if _, ok := mc.verbs[n]; !ok {
		mc.nodes = append(mc.nodes, n)
	}
	mc.verbs[n] |= verb
}

// noteAdded records that n was added.
func (mc *modelChanges) noteAdded(n *Node) {
	mc.note(n, ua.ModelChangeStructureVerbMaskNodeAdded)
}

// noteStructure records a change of n that no verb describes (ValueRank,
// ArrayDimensions): the update is reported in a BaseModelChangeEvent.
func (mc *modelChanges) noteStructure(n *Node) {
	if mc == nil {
		return
	}
	mc.note(n, 0)
	mc.base = true
}

// flush commits the update: it changes the library-managed NodeVersion of
// the nodes recorded that have one and the ViewVersion of the Views the
// update changes, and appends the events of the update to the commit
// journal (model_journal.go), which delivers them. It runs no application
// code and never blocks.
func (mc *modelChanges) flush() {
	if mc == nil || len(mc.nodes) == 0 {
		return
	}
	var changes []*ua.ModelChangeStructureDataType
	var gone []*Node
	for _, n := range mc.nodes {
		if mc.verbs[n]&ua.ModelChangeStructureVerbMaskNodeDeleted != 0 {
			gone = append(gone, n)
		}
		vid := n.nodeVersionID()
		if vid == nil {
			continue
		}
		verb := mc.verbs[n]
		if verb&(ua.ModelChangeStructureVerbMaskNodeAdded|ua.ModelChangeStructureVerbMaskNodeDeleted) == 0 {
			mc.s.bumpNodeVersion(vid)
		}
		changes = append(changes, &ua.ModelChangeStructureDataType{
			Affected:     n.ID(),
			AffectedType: affectedType(n),
			Verb:         uint8(verb),
		})
	}
	rec := &journalRecord{at: time.Now()}
	if len(changes) > 0 {
		src := journalSource{node: ua.NewNumericNodeID(0, id.Server), kind: journalModel, gone: gone, base: mc.base}
		if !mc.base {
			src.changes = make([]*ua.ExtensionObject, len(changes))
			for i, c := range changes {
				src.changes[i] = ua.NewExtensionObject(c)
			}
		}
		rec.sources = append(rec.sources, src)
	}
	rec.sources = append(rec.sources, mc.viewSources(changes, gone)...)
	mc.s.modelJournal().commit(rec)
	mc.nodes, mc.verbs = nil, nil
}

// modelChangeEvent returns the ModelChangeEvent of changes, which a
// BaseModelChangeEvent (base) does not have. gone are the nodes that were deleted.
func modelChangeEvent(changes []*ua.ExtensionObject, gone []*Node, base bool) *BaseEvent {
	if base {
		return changeEvent(id.BaseModelChangeEventType, "The address space changed")
	}
	ev := changeEvent(id.GeneralModelChangeEventType, "The address space changed")
	ev.Fields = map[string]*ua.Variant{changesField: ua.MustVariant(changes)}
	ev.gone = gone
	return ev
}

// changeEvent returns a ModelChangeEvent or SemanticChangeEvent of the type
// eventType in the context of the whole address space (Part 5 §6.4.31).
func changeEvent(eventType uint32, msg string) *BaseEvent {
	return &BaseEvent{
		EventID:    newEventID(),
		EventType:  ua.NewNumericNodeID(0, eventType),
		SourceNode: ua.NewNumericNodeID(0, id.Server),
		SourceName: "Server",
		Time:       time.Now(),
		Message:    ua.NewLocalizedText(msg),
		Severity:   1,
	}
}

// affectedType is the AffectedType of a change of n: "If the affected Node
// was an Object or Variable, affectedType contains the NodeId of the
// TypeDefinitionNode of the affected Node. Otherwise it is set to null"
// (Part 5 §12.16, §12.17).
func affectedType(n *Node) *ua.NodeID {
	if nc := n.NodeClass(); nc != ua.NodeClassObject && nc != ua.NodeClassVariable {
		return nil
	}
	if td := n.typeDefinition(); td != nil && td.NodeID != nil {
		return td.NodeID
	}
	return nil
}

// bumpNodeVersion gives the NodeVersion Property vid its next value and
// notifies its monitored items.
func (s *Server) bumpNodeVersion(vid *ua.NodeID) {
	p := s.Node(vid)
	if p == nil {
		return
	}
	bumped := func() bool {
		// Two updates of one node must not both read the same version.
		s.nsMeta.versionMu.Lock()
		defer s.nsMeta.versionMu.Unlock()
		next := "1"
		val, app := p.valueFunc()
		if app {
			// A NodeVersion whose value is the application's
			// (Node.SetValueFunc) is the application's: the server neither
			// reads nor replaces it, and the application changes it for
			// every change it makes.
			return false
		}
		if dv := callValue(val); dv != nil && dv.Value != nil {
			if cur, ok := dv.Value.Value().(string); ok {
				if v, err := strconv.ParseUint(cur, 10, 64); err == nil && v < 1<<63 {
					next = strconv.FormatUint(v+1, 10)
				}
			}
		}
		_, _ = p.setAttribute(ua.AttributeIDValue, &ua.DataValue{
			EncodingMask:    ua.DataValueValue | ua.DataValueSourceTimestamp,
			Value:           ua.MustVariant(next),
			SourceTimestamp: time.Now(),
		}, noApplicationValue)
		return true
	}()
	if bumped {
		s.notifyLater(vid)
	}
}

// AddNodeVersion gives n a NodeVersion Property in the namespace as, if it
// has none, and returns the Property. From then on the server changes the
// NodeVersion and reports a GeneralModelChangeEvent each time a reference
// of n is added or deleted, n is deleted or, for a Variable, its DataType
// changes (Part 3 §9.32.2; see [WithModelChangeEvents]). The NodeVersion is
// a String, "0" at first; its creation is not reported. Call it once n is
// in the address space or before: n need not be in as.
func (as *NodeNameSpace) AddNodeVersion(n *Node) *Node {
	if vid := n.nodeVersionID(); vid != nil {
		if p := as.srv.Node(vid); p != nil {
			return p
		}
	}
	p := NewNode(as.freeNodeID(), Attributes{
		ua.AttributeIDNodeClass:       DataValueFromValue(uint32(ua.NodeClassVariable)),
		ua.AttributeIDBrowseName:      DataValueFromValue(&ua.QualifiedName{Name: nodeVersionName}),
		ua.AttributeIDDisplayName:     DataValueFromValue(attrs.DisplayName(nodeVersionName, nodeVersionName)),
		ua.AttributeIDDataType:        DataValueFromValue(ua.NewNumericExpandedNodeID(0, id.String)),
		ua.AttributeIDValueRank:       DataValueFromValue(int32(-1)),
		ua.AttributeIDAccessLevel:     DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)),
		ua.AttributeIDUserAccessLevel: DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)),
	}, nil, nil)
	_ = p.SetAttribute(ua.AttributeIDValue, DataValueFromValue("0"))
	as.addNode(p)
	if pt := as.srv.Node(ua.NewNumericNodeID(0, id.PropertyType)); pt != nil {
		p.addRef(pt, ua.NewNumericNodeID(0, id.HasTypeDefinition), true)
	}
	n.addRef(p, ua.NewNumericNodeID(0, id.HasProperty), true)
	as.srv.viewsChanged(n)
	return p
}

// attributeChange is a change of an attribute that is reported once the
// node is unlocked.
type attributeChange struct {
	n *Node
	// semantic: the Value of a Property with the SemanticChange bit
	// changed; owner is the node of the Property.
	semantic bool
	// constant: the Value of a Variable with the Constant bit changed
	// (configuration_version.go).
	constant bool
	// dataType: the DataType changed (GeneralModelChangeEvent);
	// structure: the ValueRank or ArrayDimensions changed.
	dataType, structure bool
}

// attributeChange returns the change that setting id to val makes, nil if
// none is reported. app is the applicationValue of the node if id is its Value. mu
// must be held.
func (n *Node) attributeChange(id ua.AttributeID, val, app *ua.DataValue) *attributeChange {
	switch id {
	case ua.AttributeIDValue:
		semantic := hasAccessBit(n.getAttr(ua.AttributeIDAccessLevel), ua.AccessLevelTypeSemanticChange)
		constant := n.constant()
		if !semantic && !constant {
			return nil
		}
		if sameValue(n.currentLocked(app), val) {
			return nil
		}
		return &attributeChange{n: n, semantic: semantic, constant: constant}
	case ua.AttributeIDDataType, ua.AttributeIDValueRank, ua.AttributeIDArrayDimensions:
		switch n.NodeClass() {
		case ua.NodeClassVariable, ua.NodeClassVariableType:
		default:
			return nil
		}
		if sameValue(n.getAttr(id), val) {
			return nil
		}
		if id == ua.AttributeIDDataType {
			return &attributeChange{n: n, dataType: true}
		}
		return &attributeChange{n: n, structure: true}
	default:
		return nil
	}
}

// report reports the change.
func (c *attributeChange) report() {
	s := c.n.server()
	if c.semantic || c.constant {
		if c.semantic {
			s.semanticChange(c.n)
		}
		if c.constant {
			s.constantChanged(c.n)
		}
		return
	}
	mc := s.modelChanges()
	if c.dataType {
		mc.note(c.n, ua.ModelChangeStructureVerbMaskDataTypeChanged)
	} else {
		mc.noteStructure(c.n)
	}
	mc.flush()
}

// hasAccessBit reports whether the AccessLevel dv has the bit bit.
func hasAccessBit(dv *ua.DataValue, bit ua.AccessLevelType) bool {
	if dv == nil || dv.Value == nil {
		return false
	}
	switch v := dv.Value.Value().(type) {
	case uint8:
		return ua.AccessLevelType(v)&bit != 0
	case uint32:
		return ua.AccessLevelType(v)&bit != 0
	}
	return false
}

// sameValue reports whether a and b hold the same value.
func sameValue(a, b *ua.DataValue) bool {
	var va, vb any
	if a != nil && a.Value != nil {
		va = a.Value.Value()
	}
	if b != nil && b.Value != nil {
		vb = b.Value.Value()
	}
	return reflect.DeepEqual(va, vb)
}

// propertyOwner returns the node whose Property n is (the source of its
// inverse HasProperty reference), nil if there is none.
func (n *Node) propertyOwner() *Node {
	for _, r := range n.refsSnapshot() {
		if r == nil || r.IsForward || r.ReferenceTypeID == nil || r.ReferenceTypeID.Namespace() != 0 ||
			r.ReferenceTypeID.IntID() != id.HasProperty || r.NodeID == nil || r.NodeID.ServerIndex != 0 {
			continue
		}
		return n.lookup(r.NodeID.NodeID)
	}
	return nil
}

// semanticChange reports that the Value of the Property p, which has the
// SemanticChange bit, changed: a SemanticChangeEvent for the node of the
// Property (Part 5 §6.4.33, §12.17) and the SemanticsChanged bit on the
// next data change Notification of each MonitoredItem of its Value.
func (s *Server) semanticChange(p *Node) {
	if s == nil || s.cfg.addrSpace.modelChangeOff {
		return
	}
	owner := p.propertyOwner()
	if owner == nil {
		return
	}
	if m := s.monitoredItems(); m != nil {
		m.semanticsChanged(owner.ID())
	}
	changes := []*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.SemanticChangeStructureDataType{Affected: owner.ID(), AffectedType: affectedType(owner)}),
	}
	rec := &journalRecord{at: time.Now(), sources: []journalSource{
		{node: ua.NewNumericNodeID(0, id.Server), kind: journalSemantic, changes: changes},
	}}
	for _, view := range s.viewsWith(func(c *viewContent) bool { return c.hasNode(owner.ID()) }) {
		if n := s.Node(view); n != nil {
			rec.sources = append(rec.sources, journalSource{node: view, view: true, name: n.BrowseName().Name, kind: journalSemantic, changes: changes})
		}
	}
	s.modelJournal().commit(rec)
}

// sourceChange reports a semantic change of the Property nid, and a change
// of the Variable nid with the Constant bit, when its Value, which a data
// source may have changed, differs from the one the server last saw
// (ChangeNotification). "Servers that support Event
// Subscriptions shall generate a SemanticChangeEvent whenever a Property
// with SemanticChange flag set changes" (Part 3 §5.6.2), whatever changed
// it. Without an earlier Value to compare with, the change the data source
// announces is taken as one: a needless SemanticsChanged bit makes a client
// re-read the metadata, a missing one lets it compute with the old
// (Part 4 §7.38.1).
func (s *Server) sourceChange(nid *ua.NodeID) {
	if nid == nil {
		return
	}
	n := s.Node(nid)
	if n == nil {
		return
	}
	semantic := !s.cfg.addrSpace.modelChangeOff && hasAccessBit(n.getAttr(ua.AttributeIDAccessLevel), ua.AccessLevelTypeSemanticChange)
	constant := n.constant()
	if !semantic && !constant || !n.seenValueChanged() {
		return
	}
	if semantic {
		s.semanticChange(n)
	}
	if constant {
		s.constantChanged(n)
	}
}

// seenValueChanged reports whether the Value of the node differs from the
// one last seen, and makes the current Value the one last seen.
func (n *Node) seenValueChanged() bool {
	// The value function is not called with mu held.
	cur := n.Value()
	if cur == nil {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.semanticSeen && sameValue(n.semanticValue, cur) {
		return false
	}
	n.semanticValue, n.semanticSeen = cur, true
	return true
}

// semanticsChanged marks the data items of the Value of the node nid: the
// next data change Notification of each carries the SemanticsChanged bit
// (Part 4 §7.38.1).
func (s *MonitoredItemService) semanticsChanged(nid *ua.NodeID) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	var buf [nodeKeySize]byte
	for _, item := range s.Nodes[string(nodeKey(buf[:0], nid))] {
		if item != nil && !item.isEvent && item.Req != nil && item.Req.ItemToMonitor != nil &&
			item.Req.ItemToMonitor.AttributeID == ua.AttributeIDValue {
			item.semanticsPending = true
		}
	}
}

// markSemantics sets the SemanticsChanged bit on n when the item has one
// pending. Caller must hold s.Mu.
func (item *MonitoredItem) markSemantics(n *ua.MonitoredItemNotification) {
	if !item.semanticsPending || n == nil || n.Value == nil {
		return
	}
	n.Value.Status |= statusSemanticsChanged
	n.Value.EncodingMask |= ua.DataValueStatusCode
	item.semanticsPending = false
}

// dropSemantics is called for the notification d the queue discards in
// favour of next: the SemanticsChanged bit of d moves to next ("If that
// notification is dropped by a queue overflow, the bit moves to the next
// data change notification in the queue", Part 4 §7.38.1).
func dropSemantics(d, next *ua.MonitoredItemNotification) {
	if d == nil || d.Value == nil || d.Value.Status&statusSemanticsChanged == 0 || next == nil || next.Value == nil {
		return
	}
	next.Value.Status |= statusSemanticsChanged
	next.Value.EncodingMask |= ua.DataValueStatusCode
}
