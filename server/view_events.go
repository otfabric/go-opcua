// SPDX-License-Identifier: MIT

package server

import (
	"maps"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// The events and the ViewVersion of Views.
//
// "A ModelChangeEvent is always generated in the context of a View [...].
// Therefore the only Notifiers which report the ModelChangeEvents are View Nodes
// and the Server Object representing the default View" (Part 3 §9.32.3): an
// update of Nodes of a View is reported in the context of the View too, with
// the Changes of its Nodes, at the View and at the Server Object. "The
// SourceNode Property for Events of this type shall be the Node of the View that
// gives the context of the changes" (Part 5 §6.4.31). "SemanticChangeEvents are
// handled in the context of a View the same way" (§9.33.3). That needs a View
// "that supports Events" (§5.4): one whose EventNotifier has the
// SubscribeToEvents bit.
//
// The ViewVersion is updated "when Nodes are added to or removed from a View"
// (§5.4) and "when a ModelChangeEvent is issued on a View" (§9.32.3), by one for
// an update, in a View that has the Property. The server does not compare the
// content of a View with that of an earlier run.
//
// Our choice: a Node that enters or leaves a View because of a Reference of
// another Node changes the ViewVersion and triggers no ModelChangeEvent, which
// Servers "may also generate" then (§5.4).

// viewTracker has the content of the Views of a server that the server last saw.
type viewTracker struct {
	// mu is a leaf: nothing else is locked with it held.
	mu      sync.Mutex
	started bool
	views   map[string]*trackedView
	// seq numbers the looks at the AddressSpace.
	seq uint64
}

// trackedView is a View with its content at the look seq.
type trackedView struct {
	id      *ua.NodeID
	content *viewContent
	seq     uint64
}

// add adds the View id, if it is new with itself as its content.
func (t *viewTracker) add(id *ua.NodeID) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq++
	key := id.String()
	if v := t.views[key]; v != nil {
		v.seq = t.seq
		return
	}
	if t.views == nil {
		t.views = map[string]*trackedView{}
	}
	t.views[key] = &trackedView{id: id, content: &viewContent{nodes: map[string]bool{key: true}}, seq: t.seq}
}

// touched returns the Views that have one of nodes, none before the server
// started.
func (t *viewTracker) touched(nodes []*Node) []*ua.NodeID {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.started || len(t.views) == 0 {
		return nil
	}
	var out []*ua.NodeID
	keys := make([]string, len(nodes))
	for i, n := range nodes {
		keys[i] = n.ID().String()
	}
	for _, v := range t.views {
		for _, k := range keys {
			if v.content.nodes[k] {
				out = append(out, v.id)
				break
			}
		}
	}
	return out
}

// all returns every View, and whether the server started.
func (t *viewTracker) all() ([]*trackedView, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]*trackedView, 0, len(t.views))
	for _, v := range t.views {
		out = append(out, &trackedView{id: v.id, content: v.content})
	}
	return out, t.started
}

// noteView adds n to the Views of the server if it is one.
func (s *Server) noteView(n *Node) {
	if s != nil && n.NodeClass() == ua.NodeClassView {
		s.viewTracker.add(n.ID())
	}
}

// startViews looks at the content of the Views that the server starts with.
func (s *Server) startViews() {
	if s.cfg.addrSpace.modelChangeOff {
		return
	}
	s.viewTracker.mu.Lock()
	s.viewTracker.started = true
	s.viewTracker.mu.Unlock()
	views, _ := s.viewTracker.all()
	for _, v := range views {
		s.lookAtView(v.id)
	}
}

// lookAtView returns the content that the View view had at the last look and
// the one it has now, nil if it is gone. A later look that is done already has
// seen what this one sees.
func (s *Server) lookAtView(view *ua.NodeID) (before, after *viewContent) {
	t := &s.viewTracker
	t.mu.Lock()
	t.seq++
	seq := t.seq
	t.mu.Unlock()
	// Not with mu held: it asks every Node of the View.
	isView, content := s.isView(view), s.viewContent(view)
	t.mu.Lock()
	defer t.mu.Unlock()
	v := t.views[view.String()]
	switch {
	case v == nil:
		return nil, nil
	case v.seq > seq:
		return v.content, v.content
	case !isView:
		delete(t.views, view.String())
		return nil, nil
	}
	before = v.content
	v.content, v.seq = content, seq
	return before, content
}

// viewsChanged updates the ViewVersion of the Views whose content changed
// without a ModelChangeEvent: those with one of nodes.
func (s *Server) viewsChanged(nodes ...*Node) {
	for _, view := range s.viewTracker.touched(nodes) {
		s.compareView(view)
	}
}

// compareViews is viewsChanged for every View, after the server started.
func (s *Server) compareViews() {
	views, started := s.viewTracker.all()
	if !started {
		return
	}
	for _, v := range views {
		s.compareView(v.id)
	}
}

// compareView updates the ViewVersion of a View whose content changed.
func (s *Server) compareView(view *ua.NodeID) {
	if before, after := s.lookAtView(view); after != nil && !maps.Equal(before.nodes, after.nodes) {
		s.bumpViewVersion(view)
	}
}

// viewSources changes the ViewVersion of the Views that the update changes
// and returns the event obligations of the update in the context of the Views
// that have one of its Nodes and report events. changes are those of the
// Nodes with a NodeVersion; a BaseModelChangeEvent has none. gone are the
// Nodes that were deleted.
func (mc *modelChanges) viewSources(changes []*ua.ModelChangeStructureDataType, gone []*Node) []journalSource {
	const nodes = ua.ModelChangeStructureVerbMaskNodeAdded | ua.ModelChangeStructureVerbMaskNodeDeleted
	var out []journalSource
	for _, view := range mc.s.viewTracker.touched(mc.nodes) {
		before, after := mc.s.lookAtView(view)
		if after == nil {
			continue
		}
		changed := !maps.Equal(before.nodes, after.nodes)
		for _, n := range mc.nodes {
			// A Node that is gone may still be the target of References.
			changed = changed || mc.verbs[n]&nodes != 0 && (before.hasNode(n.ID()) || after.hasNode(n.ID()))
		}
		var list []*ua.ExtensionObject
		if mc.s.reportsEvents(view) {
			list = changesInView(changes, before, after)
		}
		if changed || len(list) > 0 {
			mc.s.bumpViewVersion(view)
		}
		if len(list) == 0 {
			continue
		}
		n := mc.s.Node(view)
		if n == nil {
			continue
		}
		src := journalSource{node: view, view: true, name: n.BrowseName().Name, kind: journalModel, gone: gone, base: mc.base}
		if !mc.base {
			src.changes = list
		}
		out = append(out, src)
	}
	return out
}

// changesInView returns the changes of the Nodes of a View. "All verbs shall
// always be considered in the context": a Node that the View has no more was
// deleted, and one that it has now was added (Part 5 §12.16).
func changesInView(changes []*ua.ModelChangeStructureDataType, before, after *viewContent) []*ua.ExtensionObject {
	var out []*ua.ExtensionObject
	for _, c := range changes {
		was, is := before.hasNode(c.Affected), after.hasNode(c.Affected)
		if !was && !is {
			continue
		}
		in := *c
		if !was {
			in.Verb |= uint8(ua.ModelChangeStructureVerbMaskNodeAdded)
		}
		if !is {
			in.Verb |= uint8(ua.ModelChangeStructureVerbMaskNodeDeleted)
		}
		out = append(out, ua.NewExtensionObject(&in))
	}
	return out
}

// reportsEvents reports whether the Object or View n can be used to subscribe
// to Events.
func (s *Server) reportsEvents(n *ua.NodeID) bool {
	node := s.Node(n)
	return node != nil && hasEventNotifier(node) && eventNotifierOf(node)&byte(ua.EventNotifierTypeSubscribeToEvents) != 0
}

// viewsWith returns the Views that report Events and have one of the Nodes that
// is accepts.
func (s *Server) viewsWith(is func(*viewContent) bool) []*ua.NodeID {
	views, started := s.viewTracker.all()
	var out []*ua.NodeID
	for _, v := range views {
		if !s.reportsEvents(v.id) {
			continue
		}
		content := v.content
		if !started {
			content = s.viewContent(v.id)
		}
		if is(content) {
			out = append(out, v.id)
		}
	}
	return out
}

// emitViewEvent emits the ModelChangeEvent or SemanticChangeEvent ev in the
// context of view: "the SourceName for Events of this type shall be the String
// part of the BrowseName of the View" (Part 5 §6.4.31). The Server Object
// provides it too, as one Event.
func (s *Server) emitViewEvent(view *ua.NodeID, ev *BaseEvent) {
	n := s.Node(view)
	if n == nil {
		return
	}
	ev.SourceNode, ev.SourceName = view, n.BrowseName().Name
	ev = s.completeEvent(view, ev)
	s.emitAt([]*ua.NodeID{view, ua.NewNumericNodeID(0, id.Server)}, ev)
}

// bumpViewVersion gives the ViewVersion Property of view, if it has one, its
// next value and notifies its monitored items. One with a value function is the
// application's.
func (s *Server) bumpViewVersion(view *ua.NodeID) {
	p := s.viewVersionProperty(view)
	if p == nil || p.appValue() {
		return
	}
	// Two updates of one View must not both read the same version.
	s.nsMeta.versionMu.Lock()
	next := viewVersionOf(p) + 1
	if next == 0 {
		// "always be greater than 0" (Part 3 §5.4).
		next = 1
	}
	_, _ = p.setAttribute(ua.AttributeIDValue, &ua.DataValue{
		EncodingMask:    ua.DataValueValue | ua.DataValueSourceTimestamp,
		Value:           ua.MustVariant(next),
		SourceTimestamp: time.Now(),
	})
	s.nsMeta.versionMu.Unlock()
	s.ChangeNotification(p.ID())
}
