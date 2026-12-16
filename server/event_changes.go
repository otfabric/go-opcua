// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// The Changes of ModelChangeEvents and SemanticChangeEvents (Part 5 §6.4.32,
// §6.4.33) name Nodes. A session gets those of the Nodes it may browse, and no
// Event that has no others: what Browse does not show to it is not shown by an
// Event either. This is a deliberate interpretation; the permission Browse is one
// "to see the references to and from the Node" (Part 3 §8.55).

// changesField is the BrowseName of the Changes.
const changesField = "Changes"

// changesOf returns the Changes of event, nil for one without.
func changesOf(event eventView) []*ua.ExtensionObject {
	v := event.eventField(&ua.SimpleAttributeOperand{BrowsePath: []*ua.QualifiedName{{Name: changesField}}, AttributeID: ua.AttributeIDValue})
	if v == nil {
		return nil
	}
	list, _ := v.Value().([]*ua.ExtensionObject)
	return list
}

// affected returns the Node of one of the Changes.
func affected(change *ua.ExtensionObject) (nid *ua.NodeID, ok bool) {
	if change == nil {
		return nil, false
	}
	switch c := change.Value.(type) {
	case *ua.ModelChangeStructureDataType:
		if c != nil {
			nid = c.Affected
		}
	case *ua.SemanticChangeStructureDataType:
		if c != nil {
			nid = c.Affected
		}
	}
	return nid, !isNullNodeID(nid)
}

// changesView is an event with the Changes that a session may see.
type changesView struct {
	eventView
	changes []*ua.ExtensionObject
}

func (e *changesView) eventField(op *ua.SimpleAttributeOperand) *ua.Variant {
	if op != nil && eventFieldPath(op.BrowsePath) == changesField {
		return ua.MustVariant(e.changes)
	}
	return e.eventView.eventField(op)
}

// changesAccess tells which Nodes a session may see in Changes.
type changesAccess struct {
	ctx  context.Context
	sc   *uasc.SecureChannel
	sess *session
	// gone are Nodes of the event that the update deleted, with their rights.
	gone []*Node
	// known: the Nodes have to be in the address space or in gone, as those of an
	// event of the history, of which nothing else tells the rights.
	known bool
}

// seesChanges returns event with the Changes that a may see, and false if it has
// only others. An AccessController that panics denies.
func (s *Server) seesChanges(event eventView, a changesAccess) (seen eventView, ok bool) {
	all := changesOf(event)
	if len(all) == 0 {
		return event, true
	}
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.cfg.logger, "checking the access to the changes of an event", r)
			seen, ok = nil, false
		}
	}()
	var shown []*ua.ExtensionObject
	for _, c := range all {
		if nid, named := affected(c); !named || s.seesNode(nid, a) {
			shown = append(shown, c)
		}
	}
	switch len(shown) {
	case len(all):
		return event, true
	case 0:
		return nil, false
	}
	return &changesView{eventView: event, changes: shown}, true
}

// seesNode reports whether a may see the Node nid in Changes.
func (s *Server) seesNode(nid *ua.NodeID, a changesAccess) bool {
	i := slices.IndexFunc(a.gone, func(n *Node) bool { return n.ID().Equal(nid) })
	if i >= 0 {
		n := a.gone[i]
		for _, perms := range s.effectiveRolePermissions(n) {
			if !grants(a.sess, perms, ua.PermissionTypeBrowse) {
				return false
			}
		}
		if s.checkAccessRestrictionsForBrowse(a.sc, n) != ua.StatusOK {
			return false
		}
	}
	if i < 0 && a.known && s.Node(nid) == nil {
		return false
	}
	return s.boundBrowseAccess(a.ctx, a.sc, a.sess, nid) == ua.StatusOK
}

// mayStillSee reports whether the session of item may see the Changes that the
// queued or sent event has.
func (s *Server) mayStillSee(ctx context.Context, item *MonitoredItem, event *BaseEvent) bool {
	sess, sc := item.Sub.access()
	seen, ok := s.seesChanges(event, changesAccess{ctx: ctx, sc: sc, sess: sess, gone: event.gone})
	return ok && seen == eventView(event)
}
