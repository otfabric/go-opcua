// SPDX-License-Identifier: MIT

package server

import (
	"context"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// Views (Part 3 §5.4, Part 4 §7.44). "All Nodes contained in a View shall be
// accessible starting from the View Node when browsing in the context of the
// View", whose "Top level Nodes are referenced by hierarchical References". The
// Nodes of a View are those that forward hierarchical References lead to from
// the View Node, and its References those between them. The Server Object
// "shall never be part of any View".

// viewContent is the content of a View; nil is the entire AddressSpace.
type viewContent struct {
	srv   *Server
	nodes map[string]bool
}

// has reports whether e is a Node of the View.
func (v *viewContent) has(e *ua.ExpandedNodeID) bool {
	return v == nil || v.srv != nil && v.nodes[v.srv.viewKey(e)]
}

// hasNode is has for a Node of this server.
func (v *viewContent) hasNode(n *ua.NodeID) bool {
	return v == nil || v.nodes[n.String()]
}

// viewKey is the key of e in a View, "" for a NamespaceUri the server does
// not have.
func (s *Server) viewKey(e *ua.ExpandedNodeID) string {
	if e == nil || e.NodeID == nil {
		return ""
	}
	if e.ServerIndex != 0 {
		return remoteKey(s.canonical(e))
	}
	if e, _ = s.resolve(e); e == nil {
		return ""
	}
	return e.NodeID.String()
}

// views are the Views that one request uses, those visible (nil: all) accepts.
type views struct {
	srv     *Server
	visible func(*ua.NodeID) bool
	content map[string]*viewContent
}

// viewsOf returns the Views of a request.
func (s *Server) viewsOf(ctx context.Context, sc *uasc.SecureChannel, sess *session) *views {
	return &views{srv: s, visible: func(view *ua.NodeID) bool { return s.boundBrowseAccess(ctx, sc, sess, view) == ua.StatusOK }}
}

// of returns the content of the View id, the entire AddressSpace for nil.
func (v *views) of(id *ua.NodeID) *viewContent {
	if id == nil {
		return nil
	}
	c := v.content[id.String()]
	if c == nil {
		c = &viewContent{}
		if v.visible == nil || v.visible(id) {
			c = v.srv.viewContent(id)
		}
		if v.content == nil {
			v.content = map[string]*viewContent{}
		}
		v.content[id.String()] = c
	}
	return c
}

// viewContent returns the content of the View view, none for another Node.
func (s *Server) viewContent(view *ua.NodeID) *viewContent {
	c := &viewContent{srv: s, nodes: map[string]bool{}}
	if !s.isView(view) {
		return c
	}
	hierarchical := ua.NewNumericNodeID(0, id.HierarchicalReferences)
	types := map[string]bool{hierarchical.String(): true}
	for _, t := range getSubRefs(s, hierarchical) {
		types[t.String()] = true
	}
	c.nodes[view.String()] = true
	serverObject := s.viewKey(ua.NewNumericExpandedNodeID(0, id.Server))
	for left := []*ua.NodeID{view}; len(left) > 0; {
		n := left[len(left)-1]
		left = left[:len(left)-1]
		for _, r := range s.references(n) {
			if r == nil || !r.IsForward || r.ReferenceTypeID == nil || !types[r.ReferenceTypeID.String()] {
				continue
			}
			key := s.viewKey(r.NodeID)
			if key == "" || key == serverObject || c.nodes[key] {
				continue
			}
			c.nodes[key] = true
			if r.NodeID.ServerIndex == 0 {
				e, _ := s.resolve(r.NodeID)
				left = append(left, e.NodeID)
			}
		}
	}
	return c
}

// references returns the References of the Node n: those of the Node, or what
// Browse answers for a NameSpace that has no Nodes.
func (s *Server) references(n *ua.NodeID) References {
	if node := s.Node(n); node != nil {
		return node.allRefs()
	}
	ns, err := s.Namespace(int(n.Namespace()))
	if err != nil {
		return nil
	}
	res := ns.Browse(&ua.BrowseDescription{
		NodeID:          n,
		BrowseDirection: ua.BrowseDirectionBoth,
		ReferenceTypeID: ua.NewTwoByteNodeID(0),
		IncludeSubtypes: true,
		ResultMask:      uint32(ua.BrowseResultMaskAll),
	})
	if res == nil {
		return nil
	}
	return res.References
}

// isView reports whether n is a View of the AddressSpace.
func (s *Server) isView(n *ua.NodeID) bool {
	if n == nil {
		return false
	}
	node := s.Node(n)
	return node != nil && node.NodeClass() == ua.NodeClassView
}

// viewOf checks the View of a request and returns its NodeId, nil for the
// entire AddressSpace ("A null value indicates the entire AddressSpace"), and
// the service result (Part 4 §5.9.2.3). The server has the current version
// only: a timestamp, whose version it does not know, and another viewVersion
// than the ViewVersion Property of the View are "not available or not
// supported". The timestamp of a null View, which clients set to the current
// time, names no version and is ignored. A View the session may not browse is refused as Browse refuses
// the Node.
func (s *Server) viewOf(ctx context.Context, sc *uasc.SecureChannel, sess *session, d *ua.ViewDescription) (*ua.NodeID, ua.StatusCode) {
	if d == nil {
		return nil, ua.StatusOK
	}
	timed := !d.Timestamp.IsZero()
	// "Either the Timestamp or the viewVersion parameter may be set by a
	// Client, but not both" (Part 4 §7.44).
	if timed && d.ViewVersion != 0 {
		return nil, ua.StatusBadViewParameterMismatch
	}
	var view *ua.NodeID
	var version uint32
	if d.ViewID != nil && !d.ViewID.Equal(ua.NewTwoByteNodeID(0)) {
		view = d.ViewID
		if !s.isView(view) {
			return nil, ua.StatusBadViewIDUnknown
		}
		// The ViewVersion of a value function of the application is read
		// without the lock of the request: the decision holds after it.
		b := s.bindDecision(s.liveSession(sess), ua.PermissionTypeBrowse, view)
		if st := s.browseAccess(ctx, sc, sess, view); st != ua.StatusOK {
			return nil, st
		}
		if d.ViewVersion != 0 {
			version = s.viewVersion(ctx, view)
		}
		if st := s.holds(&b, ua.PermissionTypeBrowse); st != ua.StatusOK {
			return nil, st
		}
	}
	if timed && view != nil {
		return nil, ua.StatusBadViewTimestampInvalid
	}
	if d.ViewVersion != 0 && (view == nil || version != d.ViewVersion) {
		return nil, ua.StatusBadViewVersionInvalid
	}
	return view, ua.StatusOK
}

// viewVersion returns the ViewVersion Property of a View, "always greater than
// 0" (Part 3 §5.4), and 0 for a View without one.
func (s *Server) viewVersion(ctx context.Context, view *ua.NodeID) uint32 {
	p := s.viewVersionProperty(view)
	if p == nil {
		return 0
	}
	return versionOf(valueOutside(ctx, p))
}

// viewVersionProperty returns the ViewVersion Property of a View, nil for a View
// without one.
func (s *Server) viewVersionProperty(view *ua.NodeID) *Node {
	for _, r := range s.references(view) {
		if r == nil || !r.IsForward || r.ReferenceTypeID == nil || r.NodeID == nil || r.BrowseName == nil ||
			!r.ReferenceTypeID.Equal(ua.NewNumericNodeID(0, id.HasProperty)) ||
			r.BrowseName.NamespaceIndex != 0 || r.BrowseName.Name != "ViewVersion" {
			continue
		}
		if p := s.Node(r.NodeID.NodeID); p != nil {
			return p
		}
	}
	return nil
}

// versionOf is the ViewVersion in dv, a Value of a ViewVersion Property.
func versionOf(dv *ua.DataValue) uint32 {
	if dv == nil || dv.Value == nil {
		return 0
	}
	v, _ := dv.Value.Value().(uint32)
	return v
}
