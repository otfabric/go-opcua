// SPDX-License-Identifier: MIT

package server

import (
	"sync/atomic"

	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// The access to what a data item monitors is checked for every sample and
// every Notification (monitored_item_access.go). Where the library alone
// decides about it, the decision is a function of a few things that change
// seldom, and each of them has a generation or is compared itself: a decision
// is used again while all of them are what they were when it was made, which
// is checked at every use.
//
// It is made anew when one of these changed:
//
//   - the session of the Subscription and its SecureChannel (a transfer, a
//     reconnect), and the security of the channel for the session, which
//     counts whether the session is activated on it (requestSecurity);
//   - the user identity of the session (session.lifeGen) and its Roles
//     (session.rolesGen);
//   - the DefaultRolePermissions and DefaultAccessRestrictions of the
//     namespaces and the Permissions of the Roles (Server.permGen);
//   - the Node: another one with its NodeId, or none (nodeIncarnations);
//   - the attributes of the Node that decide: RolePermissions,
//     AccessRestrictions, AccessLevel, UserAccessLevel (Node.permGen).
//
// A decision is not kept when the application has a part in it (an
// AccessController of its own or a Guard, asksApplication), which is looked at
// for every use as well, and not for a Node whose access depends on
// more: those of namespace 0 and of the diagnostics namespace, which have rules
// of their own (serverDiagnostics.checkRead, pushManager.checkRead), and those of
// a NameSpace that is no NodeNameSpace, which the server does not number.

// accessFacts is what a decision of the library about the access to a Node
// depends on. Two that are equal have the same decision.
type accessFacts struct {
	sess     *session
	sc       *uasc.SecureChannel
	security channelsec.Security
	// life, roles and perms are session.lifeGen, session.rolesGen and
	// Server.permGen.
	life, roles, perms uint64
	node               nodeRef
	// nodePerms is Node.permGen of node.
	nodePerms uint64
}

// keptAccess is a decision about the access to what a data item monitors.
type keptAccess struct {
	facts accessFacts
	st    ua.StatusCode
	// space is nodeIncarnations before facts.node was last found: while it is
	// the same, that is still the Node.
	space atomic.Uint64
}

// accessFactsOf returns what the access of sess on sc to the Node node depends
// on.
func (s *Server) accessFactsOf(sess *session, sc *uasc.SecureChannel, node nodeRef) accessFacts {
	f := accessFacts{sess: sess, sc: sc, security: s.requestSecurity(sess, sc), perms: s.permGen.Load(), node: node, nodePerms: node.n.permGen.Load()}
	if sess != nil {
		f.life, f.roles = sess.lifeGen.Load(), sess.rolesGen.Load()
	}
	return f
}

// sameFacts reports whether accessFactsOf sess, sc and the Node of f still
// returns f.
func (s *Server) sameFacts(f *accessFacts, sess *session, sc *uasc.SecureChannel) bool {
	return f.sess == sess && f.sc == sc && f.perms == s.permGen.Load() && f.nodePerms == f.node.n.permGen.Load() &&
		(sess == nil || f.life == sess.lifeGen.Load() && f.roles == sess.rolesGen.Load()) &&
		f.security == s.requestSecurity(sess, sc)
}

// keepsAccess reports whether the library alone decides about the access to
// the Attribute rv of a Node, by accessFacts.
func (s *Server) keepsAccess(rv *ua.ReadValueID) bool {
	return rv != nil && rv.NodeID != nil && rv.AttributeID != ua.AttributeIDEventNotifier &&
		rv.NodeID.Namespace() != 0 && (s.diag == nil || int(rv.NodeID.Namespace()) != s.diag.diagnosticsNamespace())
}

// keptAccessOf returns the decision about the access of sess on sc to what item
// monitors, if there is one that still holds, nil otherwise.
func (s *Server) keptAccessOf(item *MonitoredItem, sess *session, sc *uasc.SecureChannel) *keptAccess {
	k := item.kept.Load()
	if k == nil || s.asksApplication() || !s.keepsAccess(item.Req.ItemToMonitor) {
		return nil
	}
	if space := nodeIncarnations.Load(); space != k.space.Load() {
		if s.nodeRefOf(item.Req.ItemToMonitor.NodeID) != k.facts.node {
			return nil
		}
		k.space.Store(space)
	}
	if !s.sameFacts(&k.facts, sess, sc) {
		return nil
	}
	return k
}

// beginKept returns the decision to keep about the access of sess on sc to
// what item monitors, without its status, nil if none is kept. It is called
// before the decision is made: a change meanwhile makes it one that does not
// hold.
func (s *Server) beginKept(item *MonitoredItem, sess *session, sc *uasc.SecureChannel) *keptAccess {
	rv := item.Req.ItemToMonitor
	if s.asksApplication() || !s.keepsAccess(rv) {
		return nil
	}
	space := nodeIncarnations.Load()
	node := s.nodeRefOf(rv.NodeID)
	if node.n == nil {
		return nil
	}
	k := &keptAccess{facts: s.accessFactsOf(sess, sc, node)}
	k.space.Store(space)
	return k
}

// keptNode returns the Node of what item monitors as its kept decision has it,
// nil if there is none or a Node was added or deleted since.
func (item *MonitoredItem) keptNode() *Node {
	k := item.kept.Load()
	if k == nil || k.space.Load() != nodeIncarnations.Load() {
		return nil
	}
	return k.facts.node.n
}
