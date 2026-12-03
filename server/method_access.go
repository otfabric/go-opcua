// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"strings"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/ua"
)

// callTarget is a Method of an Object.
type callTarget struct{ objectID, methodID *ua.NodeID }

// callsOf returns the call of methodID on objectID and the one that it stands
// for, if any: a Method of the ShelvingState of a condition, which clients call
// on the condition as well.
func (s *Server) callsOf(objectID, methodID *ua.NodeID) []callTarget {
	calls := []callTarget{{objectID, methodID}}
	if objectID == nil || methodID == nil {
		return calls
	}
	s.alarms.mu.Lock()
	defer s.alarms.mu.Unlock()
	if t, ok := s.alarms.callTargets[methodKey(objectID, methodID)]; ok {
		calls = append(calls, t)
	}
	return calls
}

// checkCall checks the RolePermissions and asks the AccessController for a call
// of the Method methodID on objectID by sess.
func (s *Server) checkCall(ctx context.Context, sess *session, objectID, methodID *ua.NodeID) ua.StatusCode {
	return s.checkCallAfter(ctx, sess, objectID, methodID, nil)
}

// checkCallAfter is checkCall with what pre mandates checked after the
// RolePermissions and the CallPrivileges and before the AccessController.
func (s *Server) checkCallAfter(ctx context.Context, sess *session, objectID, methodID *ua.NodeID, pre mandated) ua.StatusCode {
	calls := s.callsOf(objectID, methodID)
	for _, c := range calls {
		if st := s.checkCallPermission(sess, c.objectID, c.methodID); st != ua.StatusOK {
			if st = s.checkCallPrivilege(ctx, sess, c.objectID, c.methodID); st != ua.StatusOK {
				return s.refusedBy(ctx, DecisionRolePermissions, methodID, 0, st)
			}
		}
	}
	if st := s.beforeApplication(pre); st != ua.StatusOK {
		return s.refusedBy(ctx, DecisionMandated, methodID, 0, st)
	}
	for _, c := range calls {
		if st := s.askCall(ctx, sess, c.objectID, c.methodID); st != ua.StatusOK {
			return s.refusedBy(ctx, DecisionAccessController, methodID, 0, st)
		}
	}
	return ua.StatusOK
}

// askCall asks the AccessController for one call of checkCall.
func (s *Server) askCall(ctx context.Context, sess *session, objectID, methodID *ua.NodeID) ua.StatusCode {
	ac := s.cfg.accessController
	if st := decided(ac.CheckCall(ctx, sess.handle(), methodID)); st != ua.StatusOK {
		return st
	}
	if mac, ok := ac.(MethodAccessController); ok && objectID != nil {
		return decided(mac.CheckCallMethod(ctx, sess.handle(), objectID, methodID))
	}
	return ua.StatusOK
}

// callMandated is what the specification makes the result of a call of the
// Method methodID on objectID over a channel with the security ch for every user
// (see mandated), in the order the Call service checks it without a decision
// point of the application: the AccessRestrictions and the Executable
// Attribute (callable), then an Object that does not exist
// (Bad_NodeIdUnknown) and a Method it has no handler for (Bad_MethodInvalid).
// A UserExecutable that refuses the session comes before the last two without
// an application too; then the AccessController decides, and callable refuses
// the call afterwards.
func (s *Server) callMandated(ch channelsec.Security, objectID, methodID *ua.NodeID) ua.StatusCode {
	if objectID == nil || methodID == nil {
		return ua.StatusOK // refused by callMethod
	}
	switch st := s.callable(ch, objectID, methodID); st {
	case ua.StatusOK:
	case ua.StatusBadUserAccessDenied:
		return ua.StatusOK
	default:
		return st
	}
	if s.Node(objectID) == nil {
		return ua.StatusBadNodeIDUnknown
	}
	s.mu.Lock()
	_, ok := s.methods[methodKey(objectID, methodID)]
	s.mu.Unlock()
	if !ok {
		return ua.StatusBadMethodInvalid
	}
	return ua.StatusOK
}

// checkCallPermission checks the permission Call of the Object and of the Method
// nodes that decide about a call (Part 3 §8.55, Part 4 §5.12.2.2).
func (s *Server) checkCallPermission(sess *session, objectID, methodID *ua.NodeID) ua.StatusCode {
	if st := s.checkRolePermission(sess, objectID, ua.PermissionTypeCall); st != ua.StatusOK {
		return st
	}
	for _, n := range s.calledMethods(objectID, methodID) {
		if st := s.checkRolePermission(sess, n.ID(), ua.PermissionTypeCall); st != ua.StatusOK {
			return st
		}
	}
	return ua.StatusOK
}

// methodKeysOf returns the keys of the handlers that are called with the access
// rights of the Method n of an Object (calledMethods) while the Method of the type
// of the Object is named: nil for another node.
func (s *Server) methodKeysOf(n *Node) []string {
	if n == nil || n.NodeClass() != ua.NodeClassMethod {
		return nil
	}
	var keys []string
	for _, r := range n.allRefs() {
		if r == nil || r.IsForward || standardID(r.ReferenceTypeID) != id.HasComponent || r.NodeID == nil {
			continue
		}
		obj := s.Node(r.NodeID.NodeID)
		if obj == nil {
			continue
		}
		t := nodeTypeDefinition(obj)
		for range maxTypeDepth {
			typ := s.Node(t)
			if typ == nil {
				break
			}
			for _, c := range typ.refsSnapshot() {
				if c == nil || !c.IsForward || standardID(c.ReferenceTypeID) != id.HasComponent || c.NodeID == nil {
					continue
				}
				if decl := s.Node(c.NodeID.NodeID); decl != nil && *decl.BrowseName() == *n.BrowseName() {
					keys = append(keys, methodKey(obj.ID(), decl.ID()))
				}
			}
			t = s.superType(t)
		}
	}
	return keys
}

// unregisterMethodsOf unregisters the handlers of a deleted node: those of the
// Methods of an Object or of a Method, and keys, its methodKeysOf.
func (s *Server) unregisterMethodsOf(nid *ua.NodeID, keys []string) {
	gone := nid.String()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.methods {
		if strings.HasPrefix(k, gone+"\x00") || strings.HasSuffix(k, "\x00"+gone) {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		s.unregisterKeyLocked(k)
	}
}

// CallPrivilege reports whether the caller of a Method has a privilege to call
// it. It is called outside of other requests and concurrently, with a copy of
// the caller: what it changes there is not what the call is made with.
type CallPrivilege func(ctx context.Context, caller *MethodCaller) bool

// SetCallPrivilege makes privileged decide about the calls of the Method
// methodID of the Object objectID that the RolePermissions of the Method refuse:
// for "Privileges which are assigned to Sessions using mechanisms other than the
// well-known Roles", such as the ApplicationSelfAdmin of a CertificateManager
// (OPC 10000-12 §7.2), which RolePermissions cannot name. The RolePermissions of
// the Object, the AccessRestrictions, the [AccessController], an
// [RBACAccessController] included, and the [Guard]s decide as without it. The
// UserExecutable Attribute does not tell of it. It holds until another handler
// of the Method is registered or privileged is nil; call it after registering
// the handler.
func (s *Server) SetCallPrivilege(objectID, methodID *ua.NodeID, privileged CallPrivilege) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if privileged == nil {
		delete(s.callPrivileges, methodKey(objectID, methodID))
		return
	}
	s.callPrivileges[methodKey(objectID, methodID)] = privileged
}

// checkCallPrivilege checks the CallPrivilege of a call that the
// RolePermissions refuse: it replaces those of the Method.
func (s *Server) checkCallPrivilege(ctx context.Context, sess *session, objectID, methodID *ua.NodeID) ua.StatusCode {
	if objectID == nil || s.checkRolePermission(sess, objectID, ua.PermissionTypeCall) != ua.StatusOK {
		return ua.StatusBadUserAccessDenied
	}
	s.mu.Lock()
	privileged := s.callPrivileges[methodKey(objectID, methodID)]
	s.mu.Unlock()
	caller, ok := callerOf(ctx)
	if privileged == nil || !ok || !privileged(ctx, caller.clone()) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// mayCall authorizes a Method call that the Method call of ctx, by sess, stands
// for: checkCall, and callable for its channel. methodID is checked alone without
// an objectID.
func (s *Server) mayCall(ctx context.Context, sess *session, objectID, methodID *ua.NodeID) ua.StatusCode {
	if st := s.checkCall(ctx, sess, objectID, methodID); st != ua.StatusOK {
		return st
	}
	return s.callable(callerSecurity(ctx), objectID, methodID)
}

// callable tells whether the nodes allow a call of the Method methodID on
// objectID over a channel with the security ch:
//
//   - the AccessRestrictions of the Object and of the Method (Part 3 §8.56):
//     the permission Call is one to access both (§8.55), and it is not the one
//     that the restrictions do not apply to, Browse;
//   - the Executable and UserExecutable Attributes of the Method (Part 4
//     §5.12.2.4, Part 3 §5.7).
//
// What does not exist is left to the service, which refuses the call.
func (s *Server) callable(ch channelsec.Security, objectID, methodID *ua.NodeID) ua.StatusCode {
	for _, c := range s.callsOf(objectID, methodID) {
		if st := s.oneCallable(ch, c.objectID, c.methodID); st != ua.StatusOK {
			return st
		}
	}
	return ua.StatusOK
}

// oneCallable is callable without the call that the call stands for.
func (s *Server) oneCallable(ch channelsec.Security, objectID, methodID *ua.NodeID) ua.StatusCode {
	if o := s.Node(objectID); o != nil {
		if st := accessRestrictionsFor(ch, o); st != ua.StatusOK {
			return st
		}
	}
	methods := s.calledMethods(objectID, methodID)
	for _, m := range methods {
		if st := accessRestrictionsFor(ch, m); st != ua.StatusOK {
			return st
		}
	}
	return s.executable(methods)
}

// executable checks the Executable and UserExecutable Attributes of methods.
func (s *Server) executable(methods []*Node) ua.StatusCode {
	for _, m := range methods {
		if !m.mayExecute(ua.AttributeIDExecutable) {
			// Part 4 §5.12.2.4, Table 61.
			return ua.StatusBadNotExecutable
		}
	}
	for _, m := range methods {
		if !m.mayExecute(ua.AttributeIDUserExecutable) {
			// What Read tells (Part 3 §5.7).
			return ua.StatusBadUserAccessDenied
		}
	}
	return ua.StatusOK
}

// calledMethods returns the Method nodes that decide about a call: methodID and,
// where that is the Method of the ObjectType, the one that the Object has
// itself. "Independent of the methodId parameter, the RolePermissions are
// always verified with the Method Node that is the target of a HasComponent from
// the Node defined by objectId" (Part 4 §5.12.2.2).
func (s *Server) calledMethods(objectID, methodID *ua.NodeID) []*Node {
	m := s.Node(methodID)
	if m == nil {
		return nil
	}
	methods := []*Node{m}
	obj := s.Node(objectID)
	if obj == nil || hasComponent(obj, methodID) {
		return methods
	}
	name := m.BrowseName()
	for _, r := range obj.refsSnapshot() {
		if r == nil || !r.IsForward || r.ReferenceTypeID == nil || standardID(r.ReferenceTypeID) != id.HasComponent || r.NodeID == nil {
			continue
		}
		t := s.Node(r.NodeID.NodeID)
		if t == nil || t.NodeClass() != ua.NodeClassMethod {
			continue
		}
		if own := t.BrowseName(); own != nil && name != nil && *own == *name {
			methods = append(methods, t)
		}
	}
	return methods
}
