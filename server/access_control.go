// SPDX-License-Identifier: MIT

package server

import (
	"context"

	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// AccessController defines the interface for controlling access to server operations.
//
// Each method is called before the corresponding service executes. Return
// [ua.StatusOK] to allow the operation, or an appropriate status code
// (e.g., [ua.StatusBadUserAccessDenied]) to deny it.
//
// CheckRead is also asked for every data MonitoredItem: when it is created,
// when it is sampled and when its values are put into a Publish or Republish
// response, outside of a request and concurrently, also without
// [WithParallelSessions]. An item that it denies with
// [ua.StatusBadUserAccessDenied] or [ua.StatusBadNotReadable] is created and
// reports the status (Part 4 §5.13.2.1). The items report a change of what it
// answers with their next sample or Publish response; call
// [Server.ChangeNotification] for the node to have it reported at once. The
// server itself sees to it when the user, the roles or the channel of a
// session change.
//
// CheckBrowse is asked for the Node of a Browse, BrowseNext, Query or
// TranslateBrowsePathsToNodeIds and for the target of each Reference that
// these return or follow: the References to a Node it denies are left out
// (Part 3 §8.55, Browse). It is also asked for the Nodes that the Changes of
// ModelChangeEvents and SemanticChangeEvents name, when they are reported, sent
// and read from a history, and those it denies are left out.
//
// The server checks the AccessRestrictions and the RolePermissions of the
// nodes, their own or the DefaultRolePermissions of the namespace, itself,
// whatever the controller: "If this Attribute is available for a Node, then
// Client access to the Node shall be limited to the Permissions granted by this
// Attribute and any AccessLevels or AccessRestrictions that are set" (Part 3
// §5.2.9). An operation needs the RolePermissions, the AccessController and
// the [Guard]s to allow it: a controller narrows the access and never grants
// what the RolePermissions refuse. A node without RolePermissions is up to the
// controller.
//
// The [Session] parameter is the session of the request (nil without one):
// its SessionId, user identity and roles, for role-based or user-based
// access control.
//
// CheckRead and CheckWrite are asked for every Attribute, unless the
// controller is an [AttributeAccessController].
//
// A method returns ua.StatusOK to allow and a Bad status to refuse with it;
// another status refuses with Bad_UserAccessDenied. A refusal does not replace
// what the specification makes the result for every user: a node of a
// namespace of the server that does not exist, its AccessRestrictions, and its
// AccessLevel, WriteMask or Executable are checked before the controller is
// asked, after the RolePermissions. An operation it allows is not carried out
// when the session of the request was closed meanwhile (Bad_SessionClosed) or
// ctx ended (Bad_Shutdown); what the request did before stays done.
//
// Provide a custom implementation via [WithAccessController]. The default
// is [DefaultAccessController], which adds no checks of its own.
type AccessController interface {
	CheckRead(ctx context.Context, session *Session, nodeID *ua.NodeID) ua.StatusCode
	CheckWrite(ctx context.Context, session *Session, nodeID *ua.NodeID) ua.StatusCode
	CheckBrowse(ctx context.Context, session *Session, nodeID *ua.NodeID) ua.StatusCode
	CheckCall(ctx context.Context, session *Session, methodID *ua.NodeID) ua.StatusCode
}

// AttributeAccessController is an optional interface of an [AccessController]
// that tells the Attributes apart. The Read, Write and Query services and the
// MonitoredItems ask it instead of CheckRead and CheckWrite for the Attributes
// other than the Value, for which a permission of their own decides (Part 3
// §8.55); CheckRead and CheckWrite are asked for the Value, the history of a
// node (but see [HistoryAccessController]) and the changes that are no Write. [RBACAccessController.Attributes] is
// one that a controller with an RBACAccessController can ask.
type AttributeAccessController interface {
	CheckReadAttribute(ctx context.Context, session *Session, nodeID *ua.NodeID, attributeID ua.AttributeID) ua.StatusCode
	CheckWriteAttribute(ctx context.Context, session *Session, nodeID *ua.NodeID, attributeID ua.AttributeID) ua.StatusCode
}

// HistoryAccessController is an optional interface of an [AccessController] that
// tells the permissions for the history of a node apart (Part 3 §8.55). The
// server asks it instead of CheckRead and CheckWrite for a HistoryRead and a
// HistoryUpdate, the latter once for each permission that the update needs:
// [ua.PermissionTypeInsertHistory], [ua.PermissionTypeModifyHistory] or
// [ua.PermissionTypeDeleteHistory]. [RBACAccessController.History] is one that a
// controller with an RBACAccessController can ask.
//
// An [RBACAccessController], an [AttributeAccessController] and a
// HistoryAccessController are also asked, CheckRead, CheckWrite and CheckCall
// included, for the UserWriteMask, UserAccessLevel and UserExecutable that a
// session reads: they have the bits that the session has the permission for.
type HistoryAccessController interface {
	CheckReadHistory(ctx context.Context, session *Session, nodeID *ua.NodeID) ua.StatusCode
	CheckUpdateHistory(ctx context.Context, session *Session, nodeID *ua.NodeID, permission ua.PermissionType) ua.StatusCode
}

// MethodAccessController is an optional interface of an [AccessController] that
// is also asked for the Object or ObjectType of a Call, on which the
// permission Call counts, too (Part 3 §8.55). The server asks it once
// CheckCall allowed the Method: both have to allow the call. methodID is the
// Method after the InstanceDeclaration of a client's request was replaced by the
// Method of the Object (Part 4 §5.12.2.2).
type MethodAccessController interface {
	CheckCallMethod(ctx context.Context, session *Session, objectID, methodID *ua.NodeID) ua.StatusCode
}

// DefaultAccessController allows every operation that the RolePermissions and
// the AccessRestrictions of the nodes, the Attributes AccessLevel, WriteMask and
// Executable and the [Guard]s allow. It is used when no custom
// [AccessController] is configured.
type DefaultAccessController struct{}

// isPermissive marks the controller, also a type that embeds it.
func (DefaultAccessController) isPermissive() bool { return true }

func (DefaultAccessController) CheckRead(_ context.Context, _ *Session, _ *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

func (DefaultAccessController) CheckWrite(_ context.Context, _ *Session, _ *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

func (DefaultAccessController) CheckBrowse(_ context.Context, _ *Session, _ *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

func (DefaultAccessController) CheckCall(_ context.Context, _ *Session, _ *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

// WithAccessController sets a custom access controller on the server.
func WithAccessController(ac AccessController) Option {
	return func(s *serverConfig) error {
		s.accessController = ac
		return nil
	}
}

// checkAccessRestrictions verifies that the secure channel meets the
// AccessRestrictions defined on the given node. It returns ua.StatusOK if the
// restrictions are satisfied, or an appropriate Bad status code otherwise.
//
// The OPC UA spec (Part 3 §5.2.11) defines AccessRestrictions as a bitmask:
//   - SigningRequired (1): the channel must use at least MessageSecurityModeSign.
//   - EncryptionRequired (2): the channel must encrypt all messages (Part 3 §8.56).
//   - SessionRequired (4): a session must be active (currently always true for us).
func (s *Server) checkAccessRestrictions(sc *uasc.SecureChannel, n *Node) ua.StatusCode {
	return accessRestrictionsFor(s.securityOf(sc), n)
}

// accessRestrictionsFor is checkAccessRestrictions for a channel with the
// security ch. A node without AccessRestrictions of its own has the
// DefaultAccessRestrictions of its namespace (Part 3 §5.2.11; see
// [Server.SetNamespaceDefaults]).
func accessRestrictionsFor(ch channelsec.Security, n *Node) ua.StatusCode {
	ar := effectiveAccessRestrictions(n)
	if ar == ua.AccessRestrictionTypeNone {
		return ua.StatusOK
	}
	return restrictionsMet(ar, ch)
}

// restrictionsMet checks the AccessRestrictions ar against a channel with the
// security ch: EncryptionRequired needs "a SecureChannel which encrypts all
// messages", SigningRequired one "which digitally signs all messages" (Part 3
// §8.56). The mode tells the latter ("SIGN: All messages are signed but not
// encrypted", Part 4 §7.20). Over opc.https that is an interpretation: its mode is Sign
// (Part 6 §7.4.1), but only the session handshake is signed, and TLS protects the
// integrity of the messages. The policy None, with the mode None, does not count
// as signed there.
func restrictionsMet(ar ua.AccessRestrictionType, ch channelsec.Security) ua.StatusCode {
	if ar&ua.AccessRestrictionTypeEncryptionRequired != 0 && !ch.Encrypted() {
		return ua.StatusBadSecurityModeInsufficient
	}
	if ar&ua.AccessRestrictionTypeSigningRequired != 0 && ch.Mode < ua.MessageSecurityModeSign {
		return ua.StatusBadSecurityModeInsufficient
	}
	return ua.StatusOK
}

// checkAccessRestrictionsForBrowse is like checkAccessRestrictions but only
// enforces restrictions when the ApplyRestrictionsToBrowse bit (8) is set.
// Per OPC UA Part 3 §5.2.11, access restrictions do not apply to Browse
// operations unless this bit is present.
func (s *Server) checkAccessRestrictionsForBrowse(sc *uasc.SecureChannel, n *Node) ua.StatusCode {
	if effectiveAccessRestrictions(n)&ua.AccessRestrictionTypeApplyRestrictionsToBrowse == 0 {
		return ua.StatusOK
	}
	return s.checkAccessRestrictions(sc, n)
}

// RoleMapper resolves the roles for the identity token of a session, for
// example Operator for some user names. The server calls it when a session is
// activated and when the identity of a session expires, and grants the
// session the roles it returns, the managed RoleSet ([WithRoleManagement])
// those whose rules the session complies with, each once.
//
// The roles that follow from the authentication of the session are assigned
// by the server (OPC 10000-3 §4.9.1, OPC 10000-18 §4.3), and a RoleMapper
// need not return them: Anonymous to every session, AuthenticatedUser to one
// whose user was authenticated, and TrustedApplication to one with a trusted
// application certificate on a channel that is at least signed. A RoleMapper
// cannot withhold them, and the AuthenticatedUser or TrustedApplication role
// that it returns for a session that does not meet the condition is ignored.
//
// So the Anonymous role is no proof that a session is anonymous; its
// permissions are the least that every session has. See [Session.Identity].
type RoleMapper func(token ua.IdentityToken) []*ua.NodeID

// DefaultRoleMapper maps every token to the Anonymous role and the tokens of
// users, all but an anonymous one, to AuthenticatedUser as well.
func DefaultRoleMapper(token ua.IdentityToken) []*ua.NodeID {
	return (&roleFacts{anonymous: tokenTypeOf(token) == ua.UserTokenTypeAnonymous}).mandatoryRoles()
}

// WithRoleMapper sets the [RoleMapper], which grants the sessions roles in
// addition to those that the server assigns.
func WithRoleMapper(rm RoleMapper) Option {
	return func(s *serverConfig) error {
		s.roleMapper = rm
		return nil
	}
}

// RBACAccessController enforces OPC UA role-based access control by checking the
// node's RolePermissions against the session's assigned roles.
//
// For each operation, it looks up the target node, retrieves its rolePermissions,
// and verifies that at least one of the session's roles has the required permission.
// A node without RolePermissions is checked against the DefaultRolePermissions
// of its namespace (Part 3 §4.9.3, §5.2.9; see [Server.SetNamespaceDefaults]).
// If neither is defined, the operation is allowed. The server checks the
// RolePermissions of the nodes of its address space under every
// [AccessController]; an RBACAccessController also checks the changes of Nodes
// and References strictly ([RBACAccessController.CheckAddNodes]) and is an
// [EventAccessController] and a [HistoryAccessController].
//
// The Value needs the Read and Write permissions, the other Attributes those
// of [RBACAccessController.Attributes] and the history those of
// [RBACAccessController.History]. A type that embeds an
// RBACAccessController is asked CheckRead and CheckWrite, which it may
// override, for all Attributes and the history, and the embedded one then has to
// allow the Attribute or the history as well. A type with the methods of an
// [AttributeAccessController] or a [HistoryAccessController] of its own is asked
// those instead.
type RBACAccessController struct {
	srv *Server
}

// NewRBACAccessController creates an RBAC access controller bound to the given server.
func NewRBACAccessController(srv *Server) *RBACAccessController {
	return &RBACAccessController{srv: srv}
}

// rbac returns ac, also of a type that embeds it.
func (ac *RBACAccessController) rbac() *RBACAccessController { return ac }

func (ac *RBACAccessController) CheckRead(ctx context.Context, sess *Session, nodeID *ua.NodeID) ua.StatusCode {
	return ac.checkPermission(sess, nodeID, ua.PermissionTypeRead)
}

func (ac *RBACAccessController) CheckWrite(ctx context.Context, sess *Session, nodeID *ua.NodeID) ua.StatusCode {
	return ac.checkPermission(sess, nodeID, ua.PermissionTypeWrite)
}

// Attributes returns the checks of the Attributes by their permissions (Part 3
// §8.55). A Client reads the RolePermissions with the ReadRolePermissions
// permission, the Value with Read and the others with Browse. It writes the
// RolePermissions with WriteRolePermissions, Historizing with
// WriteHistorizing, the Value with Write and the others with WriteAttribute.
func (ac *RBACAccessController) Attributes() AttributeAccessController {
	return rbacAttributes{ac}
}

type rbacAttributes struct{ ac *RBACAccessController }

// CheckReadAttribute implements AttributeAccessController. "Browse: The Client
// is allowed to see the references to and from the Node. This implies that the
// Client is able to Read to Attributes other than the Value or the
// RolePermissions Attribute" (Part 3 §8.55).
func (a rbacAttributes) CheckReadAttribute(_ context.Context, sess *Session, nodeID *ua.NodeID, attr ua.AttributeID) ua.StatusCode {
	return a.ac.checkPermission(sess, nodeID, readPermission(attr))
}

// CheckWriteAttribute implements AttributeAccessController. "WriteAttribute:
// The Client is allowed to write to Attributes other than the Value,
// Historizing or RolePermissions Attribute" (Part 3 §8.55).
func (a rbacAttributes) CheckWriteAttribute(_ context.Context, sess *Session, nodeID *ua.NodeID, attr ua.AttributeID) ua.StatusCode {
	return a.ac.checkPermission(sess, nodeID, writePermission(attr))
}

// History returns the checks of the history of a node by their permissions (Part
// 3 §8.55): ReadHistory, InsertHistory, ModifyHistory and DeleteHistory.
func (ac *RBACAccessController) History() HistoryAccessController {
	return rbacHistory{ac}
}

type rbacHistory struct{ ac *RBACAccessController }

// CheckReadHistory implements HistoryAccessController. "ReadHistory: The Client
// is allowed to read the history associated with a Node" (Part 3 §8.55).
func (h rbacHistory) CheckReadHistory(_ context.Context, sess *Session, nodeID *ua.NodeID) ua.StatusCode {
	return h.ac.checkPermission(sess, nodeID, ua.PermissionTypeReadHistory)
}

// CheckUpdateHistory implements HistoryAccessController.
func (h rbacHistory) CheckUpdateHistory(_ context.Context, sess *Session, nodeID *ua.NodeID, permission ua.PermissionType) ua.StatusCode {
	return h.ac.checkPermission(sess, nodeID, permission)
}

func (ac *RBACAccessController) CheckBrowse(ctx context.Context, sess *Session, nodeID *ua.NodeID) ua.StatusCode {
	return ac.checkPermission(sess, nodeID, ua.PermissionTypeBrowse)
}

func (ac *RBACAccessController) CheckCall(ctx context.Context, sess *Session, nodeID *ua.NodeID) ua.StatusCode {
	return ac.checkPermission(sess, nodeID, ua.PermissionTypeCall)
}

// CheckCallMethod implements MethodAccessController: "The Client is allowed to
// call the Method if this bit is set on the Object or ObjectType Node passed in
// the Call request and the Method Instance associated with that Object or
// ObjectType" (Part 3 §8.55, Call).
func (ac *RBACAccessController) CheckCallMethod(_ context.Context, sess *Session, objectID, methodID *ua.NodeID) ua.StatusCode {
	return ac.srv.checkCallPermission(sess.internal(), objectID, methodID)
}

func (ac *RBACAccessController) checkPermission(sess *Session, nodeID *ua.NodeID, required ua.PermissionType) ua.StatusCode {
	return ac.srv.checkRolePermission(sess.internal(), nodeID, required)
}

// checkRolePermission checks the RolePermissions of the node nodeID, its own or
// the defaults of its namespace, for the permission required: "If the bits
// corresponding to current operation are set, then the operation can proceed. If
// they are not set the Server returns Bad_UserAccessDenied" (Part 3 §4.9.3). A
// node without any, or that does not exist, allows the operation.
func (s *Server) checkRolePermission(sess *session, nodeID *ua.NodeID, required ua.PermissionType) ua.StatusCode {
	n := s.Node(nodeID)
	if n == nil {
		return ua.StatusOK
	}
	for _, perms := range s.effectiveRolePermissions(n) {
		if !grants(sess, perms, required) {
			return ua.StatusBadUserAccessDenied
		}
	}
	return ua.StatusOK
}

// readPermission returns the permission to read the Attribute attr (Part 3
// §8.55).
func readPermission(attr ua.AttributeID) ua.PermissionType {
	switch attr {
	case ua.AttributeIDValue:
		return ua.PermissionTypeRead
	case ua.AttributeIDRolePermissions:
		return ua.PermissionTypeReadRolePermissions
	default:
		return ua.PermissionTypeBrowse
	}
}

// writePermission returns the permission to write the Attribute attr (Part 3
// §8.55).
func writePermission(attr ua.AttributeID) ua.PermissionType {
	switch attr {
	case ua.AttributeIDValue:
		return ua.PermissionTypeWrite
	case ua.AttributeIDHistorizing:
		return ua.PermissionTypeWriteHistorizing
	case ua.AttributeIDRolePermissions:
		return ua.PermissionTypeWriteRolePermissions
	default:
		return ua.PermissionTypeWriteAttribute
	}
}

// grants reports whether perms grant a role of sess the permission required.
func grants(sess *session, perms []*ua.RolePermissionType, required ua.PermissionType) bool {
	roles := sessionRoles(sess)
	for _, rp := range perms {
		for _, role := range roles {
			if rp.RoleID != nil && rp.RoleID.Equal(role) && rp.Permissions&required != 0 {
				return true
			}
		}
	}
	return false
}

// checkMonitorRead authorizes a monitored item: the diagnostics rules and the
// AccessRestrictions of the node for every item and, for a data item, what
// the AccessController tells of a Read, so that a subscription delivers only
// values Read would return. It is asked when the item is created and, for a
// data item, whenever it is sampled or reported; see monitored_item_access.go
// for what becomes of the status. Which events an event item delivers is
// decided for each of them (mayReceive). The AccessRestrictions and, for a
// value, the AccessLevel come before a decision point of the application,
// whose refusal does not replace Bad_SecurityModeInsufficient or
// Bad_NotReadable.
func (s *Server) checkMonitorRead(ctx context.Context, sc *uasc.SecureChannel, sess *session, rv *ua.ReadValueID) ua.StatusCode {
	if rv == nil || rv.AttributeID == ua.AttributeIDEventNotifier {
		var nid *ua.NodeID
		if rv != nil {
			nid = rv.NodeID
		}
		if st := s.diag.checkRead(sess, nid); st != ua.StatusOK || nid == nil {
			return st
		}
		return s.restrictionsOf(s.requestSecurity(sess, sc), nid)
	}
	var pre mandated
	if s.asksApplication() {
		pre = func() ua.StatusCode { return s.monitorMandated(sc, sess, rv) }
	}
	ctx = s.withServiceCheck(ctx, func() ua.StatusCode { return s.monitorStatus(sc, sess, rv) })
	if st := s.checkReadAttributeAfter(ctx, sess, rv.NodeID, rv.AttributeID, pre); st != ua.StatusOK {
		return st
	}
	return s.restrictionsOf(s.requestSecurity(sess, sc), rv.NodeID)
}

// monitorMandated is mandated for a data item of rv: the AccessRestrictions
// of the node and, for a value, its AccessLevel (Bad_NotReadable).
func (s *Server) monitorMandated(sc *uasc.SecureChannel, sess *session, rv *ua.ReadValueID) ua.StatusCode {
	if st := s.restrictionsOf(s.requestSecurity(sess, sc), rv.NodeID); st != ua.StatusOK {
		return st
	}
	if rv.AttributeID != ua.AttributeIDValue {
		return ua.StatusOK
	}
	n := s.Node(rv.NodeID)
	if _, ok := n.nodeNamespace(); !ok {
		return ua.StatusOK
	}
	return accessLevelMandated(n, ua.AccessLevelTypeCurrentRead)
}

// checkNodeRestrictions is checkAccessRestrictions of the node nid.
func (s *Server) checkNodeRestrictions(sc *uasc.SecureChannel, nid *ua.NodeID) ua.StatusCode {
	return s.restrictionsOf(s.securityOf(sc), nid)
}

// restrictionsOf checks the AccessRestrictions of the node nid for a channel
// with the security ch.
func (s *Server) restrictionsOf(ch channelsec.Security, nid *ua.NodeID) ua.StatusCode {
	if n := s.Node(nid); n != nil {
		return accessRestrictionsFor(ch, n)
	}
	return ua.StatusOK
}

// CheckAddNodes allows AddNodes where the DefaultRolePermissions of the
// namespace of the new Node grant one of the session's roles the AddNode
// permission, the only RolePermissions that it is used in, and the parent
// grants the AddReference permission for the Reference to the new Node (Part 3
// §8.55). Unlike the other checks of the RBACAccessController, node management
// needs an explicit permission: a namespace without DefaultRolePermissions, a
// parent without RolePermissions, or no parent, refuses it.
func (ac *RBACAccessController) CheckAddNodes(_ context.Context, sess *Session, item *ua.AddNodesItem) ua.StatusCode {
	if item == nil || item.ParentNodeID == nil || ac.srv.Node(item.ParentNodeID.NodeID) == nil {
		return ua.StatusBadUserAccessDenied
	}
	e, ok := ac.srv.resolve(item.RequestedNewNodeID)
	if !ok || isNullNodeID(expandedLocal(e)) {
		return ua.StatusBadUserAccessDenied
	}
	d := ac.srv.namespaceDefaults(e.NodeID.Namespace())
	if d == nil || !grants(sess.internal(), d.RolePermissions, ua.PermissionTypeAddNode) {
		return ua.StatusBadUserAccessDenied
	}
	return ac.checkExplicitPermission(sess, item.ParentNodeID.NodeID, ua.PermissionTypeAddReference)
}

// CheckDeleteNodes allows DeleteNodes of a node whose RolePermissions grant
// the DeleteNode permission.
func (ac *RBACAccessController) CheckDeleteNodes(_ context.Context, sess *Session, item *ua.DeleteNodesItem) ua.StatusCode {
	if item == nil {
		return ua.StatusBadUserAccessDenied
	}
	return ac.checkExplicitPermission(sess, item.NodeID, ua.PermissionTypeDeleteNode)
}

// CheckAddReferences allows AddReferences from a source node whose
// RolePermissions grant the AddReference permission.
func (ac *RBACAccessController) CheckAddReferences(_ context.Context, sess *Session, item *ua.AddReferencesItem) ua.StatusCode {
	if item == nil {
		return ua.StatusBadUserAccessDenied
	}
	return ac.checkExplicitPermission(sess, item.SourceNodeID, ua.PermissionTypeAddReference)
}

// CheckDeleteReferences allows DeleteReferences from a source node whose
// RolePermissions grant the RemoveReference permission.
func (ac *RBACAccessController) CheckDeleteReferences(_ context.Context, sess *Session, item *ua.DeleteReferencesItem) ua.StatusCode {
	if item == nil {
		return ua.StatusBadUserAccessDenied
	}
	return ac.checkExplicitPermission(sess, item.SourceNodeID, ua.PermissionTypeRemoveReference)
}

// checkExplicitPermission is checkPermission for operations that need the
// permission to be granted: a node without RolePermissions, and without
// DefaultRolePermissions of its namespace, refuses them. A node that does
// not exist is left to the service, which refuses the operation with the
// status of an unknown node.
func (ac *RBACAccessController) checkExplicitPermission(sess *Session, nodeID *ua.NodeID, required ua.PermissionType) ua.StatusCode {
	if nodeID == nil {
		return ua.StatusOK
	}
	n := ac.srv.Node(nodeID)
	if n == nil {
		return ua.StatusOK
	}
	if len(ac.srv.effectiveRolePermissions(n)) == 0 {
		return ua.StatusBadUserAccessDenied
	}
	return ac.checkPermission(sess, nodeID, required)
}
