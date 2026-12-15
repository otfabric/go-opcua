// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// The RoleSet Methods (OPC 10000-18 §4.2.2, §4.2.3, §4.4.5 to §4.4.10).
//
// "The Client shall use an encrypted channel and shall provide user
// credentials with administrator rights like SecurityAdmin Role when
// invoking this Method": a call without a session, or without the
// SecurityAdmin role (or what RoleManagement.Authorizer allows), is refused
// with Bad_UserAccessDenied, one on a channel that is not encrypted
// with Bad_SecurityModeInsufficient. The Methods of namespace 0 also have
// the AccessRestrictions SigningRequired and EncryptionRequired, which the
// Call service checks first.

// authorizeSession checks a session that changes the roles through method:
// a session on an encrypted channel (Part 18 §4.4.1) with the SecurityAdmin role, or
// what the Authorizer allows.
func (rs *RoleSet) authorizeSession(ctx context.Context, sess *session, method string) (*roleCaller, ua.StatusCode) {
	if sess == nil {
		return nil, ua.StatusBadUserAccessDenied
	}
	ctx = rs.s.withMethodCaller(ctx, sess, sess.channel.Load())
	c, _ := callerOf(ctx)
	return &roleCaller{sess: sess, roles: c.Roles}, rs.authorize(ctx, c, method)
}

// roleCaller is the session that a change of the RoleSet is made for.
type roleCaller struct {
	sess *session // nil: closed
	// roles are the Roles it was authorized with.
	roles []*ua.NodeID
}

// mayChangeLocked checks, with the gate held, that by may still change the RoleSet: its
// session is open, and has the SecurityAdmin role, or the Roles that the Authorizer
// was asked about, by the configuration of the roles at the time. by is nil for the
// application.
func (rs *RoleSet) mayChangeLocked(by *roleCaller) error {
	if by == nil {
		return nil
	}
	if !rs.s.sb.has(by.sess) {
		return ua.StatusBadSessionClosed
	}
	by.sess.rolesMu.RLock()
	roles := by.sess.roles
	if f := by.sess.roleFacts; f != nil {
		roles = rs.s.grantedRoles(by.sess.mappedRoles, f)
	}
	by.sess.rolesMu.RUnlock()
	if rs.authorizer == nil && !slices.ContainsFunc(roles, ua.RoleSecurityAdmin.NodeID().Equal) ||
		rs.authorizer != nil && !sameRoles(roles, by.roles) {
		return ua.StatusBadUserAccessDenied
	}
	return nil
}

// authorize checks the caller of a RoleSet Method.
func (rs *RoleSet) authorize(ctx context.Context, c *MethodCaller, method string) ua.StatusCode {
	if c == nil || c.SessionID == nil {
		return ua.StatusBadUserAccessDenied
	}
	if !channelsec.Encrypted(ctx, c.SecurityMode) {
		return ua.StatusBadSecurityModeInsufficient
	}
	if a := rs.authorizer; a != nil {
		return authorizedBy(ctx, method, decided(a(ctx, c.clone(), method)))
	}
	admin := ua.RoleSecurityAdmin.NodeID()
	if !slices.ContainsFunc(c.Roles, func(r *ua.NodeID) bool { return r.Equal(admin) }) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// roleCall is the implementation of a RoleSet Method, called by a session: the
// output arguments and the result.
type roleCall func(ctx context.Context, by *roleCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode)

// handler wraps a RoleSet Method with authorize and the audit event of the
// call.
func (rs *RoleSet) handler(name string, f roleCall) MethodHandler {
	return func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		c, _ := callerOf(ctx)
		out, sc := []*ua.Variant(nil), rs.authorize(ctx, c, name)
		if sc == ua.StatusOK {
			out, sc = f(ctx, &roleCaller{sess: rs.s.sb.byID(c.SessionID), roles: c.Roles}, args)
		}
		rs.audit(ctx, name, object, method, args, out, sc)
		return out, sc
	}
}

// register serves the Method name of object with h, and reports the audit
// events of the calls that the Call service refuses.
func (rs *RoleSet) register(object, method *ua.NodeID, name string, h MethodHandler) {
	rs.s.registerModuleMethod(object, method, h)
	rs.s.AuditRefusedCalls(object, method, func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant, sc ua.StatusCode) {
		rs.audit(ctx, name, object, method, args, nil, sc)
	})
}

// audit reports the audit event of a call with auditing on: a change of a
// role by one of its Methods a RoleMappingRuleChangedAuditEventType event,
// "raised when the AddIdentity, RemoveIdentity, AddApplication,
// RemoveApplication, AddEndpoint or RemoveEndpoint Method causes an update
// to a Role" (OPC 10000-18 §4.5); AddRole, RemoveRole and the calls that
// change nothing an AuditUpdateMethodEventType event (Part 5 §6.4.27).
func (rs *RoleSet) audit(ctx context.Context, name string, object, method *ua.NodeID, args, out []*ua.Variant, sc ua.StatusCode) {
	s := rs.s
	if !s.auditing.Load() {
		return
	}
	auditType := uint32(id.AuditUpdateMethodEventType)
	if sc == ua.StatusOK && name != "AddRole" && name != "RemoveRole" {
		auditType = id.RoleMappingRuleChangedAuditEventType
	}
	subject := object.String()
	if n := s.Node(object); n != nil && n.BrowseName() != nil {
		subject = n.BrowseName().Name
	}
	ev := s.methodAuditEvent(ctx, auditType, method, object, subject, args, out, sc)
	// The Methods of an added role have String NodeIds, whose names
	// methodAuditEvent cannot look up.
	msg := name + " of " + subject
	if isBad(sc) {
		msg += ": " + sc.Error()
	}
	ev.Message = ua.NewLocalizedTextWithLocale(msg, "en")
	s.emitAudit(ev)
}

// roleMethod returns the handler of the Method name of the role r, nil for
// a name that is no Method of RoleType.
func (rs *RoleSet) roleMethod(r *managedRole, name string) MethodHandler {
	role := r.id
	var f roleCall
	switch name {
	case "AddIdentity":
		f = func(ctx context.Context, by *roleCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			in, sc := unpackArguments[uamethod.RoleTypeAddIdentityInput](ctx, uamethod.RoleTypeAddIdentity, args)
			if sc != ua.StatusOK {
				return nil, sc
			}
			return nil, methodargs.OutOfRange(ctx, roleStatus(rs.addIdentity(by, role, in.Rule)), uamethod.RoleTypeAddIdentity, "Rule")
		}
	case "RemoveIdentity":
		f = func(ctx context.Context, by *roleCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			// A null rule is one that "does not exist" (§4.4.6).
			in, sc := unpackArguments[uamethod.RoleTypeRemoveIdentityInput](ctx, uamethod.RoleTypeRemoveIdentity, args, "Rule")
			if sc != ua.StatusOK {
				return nil, sc
			}
			return nil, roleStatus(rs.removeIdentity(by, role, in.Rule))
		}
	case "AddApplication":
		f = func(ctx context.Context, by *roleCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			in, sc := unpackArguments[uamethod.RoleTypeAddApplicationInput](ctx, uamethod.RoleTypeAddApplication, args)
			if sc != ua.StatusOK {
				return nil, sc
			}
			return nil, methodargs.OutOfRange(ctx, roleStatus(rs.addApplication(by, role, in.ApplicationURI)), uamethod.RoleTypeAddApplication, "ApplicationUri")
		}
	case "RemoveApplication":
		f = func(ctx context.Context, by *roleCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			in, sc := unpackArguments[uamethod.RoleTypeRemoveApplicationInput](ctx, uamethod.RoleTypeRemoveApplication, args)
			if sc != ua.StatusOK {
				return nil, sc
			}
			return nil, roleStatus(rs.removeApplication(by, role, in.ApplicationURI))
		}
	case "AddEndpoint":
		f = func(ctx context.Context, by *roleCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			in, sc := unpackArguments[uamethod.RoleTypeAddEndpointInput](ctx, uamethod.RoleTypeAddEndpoint, args)
			if sc != ua.StatusOK {
				return nil, sc
			}
			return nil, methodargs.OutOfRange(ctx, roleStatus(rs.addEndpoint(by, role, in.Endpoint)), uamethod.RoleTypeAddEndpoint, "Endpoint")
		}
	case "RemoveEndpoint":
		f = func(ctx context.Context, by *roleCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			// A null Endpoint is one that is not assigned (§4.4.10).
			in, sc := unpackArguments[uamethod.RoleTypeRemoveEndpointInput](ctx, uamethod.RoleTypeRemoveEndpoint, args, "Endpoint")
			if sc != ua.StatusOK {
				return nil, sc
			}
			return nil, roleStatus(rs.removeEndpoint(by, role, in.Endpoint))
		}
	default:
		return nil
	}
	return rs.handler(name, f)
}

// callAddRole implements AddRole (OPC 10000-18 §4.2.2).
func (rs *RoleSet) callAddRole(ctx context.Context, by *roleCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.RoleSetTypeAddRoleInput](ctx, uamethod.RoleSetTypeAddRole, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	nid, err := rs.addRole(by, in.RoleName, in.NamespaceURI)
	if err != nil {
		// "The RoleName or NamespaceUri is not valid." A name of the OPC UA
		// namespace is one of the well-known roles.
		arg := "NamespaceUri"
		if !validRoleName(in.RoleName) || in.NamespaceURI == uaNamespaceURI {
			arg = "RoleName"
		}
		return nil, methodargs.OutOfRange(ctx, roleStatus(err), uamethod.RoleSetTypeAddRole, arg)
	}
	return (&uamethod.RoleSetTypeAddRoleOutput{RoleNodeID: nid}).Pack(), ua.StatusOK
}

// callRemoveRole implements RemoveRole (OPC 10000-18 §4.2.3).
func (rs *RoleSet) callRemoveRole(ctx context.Context, by *roleCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.RoleSetTypeRemoveRoleInput](ctx, uamethod.RoleSetTypeRemoveRole, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	return nil, roleStatus(rs.removeRole(by, in.RoleNodeID))
}
