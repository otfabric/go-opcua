// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// methodObjects is a server with two Objects that share a Method, the one of
// their ObjectType.
type methodObjects struct {
	srv        *Server
	ns         *NodeNameSpace
	a, b, m    *Node
	objectType *Node
}

func newMethodObjects(t *testing.T) *methodObjects {
	t.Helper()
	f := &methodObjects{srv: newTestServer()}
	f.ns = NewNodeNameSpace(f.srv, "urn:test:calls")
	node := func(name string, class ua.NodeClass) *Node {
		n := NewNode(ua.NewStringNodeID(f.ns.ID(), name), Attributes{
			ua.AttributeIDNodeClass:  DataValueFromValue(uint32(class)),
			ua.AttributeIDBrowseName: DataValueFromValue(&ua.QualifiedName{NamespaceIndex: f.ns.ID(), Name: name}),
		}, nil, nil)
		return f.ns.AddNode(n)
	}
	f.objectType, f.m = node("type", ua.NodeClassObjectType), node("start", ua.NodeClassMethod)
	f.objectType.AddRef(f.m, id.HasComponent, true)
	f.a, f.b = node("a", ua.NodeClassObject), node("b", ua.NodeClassObject)
	for _, o := range []*Node{f.a, f.b} {
		o.AddRef(f.objectType, id.HasTypeDefinition, true)
		f.srv.RegisterMethod(o.ID(), f.m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return nil, ua.StatusOK
		})
	}
	return f
}

func (f *methodObjects) call(t *testing.T, mode ua.MessageSecurityMode, sess *session, o, m *Node) ua.StatusCode {
	t.Helper()
	hdr := reqHeader()
	if sess != nil {
		hdr.AuthenticationToken = sess.AuthTokenID
	}
	var sc *uasc.SecureChannel
	if mode != ua.MessageSecurityModeNone {
		sc = uasc.NewCryptoChannel(&uasc.Config{SecurityMode: mode, SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256})
	}
	resp, err := (&MethodService{srv: f.srv}).Call(context.Background(), sc, &ua.CallRequest{
		RequestHeader: hdr, MethodsToCall: []*ua.CallMethodRequest{{ObjectID: o.ID(), MethodID: m.ID()}},
	}, 1)
	require.NoError(t, err)
	return resp.(*ua.CallResponse).Results[0].StatusCode
}

func (f *methodObjects) session(roles ...ua.WellKnownRole) *session {
	s := f.srv.sb.NewSession()
	for _, r := range roles {
		s.roles = append(s.roles, r.NodeID())
	}
	return s
}

// TestCall_UnauthenticatedChannel: TLS of opc.https counts for the AccessRestrictions
// of a Call once the session is activated on the channel (Part 6 §7.4.1).
func TestCall_UnauthenticatedChannel(t *testing.T) {
	f := newMethodObjects(t)
	sess, sc := httpsSession(t, f.srv)
	require.NoError(t, f.a.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(ua.AccessRestrictionTypeEncryptionRequired))))
	status := func() ua.StatusCode {
		resp, err := (&MethodService{srv: f.srv}).Call(context.Background(), sc, &ua.CallRequest{
			RequestHeader: &ua.RequestHeader{AuthenticationToken: sess.AuthTokenID},
			MethodsToCall: []*ua.CallMethodRequest{{ObjectID: f.a.ID(), MethodID: f.m.ID()}},
		}, 1)
		require.NoError(t, err)
		return resp.(*ua.CallResponse).Results[0].StatusCode
	}
	require.Equal(t, ua.StatusOK, status())
	sess.activated.Store(false)
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, status())
}

// httpsSession returns an activated session and the channel of opc.https that it
// is bound to, of a policy that SignAndEncrypt is enabled for.
func httpsSession(t *testing.T, srv *Server) (*session, *uasc.SecureChannel) {
	t.Helper()
	const policy = ua.SecurityPolicyURIBasic256Sha256
	srv.cfg.enabledSec = []security{{policy, ua.MessageSecurityModeSign}, {policy, ua.MessageSecurityModeSignAndEncrypt}}
	v := newVirtualChannels(srv, srv.httpsModes())
	cleanup.Register(t, v.close)
	sess, sc := srv.sb.NewSession(), v.channels[policy].sc
	sess.channel.Store(sc)
	sess.activated.Store(true)
	return sess, sc
}

// grantOnly gives n RolePermissions for one role.
func grantOnly(t *testing.T, n *Node, role ua.WellKnownRole, p ua.PermissionType) {
	t.Helper()
	require.NoError(t, n.SetAttribute(ua.AttributeIDRolePermissions, &ua.DataValue{Value: ua.MustVariant([]*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.RolePermissionType{RoleID: role.NodeID(), Permissions: p})})}))
}

// TestCall_ObjectPermission: the permission Call counts on the Object of the
// Call and on the Method (Part 3 §8.55).
//
// Regression: it was the one of the Method only.
func TestCall_ObjectPermission(t *testing.T) {
	f := newMethodObjects(t)
	f.srv.cfg.accessController = NewRBACAccessController(f.srv)
	anonymous, operator := f.session(ua.RoleAnonymous), f.session(ua.RoleAnonymous, ua.RoleOperator)
	none := ua.MessageSecurityModeNone

	// Nothing is configured: what was callable stays callable.
	require.Equal(t, ua.StatusOK, f.call(t, none, anonymous, f.b, f.m))

	grantOnly(t, f.m, ua.RoleAnonymous, ua.PermissionTypeCall)
	grantOnly(t, f.b, ua.RoleOperator, ua.PermissionTypeCall)
	require.Equal(t, ua.StatusOK, f.call(t, none, anonymous, f.a, f.m))
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, anonymous, f.b, f.m))
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, nil, f.b, f.m))
	require.Equal(t, ua.StatusOK, f.call(t, none, operator, f.b, f.m))

	// Another permission of the Object is not enough.
	grantOnly(t, f.b, ua.RoleOperator, ^ua.PermissionTypeCall)
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, operator, f.b, f.m))
	// The Method alone refuses, too.
	grantOnly(t, f.b, ua.RoleAnonymous, ua.PermissionTypeCall)
	grantOnly(t, f.m, ua.RoleOperator, ua.PermissionTypeCall)
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, anonymous, f.b, f.m))
	require.Equal(t, ua.StatusOK, f.call(t, none, operator, f.b, f.m))
}

// TestCall_MethodOfTheObject: "Independent of the methodId parameter, the
// RolePermissions are always verified with the Method Node that is the target of
// a HasComponent from the Node defined by objectId" (Part 4 §5.12.2.2).
func TestCall_MethodOfTheObject(t *testing.T) {
	f := newMethodObjects(t)
	f.srv.cfg.accessController = NewRBACAccessController(f.srv)
	operator := f.session(ua.RoleOperator)
	own := f.ns.AddNode(NewNode(ua.NewStringNodeID(f.ns.ID(), "b.start"), Attributes{
		ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassMethod)),
		ua.AttributeIDBrowseName: DataValueFromValue(f.m.BrowseName()),
	}, nil, nil))
	other := f.ns.AddNewVariableStringNode("variable", int32(1)) // no Method
	require.NoError(t, other.SetAttribute(ua.AttributeIDBrowseName, DataValueFromValue(f.m.BrowseName())))
	f.b.AddRef(other, id.HasComponent, true)
	f.b.AddRef(own, id.HasComponent, true)
	f.b.appendRef(&ua.ReferenceDescription{IsForward: true, ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent),
		NodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(f.ns.ID(), "gone"), "", 0)})

	none := ua.MessageSecurityModeNone
	require.Equal(t, ua.StatusOK, f.call(t, none, operator, f.b, f.m))
	grantOnly(t, own, ua.RoleSecurityAdmin, ua.PermissionTypeCall)
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, operator, f.b, f.m))
	require.Equal(t, ua.StatusOK, f.call(t, none, operator, f.a, f.m))
	grantOnly(t, own, ua.RoleOperator, ua.PermissionTypeCall)
	require.Equal(t, ua.StatusOK, f.call(t, none, operator, f.b, f.m))
	// Its other Attributes decide as well.
	require.NoError(t, own.SetAttribute(ua.AttributeIDExecutable, DataValueFromValue(false)))
	require.Equal(t, ua.StatusBadNotExecutable, f.call(t, none, operator, f.b, f.m))
	require.NoError(t, own.SetAttribute(ua.AttributeIDExecutable, DataValueFromValue(true)))
	require.NoError(t, own.SetAttribute(ua.AttributeIDUserExecutable, DataValueFromValue(false)))
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, operator, f.b, f.m))
}

// TestCall_ObjectRestrictions: the AccessRestrictions of the Object and of the
// Method are those of a Call, under every AccessController (Part 3 §8.55,
// §8.56).
//
// Regression: those of the Object were not checked.
func TestCall_ObjectRestrictions(t *testing.T) {
	f := newMethodObjects(t)
	for name, ac := range map[string]AccessController{"default": DefaultAccessController{}, "rbac": NewRBACAccessController(f.srv), "custom": callsOnly{}} {
		t.Run(name, func(t *testing.T) {
			f.srv.cfg.accessController = ac
			for _, n := range []*Node{f.b, f.m} {
				for _, c := range []struct {
					ar   ua.AccessRestrictionType
					mode ua.MessageSecurityMode
					want ua.StatusCode
				}{
					{ua.AccessRestrictionTypeNone, ua.MessageSecurityModeNone, ua.StatusOK},
					{ua.AccessRestrictionTypeSigningRequired, ua.MessageSecurityModeNone, ua.StatusBadSecurityModeInsufficient},
					{ua.AccessRestrictionTypeSigningRequired, ua.MessageSecurityModeSign, ua.StatusOK},
					{ua.AccessRestrictionTypeEncryptionRequired, ua.MessageSecurityModeSign, ua.StatusBadSecurityModeInsufficient},
					{ua.AccessRestrictionTypeEncryptionRequired, ua.MessageSecurityModeSignAndEncrypt, ua.StatusOK},
					{ua.AccessRestrictionTypeSessionRequired, ua.MessageSecurityModeNone, ua.StatusOK},
				} {
					require.NoError(t, n.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(c.ar))))
					require.Equal(t, c.want, f.call(t, c.mode, nil, f.b, f.m), "%v %v %v", n.ID(), c.ar, c.mode)
				}
				require.NoError(t, n.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(0))))
			}
		})
	}
}

// callsOnly allows calls.
type callsOnly struct{ noReads }

func (callsOnly) CheckCall(context.Context, *Session, *ua.NodeID) ua.StatusCode { return ua.StatusOK }

// objectController is a MethodAccessController.
type objectController struct {
	DefaultAccessController
	calls, objects ua.StatusCode
	object, method *ua.NodeID
}

func (c *objectController) CheckCall(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	return c.calls
}

func (c *objectController) CheckCallMethod(_ context.Context, _ *Session, objectID, methodID *ua.NodeID) ua.StatusCode {
	c.object, c.method = objectID, methodID
	return c.objects
}

// TestCall_MethodAccessController: both CheckCall and CheckCallMethod have to
// allow a call.
func TestCall_MethodAccessController(t *testing.T) {
	f := newMethodObjects(t)
	c := &objectController{objects: ua.StatusBadUserAccessDenied}
	f.srv.cfg.accessController = c
	none := ua.MessageSecurityModeNone
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, nil, f.b, f.m))
	require.Equal(t, f.b.ID(), c.object)
	require.Equal(t, f.m.ID(), c.method)
	c.calls, c.objects, c.object = ua.StatusBadUserAccessDenied, ua.StatusOK, nil
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, nil, f.b, f.m))
	require.Nil(t, c.object)
	c.calls = ua.StatusOK
	require.Equal(t, ua.StatusOK, f.call(t, none, nil, f.b, f.m))

	// A type that embeds an RBACAccessController has the check of it as well.
	f.srv.cfg.accessController = struct{ *RBACAccessController }{NewRBACAccessController(f.srv)}
	grantOnly(t, f.b, ua.RoleOperator, ua.PermissionTypeCall)
	require.Equal(t, ua.StatusBadUserAccessDenied, f.call(t, none, nil, f.b, f.m))
	// What does not exist is left to the service.
	require.Equal(t, ua.StatusBadNodeIDUnknown, f.call(t, none, nil, NewNode(ua.NewStringNodeID(f.ns.ID(), "gone"), nil, nil, nil), f.m))
	require.Equal(t, ua.StatusBadMethodInvalid, f.call(t, none, nil, f.a, NewNode(ua.NewStringNodeID(f.ns.ID(), "gone"), nil, nil, nil)))
}
