// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func TestPubSubTargetVariables_NonValueAttributeRespectsWriteMask(t *testing.T) {
	s := newTestServer()
	ns, _ := addTestNamespace(s)
	n := ns.AddNewVariableStringNode("target", int32(1))
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead))))
	write := func(attr ua.AttributeID, v any) ua.StatusCode {
		return s.writeTarget(&ua.FieldTargetDataType{TargetNodeID: n.ID(), AttributeID: attr}, DataValueFromValue(v))
	}
	// No WriteMask: neither AccessLevel nor DisplayName can be written.
	require.Equal(t, ua.StatusBadNotWritable, write(ua.AttributeIDAccessLevel, byte(3)))
	require.Equal(t, ua.StatusBadNotWritable, write(ua.AttributeIDDisplayName, byte(3)))
	require.Equal(t, ua.StatusBadNotWritable, write(ua.AttributeIDValue, int32(5)), "AccessLevel CurrentRead")
	al, err := n.Attribute(ua.AttributeIDAccessLevel)
	require.NoError(t, err)
	require.Equal(t, byte(ua.AccessLevelTypeCurrentRead), al.Value.Value.Value())

	// With the WriteMask bit, a value of the Attribute's DataType only.
	require.NoError(t, n.SetAttribute(ua.AttributeIDWriteMask, DataValueFromValue(uint32(ua.AttributeWriteMaskDisplayName))))
	require.Equal(t, ua.StatusBadTypeMismatch, write(ua.AttributeIDDisplayName, byte(3)))
	require.Equal(t, ua.StatusOK, write(ua.AttributeIDDisplayName, ua.NewLocalizedText("x")))
}

func TestPubSubConfigMethodsHaveRolePermissions(t *testing.T) {
	s := newTestServer()
	s.restrictPubSubMethods()
	want := DefaultNodePermissions[id.PublishSubscribeAddConnection].RolePermissions
	require.NotEmpty(t, want)
	for _, mid := range pubsubConfigMethods {
		n := s.ownNode(mid)
		if n == nil {
			continue
		}
		n.mu.RLock()
		got := len(n.rolePermissions)
		n.mu.RUnlock()
		require.NotZero(t, got, "i=%d", mid)
	}
	for _, mid := range []uint32{id.PubSubDiagnosticsTypeReset, id.PubSubConnectionTypeAddReaderGroup} {
		require.Equal(t, ua.StatusBadUserAccessDenied, s.checkRolePermission(nil, ua.NewNumericNodeID(0, mid), ua.PermissionTypeCall), "i=%d", mid)
	}
	// Methods that have RolePermissions keep theirs.
	open := s.ownNode(id.PublishSubscribePubSubConfigurationOpen)
	require.NotNil(t, open)
	require.Len(t, open.rolePermissions, len(DefaultNodePermissions[id.PublishSubscribePubSubConfigurationOpen].RolePermissions))
}

func TestPubSubReaderTargetsChecks(t *testing.T) {
	s := newTestServer()
	m := &pubsubModel{s: s}
	ctx := context.Background()
	// Not a client call: the operator decides.
	require.Equal(t, ua.StatusOK, m.checkReaderTargets(ctx, &ua.DataSetReaderDataType{}))
	require.Equal(t, ua.StatusOK, m.checkPublishedRead(ctx, &ua.PublishedVariableDataType{PublishedVariable: ua.NewStringNodeID(1, "x")}))

	// A client call whose session is gone: no session, as for the services.
	cctx := context.WithValue(ctx, methodCallerKey{}, &MethodCaller{SessionID: ua.NewStringNodeID(1, "gone")})
	sess, client := m.callerSession(cctx)
	require.True(t, client)
	require.Nil(t, sess)
	s.cfg.accessController = noReads{}
	mirror := &ua.DataSetReaderDataType{SubscribedDataSet: ua.NewExtensionObject(&ua.SubscribedDataSetMirrorDataType{})}
	require.Equal(t, ua.StatusOK, m.checkConnectionTargets(cctx, nil, &ua.PubSubConnectionDataType{ReaderGroups: []*ua.ReaderGroupDataType{nil,
		{DataSetReaders: []*ua.DataSetReaderDataType{nil, {}, mirror}}}}))
	target := &ua.DataSetReaderDataType{SubscribedDataSet: ua.NewExtensionObject(&ua.TargetVariablesDataType{
		TargetVariables: []*ua.FieldTargetDataType{nil, {}, {TargetNodeID: ua.NewStringNodeID(1, "x")}}})}
	require.Equal(t, ua.StatusBadUserAccessDenied, m.checkGroupTargets(cctx, &ua.ReaderGroupDataType{DataSetReaders: []*ua.DataSetReaderDataType{target}}))
	require.Equal(t, ua.StatusBadUserAccessDenied, m.checkPublishedRead(cctx, &ua.PublishedVariableDataType{PublishedVariable: ua.NewStringNodeID(1, "x")}))

	// A target in a namespace that does not exist.
	s.cfg.accessController = DefaultAccessController{}
	require.Equal(t, ua.StatusOK, s.checkTargetWrite(ctx, nil, &ua.FieldTargetDataType{TargetNodeID: ua.NewStringNodeID(99, "x"), AttributeID: ua.AttributeIDDisplayName}))
	admin := s.sb.NewSession()
	admin.roles = []*ua.NodeID{ua.RoleConfigureAdmin.NodeID()}
	server := &ua.FieldTargetDataType{TargetNodeID: ua.NewNumericNodeID(0, id.Server), AttributeID: ua.AttributeIDNodeID}
	require.Equal(t, ua.StatusBadNotWritable, s.checkTargetWrite(ctx, admin, server))
	require.Equal(t, ua.StatusBadUserAccessDenied, s.checkTargetWrite(ctx, nil, server))
}

// TestPubSubAttributePermissions: the permission of the Attribute decides about
// a target and a published variable (Part 3 §8.55), as for the Write and Read
// services. Write is the permission of the Value only.
func TestPubSubAttributePermissions(t *testing.T) {
	s := newTestServer()
	ns := NewNodeNameSpace(s, "urn:attributes")
	n := ns.AddNewVariableStringNode("n", int32(1))
	require.NoError(t, n.SetAttribute(ua.AttributeIDWriteMask, DataValueFromValue(uint32(ua.AttributeWriteMaskDisplayName))))
	ac := &attributeController{denied: map[ua.AttributeID]bool{}}
	s.cfg.accessController = ac
	m := &pubsubModel{s: s}
	ctx := context.WithValue(context.Background(), methodCallerKey{}, &MethodCaller{SessionID: ua.NewStringNodeID(1, "gone")})
	target := func(attr ua.AttributeID) ua.StatusCode {
		return s.checkTargetWrite(ctx, nil, &ua.FieldTargetDataType{TargetNodeID: n.ID(), AttributeID: attr})
	}
	published := func(attr ua.AttributeID) ua.StatusCode {
		return m.checkPublishedRead(ctx, &ua.PublishedVariableDataType{PublishedVariable: n.ID(), AttributeID: attr})
	}
	for _, denied := range []bool{false, true} {
		ac.denied[ua.AttributeIDDisplayName] = denied
		want := ua.StatusOK
		if denied {
			want = ua.StatusBadUserAccessDenied
		}
		require.Equal(t, want, target(ua.AttributeIDDisplayName))
		require.Equal(t, want, published(ua.AttributeIDDisplayName))
		for _, attr := range []ua.AttributeID{0, ua.AttributeIDValue} {
			require.Equal(t, ua.StatusOK, target(attr))
			require.Equal(t, ua.StatusOK, published(attr))
		}
	}
	require.Equal(t, []string{"write", "read", "write", "read", "write", "read", "write", "read"}, ac.values)

	// The RBACAccessController asks for WriteAttribute and Browse.
	s.cfg.accessController = NewRBACAccessController(s)
	perms := func(p ua.PermissionType) {
		n.mu.Lock()
		n.rolePermissions = []*ua.RolePermissionType{{RoleID: ua.RoleAnonymous.NodeID(), Permissions: p}}
		n.mu.Unlock()
	}
	perms(ua.PermissionTypeWrite | ua.PermissionTypeRead)
	require.Equal(t, ua.StatusOK, target(0))
	require.Equal(t, ua.StatusOK, published(0))
	require.Equal(t, ua.StatusBadUserAccessDenied, target(ua.AttributeIDDisplayName))
	require.Equal(t, ua.StatusBadUserAccessDenied, published(ua.AttributeIDDisplayName))
	perms(ua.PermissionTypeWriteAttribute | ua.PermissionTypeBrowse)
	require.Equal(t, ua.StatusBadUserAccessDenied, target(0))
	require.Equal(t, ua.StatusBadUserAccessDenied, published(0))
	require.Equal(t, ua.StatusOK, target(ua.AttributeIDDisplayName))
	require.Equal(t, ua.StatusOK, published(ua.AttributeIDDisplayName))
}

// TestPubSubAccessRestrictions: the AccessRestrictions of a target and of a
// published variable apply to the channel of the client that configures them (Part
// 3 §8.56).
func TestPubSubAccessRestrictions(t *testing.T) {
	s := newTestServer()
	ns := NewNodeNameSpace(s, "urn:restricted")
	n := ns.AddNewVariableStringNode("n", int32(1))
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(ua.AccessRestrictionTypeEncryptionRequired))))
	m := &pubsubModel{s: s}
	check := func(mode ua.MessageSecurityMode, want ua.StatusCode) {
		t.Helper()
		ctx := context.WithValue(context.Background(), methodCallerKey{}, &MethodCaller{SessionID: ua.NewStringNodeID(1, "gone"), SecurityMode: mode})
		require.Equal(t, want, s.checkTargetWrite(ctx, nil, &ua.FieldTargetDataType{TargetNodeID: n.ID()}))
		require.Equal(t, want, m.checkPublishedRead(ctx, &ua.PublishedVariableDataType{PublishedVariable: n.ID()}))
	}
	check(ua.MessageSecurityModeNone, ua.StatusBadSecurityModeInsufficient)
	check(ua.MessageSecurityModeSign, ua.StatusBadSecurityModeInsufficient)
	check(ua.MessageSecurityModeSignAndEncrypt, ua.StatusOK)
}

// TestActionMethod_Constraints: the Executable and UserExecutable Attributes and
// the Guards decide about the Method of an Action (Part 3 §5.7).
func TestActionMethod_Constraints(t *testing.T) {
	f := newMethodObjects(t)
	f.srv.cfg.accessController = DefaultAccessController{}
	act := func() ua.StatusCode {
		_, st := f.srv.callActionMethod(context.Background(), f.a.ID(), f.m.ID(), nil)
		return st
	}
	require.Equal(t, ua.StatusOK, act())
	require.NoError(t, f.m.SetAttribute(ua.AttributeIDUserExecutable, DataValueFromValue(false)))
	require.Equal(t, ua.StatusBadUserAccessDenied, act())
	require.NoError(t, f.m.SetAttribute(ua.AttributeIDExecutable, DataValueFromValue(false)))
	require.Equal(t, ua.StatusBadNotExecutable, act())
	require.NoError(t, f.m.SetAttribute(ua.AttributeIDExecutable, DataValueFromValue(true)))
	require.NoError(t, f.m.SetAttribute(ua.AttributeIDUserExecutable, DataValueFromValue(true)))
	require.Equal(t, ua.StatusOK, act())
	f.srv.AddGuard(lockedCalls{})
	require.Equal(t, ua.StatusBadLocked, act())
}

// lockedCalls is a Guard that refuses every call.
type lockedCalls struct{}

func (lockedCalls) CheckWrite(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	return ua.StatusOK
}

func (lockedCalls) CheckCall(_ context.Context, s *Session, _, _ *ua.NodeID) ua.StatusCode {
	if s != nil {
		return ua.StatusOK
	}
	return ua.StatusBadLocked
}

// noNodes is a namespace whose nodes are no Node.
type noNodes struct{ *NodeNameSpace }

func (noNodes) Node(*ua.NodeID) *Node { return nil }

// TestCheckAbsentNode: the defaults of a namespace are those of nodes that do not
// exist, the AccessRestrictions those of the channel of the call.
func TestCheckAbsentNode(t *testing.T) {
	s := newTestServer()
	ns := NewNodeNameSpace(s, "urn:absent")
	n := NewVariableNode(ua.NewStringNodeID(ns.ID(), "there"), "there", int32(1))
	ns.AddNode(n)
	later := ua.NewStringNodeID(ns.ID(), "later")
	call := func(mode ua.MessageSecurityMode) context.Context {
		return context.WithValue(context.Background(), methodCallerKey{}, &MethodCaller{SessionID: ua.NewStringNodeID(1, "x"), SecurityMode: mode})
	}
	check := func(nid *ua.NodeID, mode ua.MessageSecurityMode) ua.StatusCode {
		return s.checkAbsentNode(call(mode), nil, nid, ua.PermissionTypeRead)
	}
	require.Equal(t, ua.StatusOK, check(later, ua.MessageSecurityModeNone))
	require.NoError(t, s.SetNamespaceDefaults("urn:absent", NamespaceDefaults{AccessRestrictions: ua.AccessRestrictionTypeEncryptionRequired, HasAccessRestrictions: true}))
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, check(later, ua.MessageSecurityModeSign))
	require.Equal(t, ua.StatusOK, check(later, ua.MessageSecurityModeSignAndEncrypt))
	require.NoError(t, s.SetNamespaceDefaults("urn:absent", NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{}}))
	require.Equal(t, ua.StatusBadUserAccessDenied, check(later, ua.MessageSecurityModeNone))
	require.Equal(t, ua.StatusOK, check(n.ID(), ua.MessageSecurityModeNone))
	require.Equal(t, ua.StatusOK, check(nil, ua.MessageSecurityModeNone))
	waitAnnounced(t, s) // which reads the namespaces changed below
	s.mu.Lock()
	s.namespaces[ns.ID()] = noNodes{ns}
	s.publishNamespaces()
	s.mu.Unlock()
	require.Equal(t, ua.StatusBadUserAccessDenied, check(later, ua.MessageSecurityModeNone))
	require.Equal(t, ua.StatusOK, check(n.ID(), ua.MessageSecurityModeNone), "a node that is no Node")
}
