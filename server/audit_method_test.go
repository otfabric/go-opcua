// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// serviceCall calls a Method through the Call service, without a session.
func serviceCall(t *testing.T, s *Server, obj, method *ua.NodeID, args ...any) *ua.CallMethodResult {
	t.Helper()
	vs := make([]*ua.Variant, len(args))
	for i, a := range args {
		vs[i] = ua.MustVariant(a)
	}
	sess := s.sb.NewSession()
	sess.roles = adminRoles()
	resp, err := (&MethodService{srv: s}).Call(context.Background(), nil, &ua.CallRequest{
		RequestHeader: &ua.RequestHeader{AuditEntryID: "entry", AuthenticationToken: sess.AuthTokenID},
		MethodsToCall: []*ua.CallMethodRequest{{ObjectID: obj, MethodID: method, InputArguments: vs}},
	}, 1)
	require.NoError(t, err)
	return resp.(*ua.CallResponse).Results[0]
}

// adminRoles are the Roles that the RolePermissions of namespace 0 grant the
// administration (Part 6 Annex F.3).
func adminRoles() []*ua.NodeID {
	return []*ua.NodeID{ua.RoleAnonymous.NodeID(), ua.RoleConfigureAdmin.NodeID(), ua.RoleSecurityAdmin.NodeID(),
		ua.RoleSecurityKeyServerAdmin.NodeID(), ua.RoleSecurityKeyServerPush.NodeID()}
}

// adminHeader is the RequestHeader of a new session with the adminRoles.
func adminHeader(s *Server) *ua.RequestHeader {
	sess := s.sb.NewSession()
	sess.setRoles(adminRoles())
	return &ua.RequestHeader{RequestHandle: 1, AuthenticationToken: sess.AuthTokenID}
}

// requireRefused checks the one audit event of type typ of a refused call.
func requireRefused(t *testing.T, evs []*HistoricalEvent, obj, method *ua.NodeID, sc ua.StatusCode, args int) []*ua.Variant {
	t.Helper()
	require.Len(t, evs, 1)
	ev := evs[0]
	require.True(t, fieldOf(ev, "SourceNode").(*ua.NodeID).Equal(obj))
	require.True(t, fieldOf(ev, "MethodId").(*ua.NodeID).Equal(method))
	require.Equal(t, false, fieldOf(ev, "Status"))
	require.Equal(t, sc, fieldOf(ev, "StatusCodeId"))
	require.Equal(t, "entry", fieldOf(ev, "ClientAuditEntryId"))
	in := fieldOf(ev, "InputArguments").([]*ua.Variant)
	require.Len(t, in, args)
	return in
}

func n0(i uint32) *ua.NodeID { return ua.NewNumericNodeID(0, i) }

// TestAuditRefusedCalls: a call the Call service refuses before the Method
// runs has an audit event too (Part 4 §6.5.9: "for both successful and failed
// service invocations"): for the rights, the AccessRestrictions, a Guard, and
// the number and types of the arguments.
func TestAuditRefusedCalls(t *testing.T) {
	s, _, audits := auditTestServer(t)
	ns, obj := addTestNamespace(s)
	m := NewNode(ua.NewStringNodeID(ns.ID(), "m"), Attributes{
		ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassMethod)),
		ua.AttributeIDBrowseName: DataValueFromValue(&ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "Change"}),
	}, nil, nil)
	ns.AddNode(m)
	require.NoError(t, m.SetMethodArguments([]*ua.Argument{{Name: "Password", DataType: n0(id.String), ValueRank: -1}}, nil))
	ran := 0
	s.RegisterAuditedMethod(obj.ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		ran++
		return nil, ua.StatusOK
	}, withoutArguments)

	// The call that runs.
	require.Equal(t, ua.StatusOK, serviceCall(t, s, obj.ID(), m.ID(), "secret").StatusCode)
	evs := audits(id.AuditUpdateMethodEventType)
	require.Len(t, evs, 1)
	require.Equal(t, true, fieldOf(evs[0], "Status"))
	require.Equal(t, "Attribute/Call", fieldOf(evs[0], "SourceName"), "Part 5 §6.4.27")
	require.Equal(t, "Change of "+obj.BrowseName().Name, auditMessage(evs[0]))
	require.Nil(t, fieldOf(evs[0], "InputArguments").([]*ua.Variant)[0].Value(), "redacted")
	require.Equal(t, 1, ran)

	refused := func(want ua.StatusCode, args ...any) {
		t.Helper()
		require.Equal(t, want, serviceCall(t, s, obj.ID(), m.ID(), args...).StatusCode)
		for _, v := range requireRefused(t, audits(id.AuditUpdateMethodEventType), obj.ID(), m.ID(), want, len(args)) {
			require.Nil(t, v.Value())
		}
	}
	refused(ua.StatusBadArgumentsMissing)
	refused(ua.StatusBadTooManyArguments, "x", "secret")
	refused(ua.StatusBadInvalidArgument, int32(1))
	require.NoError(t, m.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(ua.AccessRestrictionTypeSigningRequired))))
	refused(ua.StatusBadSecurityModeInsufficient, "secret")
	require.NoError(t, m.SetAttribute(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(0))))
	m.setAttr(ua.AttributeIDExecutable, DataValueFromValue(false))
	refused(ua.StatusBadNotExecutable, "secret")
	m.setAttr(ua.AttributeIDExecutable, DataValueFromValue(true))
	ac := s.cfg.accessController
	s.cfg.accessController = denyAllController{}
	refused(ua.StatusBadUserAccessDenied, "secret")
	s.cfg.accessController = ac

	// Nothing is known of a Method without a handler, and a call that names
	// none has no event.
	require.Equal(t, ua.StatusBadMethodInvalid, serviceCall(t, s, obj.ID(), n0(id.ServerGetMonitoredItems)).StatusCode)
	require.Equal(t, ua.StatusBadMethodInvalid, serviceCall(t, s, nil, m.ID()).StatusCode)
	require.Equal(t, ua.StatusBadMethodInvalid, serviceCall(t, s, obj.ID(), nil).StatusCode)
	require.Empty(t, audits(id.AuditUpdateMethodEventType))

	// Off, removed, and replaced by a handler without events.
	s.SetAuditing(false)
	serviceCall(t, s, obj.ID(), m.ID())
	serviceCall(t, s, obj.ID(), m.ID(), "secret")
	s.SetAuditing(true)
	s.AuditRefusedCalls(obj.ID(), m.ID(), nil)
	serviceCall(t, s, obj.ID(), m.ID())
	require.Empty(t, audits(id.AuditUpdateMethodEventType))
	s.AuditRefusedCalls(obj.ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant, ua.StatusCode) {
		t.Error("of a handler that was replaced")
	})
	s.RegisterSerialMethod(obj.ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, ua.StatusOK
	})
	serviceCall(t, s, obj.ID(), m.ID())

	require.Equal(t, "i=4000000", s.methodName(context.Background(), n0(4000000)))
	result := &ua.CallMethodResult{StatusCode: ua.StatusBadMethodInvalid}
	for _, r := range []*ua.CallMethodRequest{{MethodID: m.ID()}, {ObjectID: obj.ID()}} {
		require.Same(t, result, s.refuseCall(context.Background(), r, result))
	}
}

// TestObserveRefusedCalls: a refused call is seen without auditing too, that of
// a Session only.
func TestObserveRefusedCalls(t *testing.T) {
	s := newTestServer()
	ns, obj := addTestNamespace(s)
	m := NewNode(ua.NewStringNodeID(ns.ID(), "m"), Attributes{
		ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassMethod)),
		ua.AttributeIDBrowseName: DataValueFromValue(&ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "Change"}),
	}, nil, nil)
	ns.AddNode(m)
	require.NoError(t, m.SetMethodArguments([]*ua.Argument{{Name: "A", DataType: n0(id.String), ValueRank: -1}}, nil))
	register := func() {
		s.RegisterSerialMethod(obj.ID(), m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return nil, ua.StatusBadInvalidState
		})
	}
	register()
	var seen []ua.StatusCode
	observe := func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant, sc ua.StatusCode) {
		require.True(t, object.Equal(obj.ID()))
		require.True(t, method.Equal(m.ID()))
		require.Len(t, args, 2)
		mc, ok := MethodCallerFromContext(ctx)
		require.True(t, ok)
		require.NotNil(t, mc.SessionID)
		seen = append(seen, sc)
	}
	s.ObserveRefusedCalls(obj.ID(), m.ID(), observe)
	sess := s.sb.NewSession()
	call := func(token *ua.NodeID, args ...string) {
		vs := make([]*ua.Variant, len(args))
		for i, a := range args {
			vs[i] = ua.MustVariant(a)
		}
		_, err := (&MethodService{srv: s}).Call(context.Background(), nil, &ua.CallRequest{
			RequestHeader: &ua.RequestHeader{AuthenticationToken: token},
			MethodsToCall: []*ua.CallMethodRequest{{ObjectID: obj.ID(), MethodID: m.ID(), InputArguments: vs}},
		}, 1)
		require.NoError(t, err)
	}
	call(nil, "a", "b")
	require.Empty(t, seen, "without a Session")
	call(sess.AuthTokenID, "a", "b")
	call(sess.AuthTokenID, "a") // runs
	ac := s.cfg.accessController
	s.cfg.accessController = denyAllController{}
	call(sess.AuthTokenID, "a", "b")
	s.cfg.accessController = ac
	require.Equal(t, []ua.StatusCode{ua.StatusBadTooManyArguments, ua.StatusBadUserAccessDenied}, seen)

	// Removed, and replaced by another handler.
	s.ObserveRefusedCalls(obj.ID(), m.ID(), nil)
	call(sess.AuthTokenID, "a", "b")
	s.ObserveRefusedCalls(obj.ID(), m.ID(), observe)
	register()
	call(sess.AuthTokenID, "a", "b")
	require.Len(t, seen, 2)
}

// TestAuditRefusedCalls_Push: the Methods of certificate management and of
// the TrustLists (Part 12 §7.8.2.12, §7.10.26). No event has the PrivateKey.
func TestAuditRefusedCalls_Push(t *testing.T) {
	t.Parallel()
	s := newPushServer(t, PushManagement{})
	_, audits := auditHistory(t, s)
	obj := n0(scObj)
	key := []byte("a private key")

	// UpdateCertificate, without the AccessRestrictions of namespace 0 and
	// with an argument left out: the key is not where it should be.
	unsecured := ua.StatusBadSecurityModeInsufficient
	require.Equal(t, unsecured, serviceCall(t, s, obj, n0(mUpdate), defaultGroup, rsaType, []byte("cert"), [][]byte{}, "PEM", key).StatusCode)
	in := requireRefused(t, audits(id.CertificateUpdateRequestedAuditEventType), obj, n0(mUpdate), unsecured, 6)
	require.Equal(t, []byte("cert"), in[2].Value())
	require.Nil(t, in[5].Value())
	require.Equal(t, unsecured, serviceCall(t, s, obj, n0(mUpdate), rsaType, []byte("cert"), [][]byte{}, "PEM", key).StatusCode)
	for _, v := range requireRefused(t, audits(id.CertificateUpdateRequestedAuditEventType), obj, n0(mUpdate), unsecured, 5) {
		require.Nil(t, v.Value())
	}

	serviceCall(t, s, obj, n0(mApply))
	requireRefused(t, audits(id.AuditUpdateMethodEventType), obj, n0(mApply), unsecured, 0)
	serviceCall(t, s, obj, n0(mCSR), defaultGroup, rsaType, "", true, make([]byte, 32))
	require.Empty(t, audits(id.AuditUpdateMethodEventType), "the Nonce of CreateSigningRequest is entropy of a private key")

	list := n0(tlObj)
	serviceCall(t, s, list, n0(mAdd), []byte("cert"), true)
	requireRefused(t, audits(id.TrustListUpdateRequestedAuditEventType), list, n0(mAdd), unsecured, 2)
	serviceCall(t, s, list, n0(id.ServerConfigurationCertificateGroupsDefaultApplicationGroupTrustListOpen), byte(1))
	require.Empty(t, audits(id.TrustListUpdateRequestedAuditEventType))
	require.Empty(t, audits(id.AuditUpdateMethodEventType), "an Open for reading")
	serviceCall(t, s, list, n0(mOpen), byte(6))
	requireFileAudit(t, audits(id.AuditUpdateMethodEventType), list, n0(mOpen), unsecured, byte(6))
	serviceCall(t, s, list, n0(mWrite), uint32(1), []byte("list"))
	requireFileAudit(t, audits(id.AuditUpdateMethodEventType), list, n0(mWrite), unsecured, uint32(1), nil)

	// A TrustList the application serves.
	s, _ = newTrustListServer(t, TrustListConfig{Load: func() *ua.TrustListDataType { return &ua.TrustListDataType{} }})
	_, audits = auditHistory(t, s)
	serviceCall(t, s, list, n0(mAdd), []byte("cert"), true)
	requireRefused(t, audits(id.TrustListUpdateRequestedAuditEventType), list, n0(mAdd), unsecured, 2)
	serviceCall(t, s, list, n0(mWrite), uint32(1), []byte("list"))
	requireFileAudit(t, audits(id.AuditUpdateMethodEventType), list, n0(mWrite), unsecured, uint32(1), nil)
}

// TestAuditRefusedCalls_RoleSet: the Methods of the RoleSet and of the roles.
func TestAuditRefusedCalls_RoleSet(t *testing.T) {
	s := newRoleSetTestServer(t, RoleManagement{})
	_, audits := auditHistory(t, s)
	for _, m := range []struct {
		obj, method *ua.NodeID
		args        []any
	}{
		{roleSetNodeID, roleSetAddRoleID, []any{"Maintainer", ""}},
		{n0(id.WellKnownRoleOperator), n0(id.WellKnownRoleOperatorAddIdentity), []any{ua.NewExtensionObject(userRule("u"))}},
	} {
		sc := serviceCall(t, s, m.obj, m.method, m.args...).StatusCode
		require.Equal(t, ua.StatusBadSecurityModeInsufficient, sc)
		requireRefused(t, audits(id.AuditUpdateMethodEventType), m.obj, m.method, sc, len(m.args))
	}
	nid, err := s.RoleSet().AddRole("Added", "")
	require.NoError(t, err)
	method := ua.NewStringNodeID(nid.Namespace(), nid.StringID()+"/AddIdentity")
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, serviceCall(t, s, nid, method).StatusCode)
	requireRefused(t, audits(id.AuditUpdateMethodEventType), nid, method, ua.StatusBadSecurityModeInsufficient, 0)
}

// TestAuditRefusedCalls_Alarms: the condition Methods (Part 9 §5.10) and the
// Reset of the AlarmMetrics.
func TestAuditRefusedCalls_Alarms(t *testing.T) {
	s, _, audits := auditTestServer(t)
	ns, obj := addTestNamespace(s)
	src := ns.AddNewVariableStringNode("source", int32(0))
	obj.AddRef(src, id.HasComponent, true)
	c, err := s.AddCondition(ConditionConfig{Name: "A", Source: src.ID()})
	require.NoError(t, err)
	ack := n0(id.AcknowledgeableConditionTypeAcknowledge)
	require.Equal(t, ua.StatusBadArgumentsMissing, serviceCall(t, s, c.NodeID(), ack, []byte("event")).StatusCode)
	evs := audits(id.AuditConditionAcknowledgeEventType)
	require.Len(t, evs, 1)
	require.Equal(t, "Method/Acknowledge", fieldOf(evs[0], "SourceName"), "Part 9 §5.10.2")
	require.Equal(t, ua.StatusBadArgumentsMissing, fieldOf(evs[0], "StatusCodeId"))
	require.Equal(t, []byte("event"), fieldOf(evs[0], "ConditionEventId"))
	require.Nil(t, fieldOf(evs[0], "Comment"))
	// AddComment2 and the others follow the same contracts; a Method whose
	// contract has no event reports none.
	require.Equal(t, ua.StatusBadTooManyArguments, serviceCall(t, s, c.NodeID(), n0(id.ConditionTypeEnable), "x").StatusCode)
	require.Len(t, audits(id.AuditConditionEnableEventType), 1)

	m, err := s.AddAlarmMetrics(AlarmMetricsConfig{Namespace: ns})
	require.NoError(t, err)
	reset := n0(id.AlarmMetricsTypeReset)
	require.Equal(t, ua.StatusBadTooManyArguments, serviceCall(t, s, m.NodeID(), reset, "x").StatusCode)
	requireRefused(t, audits(id.AuditUpdateMethodEventType), m.NodeID(), reset, ua.StatusBadTooManyArguments, 1)
}

// TestAuditMethods: the Methods of the server that change it and have no
// EventType of their own report an AuditUpdateMethodEventType event.
func TestAuditMethods(t *testing.T) {
	s, dir := newMethodServer(t)
	_, audits := auditHistory(t, s)
	ctx, _ := adminCtx(s)
	// one calls the handler itself: the Methods of namespace 0 have
	// AccessRestrictions.
	one := func(obj, method *ua.NodeID, want ua.StatusCode, args ...any) []*ua.Variant {
		t.Helper()
		s.mu.Lock()
		h := s.methods[methodKey(obj, method)]
		s.mu.Unlock()
		require.NotNil(t, h)
		vs := make([]*ua.Variant, len(args))
		for i, a := range args {
			vs[i] = ua.MustVariant(a)
		}
		_, sc := h(ctx, obj, method, vs)
		require.Equal(t, want, sc)
		evs := audits(id.AuditUpdateMethodEventType)
		require.Len(t, evs, 1)
		require.True(t, fieldOf(evs[0], "MethodId").(*ua.NodeID).Equal(method))
		require.True(t, fieldOf(evs[0], "SourceNode").(*ua.NodeID).Equal(obj))
		require.Equal(t, want, fieldOf(evs[0], "StatusCodeId"))
		in := fieldOf(evs[0], "InputArguments").([]*ua.Variant)
		require.Len(t, in, len(args))
		return in
	}
	ps := n0(id.PublishSubscribe)

	// PubSub configuration: without the secrets of its properties.
	conn := func(name string, props ...*ua.KeyValuePair) *ua.ExtensionObject {
		c := pubsub.UDPConnection(name, "opc.udp://239.0.0.1:4840", uint16(1))
		c.ConnectionProperties = props
		return ua.NewExtensionObject(c)
	}
	in := one(ps, n0(id.PublishSubscribeAddConnection), ua.StatusOK, conn("a"))
	require.NotNil(t, in[0].Value())
	in = one(ps, n0(id.PublishSubscribeAddConnection), ua.StatusBadConfigurationError,
		conn("b", &ua.KeyValuePair{Key: &ua.QualifiedName{Name: "Password"}, Value: ua.MustVariant("x")}))
	require.Nil(t, in[0].Value())
	one(ps, n0(id.PublishSubscribeRemoveConnection), ua.StatusBadNodeIDUnknown, n0(1))
	one(n0(id.PublishSubscribeStatus), n0(id.PubSubStatusTypeDisable), ua.StatusOK)
	one(n0(id.PublishSubscribeDiagnostics), n0(id.PublishSubscribeDiagnosticsReset), ua.StatusOK)
	one(n0(id.PublishSubscribePubSubConfiguration), n0(id.PublishSubscribePubSubConfigurationReserveIDs), ua.StatusOK,
		"http://opcfoundation.org/UA-Profile/Transport/pubsub-udp-uadp", uint16(1), uint16(1))

	file := n0(id.PublishSubscribePubSubConfiguration)
	in = one(file, n0(id.PublishSubscribePubSubConfigurationOpen), ua.StatusOK, byte(6))
	require.Equal(t, byte(6), in[0].Value())
	in = one(file, n0(id.PublishSubscribePubSubConfigurationWrite), ua.StatusBadInvalidArgument, uint32(99), []byte("configuration"))
	require.Nil(t, in[1].Value())

	// The SKS: the keys of SetSecurityKeys are in no event.
	one(n0(id.PublishSubscribeSecurityGroups), n0(id.PublishSubscribeSecurityGroupsRemoveSecurityGroup), ua.StatusBadUserAccessDenied, n0(1))
	one(n0(id.PublishSubscribeKeyPushTargets), n0(id.PublishSubscribeKeyPushTargetsRemovePushTarget), ua.StatusBadUserAccessDenied, n0(1))
	set := n0(id.PublishSubscribeSetSecurityKeys)
	key := []byte("key")
	in = one(ps, set, ua.StatusBadNotFound, "g", "", uint32(1), key, [][]byte{key}, float64(1), float64(1))
	require.Equal(t, "g", in[0].Value())
	require.Nil(t, in[3].Value())
	require.Nil(t, in[4].Value())
	require.True(t, isBad(serviceCall(t, s, ps, set, "", uint32(1), key, [][]byte{key}, float64(1), float64(1)).StatusCode))
	for _, v := range requireRefused(t, audits(id.AuditUpdateMethodEventType), ps, set, ua.StatusBadSecurityModeInsufficient, 6) {
		require.Nil(t, v.Value())
	}

	// The Server Object, and the directories of a FileSystem.
	s.registerServerMethods()
	one(n0(id.Server), n0(id.ServerRequestServerStateChange), ua.StatusBadInvalidState,
		int32(0), time.Now(), uint32(0), &ua.LocalizedText{}, false)
	one(dir, childPropertyID(dir, "CreateDirectory"), ua.StatusOK, "d")
}

// TestWithoutSecretProperties: what the audit events leave out of the
// arguments of the PubSub Methods.
func TestWithoutSecretProperties(t *testing.T) {
	pair := func(k string, v any) *ua.KeyValuePair {
		return &ua.KeyValuePair{Key: &ua.QualifiedName{Name: k}, Value: ua.MustVariant(v)}
	}
	for _, tc := range []struct {
		v      any
		secret bool
	}{
		{"password", false},
		{int32(1), false},
		{nil, false},
		{[]string{"a"}, false},
		{ua.NewExtensionObject(pair("Name", "x")), false},
		{ua.NewExtensionObject(pair("ClientSecret", "x")), true},
		{ua.NewExtensionObject(&ua.KeyValuePair{Value: ua.MustVariant("x")}), false},
		{ua.NewExtensionObject(pair("Nested", ua.NewExtensionObject(pair("password", "x")))), true},
		{[]*ua.ExtensionObject{nil, ua.NewExtensionObject(pair("password", "x"))}, true},
		{ua.NewExtensionObject(&ua.WriterGroupDataType{GroupProperties: []*ua.KeyValuePair{pair("password", "x")}}), true},
		{ua.NewExtensionObject(&ua.WriterGroupDataType{Name: "g"}), false},
		{&ua.ExtensionObject{RawBody: []byte{1}}, true},
		{ua.NewExtensionObject(&ua.PubSubConnectionDataType{Address: ua.NewExtensionObject(&ua.NetworkAddressURLDataType{URL: "mqtt://u:p@b"})}), true},
		{ua.NewExtensionObject(&ua.PubSubConnectionDataType{Address: ua.NewExtensionObject(&ua.NetworkAddressURLDataType{URL: "mqtt://b"})}), false},
		{&ua.ExtensionObject{}, false},
	} {
		got := withoutSecretProperties([]*ua.Variant{ua.MustVariant(tc.v)})
		require.Equal(t, tc.secret && tc.v != nil, got[0].Value() == nil && tc.v != nil, "%v", tc.v)
	}
	require.Len(t, withoutSecretProperties([]*ua.Variant{nil}), 1)
}
