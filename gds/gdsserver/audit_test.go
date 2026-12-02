// SPDX-License-Identifier: MIT

package gdsserver

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/gds/gdsid"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// auditFields are the fields the audit tests select.
var auditFields = []string{"EventType", "SourceName", "Status", "ClientUserId", "MethodId",
	"InputArguments", "OutputArguments", "CertificateGroup", "CertificateType"}

type auditEvent map[string]any

// requireMethod checks that ev is the audit event of a call of the method of
// the Directory, whose SourceName is "Attribute/Call" (OPC 10000-5 §6.4.27).
func (e *env) requireMethod(t *testing.T, method uint32, ev auditEvent) {
	t.Helper()
	require.Equal(t, "Attribute/Call", ev["SourceName"])
	require.True(t, e.gds.node(method).Equal(ev["MethodId"].(*ua.NodeID)), "%v", ev["MethodId"])
}

// auditEvents subscribes to the audit events of the Server object of the
// client.
func auditEvents(t *testing.T, c *opcua.Client) func() auditEvent {
	t.Helper()
	return auditEventsAt(t, c, ua.NewNumericNodeID(0, id.Server))
}

// auditEventsAt subscribes to the audit events of notifier.
func auditEventsAt(t *testing.T, c *opcua.Client, notifier *ua.NodeID) func() auditEvent {
	t.Helper()
	ctx := context.Background()
	f := ua.NewEventFilter().TypeDefinition(ua.NewNumericNodeID(0, id.BaseEventType))
	for _, name := range auditFields {
		f.SelectPaths(name)
	}
	f.Where(&ua.ContentFilterElement{
		FilterOperator: ua.FilterOperatorOfType,
		FilterOperands: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.LiteralOperand{Value: ua.MustVariant(ua.NewNumericNodeID(0, id.AuditUpdateMethodEventType))})},
	})
	sub, ch, err := c.NewSubscription().Interval(20*time.Millisecond).
		MonitorEvents(f.Build(), notifier).Start(ctx)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(context.Background()) })
	var buf []auditEvent
	return func() auditEvent {
		t.Helper()
		deadline := time.After(20 * time.Second)
		for len(buf) == 0 {
			select {
			case msg := <-ch:
				require.NoError(t, msg.Error)
				enl, ok := msg.Value.(*ua.EventNotificationList)
				if !ok {
					continue
				}
				for _, ev := range enl.Events {
					m := auditEvent{}
					for i, name := range auditFields {
						if i < len(ev.EventFields) && ev.EventFields[i] != nil {
							m[name] = ev.EventFields[i].Value()
						}
					}
					buf = append(buf, m)
				}
			case <-deadline:
				t.Fatal("no audit event")
			}
		}
		ev := buf[0]
		buf = buf[1:]
		return ev
	}
}

// TestAudit: the methods of the Directory report the audit events of the
// GDS NodeSet, without the password and the private key.
func TestAudit(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{AutoApprove: true}, server.WithAuditing(true))
	ctx := ctxT(t)
	next := auditEvents(t, e.dial(dialOpts{user: userSecurityAdmin}))
	typeOf := func(ev auditEvent) uint32 {
		t.Helper()
		n, ok := ev["EventType"].(*ua.NodeID)
		require.True(t, ok, "%v", ev)
		require.Equal(t, e.gds.Namespace(), n.Namespace())
		return n.IntID()
	}

	appID, err := e.admin().RegisterApplication(ctx, record("urn:otfabric:test:audit"))
	require.NoError(t, err)
	ev := next()
	require.Equal(t, uint32(gdsid.ApplicationRegistrationChangedAuditEventType), typeOf(ev))
	e.requireMethod(t, gdsid.DirectoryRegisterApplication, ev)
	require.Equal(t, true, ev["Status"])
	require.Equal(t, userDiscoveryAdmin, ev["ClientUserId"])

	ca := e.caAdmin()
	reqID, err := ca.StartNewKeyPairRequest(ctx, appID, &gds.NewKeyPairRequest{PrivateKeyFormat: gds.PrivateKeyFormatPFX, PrivateKeyPassword: "secret"})
	require.NoError(t, err)
	ev = next()
	require.Equal(t, uint32(gdsid.CertificateRequestedAuditEventType), typeOf(ev))
	require.True(t, e.gds.DefaultApplicationGroup().Equal(ev["CertificateGroup"].(*ua.NodeID)))
	require.True(t, p256Type.Equal(ev["CertificateType"].(*ua.NodeID)))
	in := ev["InputArguments"].([]*ua.Variant)
	require.Len(t, in, 7)
	require.Equal(t, "PFX", in[5].Value())
	require.Nil(t, in[6].Value(), "the password is left out")

	e.approve(reqID)
	res, err := ca.FinishRequest(ctx, appID, reqID)
	require.NoError(t, err)
	ev = next()
	require.Equal(t, uint32(gdsid.CertificateDeliveredAuditEventType), typeOf(ev))
	out := ev["OutputArguments"].([]*ua.Variant)
	require.Len(t, out, 3)
	require.Equal(t, res.Certificate, out[0].Value())
	require.Nil(t, out[1].Value(), "the private key is left out")

	require.NoError(t, ca.RevokeCertificate(ctx, appID, res.Certificate))
	ev = next()
	require.Equal(t, uint32(gdsid.CertificateRevokedAuditEventType), typeOf(ev))

	// A certificate that is not revoked (OPC 10000-12 §7.9.14).
	require.Error(t, ca.RevokeCertificate(ctx, appID, []byte("no certificate")))
	ev = next()
	e.requireMethod(t, gdsid.DirectoryRevokeCertificate, ev)
	require.True(t, ev["EventType"].(*ua.NodeID).Equal(ua.NewNumericNodeID(0, id.AuditUpdateMethodEventType)))
	require.Equal(t, false, ev["Status"])

	// A failure is reported too.
	_, err = ca.StartNewKeyPairRequest(ctx, appID, &gds.NewKeyPairRequest{CertificateGroup: e.gds.DefaultUserTokenGroup()})
	require.ErrorIs(t, err, ua.StatusBadInvalidArgument)
	ev = next()
	require.Equal(t, uint32(gdsid.CertificateRequestedAuditEventType), typeOf(ev))
	require.Equal(t, false, ev["Status"])
	require.True(t, e.gds.DefaultUserTokenGroup().Equal(ev["CertificateGroup"].(*ua.NodeID)))
	require.True(t, ev["CertificateType"].(*ua.NodeID).Equal(ua.NewTwoByteNodeID(0)))

	require.NoError(t, e.admin().UnregisterApplication(ctx, appID))
	ev = next()
	require.Equal(t, uint32(gdsid.ApplicationRegistrationChangedAuditEventType), typeOf(ev))
	e.requireMethod(t, gdsid.DirectoryUnregisterApplication, ev)
}

// TestAudit_Waiting: a FinishRequest of a request that waits for approval
// reports nothing; auditing off reports nothing.
func TestAudit_Waiting(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{}, server.WithAuditing(true))
	ctx := ctxT(t)
	next := auditEvents(t, e.dial(dialOpts{user: userSecurityAdmin}))
	atDirectory := auditEventsAt(t, e.dial(dialOpts{user: userSecurityAdmin}), e.gds.node(gdsid.Directory))
	appID, err := e.admin().RegisterApplication(ctx, record("urn:otfabric:test:audit"))
	require.NoError(t, err)
	e.requireMethod(t, gdsid.DirectoryRegisterApplication, next())
	e.requireMethod(t, gdsid.DirectoryRegisterApplication, atDirectory())
	ca := e.caAdmin()
	reqID, err := ca.StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	e.requireMethod(t, gdsid.DirectoryStartNewKeyPairRequest, next())
	_, err = ca.FinishRequest(ctx, appID, reqID)
	require.ErrorIs(t, err, ua.StatusBadNothingToDo)
	require.NoError(t, e.gds.ApproveRequest(ctx, e.gds.RequestID(reqID), false))
	_, err = ca.FinishRequest(ctx, appID, reqID)
	require.Error(t, err)
	ev := next()
	// The rejected request, not the waiting one: no certificate was
	// delivered (OPC 10000-12 §7.9.13).
	e.requireMethod(t, gdsid.DirectoryFinishRequest, ev)
	require.True(t, ev["EventType"].(*ua.NodeID).Equal(ua.NewNumericNodeID(0, id.AuditUpdateMethodEventType)))
	require.Nil(t, ev["CertificateGroup"])
	require.Equal(t, false, ev["Status"])

	e.srv.SetAuditing(false)
	_, err = e.admin().RegisterApplication(ctx, record("urn:otfabric:test:audit2"))
	require.NoError(t, err)
	e.srv.SetAuditing(true)
	_, err = e.admin().RegisterApplication(ctx, record("urn:otfabric:test:audit3"))
	require.NoError(t, err)
	ev = next()
	e.requireMethod(t, gdsid.DirectoryRegisterApplication, ev)
	in := ev["InputArguments"].([]*ua.Variant)
	require.Len(t, in, 1)
	rec, ok := in[0].Value().(*ua.ExtensionObject)
	require.True(t, ok)
	r, err := gds.DecodeApplicationRecord(e.gds.Namespace(), rec)
	require.NoError(t, err)
	require.Equal(t, "urn:otfabric:test:audit3", r.ApplicationURI, "the event of the second call")
}

// TestAudit_RBAC: under the RBACAccessController the audit events of the
// GDS reach the sessions whose roles have ReceiveEvents on the event type
// (the SecurityAdmin, by the GDS NodeSet), and the RolePermissions of the
// methods apply.
func TestAudit_RBAC(t *testing.T) {
	t.Parallel()
	e := newEnv(t, Config{AutoApprove: true}, server.WithAuditing(true), server.WithAccessController(server.NewRBACAccessController(nil)))
	ctx := ctxT(t)
	plainEvents := auditEvents(t, e.dial(dialOpts{user: userPlain}))
	next := auditEvents(t, e.dial(dialOpts{user: userSecurityAdmin}))
	appID, err := e.admin().RegisterApplication(ctx, record("urn:otfabric:test:rbac"))
	require.NoError(t, err)
	e.requireMethod(t, gdsid.DirectoryRegisterApplication, next())

	// The NodeSet gives the CertificateAuthorityAdmin Call on the request
	// methods; a user without a GDS role may not register.
	reqID, err := e.caAdmin().StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	e.requireMethod(t, gdsid.DirectoryStartNewKeyPairRequest, next())
	e.approve(reqID)
	_, err = e.caAdmin().FinishRequest(ctx, appID, reqID)
	require.NoError(t, err)
	e.requireMethod(t, gdsid.DirectoryFinishRequest, next())
	_, err = e.pull(dialOpts{user: userPlain}).RegisterApplication(ctx, record("urn:otfabric:test:rbac2"))
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)
	// The Call service refused it (the RolePermissions of the Method), which
	// has an event too (Part 4 §6.5.9).
	ev := next()
	e.requireMethod(t, gdsid.DirectoryRegisterApplication, ev)
	require.Equal(t, false, ev["Status"])
	require.Len(t, ev["InputArguments"], 1)
	// Without the arguments of a method with a password, which may be any
	// of those of a refused call.
	res, err := e.dial(dialOpts{user: userPlain}).Call(ctx, &ua.CallMethodRequest{
		ObjectID: e.gds.node(gdsid.Directory), MethodID: e.gds.node(gdsid.DirectoryStartNewKeyPairRequest),
		InputArguments: []*ua.Variant{ua.MustVariant("PFX"), ua.MustVariant("a password")},
	})
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)
	ev = next()
	e.requireMethod(t, gdsid.DirectoryStartNewKeyPairRequest, ev)
	for _, v := range ev["InputArguments"].([]*ua.Variant) {
		require.Nil(t, v.Value())
	}

	// The session without the SecurityAdmin role got none of them: the
	// next event it sees is one the server emits to everybody, of a type
	// whose RolePermissions grant it to Anonymous.
	ns := server.NewNodeNameSpace(e.srv, "urn:otfabric:test:marker")
	marker := server.NewNode(ua.NewStringNodeID(ns.ID(), "MarkerEventType"), server.Attributes{
		ua.AttributeIDNodeClass:  server.DataValueFromValue(uint32(ua.NodeClassObjectType)),
		ua.AttributeIDBrowseName: server.DataValueFromValue(&ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "MarkerEventType"}),
		ua.AttributeIDRolePermissions: server.DataValueFromValue([]*ua.ExtensionObject{ua.NewExtensionObject(&ua.RolePermissionType{
			RoleID: ua.RoleAnonymous.NodeID(), Permissions: ua.PermissionTypeReceiveEvents})}),
	}, nil, nil)
	ns.AddNode(marker)
	e.srv.Node(ua.NewNumericNodeID(0, id.AuditUpdateMethodEventType)).AddRef(marker, server.RefType(id.HasSubtype), true)
	require.NoError(t, e.srv.EmitBaseEvent(ua.NewNumericNodeID(0, id.Server), &server.BaseEvent{
		EventID: []byte("marker"), EventType: marker.ID(),
		SourceName: "marker", Time: time.Now(), Severity: 1}))
	require.Equal(t, "marker", plainEvents()["SourceName"])
	require.Equal(t, "marker", next()["SourceName"])
}
