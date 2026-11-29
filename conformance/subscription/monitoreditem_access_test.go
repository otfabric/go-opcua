// SPDX-License-Identifier: MIT

package subscription

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestMonitoredItem_AccessRights: an item that the user may not read is
// created and reports Bad_UserAccessDenied; it reports values when the user
// may read it and stops when not (OPC 10000-4 §5.13.2.1), whether the rights
// come from a change of the user (§5.7.3.1), of a Role (OPC 10000-18 §4.4.1)
// or of the namespace. No value reaches the user who may not read it, be it
// queued or in a message sent before.
func TestMonitoredItem_AccessRights(t *testing.T) {
	user := func(name string) *ua.IdentityMappingRuleType {
		return &ua.IdentityMappingRuleType{CriteriaType: ua.IdentityCriteriaTypeUserName, Criteria: name}
	}
	srv, url := newServer(t,
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.AllowUsernameOnNone(),
		server.WithUsernameValidator(func(string, string) error { return nil }),
		server.WithRoleManagement(server.RoleManagement{}),
		server.WithAccessController(server.NewRBACAccessController(nil)),
	)
	f := testutil.AddFixture(t, srv)
	require.NoError(t, srv.RoleSet().AddIdentity(ua.RoleOperator.NodeID(), user("olivia")))
	operators := server.NamespaceDefaults{RolePermissions: []*ua.RolePermissionType{
		{RoleID: ua.RoleOperator.NodeID(), Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeRead},
	}}
	require.NoError(t, srv.SetNamespaceDefaults(f.NS.Name(), operators))

	c := newClient(t, url, opcua.AuthUsername("guest", "x"))
	become := func(name string) {
		t.Helper()
		mustSendRaw[ua.ActivateSessionResponse](t, c, &ua.ActivateSessionRequest{
			ClientSignature:    &ua.SignatureData{},
			UserTokenSignature: &ua.SignatureData{},
			UserIdentityToken:  ua.NewExtensionObject(&ua.UserNameIdentityToken{PolicyID: "", UserName: name, Password: []byte("x")}),
		})
	}
	set := func(v int32) {
		t.Helper()
		require.Equal(t, ua.StatusOK, f.NS.SetAttribute(f.Int32, ua.AttributeIDValue, server.DataValueFromValue(v)))
	}

	sub := newRawSub(t, c, rawSubParams{})
	sub.mustCreateItems(ua.TimestampsToReturnNeither, itemSpec{node: f.Int32, handle: 9, queue: 10, discard: true})
	var last uint32
	next := func() *ua.DataValue {
		t.Helper()
		for deadline := time.Now().Add(waitTimeout); ; {
			require.True(t, time.Now().Before(deadline), "no notification")
			p := publish(t, c)
			if len(p.NotificationMessage.NotificationData) == 0 {
				continue
			}
			last = p.NotificationMessage.SequenceNumber
			dc := dataOf(t, p)
			require.Len(t, dc, 1)
			return dc[0].DV
		}
	}
	denied := func(why string) {
		t.Helper()
		dv := next()
		require.Equal(t, ua.StatusBadUserAccessDenied, dv.Status, why)
		if dv.Value != nil {
			require.Nil(t, dv.Value.Value(), why)
		}
	}
	value := func(want int32, why string) {
		t.Helper()
		dv := next()
		require.Equal(t, ua.StatusOK, dv.Status, why)
		require.Equal(t, want, dv.Value.Value(), why)
	}

	denied("created by guest")
	set(1)
	become("olivia")
	value(1, "the user may read it")
	seq := last
	_, err := c.Republish(context.Background(), sub.id, seq)
	require.NoError(t, err)

	// Values queued for olivia, and those sent to her, are not for guest.
	set(2)
	set(3)
	become("guest")
	denied("the user changed")
	_, err = c.Republish(context.Background(), sub.id, seq)
	require.ErrorIs(t, err, ua.StatusBadMessageNotAvailable)
	set(4)

	require.NoError(t, srv.RoleSet().AddIdentity(ua.RoleOperator.NodeID(), user("guest")))
	value(4, "the role was granted")
	require.NoError(t, srv.RoleSet().RemoveIdentity(ua.RoleOperator.NodeID(), user("guest")))
	denied("the role was taken")

	require.NoError(t, srv.SetNamespaceDefaults(f.NS.Name(), server.NamespaceDefaults{}))
	value(4, "the namespace has no permissions")
	require.NoError(t, srv.SetNamespaceDefaults(f.NS.Name(), operators))
	denied("the namespace has permissions")

	// Events of the Server object are not a matter of reading it.
	ev := mustSendRaw[ua.CreateMonitoredItemsResponse](t, c, &ua.CreateMonitoredItemsRequest{
		SubscriptionID: sub.id, TimestampsToReturn: ua.TimestampsToReturnNeither,
		ItemsToCreate: []*ua.MonitoredItemCreateRequest{{
			ItemToMonitor:  &ua.ReadValueID{NodeID: ua.NewNumericNodeID(0, id.Server), AttributeID: ua.AttributeIDEventNotifier},
			MonitoringMode: ua.MonitoringModeReporting,
			RequestedParameters: &ua.MonitoringParameters{ClientHandle: 10, Filter: ua.NewExtensionObject(&ua.EventFilter{
				SelectClauses: []*ua.SimpleAttributeOperand{{TypeDefinitionID: ua.NewNumericNodeID(0, id.BaseEventType), BrowsePath: []*ua.QualifiedName{{Name: "Message"}}, AttributeID: ua.AttributeIDValue}},
				WhereClause:   &ua.ContentFilter{},
			})},
		}},
	})
	require.Equal(t, ua.StatusOK, ev.Results[0].StatusCode)
}
