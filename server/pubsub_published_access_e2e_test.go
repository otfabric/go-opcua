// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

func publishedEvents(name string, notifier *ua.NodeID, filter *ua.ContentFilter) *ua.PublishedDataSetDataType {
	return &ua.PublishedDataSetDataType{
		Name:            name,
		DataSetMetaData: pubsub.MetaData(name, pubsub.Field{Name: "Severity", Type: ua.TypeIDUint16}),
		DataSetSource: ua.NewExtensionObject(&ua.PublishedEventsDataType{
			EventNotifier:  notifier,
			SelectedFields: []*ua.SimpleAttributeOperand{{BrowsePath: []*ua.QualifiedName{{Name: "Severity"}}, AttributeID: ua.AttributeIDValue}},
			Filter:         filter,
		}),
	}
}

func ofTypeFilter(t uint32) *ua.ContentFilter {
	return &ua.ContentFilter{Elements: []*ua.ContentFilterElement{{FilterOperator: ua.FilterOperatorOfType,
		FilterOperands: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.LiteralOperand{Value: ua.MustVariant(nid(t))})}}}}
}

// TestPublishedDataSetAccessE2E: a client that configures a PublishedDataSet needs
// the right to its variables, events and Methods: "The user has not the rights to
// access the element" (OPC 10000-14 §9.1.3.7.6).
func TestPublishedDataSetAccessE2E(t *testing.T) {
	t.Parallel()
	var open, secret, notifier, obj, run *server.Node
	f := newEnforcement(t, func(f *enforcement) {
		open, secret = server.NewVariableNode(ua.NewStringNodeID(f.ns.ID(), "open"), "open", int32(1)), server.NewVariableNode(ua.NewStringNodeID(f.ns.ID(), "secret"), "secret", int32(2))
		f.ns.AddNode(open)
		f.ns.AddNode(secret)
		notifier, obj, run = f.node("notifier", ua.NodeClassObject), f.node("obj", ua.NodeClassObject), f.node("run", ua.NodeClassMethod)
		require.NoError(t, notifier.SetAttribute(ua.AttributeIDEventNotifier, server.DataValueFromValue(byte(1))))
		obj.AddRef(run, id.HasComponent, true)
		f.srv.RegisterMethod(obj.ID(), run.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return nil, ua.StatusOK
		})
		permit(t, secret, ua.RoleOperator, ua.PermissionTypeRead)
		permit(t, obj, ua.RoleOperator, ua.PermissionTypeCall)
		permit(t, notifier, ua.RoleConfigureAdmin, ua.PermissionTypeReceiveEvents)
	}, server.WithAccessController(server.NewRBACAccessController(nil)), server.WithPubSub(nil),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			roles := []*ua.NodeID{ua.RoleConfigureAdmin.NodeID()}
			if u, ok := tok.(*ua.UserNameIdentityToken); ok && u.UserName == "bob" {
				roles = append(roles, ua.RoleOperator.NodeID(), ua.RoleSecurityAdmin.NodeID())
			}
			return roles
		}))
	items := func(name string, v *server.Node) *ua.PublishedDataSetDataType {
		return pubsub.PublishedDataItems(name, pubsub.Var("v", v.ID(), ua.TypeIDInt32))
	}
	methods := func(name string, object *server.Node) *ua.PublishedDataSetDataType {
		return pubsub.PublishedActionMethods(name, []pubsub.Field{{Name: "A", Type: ua.TypeIDInt32}}, nil,
			[]*ua.ActionTargetDataType{pubsub.ActionTargetOf(1, "Run")}, []*ua.ActionMethodDataType{pubsub.ActionMethodOf(object.ID(), run.ID())})
	}
	sets := []*ua.PublishedDataSetDataType{
		items("open", open), items("secret", secret),
		publishedEvents("system", notifier.ID(), ofTypeFilter(id.SystemEventType)),
		publishedEvents("all", notifier.ID(), nil),
		publishedEvents("audit", notifier.ID(), ofTypeFilter(id.AuditCreateSessionEventType)),
		methods("methods", obj),
	}
	refs := func(op ua.PubSubConfigurationRefMask, n int) []*ua.PubSubConfigurationRefDataType {
		var rs []*ua.PubSubConfigurationRefDataType
		for i := range n {
			rs = append(rs, remote.Ref(op, refPDS, 0, 0, uint16(i)))
		}
		return rs
	}
	file := &ua.PubSubConfiguration2DataType{PublishedDataSets: sets}
	ok, denied := ua.StatusOK, ua.StatusBadUserAccessDenied
	alice, bob := remote.New(f.secured(t, signAndEncrypt, "alice")), remote.New(f.secured(t, signAndEncrypt, "bob"))
	want := []ua.StatusCode{ok, denied, ok, denied, denied, denied}

	res := updateResult(t, alice, file, true, refs(refAdd, len(sets))...)
	require.Equal(t, want, res.Results)
	require.False(t, res.ChangesApplied)
	require.Empty(t, f.srv.PubSub().Configuration().PublishedDataSets)
	res = updateResult(t, alice, file, false, refs(refAdd, len(sets))...)
	require.Equal(t, want, res.Results)
	require.Len(t, f.srv.PubSub().Configuration().PublishedDataSets, 2)

	// Those who have the rights; a Remove needs none of them.
	res = updateResult(t, bob, file, false, refs(refModify, 1)[0], remote.Ref(refAdd, refPDS, 0, 0, 1))
	require.Equal(t, []ua.StatusCode{ok, ok}, res.Results)
	require.Equal(t, []ua.StatusCode{ok, ok, ok}, updateResult(t, bob, file, false, refs(refAdd, len(sets))[3:]...).Results)
	require.Equal(t, want, updateResult(t, alice, file, false, refs(refModify, len(sets))...).Results)
	require.Equal(t, []ua.StatusCode{ok, ok, ok, ok, ok, ok}, updateResult(t, alice, file, false, refs(refRemove, len(sets))...).Results)

	// The events of the notifier, and the AccessRestrictions of what is configured.
	permit(t, notifier, ua.RoleOperator, ua.PermissionTypeReceiveEvents)
	file.PublishedDataSets = sets[2:3]
	require.Equal(t, []ua.StatusCode{denied}, updateResult(t, alice, file, false, refs(refAdd, 1)...).Results)
	restrict(t, notifier, ua.AccessRestrictionTypeEncryptionRequired)
	restrict(t, obj, ua.AccessRestrictionTypeEncryptionRequired)
	file.PublishedDataSets = []*ua.PublishedDataSetDataType{sets[2], sets[5]}
	require.Equal(t, []ua.StatusCode{ok, ok}, updateResult(t, bob, file, false, refs(refAdd, 2)...).Results)
	require.Equal(t, []ua.StatusCode{ok, ok}, updateResult(t, bob, file, false, refs(refRemove, 2)...).Results)
	low := ua.StatusBadSecurityModeInsufficient
	// The file itself needs an encrypted channel; a Method of the application
	// that makes the update does not.
	_, err := remote.New(f.secured(t, ua.MessageSecurityModeSign, "bob")).UpdateConfiguration(context.Background(), file, refs(refAdd, 1), false)
	require.ErrorIs(t, err, low)
	signed := f.secured(t, ua.MessageSecurityModeSign, "bob")
	for i, r := range refs(refAdd, 2) {
		f.srv.RegisterMethod(nid(id.Server), psStoreBridge, func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			res, sc := f.srv.UpdatePubSubConfiguration(ctx, file, false, []*ua.PubSubConfigurationRefDataType{r})
			if sc != ua.StatusOK {
				return nil, sc
			}
			return nil, res.ReferenceResults[0]
		})
		require.Equal(t, low, psCall(t, signed, nid(id.Server), psStoreBridge).StatusCode, i)
	}
}
