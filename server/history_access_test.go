// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// historyDenier refuses reads and writes of one node.
type historyDenier struct {
	DefaultAccessController
	node *ua.NodeID
}

func (d historyDenier) CheckRead(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	if n.Equal(d.node) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

func (d historyDenier) CheckWrite(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	if n.Equal(d.node) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

func dataHistoryServer(t *testing.T) (*Server, *AttributeService, *Historian, *Node) {
	t.Helper()
	s := newTestServer()
	ns := NewNodeNameSpace(s, "urn:test:history")
	v := ns.AddNewVariableStringNode("Tank", int32(1))
	h := NewHistorian()
	h.EnableNode(v.ID(), 0)
	base := time.Now().Add(-time.Hour)
	for i := 0; i < 3; i++ {
		h.RecordValue(v.ID(), &ua.DataValue{
			EncodingMask:    ua.DataValueValue | ua.DataValueSourceTimestamp,
			Value:           ua.MustVariant(int32(i)),
			SourceTimestamp: base.Add(time.Duration(i) * time.Minute),
		})
	}
	s.SetHistorian(h)
	return s, &AttributeService{srv: s}, h, v
}

func historyReadRaw(t *testing.T, svc *AttributeService, nodes ...*ua.NodeID) []*ua.HistoryReadResult {
	t.Helper()
	ids := make([]*ua.HistoryReadValueID, len(nodes))
	for i, n := range nodes {
		ids[i] = &ua.HistoryReadValueID{NodeID: n}
	}
	resp, err := svc.HistoryRead(context.Background(), nil, &ua.HistoryReadRequest{
		RequestHeader: reqHeader(),
		HistoryReadDetails: ua.NewExtensionObject(&ua.ReadRawModifiedDetails{
			StartTime: time.Now().Add(-2 * time.Hour), EndTime: time.Now(),
		}),
		TimestampsToReturn: ua.TimestampsToReturnBoth,
		NodesToRead:        ids,
	}, 1)
	require.NoError(t, err)
	return resp.(*ua.HistoryReadResponse).Results
}

func TestHistoryReadUpdate_DeniedByAccessController(t *testing.T) {
	s, svc, _, v := dataHistoryServer(t)
	require.Equal(t, ua.StatusOK, historyReadRaw(t, svc, v.ID())[0].StatusCode)

	s.cfg.accessController = historyDenier{node: v.ID()}
	require.Equal(t, ua.StatusBadUserAccessDenied, historyReadRaw(t, svc, v.ID())[0].StatusCode)
	for _, d := range []any{
		&ua.UpdateDataDetails{NodeID: v.ID(), PerformInsertReplace: ua.PerformUpdateTypeInsert,
			UpdateValues: []*ua.DataValue{{EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp, Value: ua.MustVariant(int32(-1)), SourceTimestamp: time.Now()}}},
		&ua.DeleteRawModifiedDetails{NodeID: v.ID(), StartTime: time.Now().Add(-2 * time.Hour), EndTime: time.Now()},
		ua.DeleteAtTimeDetails{NodeID: v.ID(), ReqTimes: []time.Time{time.Now()}},
	} {
		r := historyUpdate(t, svc, d)
		require.Equal(t, ua.StatusBadUserAccessDenied, r[0].StatusCode, "%T", d)
	}
	// The history is unchanged.
	s.cfg.accessController = DefaultAccessController{}
	res := historyReadRaw(t, svc, v.ID())
	require.Equal(t, ua.StatusOK, res[0].StatusCode)
	require.Len(t, res[0].HistoryData.Value.(*ua.HistoryData).DataValues, 3)
}

func TestHistoryRead_AccessLevelHistoryBit(t *testing.T) {
	_, svc, _, v := dataHistoryServer(t)
	v.mu.Lock()
	v.attr[ua.AttributeIDAccessLevel] = DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead))
	v.mu.Unlock()
	require.Equal(t, ua.StatusBadNotReadable, historyReadRaw(t, svc, v.ID())[0].StatusCode)
	r := historyUpdate(t, svc, &ua.DeleteRawModifiedDetails{NodeID: v.ID(), EndTime: time.Now()})
	require.Equal(t, ua.StatusBadNotWritable, r[0].StatusCode)

	v.mu.Lock()
	v.attr[ua.AttributeIDAccessLevel] = DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeHistoryRead | ua.AccessLevelTypeHistoryWrite))
	v.attr[ua.AttributeIDUserAccessLevel] = DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead))
	v.mu.Unlock()
	require.Equal(t, ua.StatusBadUserAccessDenied, historyReadRaw(t, svc, v.ID())[0].StatusCode)
	r = historyUpdate(t, svc, ua.UpdateDataDetails{NodeID: v.ID(), PerformInsertReplace: ua.PerformUpdateTypeInsert})
	require.Equal(t, ua.StatusBadUserAccessDenied, r[0].StatusCode)

	v.mu.Lock()
	v.attr[ua.AttributeIDUserAccessLevel] = DataValueFromValue(byte(ua.AccessLevelTypeHistoryRead))
	v.mu.Unlock()
	require.Equal(t, ua.StatusOK, historyReadRaw(t, svc, v.ID())[0].StatusCode)
}

func TestHistoryRead_DataNodeChecks(t *testing.T) {
	_, svc, _, v := dataHistoryServer(t)
	res := historyReadRaw(t, svc, nil, ua.NewStringNodeID(9, "not-in-address-space"))
	require.Equal(t, ua.StatusBadNodeIDInvalid, res[0].StatusCode)
	// A node of the provider only is left to the provider.
	require.NotEqual(t, ua.StatusBadUserAccessDenied, res[1].StatusCode)

	// AccessRestrictions apply to data history as to Read.
	v.mu.Lock()
	v.attr[ua.AttributeIDAccessRestrictions] = DataValueFromValue(uint16(ua.AccessRestrictionTypeEncryptionRequired))
	v.mu.Unlock()
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, historyReadRaw(t, svc, v.ID())[0].StatusCode)
	r := historyUpdate(t, svc, &ua.DeleteAtTimeDetails{NodeID: v.ID()})
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, r[0].StatusCode)
}

// TestHistory_DeletedNode: the rights to the history of a Node that was deleted
// are unknown.
func TestHistory_DeletedNode(t *testing.T) {
	s, svc, h, v := dataHistoryServer(t)
	ns, err := s.Namespace(int(v.ID().Namespace()))
	require.NoError(t, err)
	values := &auditValues{node: v.ID(), history: true}
	require.True(t, s.maySee(context.Background(), nil, values))
	require.Equal(t, ua.StatusGood, ns.DeleteNode(v.ID()))
	require.Equal(t, ua.StatusBadNodeIDUnknown, historyReadRaw(t, svc, v.ID())[0].StatusCode)
	require.False(t, s.maySee(context.Background(), nil, values))
	for _, d := range []any{
		&ua.UpdateDataDetails{NodeID: v.ID(), PerformInsertReplace: ua.PerformUpdateTypeInsert},
		&ua.DeleteRawModifiedDetails{NodeID: v.ID(), StartTime: time.Now().Add(-2 * time.Hour), EndTime: time.Now()},
		&ua.DeleteAtTimeDetails{NodeID: v.ID(), ReqTimes: []time.Time{time.Now()}},
	} {
		require.Equal(t, ua.StatusBadNodeIDUnknown, historyUpdate(t, svc, d)[0].StatusCode, "%T", d)
	}

	// With a Node again its rights decide.
	require.NotNil(t, ns.AddNode(v))
	require.Len(t, historyReadRaw(t, svc, v.ID())[0].HistoryData.Value.(*ua.HistoryData).DataValues, 3)
	require.Equal(t, ua.StatusGood, ns.DeleteNode(v.ID()))
	h.EnableNode(v.ID(), 0) // a node of the provider
	require.Equal(t, ua.StatusGoodNoData, historyReadRaw(t, svc, v.ID())[0].StatusCode)

	// A node without a store, and one that is not in the namespace.
	other := ns.AddNode(NewVariableNode(ua.NewStringNodeID(v.ID().Namespace(), "other"), "other", int32(1)))
	require.Equal(t, ua.StatusGood, ns.DeleteNode(other.ID()))
	require.Equal(t, ua.StatusBadNodeIDUnknown, ns.DeleteNode(v.ID()))
	require.Equal(t, ua.StatusGoodNoData, historyReadRaw(t, svc, v.ID())[0].StatusCode)
	(*Server)(nil).historyNodeDeleted(v.ID())
}

// TestHistory_ProviderNode: the defaults of its namespace are the rights to the
// history of a node that the provider has alone.
func TestHistory_ProviderNode(t *testing.T) {
	s, svc, h, v := dataHistoryServer(t)
	own := ua.NewStringNodeID(v.ID().Namespace(), "own")
	h.EnableNode(own, 0)
	del := &ua.DeleteRawModifiedDetails{NodeID: own, StartTime: time.Now().Add(-2 * time.Hour), EndTime: time.Now()}
	status := func() [2]ua.StatusCode {
		t.Helper()
		return [2]ua.StatusCode{historyReadRaw(t, svc, own)[0].StatusCode, historyUpdate(t, svc, del)[0].StatusCode}
	}
	open := status()
	require.Equal(t, ua.StatusGoodNoData, open[0])
	defaults := func(d NamespaceDefaults) {
		t.Helper()
		require.NoError(t, s.SetNamespaceDefaults("urn:test:history", d))
	}
	grant := func(p ua.PermissionType) []*ua.RolePermissionType {
		return []*ua.RolePermissionType{{RoleID: ua.RoleAnonymous.NodeID(), Permissions: p}}
	}
	denied, insecure := ua.StatusBadUserAccessDenied, ua.StatusBadSecurityModeInsufficient
	defaults(NamespaceDefaults{RolePermissions: grant(ua.PermissionTypeReadHistory)})
	require.Equal(t, [2]ua.StatusCode{open[0], denied}, status())
	defaults(NamespaceDefaults{RolePermissions: grant(ua.PermissionTypeDeleteHistory)})
	require.Equal(t, [2]ua.StatusCode{denied, open[1]}, status())
	defaults(NamespaceDefaults{HasAccessRestrictions: true, AccessRestrictions: ua.AccessRestrictionTypeSigningRequired})
	require.Equal(t, [2]ua.StatusCode{insecure, insecure}, status())
}

// TestHistory_EmbeddedRBAC: the history permissions hold for a type that embeds
// an RBACAccessController (OPC 10000-3 §8.55), next to its CheckRead and
// CheckWrite.
func TestHistory_EmbeddedRBAC(t *testing.T) {
	s, svc, _, v := dataHistoryServer(t)
	s.cfg.accessController = struct{ *RBACAccessController }{NewRBACAccessController(s)}
	del := &ua.DeleteRawModifiedDetails{NodeID: v.ID(), StartTime: time.Now().Add(-2 * time.Hour), EndTime: time.Now()}
	grantOnly(t, v, ua.RoleAnonymous, ua.PermissionTypeRead|ua.PermissionTypeWrite)
	require.Equal(t, ua.StatusBadUserAccessDenied, historyReadRaw(t, svc, v.ID())[0].StatusCode)
	require.Equal(t, ua.StatusBadUserAccessDenied, historyUpdate(t, svc, del)[0].StatusCode)
	grantOnly(t, v, ua.RoleAnonymous, ua.PermissionTypeReadHistory|ua.PermissionTypeDeleteHistory)
	require.Equal(t, ua.StatusBadUserAccessDenied, historyReadRaw(t, svc, v.ID())[0].StatusCode, "CheckRead")
	require.Equal(t, ua.StatusBadUserAccessDenied, historyUpdate(t, svc, del)[0].StatusCode, "CheckWrite")
	grantOnly(t, v, ua.RoleAnonymous, ua.PermissionTypeRead|ua.PermissionTypeWrite|ua.PermissionTypeReadHistory|ua.PermissionTypeDeleteHistory)
	require.Equal(t, ua.StatusOK, historyReadRaw(t, svc, v.ID())[0].StatusCode)
	require.Equal(t, ua.StatusOK, historyUpdate(t, svc, del)[0].StatusCode)
}

// TestHistory_NodeAddedByClient: a Node that AddNodes added with the NodeId of
// a deleted one has none of its history.
func TestHistory_NodeAddedByClient(t *testing.T) {
	s, svc, h, v := dataHistoryServer(t)
	s.cfg.nodeManagement = true
	ns := v.ns
	nodes := &NodeManagementService{srv: s}
	add := func(nid *ua.NodeID, class ua.NodeClass, typ uint32, attributes any) {
		t.Helper()
		require.Equal(t, ua.StatusGood, ns.DeleteNode(nid))
		resp, err := nodes.AddNodes(context.Background(), nil, &ua.AddNodesRequest{RequestHeader: reqHeader(), NodesToAdd: []*ua.AddNodesItem{{
			ParentNodeID: ua.NewExpandedNodeID(ns.Objects().ID(), "", 0), ReferenceTypeID: n0(id.Organizes),
			RequestedNewNodeID: ua.NewExpandedNodeID(nid, "", 0), BrowseName: &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: nid.String()},
			NodeClass: class, TypeDefinition: ua.NewExpandedNodeID(n0(typ), "", 0), NodeAttributes: ua.NewExtensionObject(attributes),
		}}}, 1)
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, resp.(*ua.AddNodesResponse).Results[0].StatusCode)
	}
	add(v.ID(), ua.NodeClassVariable, id.BaseDataVariableType, &ua.VariableAttributes{
		SpecifiedAttributes: uint32(ua.NodeAttributesMaskAccessLevel | ua.NodeAttributesMaskUserAccessLevel), AccessLevel: 0xff, UserAccessLevel: 0xff,
	})
	require.Equal(t, ua.StatusBadHistoryOperationUnsupported, historyReadRaw(t, svc, v.ID())[0].StatusCode)
	require.Equal(t, ua.StatusBadHistoryOperationUnsupported,
		historyUpdate(t, svc, &ua.DeleteAtTimeDetails{NodeID: v.ID(), ReqTimes: []time.Time{time.Now()}})[0].StatusCode)
	require.False(t, s.maySee(context.Background(), nil, &auditValues{node: v.ID(), history: true}))
	h.EnableNode(v.ID(), 0)
	require.Equal(t, ua.StatusGoodNoData, historyReadRaw(t, svc, v.ID())[0].StatusCode)

	// So for the event history.
	pump := ns.AddNode(NewFolderNode(ua.NewStringNodeID(ns.ID(), "Pump"), "Pump"))
	h.EnableEvents(pump.ID(), 0)
	require.NoError(t, s.EnableEventHistory(pump.ID(), EventHistoryOptions{}))
	emitAt(s, pump.ID(), "a", 1, nil)
	read := func() ua.StatusCode {
		return historyReadEvents(t, svc, &ua.ReadEventDetails{StartTime: evAt(0), EndTime: evAt(9), Filter: ua.NewEventFilter().Select("EventId").Build()},
			false, &ua.HistoryReadValueID{NodeID: pump.ID()}).Results[0].StatusCode
	}
	require.Equal(t, ua.StatusOK, read())
	add(pump.ID(), ua.NodeClassObject, id.FolderType, &ua.ObjectAttributes{SpecifiedAttributes: uint32(ua.NodeAttributesMaskEventNotifier), EventNotifier: byte(ua.EventNotifierTypeSubscribeToEvents | ua.EventNotifierTypeHistoryRead)})
	require.Equal(t, ua.StatusBadHistoryOperationUnsupported, read())
	h.EnableEvents(pump.ID(), 0)
	require.Equal(t, ua.StatusGoodNoData, read())
}
