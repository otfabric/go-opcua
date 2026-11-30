// SPDX-License-Identifier: MIT

package history

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// releaseCounter counts the continuation points that the historian is told to
// release.
type releaseCounter struct {
	*server.Historian
	released atomic.Int32
}

func (h *releaseCounter) ReleaseContinuation(cp []byte) {
	h.released.Add(1)
	h.Historian.ReleaseContinuation(cp)
}

// TestHistory_PermissionRemovedBetweenPages: ReadHistory is checked for each
// HistoryRead, also for one that goes on at a continuation point ("The Client is
// allowed to read the history associated with a Node", OPC 10000-3 §8.55). What is
// denied has no data and ends the continuation point: it does not work when the
// permission is back.
func TestHistory_PermissionRemovedBetweenPages(t *testing.T) {
	const others = ua.PermissionTypeBrowse | ua.PermissionTypeRead | ua.PermissionTypeReceiveEvents
	const all = others | ua.PermissionTypeReadHistory
	h := &releaseCounter{Historian: server.NewHistorian()}
	c, f, srv, _ := setupWith(t, func(srv *server.Server, f *testutil.Fixture) {
		h.EnableNode(f.HistoryVar, 0)
		for i := range 10 {
			h.RecordValue(f.HistoryVar, histSample(i, float64(i)))
		}
		h.EnableNode(f.Double, 0)
		for i := range 5 {
			h.RecordValue(f.Double, histSample(i, float64(i)))
		}
		// The first five have a modification each.
		for i := range 5 {
			v := histSample(i, float64(i+100))
			r := h.UpdateData(f.HistoryVar, ua.PerformUpdateTypeReplace, []*ua.DataValue{v})
			require.Equal(t, []ua.StatusCode{ua.StatusOK}, r.OperationResults)
		}
		h.EnableEvents(f.EventObject, 100)
		srv.SetHistorian(h)
		require.NoError(t, srv.EnableEventHistory(f.EventObject, server.EventHistoryOptions{}))
		for i := range 10 {
			emitHistEvent(srv, f.EventObject, i)
		}
	}, server.WithAccessController(server.NewRBACAccessController(nil)))
	ctx := context.Background()
	grant := func(node *ua.NodeID, p ua.PermissionType) {
		t.Helper()
		require.NoError(t, srv.Node(node).SetAttribute(ua.AttributeIDRolePermissions, server.DataValueFromValue([]*ua.ExtensionObject{
			ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleAnonymous.NodeID(), Permissions: p}),
			ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleAuthenticatedUser.NodeID(), Permissions: all}),
		})))
	}

	raw := &ua.ReadRawModifiedDetails{StartTime: histAt(0), EndTime: histAt(100), NumValuesPerNode: 2}
	modified := &ua.ReadRawModifiedDetails{IsReadModified: true, StartTime: histAt(0), EndTime: histAt(100), NumValuesPerNode: 2}
	events := &ua.ReadEventDetails{StartTime: histAt(0), EndTime: histAt(100), NumValuesPerNode: 2, Filter: evtSelect}
	read := func(t *testing.T, c *opcua.Client, details any, release bool, nodes ...*ua.HistoryReadValueID) []*ua.HistoryReadResult {
		t.Helper()
		resp := mustSendRaw[ua.HistoryReadResponse](t, c, &ua.HistoryReadRequest{
			HistoryReadDetails: ua.NewExtensionObject(details), TimestampsToReturn: ua.TimestampsToReturnBoth,
			ReleaseContinuationPoints: release, NodesToRead: nodes,
		})
		require.Len(t, resp.Results, len(nodes))
		return resp.Results
	}
	size := func(t *testing.T, r *ua.HistoryReadResult) int {
		t.Helper()
		require.Equal(t, ua.StatusOK, r.StatusCode)
		switch d := r.HistoryData.Value.(type) {
		case *ua.HistoryData:
			return len(d.DataValues)
		case *ua.HistoryModifiedData:
			return len(d.DataValues)
		case *ua.HistoryEvent:
			return len(d.Events)
		default:
			t.Fatalf("%T", d)
			return 0
		}
	}

	for _, tt := range []struct {
		name    string
		node    *ua.NodeID
		details any
	}{
		{"Raw", f.HistoryVar, raw},
		{"Modified", f.HistoryVar, modified},
		{"Events", f.EventObject, events},
	} {
		at := func(cp []byte) *ua.HistoryReadValueID {
			return &ua.HistoryReadValueID{NodeID: tt.node, ContinuationPoint: cp}
		}
		first := func(t *testing.T) []byte {
			t.Helper()
			grant(tt.node, all)
			r := read(t, c, tt.details, false, at(nil))[0]
			require.Equal(t, 2, size(t, r))
			require.NotEmpty(t, r.ContinuationPoint)
			return r.ContinuationPoint
		}
		t.Run(tt.name, func(t *testing.T) {
			// With the permission it goes on.
			r := read(t, c, tt.details, false, at(first(t)))[0]
			require.Equal(t, 2, size(t, r))
			require.Equal(t, ua.StatusOK, read(t, c, tt.details, true, at(r.ContinuationPoint))[0].StatusCode)

			t.Run("Denied", func(t *testing.T) {
				cp := first(t)
				grant(tt.node, others)
				released := h.released.Load()
				r := read(t, c, tt.details, false, at(cp))[0]
				require.Equal(t, ua.StatusBadUserAccessDenied, r.StatusCode)
				require.Nil(t, r.ContinuationPoint)
				require.True(t, r.HistoryData == nil || r.HistoryData.Value == nil, "%v", r.HistoryData)
				require.Equal(t, released+1, h.released.Load(), "the provider's point is released")
				for _, p := range []ua.PermissionType{others, all} {
					grant(tt.node, p)
					require.Equal(t, ua.StatusBadContinuationPointInvalid, read(t, c, tt.details, false, at(cp))[0].StatusCode)
					require.Equal(t, ua.StatusBadContinuationPointInvalid, read(t, c, tt.details, true, at(cp))[0].StatusCode)
				}
				require.Equal(t, 2, size(t, read(t, c, tt.details, false, at(nil))[0]), "a new read")
			})
			t.Run("Released", func(t *testing.T) {
				cp := first(t)
				grant(tt.node, others)
				r := read(t, c, tt.details, true, at(cp))[0]
				require.Equal(t, ua.StatusOK, r.StatusCode)
				require.True(t, r.HistoryData == nil || r.HistoryData.Value == nil, "%v", r.HistoryData)
				for _, p := range []ua.PermissionType{others, all} {
					grant(tt.node, p)
					require.Equal(t, ua.StatusBadContinuationPointInvalid, read(t, c, tt.details, false, at(cp))[0].StatusCode)
				}
			})
			t.Run("NoPermissions", func(t *testing.T) {
				cp := first(t)
				grant(tt.node, 0)
				r := read(t, c, tt.details, false, at(cp))[0]
				require.NotEqual(t, ua.StatusOK, r.StatusCode)
				require.True(t, r.HistoryData == nil || r.HistoryData.Value == nil, "%v", r.HistoryData)
				grant(tt.node, all)
				require.Equal(t, ua.StatusBadContinuationPointInvalid, read(t, c, tt.details, false, at(cp))[0].StatusCode)
			})
		})
	}

	// One of two operations is denied: the other one goes on.
	t.Run("OtherOperation", func(t *testing.T) {
		grant(f.HistoryVar, all)
		grant(f.Double, all)
		a, b := &ua.HistoryReadValueID{NodeID: f.HistoryVar}, &ua.HistoryReadValueID{NodeID: f.Double}
		r := read(t, c, raw, false, a, b)
		for i, n := range []*ua.HistoryReadValueID{a, b} {
			require.Equal(t, 2, size(t, r[i]))
			n.ContinuationPoint = r[i].ContinuationPoint
		}
		grant(f.HistoryVar, others)
		r = read(t, c, raw, false, a, b)
		require.Equal(t, ua.StatusBadUserAccessDenied, r[0].StatusCode)
		require.Empty(t, r[0].ContinuationPoint)
		require.Equal(t, seq(2, 3), histValues(t, r[1]))
	})

	// An event is in a page only if the session may receive it then.
	t.Run("ReceiveEvents", func(t *testing.T) {
		grant(f.EventObject, all)
		r := read(t, c, events, false, &ua.HistoryReadValueID{NodeID: f.EventObject})[0]
		require.Equal(t, 2, size(t, r))
		grant(f.EventObject, all&^ua.PermissionTypeReceiveEvents)
		var left int
		for cp := r.ContinuationPoint; len(cp) > 0; cp = r.ContinuationPoint {
			resp, err := c.HistoryReadEvent(ctx, []*ua.HistoryReadValueID{{NodeID: f.EventObject, ContinuationPoint: cp}}, events)
			require.NoError(t, err)
			if r = resp.Results[0]; r.HistoryData != nil && r.HistoryData.Value != nil {
				left += len(r.HistoryData.Value.(*ua.HistoryEvent).Events)
			}
		}
		require.Zero(t, left)
	})
}
