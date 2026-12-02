// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// viewSwitch is an AccessController that denies browsing and reading the
// nodes of the maps.
type viewSwitch struct {
	DefaultAccessController
	browse, read map[string]bool
}

func (a *viewSwitch) CheckBrowse(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	if a.browse[n.String()] {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

func (a *viewSwitch) CheckRead(_ context.Context, _ *Session, n *ua.NodeID) ua.StatusCode {
	if a.read[n.String()] {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// TestBrowseNext_Access: the rights of a BrowseNext are those of its session
// and channel, which may be others than at the Browse (Part 4 §5.7.3.1 lets a
// session change its user).
func TestBrowseNext_Access(t *testing.T) {
	srv := newTestServer()
	ac := &viewSwitch{browse: map[string]bool{}}
	srv.cfg.accessController = ac
	svc := &ViewService{srv: srv, cps: newCPStore[browseContinuation]()}
	node := ua.NewNumericNodeID(0, id.Server)

	st, cp := browseCP(t, svc, reqHeader())
	require.Equal(t, ua.StatusOK, st)
	ac.browse[node.String()] = true
	require.Equal(t, ua.StatusBadUserAccessDenied, browseNext(t, svc, reqHeader(), cp))
	delete(ac.browse, node.String())
	require.Equal(t, ua.StatusBadContinuationPointInvalid, browseNext(t, svc, reqHeader(), cp), "a denied point is used")

	_, cp = browseCP(t, svc, reqHeader())
	n := srv.Node(node)
	n.mu.Lock()
	n.attr[ua.AttributeIDAccessRestrictions] = DataValueFromValue(uint16(ua.AccessRestrictionTypeSigningRequired | ua.AccessRestrictionTypeApplyRestrictionsToBrowse))
	n.mu.Unlock()
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, browseNext(t, svc, reqHeader(), cp))
}

// TestBrowseNext_SessionDiagnostics: the sessions that a BrowseNext lists are
// those the user may see now.
func TestBrowseNext_SessionDiagnostics(t *testing.T) {
	srv := newTestServer()
	sess := srv.sb.NewSession()
	ns := srv.diag.sessionNamespace()
	svc := &ViewService{srv: srv, cps: newCPStore[browseContinuation]()}
	ref := func(n *ua.NodeID) *ua.ReferenceDescription {
		return &ua.ReferenceDescription{NodeID: ua.NewExpandedNodeID(n, "", 0)}
	}
	other := ua.NewGUIDNodeID(ns, "1B2D6AB4-61F4-4E8F-9E10-6E8B1F4E3E01")
	own := ua.NewNumericNodeID(0, 1)
	point := func() []byte {
		cps := svc.cps.begin(sessionKey(sess), 10)
		return cps.storeNext(browseContinuation{
			node: ua.NewNumericNodeID(0, id.ServerServerDiagnosticsSessionsDiagnosticsSummary),
			refs: []*ua.ReferenceDescription{ref(other), ref(own), ref(own)},
			max:  2,
		}, 0)
	}
	next := func() *ua.BrowseResult {
		t.Helper()
		resp, err := svc.BrowseNext(context.Background(), nil, &ua.BrowseNextRequest{
			RequestHeader:      &ua.RequestHeader{AuthenticationToken: sess.AuthTokenID},
			ContinuationPoints: [][]byte{point()},
		}, 1)
		require.NoError(t, err)
		return resp.(*ua.BrowseNextResponse).Results[0]
	}
	sess.setRoles([]*ua.NodeID{ua.RoleAnonymous.NodeID(), ua.RoleSecurityAdmin.NodeID()})
	res := next()
	require.Equal(t, ua.StatusGood, res.StatusCode)
	require.Len(t, res.References, 2)
	require.True(t, res.References[0].NodeID.NodeID.Equal(other))
	require.NotEmpty(t, res.ContinuationPoint)

	sess.setRoles([]*ua.NodeID{ua.RoleAnonymous.NodeID(), ua.RoleObserver.NodeID()})
	res = next()
	require.Equal(t, ua.StatusGood, res.StatusCode)
	require.Equal(t, []*ua.ReferenceDescription{ref(own), ref(own)}, res.References)
	require.Empty(t, res.ContinuationPoint)
}

// TestQueryNext_Access: what a QueryNext returns is what its session may
// browse and read then.
func TestQueryNext_Access(t *testing.T) {
	srv := newTestServer()
	srv.cfg.query = true
	ac := &viewSwitch{browse: map[string]bool{}, read: map[string]bool{}}
	srv.cfg.accessController = ac
	svc := &QueryService{srv: srv, cps: newCPStore[queryContinuation]()}
	ns := NewNodeNameSpace(srv, "urn:test:query-access")
	typ := ua.NewStringNodeID(ns.ID(), "Type")
	ns.AddNode(NewNode(typ, map[ua.AttributeID]*ua.DataValue{
		ua.AttributeIDNodeClass: DataValueFromValue(uint32(ua.NodeClassVariableType)),
	}, nil, nil))
	var vars []*Node
	for i, name := range []string{"a", "b", "c", "d", "e", "f"} {
		n := ns.AddNewVariableStringNode(name, int32(i))
		n.AddRef(srv.Node(typ), id.HasTypeDefinition, true)
		vars = append(vars, n)
	}
	first := func() *ua.QueryFirstResponse {
		t.Helper()
		resp, err := svc.QueryFirst(context.Background(), nil, &ua.QueryFirstRequest{
			RequestHeader:       reqHeader(),
			MaxDataSetsToReturn: 2,
			NodeTypes: []*ua.NodeTypeDescription{{
				TypeDefinitionNode: ua.NewExpandedNodeID(typ, "", 0),
				DataToReturn:       []*ua.QueryDataDescription{{AttributeID: ua.AttributeIDValue}},
			}},
		}, 1)
		require.NoError(t, err)
		return resp.(*ua.QueryFirstResponse)
	}
	next := func(sc *uasc.SecureChannel, cp []byte) *ua.QueryNextResponse {
		t.Helper()
		resp, err := svc.QueryNext(context.Background(), sc, &ua.QueryNextRequest{RequestHeader: reqHeader(), ContinuationPoint: cp}, 1)
		require.NoError(t, err)
		return resp.(*ua.QueryNextResponse)
	}
	values := func(sets []*ua.QueryDataSet) map[string]any {
		out := map[string]any{}
		for _, s := range sets {
			out[s.NodeID.NodeID.StringID()] = s.Values[0].Value()
		}
		return out
	}

	qf := first()
	require.Equal(t, map[string]any{"a": int32(0), "b": int32(1)}, values(qf.QueryDataSets))
	require.NotEmpty(t, qf.ContinuationPoint)

	// c may not be browsed any more, d not read, and e is deleted.
	ac.browse[vars[2].ID().String()] = true
	ac.read[vars[3].ID().String()] = true
	require.Equal(t, ua.StatusOK, ns.DeleteNode(vars[4].ID()))
	qn := next(nil, qf.ContinuationPoint)
	require.Equal(t, map[string]any{"d": ua.StatusBadUserAccessDenied, "f": int32(5)}, values(qn.QueryDataSets))
	require.Empty(t, qn.RevisedContinuationPoint)

	// A continuation of which nothing is left to see.
	ac.read = map[string]bool{}
	qf = first()
	require.Equal(t, map[string]any{"a": int32(0), "b": int32(1)}, values(qf.QueryDataSets))
	ac.browse[vars[3].ID().String()], ac.browse[vars[5].ID().String()] = true, true
	qn = next(nil, qf.ContinuationPoint)
	require.Empty(t, qn.QueryDataSets)
	require.Empty(t, qn.RevisedContinuationPoint)
	require.Empty(t, first().ContinuationPoint, "no other data set to come")
}
