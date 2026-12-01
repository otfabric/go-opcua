// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testhook"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestReadLock_MapNamespace: the values of a MapNamespace are read.
func TestReadLock_MapNamespace(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ss := newSessionsServer(t)
	ns := NewMapNamespace(ss.srv, "urn:map")
	ns.Mu.Lock()
	ns.Data["speed"] = 42
	ns.Mu.Unlock()
	v, err := ss.connect(t, ctx).ReadValue(ctx, ua.NewStringNodeID(ns.ID(), "speed"))
	require.NoError(t, err)
	require.EqualValues(t, 42, v.Value.Value())
}

// TestCreateMonitoredItems_Refused: the items that cannot be checked are
// refused, one by one or with the request.
func TestCreateMonitoredItems_Refused(t *testing.T) {
	svc, sub, hdr, itemID := setupMonitoredItemTest(t)
	nid := svc.Items[itemID].Req.ItemToMonitor.NodeID
	create := func(hdr *ua.RequestHeader, subID uint32, ts ua.TimestampsToReturn, items ...*ua.MonitoredItemCreateRequest) (*ua.CreateMonitoredItemsResponse, error) {
		resp, err := svc.CreateMonitoredItems(context.Background(), nil, &ua.CreateMonitoredItemsRequest{
			RequestHeader: hdr, SubscriptionID: subID, TimestampsToReturn: ts, ItemsToCreate: items}, 1)
		if err != nil {
			return nil, err
		}
		return resp.(*ua.CreateMonitoredItemsResponse), nil
	}
	item := func(n *ua.NodeID) *ua.MonitoredItemCreateRequest {
		return &ua.MonitoredItemCreateRequest{ItemToMonitor: &ua.ReadValueID{NodeID: n, AttributeID: ua.AttributeIDValue},
			MonitoringMode: ua.MonitoringModeReporting, RequestedParameters: &ua.MonitoringParameters{QueueSize: 1}}
	}

	resp, err := create(hdr, sub.ID, ua.TimestampsToReturnBoth, nil, &ua.MonitoredItemCreateRequest{},
		item(ua.NewStringNodeID(nid.Namespace(), "unknown")), item(nid))
	require.NoError(t, err)
	require.Len(t, resp.Results, 4)
	require.NotEqual(t, ua.StatusOK, resp.Results[0].StatusCode)
	require.NotEqual(t, ua.StatusOK, resp.Results[1].StatusCode)
	require.Equal(t, ua.StatusBadNodeIDUnknown, resp.Results[2].StatusCode)
	require.Equal(t, ua.StatusOK, resp.Results[3].StatusCode)

	_, err = create(hdr, sub.ID+100, ua.TimestampsToReturnBoth, item(nid))
	require.ErrorIs(t, err, ua.StatusBadSubscriptionIDInvalid)

	stranger := &ua.RequestHeader{AuthenticationToken: ua.NewStringNodeID(1, "nobody")}
	resp, err = create(stranger, sub.ID, ua.TimestampsToReturnBoth, item(nid))
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadSubscriptionIDInvalid, resp.ResponseHeader.ServiceResult)

	resp, err = create(hdr, sub.ID, ua.TimestampsToReturnInvalid, item(nid))
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadTimestampsToReturnInvalid, resp.ResponseHeader.ServiceResult)
}

// TestApplyVariableAttributes: the attributes of AddNodes are stored.
func TestApplyVariableAttributes(t *testing.T) {
	item := &ua.AddNodesItem{BrowseName: &ua.QualifiedName{NamespaceIndex: 1, Name: "v"}, NodeClass: ua.NodeClassVariable,
		NodeAttributes: ua.NewExtensionObject(&ua.VariableAttributes{Value: ua.MustVariant(int32(1)),
			DataType: ua.NewNumericNodeID(0, id.Double), ValueRank: 1,
			AccessLevel: 1, UserAccessLevel: 1, WriteMask: 2, UserWriteMask: 4})}
	attributes, ok := nodeAttributes(item)
	require.True(t, ok)
	n := newNode(ua.NewStringNodeID(1, "v"), item, newTestServer().Node(ua.NewNumericNodeID(0, id.BaseDataVariableType)), attributes, initialValue)
	for attr, want := range map[ua.AttributeID]any{
		ua.AttributeIDValueRank:       int32(1),
		ua.AttributeIDAccessLevel:     byte(1),
		ua.AttributeIDUserAccessLevel: byte(1),
		ua.AttributeIDWriteMask:       uint32(2),
		ua.AttributeIDUserWriteMask:   uint32(4),
	} {
		require.EqualValues(t, want, n.getAttr(attr).Value.Value(), attr)
	}
	require.Equal(t, uint32(id.Double), n.DataType().NodeID.IntID())
}

// TestNew_DefaultCertificateError: New fails when the default certificate
// cannot be used.
func TestNew_DefaultCertificateError(t *testing.T) {
	certFile, keyFile := filepath.Join(t.TempDir(), "cert.pem"), filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(certFile, []byte("x"), 0o600))
	_, err := New(EndPoint("localhost", 0), WithDefaultCertificate(certFile, keyFile))
	require.ErrorContains(t, err, "reading the default certificate")
}

// TestServerRequestsOf: the requests in work, for the tests that wait until
// the server has none.
func TestServerRequestsOf(t *testing.T) {
	s := &Server{}
	require.Zero(t, testhook.ServerRequestsOf(s))
	s.requests.Add(2)
	require.EqualValues(t, 2, testhook.ServerRequestsOf(s))
}
