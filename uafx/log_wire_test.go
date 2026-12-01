// SPDX-License-Identifier: MIT

package uafx_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

// onePerPage asks for one reference in a Browse result.
type onePerPage struct{ *opcua.Client }

func (c onePerPage) Browse(ctx context.Context, req *ua.BrowseRequest) (*ua.BrowseResponse, error) {
	req.RequestedMaxReferencesPerNode = 1
	return c.Client.Browse(ctx, req)
}

// TestResolveMethodPages: the Methods of an AutomationComponent are found on
// every page of its components, more often than the session has continuation
// points: each is used up or released.
func TestResolveMethodPages(t *testing.T) {
	srv, c, _ := FXTestServer(t, false)
	ac := ua.NewNumericNodeID(NSIndex(t, srv, TestNS), 1000)
	for range 20 {
		for _, name := range []string{"EstablishConnections", "CloseConnections"} {
			_, want, err := uafx.ResolveMethod(context.Background(), c, ac, name)
			require.NoError(t, err)
			_, got, err := uafx.ResolveMethod(context.Background(), onePerPage{c}, ac, name)
			require.NoError(t, err)
			require.True(t, got.Equal(want), "%v", got)
		}
		_, _, err := uafx.ResolveMethod(context.Background(), onePerPage{c}, ac, "Missing")
		require.ErrorIs(t, err, uafx.ErrCall)
	}
}

// TestReadLogRepeats: ReadLog ends on a server that answers every GetRecords
// with the same records and continuation point.
func TestReadLogRepeats(t *testing.T) {
	srv := NewTestServer(t)
	ns := server.NewNodeNameSpace(srv, "urn:test:log")
	log := server.NewFolderNode(ua.NewStringNodeID(ns.ID(), "log"), "log")
	ns.AddNode(log)
	method := srv.Node(ua.NewNumericNodeID(0, id.LogObjectTypeGetRecords))
	log.AddRef(method, server.RefType(id.HasComponent), true)
	srv.RegisterMethod(log.ID(), method.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		recs := &ua.LogRecordsDataType{LogRecordArray: []*ua.LogRecord{{Severity: 100, Message: ua.NewLocalizedText("again")}}}
		return []*ua.Variant{ua.MustVariant(ua.NewExtensionObject(recs)), ua.MustVariant([]byte{1})}, ua.StatusOK
	})
	c := StartTestServer(t, srv)
	recs, err := uafx.ReadLog(context.Background(), c, log.ID(), uafx.GetRecordsRequest{})
	require.ErrorIs(t, err, uafx.ErrCall)
	assert.Len(t, recs, 1, "%v", err)
}
