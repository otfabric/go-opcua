// SPDX-License-Identifier: MIT

package testutil

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// NewBrowseClient returns a client of a server that answers Browse with the
// references refs has for the String of a NodeId.
func NewBrowseClient(t *testing.T, refs map[string][]*ua.ReferenceDescription) *opcua.Client {
	t.Helper()
	srv, err := server.New(server.InsecureNoSecurity(), server.EndPoint("localhost", 0), server.EnableAuthMode(ua.UserTokenTypeAnonymous))
	if err != nil {
		t.Fatalf("testutil: new server: %v", err)
	}
	srv.RegisterHandler(id.BrowseRequestEncodingDefaultBinary, func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
		req := r.(*ua.BrowseRequest)
		res := &ua.BrowseResponse{ResponseHeader: &ua.ResponseHeader{Timestamp: time.Now(), RequestHandle: req.RequestHeader.RequestHandle,
			ServiceDiagnostics: &ua.DiagnosticInfo{}, AdditionalHeader: ua.NewExtensionObject(nil)}}
		for _, d := range req.NodesToBrowse {
			res.Results = append(res.Results, &ua.BrowseResult{References: refs[d.NodeID.String()]})
		}
		return res, nil
	})
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("testutil: start server: %v", err)
	}
	cleanup.Register(t, func() { _ = srv.Close() })
	return NewTestClient(t, fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()))
}

// BrowseRef is a forward reference to n, a Node of the server with the index
// serverIndex, with a TypeDefinition of namespace 0.
func BrowseRef(name string, n *ua.NodeID, serverIndex, typeDef uint32) *ua.ReferenceDescription {
	return &ua.ReferenceDescription{
		ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent), IsForward: true, NodeID: ua.NewExpandedNodeID(n, "", serverIndex),
		BrowseName: &ua.QualifiedName{Name: name}, DisplayName: &ua.LocalizedText{Text: name}, NodeClass: ua.NodeClassObject,
		TypeDefinition: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, typeDef), "", 0),
	}
}
