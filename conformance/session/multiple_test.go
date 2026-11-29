// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestSessionMultiple_LongOperation: "Servers shall ensure that the Sessions
// operate in parallel (for example a long running operation shall not block
// another Session)" (ConformanceUnit Session Multiple, OPC 10000-7). A
// Method that runs until it is released holds up its own Session only; with
// server.WithParallelSessions(false) it holds up every Session, as in v1.42.
func TestSessionMultiple_LongOperation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		parallel bool
	}{{"Parallel", true}, {"Serial", false}} {
		t.Run(tc.name, func(t *testing.T) {
			srv, url := newServer(t, server.WithParallelSessions(tc.parallel))
			ns := server.NewNodeNameSpace(srv, "urn:conformance:session-multiple")
			obj := ns.Objects()
			methodID := ua.NewStringNodeID(ns.ID(), "Long")
			method := server.NewFolderNode(methodID, "Long")
			method.SetNodeClass(ua.NodeClassMethod)
			ns.AddNode(method)
			obj.AddRef(method, id.HasComponent, true)
			entered, release := make(chan struct{}), make(chan struct{})
			srv.RegisterMethod(obj.ID(), methodID, func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
				close(entered)
				select {
				case <-release:
					return nil, ua.StatusOK
				case <-ctx.Done():
					return nil, ua.StatusBadShutdown
				}
			})
			slow, other := newClient(t, url), newClient(t, url)
			ctx, cancel := context.WithTimeout(context.Background(), waitTimeout)
			defer cancel()

			called := make(chan error, 1)
			go func() {
				_, err := slow.Call(ctx, &ua.CallMethodRequest{ObjectID: obj.ID(), MethodID: methodID})
				called <- err
			}()
			<-entered
			read := make(chan error, 1)
			go func() {
				_, err := other.ReadValue(ctx, ua.NewNumericNodeID(0, id.ServerServerStatusState))
				read <- err
			}()
			if tc.parallel {
				require.NoError(t, <-read, "the other Session is served during the long operation")
			} else {
				select {
				case err := <-read:
					t.Fatalf("the other Session was served during the long operation: %v", err)
				case <-time.After(100 * time.Millisecond):
				}
			}
			close(release)
			require.NoError(t, <-called)
			if !tc.parallel {
				require.NoError(t, <-read)
			}
		})
	}
}
