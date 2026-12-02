// SPDX-License-Identifier: MIT

package security

import (
	"testing"

	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/server"
)

// The helpers of the conformance packages, under the names the tests use.
const (
	waitTimeout  = conformkit.WaitTimeout
	fastInterval = conformkit.FastInterval
	serverAppURI = conformkit.ServerAppURI
	clientAppURI = conformkit.ClientAppURI
)

var (
	eventually            = conformkit.Eventually
	parallel              = conformkit.Parallel
	newServerWithoutTrust = conformkit.NewServer
	setupWith             = conformkit.SetupWith
	newClient             = conformkit.NewClient
	dialClient            = conformkit.DialClient
	awaitValue            = conformkit.AwaitValue
	expectNoDataChange    = conformkit.ExpectNoDataChange
	nextDataChanges       = conformkit.NextDataChanges
	nextEvents            = conformkit.NextEvents
	writeInt32            = conformkit.WriteInt32
	endpointFor           = conformkit.EndpointFor
	pendingValues         = conformkit.PendingValues

	securePolicies   = conformkit.SecurePolicies
	secureModes      = conformkit.SecureModes
	secureServerOpts = conformkit.SecureServerOpts
	secureServer     = conformkit.SecureServer
	secureClientOpts = conformkit.SecureClientOpts
	shortPolicy      = conformkit.ShortPolicy
	userValidator    = conformkit.UserValidator

	fastReverseRetry = conformkit.FastReverseRetry
	reverseListener  = conformkit.ReverseListener
)

type stateRecorder = conformkit.StateRecorder

// newServer is conformkit.NewServer with a trust list of the client
// certificates of the test PKI (testutil.TrustTestClients): a server trusts
// no client application certificate it is not told to (OPC 10000-4 §6.1.3). A
// trust list or validator in opts replaces it; a server with push management
// or without a trust decision uses newServerWithoutTrust.
func newServer(t *testing.T, opts ...server.Option) (*server.Server, string) {
	t.Helper()
	return conformkit.NewServer(t, append([]server.Option{testutil.TrustTestClients()}, opts...)...)
}

// newServerPrepared is conformkit.NewServerPrepared with the trust list of
// newServer.
func newServerPrepared(t *testing.T, prepare func(*server.Server), opts ...server.Option) (*server.Server, string) {
	t.Helper()
	return conformkit.NewServerPrepared(t, prepare, append([]server.Option{testutil.TrustTestClients()}, opts...)...)
}
