//go:build interop

// SPDX-License-Identifier: MIT

// Harness for the awcullen adapter of opcua-interop, new in opcua-interop
// v0.28.0: awcullen/opcua (https://github.com/awcullen/opcua) v1.5.0, commit
// e3c6e300c58bb8dd84d7fa7aff16237c65cb6b29.
//
// awcullen/opcua is an independent implementation in Go: its secure channel,
// session, subscription and address space code is its own, not a fork of
// gopcua/opcua, which go-opcua descends from, nor of another peer
// (opcua-interop versions.yaml "independent_engine: true"). It shares the
// language and the crypto packages of the Go standard library with go-opcua.
//
//	AWCULLEN_IMAGE   Docker image of the awcullen adapter (default: defaultAwcullenImage)
//
// The awcullen peer runs with every interop run against the image pinned by
// digest below (opcua-interop interopVersion); set AWCULLEN_IMAGE to test
// another build. The usual capability gating applies.
//
//	AWCULLEN_IMAGE=ghcr.io/otfabric/opcua-interop-awcullen:dev \
//	    go test -tags=interop -run Awcullen ./interop/
//
// Ledger: testdata/ledger-awcullen.json, validated without Docker by
// TestAwcullenLedgerValid. Directions:
//
//	go-client-to-awcullen-server   go-opcua client → awcullen adapter server
//	awcullen-client-to-go-server   awcullen adapter client → go-opcua server
//
// The secure tests use the awcullen-server / awcullen-client identities of the
// test PKI (opcua-interop v0.29.0 certs/generate.sh, or --add-awcullen on an
// older PKI): a PKI without them skips. What awcullen/opcua or its adapter does
// not offer is an unsupported row of the ledger with its reason; a test that
// pins such a refusal is named in the row.
//
// The capabilities of one area share a server and a test: a case
// coverage/<capability>/<direction> is a subtest.

package interop

import (
	"encoding/json"
	"testing"

	"github.com/otfabric/go-opcua/ua"
)

// defaultAwcullenImage is the awcullen adapter of the opcua-interop release
// named by interopVersion (multi-arch index digest; see harness_test.go).
const defaultAwcullenImage = "ghcr.io/otfabric/opcua-interop-awcullen@sha256:f0c229a3de583037f497606a8c4a3148ec865384af411a2dc8ad89c40645e02a"

// awcullenEnv is the image env variable of the awcullen peer, see harness_test.go.
const awcullenEnv = "AWCULLEN_IMAGE"

const (
	dirGoClientToAwcullenServer = "go-client-to-awcullen-server"
	dirAwcullenClientToGoServer = "awcullen-client-to-go-server"
)

// The awcullen identities of the test PKI.
const (
	awcullenServerPKI = "awcullen-server"
	awcullenClientPKI = "awcullen-client"
)

// requireAwcullenImage skips (or fails with OPCUA_INTEROP_REQUIRE_CAPABILITIES=1)
// when the awcullen adapter image cannot report its capabilities, and fails when
// the default image is not the release this suite is written against.
func requireAwcullenImage(t *testing.T) *adapterCaps {
	t.Helper()
	caps, image := imageCapabilities(t, awcullenEnv, defaultAwcullenImage)
	requirePinnedVersion(t, awcullenEnv, caps, image)
	return caps
}

// startAwcullenServer starts the awcullen adapter container in server mode.
func startAwcullenServer(t *testing.T) *serverHandle {
	t.Helper()
	requireAwcullenImage(t)
	return startAdapterServer(t, awcullenEnv, defaultAwcullenImage)
}

// startAwcullenSecureServer starts the awcullen adapter with its certificate
// (test PKI identity awcullen-server) and the fixture's RSA security profiles.
func startAwcullenSecureServer(t *testing.T) *serverHandle {
	t.Helper()
	requireAwcullenImage(t)
	return startSecureAdapterServer(t, awcullenEnv, defaultAwcullenImage, awcullenServerPKI)
}

// runAwcullenClient runs the awcullen adapter in client mode and fails the test
// unless the operation succeeded.
func runAwcullenClient(t *testing.T, endpoint, subcmd string, args ...string) adapterResult {
	t.Helper()
	requireAdapterOp(t, awcullenEnv, defaultAwcullenImage, subcmd)
	result := runAdapterClient(t, awcullenEnv, defaultAwcullenImage, endpoint, subcmd, args...)
	if result.Operation != subcmd || !result.Success {
		t.Fatalf("%s: operation %q, success %v: serviceResult=%s error=%s", subcmd, result.Operation, result.Success, result.ServiceResult, result.Error)
	}
	return result
}

// runAwcullenClientResult runs the awcullen adapter in client mode and returns
// the parsed result even when the container exits non-zero.
func runAwcullenClientResult(t *testing.T, endpoint, subcmd string, args ...string) adapterResult {
	t.Helper()
	requireAdapterOp(t, awcullenEnv, defaultAwcullenImage, subcmd)
	return runAdapterClientResult(t, awcullenEnv, defaultAwcullenImage, endpoint, subcmd, args...)
}

// awcullenNode is a node of the interop namespace as the adapter client takes it.
func awcullenNode(name string) string { return "nsu=" + interopNamespaceURI + ";s=" + name }

// awcullenItems parses the results of an awcullen client command, of which there
// must be n, as T.
func awcullenItems[T any](t *testing.T, r adapterResult, n int) []T {
	t.Helper()
	var items []T
	if err := json.Unmarshal(r.Results, &items); err != nil || len(items) != n {
		t.Fatalf("%s: %d results, want %d (%v): serviceResult=%s error=%s raw=%s", r.Operation, len(items), n, err, r.ServiceResult, r.Error, r.Results)
	}
	return items
}

// awcullenItemStatus is an item of a result of which only the status counts.
type awcullenItemStatus struct {
	StatusCode statusCodeObj `json:"statusCode"`
}

// requireAwcullenRefused fails unless the only item of r, which must not be a
// success, has the status want. A Browse of which the only item is Bad has no
// results: its status is the serviceResult.
func requireAwcullenRefused(t *testing.T, r adapterResult, want ua.StatusCode) {
	t.Helper()
	if r.Success {
		t.Fatalf("%s succeeded, want %v: %s", r.Operation, want, r.Results)
	}
	got := r.ServiceResult
	var items []awcullenItemStatus
	if err := json.Unmarshal(r.Results, &items); err == nil && len(items) == 1 {
		got = items[0].StatusCode
	}
	if !statusCodeIs(got, want) {
		t.Errorf("%s: %s, want %v (error %s)", r.Operation, got, want, r.Error)
	}
}
