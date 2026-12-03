//go:build interop

// SPDX-License-Identifier: MIT

// Harness for the o6-python adapter of opcua-interop, new in opcua-interop
// v0.24.0: o6 (o6 Automation GmbH, https://github.com/o6-automation/o6-python-agpl)
// 3.1.1, the AGPL edition built from source, a Python API over open62541.
//
// o6 is not an independent implementation. Its protocol core (encoding,
// SecureChannel, Session, the services, the history database, push
// management) is open62541, bundled at master commit c100bd57 (after
// v1.5.10, the release the open62541 adapter runs); o6 adds a Python layer
// (address space and node API, access control, its event loop). A row of
// testdata/ledger-o6-python.json is evidence that go-opcua interoperates
// with o6's Python layer over that core, not a second independent
// implementation of the capability: the independent evidence for the
// open62541 engine is the open62541 column of coverage.json
// (opcua-interop versions.yaml "engine: open62541"; INTEROP.md).
//
//	O6_PYTHON_IMAGE   Docker image of the o6-python adapter (default: defaultO6PythonImage)
//
// The o6-python peer runs with every interop run against the image pinned by
// digest below (opcua-interop interopVersion); set O6_PYTHON_IMAGE to test another
// build. The usual capability gating applies.
//
//	O6_PYTHON_IMAGE=ghcr.io/otfabric/opcua-interop-o6-python:dev \
//	    go test -tags=interop -run O6Python ./interop/
//
// Ledger: testdata/ledger-o6-python.json, validated without Docker by
// TestO6PythonLedgerValid. Directions:
//
//	go-client-to-o6-python-server   go-opcua client → o6-python adapter server
//	o6-python-client-to-go-server   o6-python adapter client → go-opcua server
//	o6-python-server-to-go-lds      o6-python server registers with a go-opcua LDS
//	o6-python-client-to-go-lds      o6-python client registers a server with a go-opcua LDS
//
// The secure tests use the o6-python-server / o6-python-client identities of the
// test PKI (opcua-interop v0.24.0 certs/generate.sh, or --add-o6-python on an
// older PKI): a PKI without them skips. What o6-python does not offer is an
// unsupported row of the ledger with its reason.

package interop

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
)

// defaultO6PythonImage is the o6-python adapter of the opcua-interop release
// named by interopVersion (multi-arch index digest; see harness_test.go).
const defaultO6PythonImage = "ghcr.io/otfabric/opcua-interop-o6-python@sha256:463f4fad2374fb557c0f8e9b86f049ef72bd7d6e94cfb70a550fb2dba3742289"

// o6PythonEnv is the image env variable of the o6-python peer, see harness_test.go.
const o6PythonEnv = "O6_PYTHON_IMAGE"

const (
	dirGoClientToO6PythonServer = "go-client-to-o6-python-server"
	dirO6PythonClientToGoServer = "o6-python-client-to-go-server"
)

// The o6-python identities of the test PKI.
const (
	o6PythonServerPKI = "o6-python-server"
	o6PythonClientPKI = "o6-python-client"
)

// requireO6PythonImage skips (or fails with OPCUA_INTEROP_REQUIRE_CAPABILITIES=1
// when O6_PYTHON_IMAGE is set) when the o6-python adapter image cannot report its
// capabilities, and fails when the default image is not the release this
// suite is written against.
func requireO6PythonImage(t *testing.T) *adapterCaps {
	t.Helper()
	caps, image := imageCapabilities(t, o6PythonEnv, defaultO6PythonImage)
	requirePinnedVersion(t, o6PythonEnv, caps, image)
	return caps
}

// startO6PythonServer starts the o6-python adapter container in server mode.
func startO6PythonServer(t *testing.T) *serverHandle {
	t.Helper()
	requireO6PythonImage(t)
	return startAdapterServer(t, o6PythonEnv, defaultO6PythonImage)
}

// startO6PythonSecureServer starts the o6-python adapter with its certificate
// (test PKI identity o6-python-server) and the fixture's RSA security profiles.
func startO6PythonSecureServer(t *testing.T) *serverHandle {
	t.Helper()
	requireO6PythonImage(t)
	return startSecureAdapterServer(t, o6PythonEnv, defaultO6PythonImage, o6PythonServerPKI)
}

// runO6PythonClient runs the o6-python adapter in client mode (fails on a non-zero exit).
func runO6PythonClient(t *testing.T, endpoint, subcmd string, args ...string) adapterResult {
	t.Helper()
	requireO6PythonImage(t)
	return runAdapterClient(t, o6PythonEnv, defaultO6PythonImage, endpoint, subcmd, args...)
}

// runO6PythonClientResult runs the o6-python adapter in client mode and returns
// the parsed result even when the container exits non-zero.
func runO6PythonClientResult(t *testing.T, endpoint, subcmd string, args ...string) adapterResult {
	t.Helper()
	requireO6PythonImage(t)
	return runAdapterClientResult(t, o6PythonEnv, defaultO6PythonImage, endpoint, subcmd, args...)
}

// startO6PythonSecureReverseServer starts the o6-python adapter with its
// certificate, the secure endpoints and a reverse connect target; no port is
// published, the server is only reachable through the connections it opens.
// host.docker.internal is mapped to the host gateway: on a Linux Docker host
// the name does not resolve otherwise, and o6 does not dial a name that does
// not resolve (opcua-interop adapters/o6-python/README.md finding 9).
func startO6PythonSecureReverseServer(t *testing.T, clientPort int) {
	t.Helper()
	requireO6PythonImage(t)
	pki := pkiDir(t)
	certFile := filepath.Join(pki, o6PythonServerPKI, "cert.crt")
	keyFile := filepath.Join(pki, o6PythonServerPKI, "cert.key")
	adapterPKI := filepath.Join(pki, o6PythonServerPKI, "pki")
	for _, f := range []string{certFile, keyFile, adapterPKI} {
		if _, err := os.Stat(f); err != nil {
			capabilityUnavailable(t, "test PKI file missing (%s): %v — run certs/generate.sh first", f, err)
		}
	}
	runtimePKI := filepath.Join(containerScratchDir(t), "pki")
	if err := copyDir(adapterPKI, runtimePKI); err != nil {
		t.Fatalf("copy PKI to temp dir: %v", err)
	}
	if err := shareWithContainers(runtimePKI); err != nil {
		t.Fatalf("share PKI with the container: %v", err)
	}
	fixtureDir := getEnvOr("OPCUA_INTEROP_FIXTURE_DIR", defaultFixtureDir)
	if !strings.HasPrefix(fixtureDir, "/") {
		cwd, err := os.Getwd()
		if err != nil {
			t.Fatalf("getwd: %v", err)
		}
		fixtureDir = cwd + "/" + fixtureDir
	}
	image := getEnvOr(o6PythonEnv, defaultO6PythonImage)
	containerName := dockerContainerName(t)
	cmdCtx, cmdCancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(cmdCtx, "docker", "run", "--rm",
		"--name", containerName,
		"--add-host=host.docker.internal:host-gateway",
		"-v", fixtureDir+":/fixtures:ro",
		"-v", certFile+":/certs/cert.crt:ro",
		"-v", keyFile+":/certs/cert.key:ro",
		"-v", runtimePKI+":/certs/pki",
		image,
		"server",
		"--fixture", "/fixtures/baseline.json",
		"--certificate", "/certs/cert.crt",
		"--private-key", "/certs/cert.key",
		"--pki-dir", "/certs/pki",
		"--reverse-connect", fmt.Sprintf("opc.tcp://host.docker.internal:%d", clientPort),
	)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		cmdCancel()
		t.Fatalf("start adapter reverse server (%s): %v", image, err)
	}
	cleanup.Register(t, func() {
		dockerReleaseMount(containerName, "/certs/pki")
		dockerStop(containerName)
		cmdCancel()
		_ = cmd.Wait()
	})
	startCtx, startCancel := context.WithTimeout(context.Background(), serverReadyTimeout)
	defer startCancel()
	for exec.CommandContext(startCtx, "docker", "exec",
		containerName, "test", "-f", "/run/opcua-interop/ready").Run() != nil {
		select {
		case <-startCtx.Done():
			t.Fatalf("timed out waiting for adapter server (container: %s)", containerName)
		case <-time.After(500 * time.Millisecond):
		}
	}
}
