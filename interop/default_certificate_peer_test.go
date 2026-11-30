//go:build interop

// SPDX-License-Identifier: MIT

// The default ApplicationInstanceCertificate of the go-opcua server
// (ConformanceUnit Security Default ApplicationInstance Certificate) with the
// peer clients: peer client → go-opcua server.
// COVERAGE.md: security.default-certificate
//
// The node-opcua client is not here: its adapter (opcua-interop v0.20.0) gives
// node-opcua the certificate of the endpoint as the server certificate, which
// the stack then does not check against its trust list.

package interop

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otfabric/go-opcua/uapolicy"
)

// assertDefaultCertificate: a go-opcua server that is started without
// certificate files creates its ApplicationInstanceCertificate (Part 6 §6.2.2)
// and keeps it across restarts. The peer client, whose trust list is the
// certificate alone, reads a value over Basic256Sha256 SignAndEncrypt, before
// and after a restart, and refuses the server when its trust list has only
// another certificate (Part 4 §6.1.3 Table 100, Trust List Check). The test
// PKI has the client as clientPKI.
func assertDefaultCertificate(t *testing.T, imageEnv, defaultImage, clientPKI string) {
	t.Helper()
	requireAdapterOp(t, imageEnv, defaultImage, "read")
	const uri = "urn:otfabric:go-opcua:interop:default-certificate"
	dir := t.TempDir()
	s := newDefaultCertServer(t, filepath.Join(dir, "server"), "host.docker.internal", uri, interopNamespaceURI)
	if _, err := os.Stat(s.certFile); !os.IsNotExist(err) {
		t.Fatalf("the server has a certificate before its first start: %v", err)
	}
	s.start(t)
	cert := s.checkCertificate(t)
	files := s.files(t)
	t.Logf("default certificate %x", uapolicy.Thumbprint(cert.Raw))

	// Another server of the same name and ApplicationUri, with its own key.
	other := newDefaultCertServer(t, filepath.Join(dir, "other"), "host.docker.internal", uri, interopNamespaceURI)
	if _, err := other.newServer(); err != nil {
		t.Fatalf("server.New: %v", err)
	}

	pki := pkiDir(t)
	mounts := containerScratchDir(t)
	if err := shareWithContainers(mounts); err != nil {
		t.Fatalf("mounts: %v", err)
	}
	run := func(name, trusted string) adapterResult {
		t.Helper()
		data, err := os.ReadFile(trusted)
		if err != nil {
			t.Fatalf("trust list: %v", err)
		}
		// Readable for the user of the container.
		list := filepath.Join(mounts, name+".pem")
		if err := os.WriteFile(list, data, 0o644); err != nil {
			t.Fatalf("trust list: %v", err)
		}
		return runTrustingClient(t, imageEnv, defaultImage, filepath.Join(pki, clientPKI), list, s.endpoint(),
			"read", "--node", unitsNodeID("Scalar.Int32"))
	}
	refused := func(name, trusted string) {
		t.Helper()
		result := run(name, trusted)
		t.Logf("trust list with %s only: success=%v serviceResult=%s error=%s", name, result.Success, result.ServiceResult, result.Error)
		if !isUntrustedClientRejected(result) {
			t.Errorf("the peer accepted the server with %s as its trust list: %s", name, result.Results)
		}
		s.checkRefused(t)
	}
	accepted := func(when string) []byte {
		t.Helper()
		result := run("the-certificate", s.certFile)
		var items []diagnosticsReadResult
		if err := json.Unmarshal(result.Results, &items); err != nil || !result.Success || len(items) != 1 || string(items[0].Value) != "-123456789" {
			t.Fatalf("read %s with the default certificate trusted: %v serviceResult=%s error=%s: %s", when, err, result.ServiceResult, result.Error, result.Results)
		}
		return s.checkSecured(t, cert)
	}

	refused("another-default-certificate", other.certFile)
	refused("the-test-CA", filepath.Join(pki, "ca", "ca.crt"))
	seen := accepted("on the first start")

	// The next process: the files, the certificate and the trust of the peer
	// are those of the first one.
	s.start(t)
	if got := s.files(t); string(got[0]) != string(files[0]) || string(got[1]) != string(files[1]) {
		t.Error("the restart changed the files of the certificate")
	}
	if again := s.checkCertificate(t); !again.Equal(cert) {
		t.Error("the restart changed the certificate")
	}
	if again := accepted("after the restart"); string(again) != string(seen) {
		t.Errorf("the peer sees the certificate %x after the restart, %x before", again, seen)
	}
	refused("another-default-certificate", other.certFile)
}

// runTrustingClient runs the adapter client over Basic256Sha256
// SignAndEncrypt with the application certificate in the directory identity
// and the certificate in trustList as its trust list. It returns the result
// also when the client exits non-zero.
func runTrustingClient(t *testing.T, imageEnv, defaultImage, identity, trustList, endpoint, subcmd string, args ...string) adapterResult {
	t.Helper()
	for _, f := range []string{"cert.crt", "cert.key"} {
		if _, err := os.Stat(filepath.Join(identity, f)); err != nil {
			capabilityUnavailable(t, "adapter client PKI file missing (%v): run certs/generate.sh first", err)
		}
	}
	raw, runErr := runClientContainer(t, append([]string{"run", "--rm",
		"--add-host=host.docker.internal:host-gateway",
		"-v", filepath.Join(identity, "cert.crt") + ":/certs/cert.crt:ro",
		"-v", filepath.Join(identity, "cert.key") + ":/certs/cert.key:ro",
		"-v", trustList + ":/certs/trusted.pem:ro",
		getEnvOr(imageEnv, defaultImage),
		"client", subcmd, "--endpoint", strings.ReplaceAll(endpoint, "localhost", "host.docker.internal"),
		"--certificate", "/certs/cert.crt", "--private-key", "/certs/cert.key", "--trust-list", "/certs/trusted.pem",
		"--security-policy", "Basic256Sha256", "--security-mode", "SignAndEncrypt"}, args...))
	result, err := parseAdapterOutput(raw)
	if err != nil {
		t.Fatalf("adapter client output: %v (run: %v): %s", err, runErr, raw)
	}
	return result
}

// TestGoServer_AsyncuaClient_DefaultCertificate: with the opcua-asyncio client.
func TestGoServer_AsyncuaClient_DefaultCertificate(t *testing.T) {
	requireAsyncuaImage(t)
	t.Run("coverage/security.default-certificate/asyncua-client-to-go-server", func(t *testing.T) {
		assertDefaultCertificate(t, asyncuaEnv, defaultAsyncuaImage, asyncuaClientPKI)
	})
}

// TestGoServer_AsyncOpcuaClient_DefaultCertificate: with the async-opcua client.
func TestGoServer_AsyncOpcuaClient_DefaultCertificate(t *testing.T) {
	requireAsyncOpcuaImage(t)
	t.Run("coverage/security.default-certificate/async-opcua-client-to-go-server", func(t *testing.T) {
		assertDefaultCertificate(t, asyncOpcuaEnv, defaultAsyncOpcuaImage, "async-opcua-client")
	})
}

// TestGoServer_Open62541Client_DefaultCertificate: with the open62541 client.
func TestGoServer_Open62541Client_DefaultCertificate(t *testing.T) {
	t.Run("coverage/security.default-certificate/open62541-client-to-go-server", func(t *testing.T) {
		assertDefaultCertificate(t, open62541Env, defaultOpen62541Image, "open62541-client")
	})
}

// TestGoServer_MiloClient_DefaultCertificate: with the Eclipse Milo client.
func TestGoServer_MiloClient_DefaultCertificate(t *testing.T) {
	t.Run("coverage/security.default-certificate/milo-client-to-go-server", func(t *testing.T) {
		assertDefaultCertificate(t, miloEnv, defaultMiloImage, miloClientPKI)
	})
}

// TestGoServer_DotnetClient_DefaultCertificate: with the UA-.NETStandard client.
func TestGoServer_DotnetClient_DefaultCertificate(t *testing.T) {
	requireDotnetImage(t)
	t.Run("coverage/security.default-certificate/dotnet-client-to-go-server", func(t *testing.T) {
		assertDefaultCertificate(t, dotnetEnv, defaultDotnetImage, "dotnet-client")
	})
}
