# go-opcua

[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat&logo=go)](https://go.dev/)
[![Go Reference](https://pkg.go.dev/badge/github.com/otfabric/go-opcua.svg)](https://pkg.go.dev/github.com/otfabric/go-opcua)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/otfabric/go-opcua/actions/workflows/ci.yml/badge.svg)](https://github.com/otfabric/go-opcua/actions/workflows/ci.yml)
[![Codecov](https://codecov.io/gh/otfabric/go-opcua/graph/badge.svg)](https://codecov.io/gh/otfabric/go-opcua)
[![Release](https://img.shields.io/github/v/release/otfabric/go-opcua?label=release)](https://github.com/otfabric/go-opcua/releases)

OPC UA for Go: client, server, PubSub and OPC UA FX in one library.

New to OPC UA? Start with [PROTOCOL.md](PROTOCOL.md).

- **Pure Go.** No cgo and no native libraries: one static binary, cross-compiled
  with the Go toolchain alone.
- **Client and server.** Reads, writes, browsing, subscriptions, events, alarms,
  Methods, files, history, discovery and node management, on both sides.
- **PubSub and UAFX.** UADP and JSON over UDP, Ethernet, MQTT and AMQP, with
  message security and a Security Key Service; UAFX AutomationComponents and
  ConnectionManagers.
- **Secure by default.** RSA and ECC security policies, trust lists with
  revocation, certificate management (push, pull, a Global Discovery Server),
  roles and permissions. A connection without security has to be asked for.
- **Tested against seven other stacks**, as client and as server: open62541 (C),
  Eclipse Milo (Java), async-opcua (Rust), UA-.NETStandard (C#), node-opcua
  (TypeScript), asyncua (Python) and awcullen/opcua (Go), and also against
  o6-python, a Python layer over open62541. Each result is in a [ledger](#interop-evidence), with
  what is not verified.
- **Made for operation.** `context` on every call, reconnection that recovers
  subscriptions, retries, `slog` logging and metrics hooks.

```sh
go get github.com/otfabric/go-opcua
```

Go 1.26 or later; CI runs Go 1.26 and 1.27. MIT licensed.

## Quick start

The two programs below sign and encrypt, and each trusts the certificate of the
other one. Create the certificates once; this writes the directory `pki`:

```sh
go run github.com/otfabric/go-opcua/examples/pki@latest
```

A server with one Variable, which changes every second:

```go
package main

import (
	"context"
	"encoding/pem"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	srv, temperature, err := newServer("localhost", 4840)
	if err != nil {
		log.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		log.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	log.Print("listening on ", srv.URLs())

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for value := 21.5; ; value += 0.5 {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			setValue(srv, temperature, value)
		}
	}
}

// setValue changes the value of a Variable and tells the subscriptions.
func setValue(srv *server.Server, n *server.Node, value any) {
	if err := n.SetAttribute(ua.AttributeIDValue, server.DataValueFromValue(value)); err != nil {
		log.Print(err)
	}
	srv.ChangeNotification(n.ID())
}

func newServer(host string, port int) (*server.Server, *server.Node, error) {
	client, err := os.ReadFile("pki/client.pem") // the client this server trusts
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(client)

	srv, err := server.New(
		server.EndPoint(host, port),
		server.WithDefaultCertificate("pki/server.pem", "pki/server-key.pem"),
		server.WithClientCertificateTrustList(block.Bytes),
		server.EnableSecurity(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	if err != nil {
		return nil, nil, err
	}
	ns := server.NewNodeNameSpace(srv, "urn:example:quickstart")
	temperature := ns.AddNewVariableStringNode("Temperature", 21.5)
	objects := srv.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))
	objects.AddRef(temperature, id.Organizes, true)
	return srv, temperature, nil
}
```

A client that reads the Variable and subscribes to it:

```go
package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"log"
	"os"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/ua"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := run(ctx, "opc.tcp://localhost:4840"); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, url string) error {
	own, err := readCertificate("pki/client.pem")
	if err != nil {
		return err
	}
	server, err := readCertificate("pki/server.pem") // the server this client trusts
	if err != nil {
		return err
	}

	// The strongest endpoint that both sides support.
	endpoints, err := opcua.GetEndpoints(ctx, url)
	if err != nil {
		return err
	}
	ep, err := opcua.SelectEndpoint(endpoints, "", ua.MessageSecurityModeSignAndEncrypt, own.Raw)
	if err != nil {
		return err
	}
	c, err := opcua.NewClient(ep.EndpointURL,
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.WithDefaultCertificate("pki/client.pem", "pki/client-key.pem"),
		opcua.TrustedCertificates(server),
	)
	if err != nil {
		return err
	}
	if err := c.Connect(ctx); err != nil {
		return err
	}
	defer func() { _ = c.Close(context.Background()) }()

	ns, err := c.FindNamespace(ctx, "urn:example:quickstart")
	if err != nil {
		return err
	}
	temperature := ua.NewStringNodeID(ns, "Temperature")
	v, err := c.ReadValue(ctx, temperature)
	if err != nil {
		return err
	}
	log.Print("read: ", v.Value.Value())

	// A subscription, until ctx is done.
	for change, err := range c.WatchValues(ctx, time.Second, temperature) {
		if err != nil && ctx.Err() != nil {
			break
		}
		if err != nil {
			return err
		}
		log.Print("changed: ", change.Value.Value.Value())
	}
	return nil
}

func readCertificate(file string) (*x509.Certificate, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	return x509.ParseCertificate(block.Bytes)
}
```

Start both in the directory that has `pki`, from your own module or with
`go run github.com/otfabric/go-opcua/examples/quickstart/server@latest` and
`.../quickstart/client@latest`. On two machines, the server needs
`client.pem` and the client `server.pem`: to copy them is the trust decision. With a CA,
give both sides a trust list with its certificate and its revocation list
([security guide](docs/security.md#validating-client-certificates-server)).

To use the client with a server you already have, put the certificate of that server in
`pki/server.pem`, put `pki/client.pem` in its trust list, and change the URL. A server
without security needs `opcua.InsecureNoSecurity()`: messages are then neither signed
nor encrypted, which is for a test only.

[**All examples**](examples/README.md), by capability: programs to run and Example
functions that `go test` checks.

## What it does

| Area | Summary | More |
|---|---|---|
| Client | Every service of the [service matrix](docs/features.md#service-support-matrix), with helpers for paths, subtrees, batches, paging, history iterators, dynamic structures and events | [Client guide](docs/client-guide.md) |
| Server | Namespaces from Go values, maps, NodeSet2 documents or your own backend; Methods, events, alarms and conditions, history with aggregates, query, files, diagnostics, Local Discovery Server | [Server guide](docs/server-guide.md) |
| Security | RSA policies, ECC on NIST, Brainpool, Curve25519 and Curve448 curves, TLS for `opc.wss` and `opc.https`; user names, X.509, issued tokens (JWT); roles, permissions, audit events | [Security guide](docs/security.md) |
| Certificates | Default certificates, trust lists with CRLs, push management, Global Discovery Server and pull client | [Client guide](docs/client-guide.md), [server guide](docs/server-guide.md) |
| Transports | `opc.tcp`, reverse connect, `opc.wss` and `opc.https` with UA Binary and UA JSON | [Protocols](docs/features.md#protocol-support) |
| PubSub | Publisher and subscriber, alone or in a server; UDP, Ethernet, MQTT 3.1.1 and 5.0, AMQP 1.0; Actions, discovery, diagnostics, configuration by Methods | [PubSub](docs/pubsub.md) |
| UAFX | Inspection, the information model on a server, connections with PubSub, ConnectionManager | [OPC UA FX](docs/uafx.md) |
| Encodings | UA Binary; JSON and XML of values; structures from Go types or from the server | [Encodings](docs/encodings.md) |

[Features](docs/features.md) has the complete lists, the service matrix and the
packages; the [comparison](docs/comparison.md) has the same for seven other stacks, and
when to choose one of them.

## Evidence

### Interop evidence

Each ledger row is one capability in one direction (go-opcua client to peer
server, or peer client to go-opcua server), checked by a test against a pinned
container of the peer from [opcua-interop](https://github.com/otfabric/opcua-interop)
v0.29.0. `unsupported` rows record what the peer (or its adapter) lacks or where it
deviates from the specification; the test pins that behaviour or skips with the
reason. `unverified` rows carry the reason they are still open
([`interop/GAPS.md`](interop/GAPS.md)).

| Peer | Ledger | Verified | Unverified | Unsupported | Deferred | Not applicable |
|---|---|---:|---:|---:|---:|---:|
| open62541 and Eclipse Milo | [`interop/coverage.json`](interop/COVERAGE.md) | 608 | 32 | 251 | 39 | 94 |
| async-opcua | [`ledger-async-opcua.json`](interop/testdata/ledger-async-opcua.json) | 197 | 10 | 238 | 20 | 47 |
| UA-.NETStandard | [`ledger-dotnet.json`](interop/testdata/ledger-dotnet.json) | 302 | 131 | 8 | 24 | 47 |
| node-opcua | [`ledger-node-opcua.json`](interop/testdata/ledger-node-opcua.json) | 206 | 124 | 117 | 18 | 47 |
| asyncua | [`ledger-asyncua.json`](interop/testdata/ledger-asyncua.json) | 184 | 99 | 158 | 24 | 47 |
| awcullen/opcua | [`ledger-awcullen.json`](interop/testdata/ledger-awcullen.json) | 180 | 9 | 261 | 15 | 47 |
| o6-python ¹ | [`ledger-o6-python.json`](interop/testdata/ledger-o6-python.json) | 185 | 211 | 45 | 24 | 47 |

¹ o6-python is a Python layer over open62541 (master commit `7a932c1d`), not an
independent stack: its rows show that go-opcua works with that layer
([INTEROP.md](INTEROP.md#go-opcua--o6-python)).

Interop with these stacks found and fixed go-opcua defects that a Go-to-Go
test cannot show, among them the RSA-OAEP-SHA256 block size (UA-.NETStandard),
the first sequence number of a channel (async-opcua), the renewal of a
superseded token (asyncua) and in-place key swaps on renewal (open62541,
Milo). The known gaps, the peer deviations you may meet and their workarounds
are listed in [Interop gaps and workarounds](docs/interop-gaps.md).

### Profiles, tests, and what is not claimed

- **Profiles.** Every mandatory ConformanceUnit of the Micro Embedded Device 2025
  Server Profile (30) and of the Standard UA Client 2025 Profile (48) is evidenced by
  tests or ledger rows. The two PubSub Profiles are not claimed: one mandatory unit of
  each is partial. [docs/profiles.md](docs/profiles.md) has the evidence of each unit.
- **Security.** The policies, the handshake, the trust list checks and the permission
  checks have conformance, chaos and fuzz tests of their own
  ([TESTING.md](TESTING.md)); security policies are also ledger rows. How to report a
  vulnerability: [SECURITY.md](SECURITY.md).
- **Tests.** Every library package has 90 % statement coverage on its own, the whole
  94 % in CI; the race detector, fault injection and every fuzz target run in CI too.
- **Not certified.** No OPC Foundation certification has been attempted, and nothing
  in this repository is a claim of it.

## Limits

- The server samples a Variable when the application reports a change; it does not
  poll ([server guide](docs/server-guide.md)).
- CI runs the race detector, the chaos tests and the peers of the interop suite on Linux
  amd64 only; the other tests also on Linux 386 and arm64, macOS and Windows
  ([platforms](docs/FEATURE-STATUS.md#versions-and-platforms)).
- Ethernet PubSub has no TSN scheduling, and the Brainpool curves are not constant time.
- What is not implemented or not verified: [LIMITATIONS.md](LIMITATIONS.md). Deviations
  of other stacks and how to live with them: [interop gaps](docs/interop-gaps.md).

## Upgrading

The library stays on v1. A minor release can change behaviour, to follow the
specification or to have a secure default, and its notes say so. Read
[docs/upgrading.md](docs/upgrading.md) before an upgrade, and before **v1.43.0** in
particular: permissions, revocation lists, obsolete policies and more.
[RELEASE.md](RELEASE.md) has every change.

## Documentation

| Document | For |
|---|---|
| [Examples](examples/README.md) | Programs and Example functions by capability |
| [Client guide](docs/client-guide.md), [server guide](docs/server-guide.md) | How to use each part |
| [Security guide](docs/security.md) | Certificates, policies, trust, users, permissions, a checklist |
| [PubSub](docs/pubsub.md), [OPC UA FX](docs/uafx.md), [encodings](docs/encodings.md) | The parts with a guide of their own |
| [Features](docs/features.md), [feature status](docs/FEATURE-STATUS.md), [profiles](docs/profiles.md), [limitations](LIMITATIONS.md) | What there is, what is verified, what is missing |
| [Upgrading](docs/upgrading.md), [release notes](RELEASE.md), [roadmap](docs/roadmap.md) | What changes |
| [Protocol introduction](PROTOCOL.md) | OPC UA explained for newcomers |
| [API](API.md), [errors](ERRORS.md), [observability](OBSERVABILITY.md), [pkg.go.dev](https://pkg.go.dev/github.com/otfabric/go-opcua) | Reference |
| [Architecture](docs/architecture.md), [testing](TESTING.md), [interop](INTEROP.md), [contributing](CONTRIBUTING.md) | Working on the library |

## Support and contributing

Questions and bugs: [issues](https://github.com/otfabric/go-opcua/issues), with the
version, the peer and, for a wire problem, the log at level debug. Vulnerabilities go to
[SECURITY.md](SECURITY.md), not to an issue. Fixes go into the latest release. For a change,
read [CONTRIBUTING.md](CONTRIBUTING.md); pull requests are welcome.

## License

MIT, see [LICENSE](./LICENSE). Files of the OPC Foundation kept in the repository, with
their sources and terms, are listed in
[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
