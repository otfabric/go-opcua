# go-opcua Interoperability

`go-opcua` owns which capabilities need verification. Tests in `interop/` consume the adapter images published by [opcua-interop](https://github.com/otfabric/opcua-interop) and assert `go-opcua` behaviour against live, independent OPC UA implementations.

New adapter commands or fixture capabilities are requested from `opcua-interop` only when a required external operation does not yet exist there.

## Architecture

The suite uses a dual layout that mirrors [`interop/COVERAGE.md`](interop/COVERAGE.md):

1. **Peer-direction baseline** — four large files mirrored across stacks; each maps to one ledger direction column (C→O, C→M, O→S, M→S).
2. **Capability companions** — smaller files grouped by COVERAGE.md section. `*_test.go` is Go↔Go semantics; `*_peer_test.go` is peer evidence that can earn ✅.

```
opcua-interop v0.29.0
  open62541 adapter image     (C, open62541 1.5.11)
  milo adapter image          (Java, Eclipse Milo 1.2.0)
  async-opcua adapter image   (Rust, async-opcua 0.20.1)
  dotnet adapter image        (C#, OPC Foundation UA-.NETStandard 2.0.4)
  node-opcua adapter image    (TypeScript, node-opcua 2.198.5)
  asyncua adapter image       (Python, FreeOpcUa opcua-asyncio 3.0.1)
  o6-python adapter image     (Python, o6 3.1.2 over open62541 7a932c1d; not independent of open62541)
  awcullen adapter image      (Go, awcullen/opcua 1.5.0)
  dotnet-gds adapter image    (C#, UA-.NETStandard GDS 2.0.4; opt-in)
         |
    go-opcua/interop/
      # Infrastructure
      harness_test.go                      container lifecycle, dial helpers, fixture PKI
      helpers_test.go                      shared Go↔Go / peer helpers, capability gates
      coverage_validate_test.go            ledger integrity (no docker)

      # Peer-direction baseline (COVERAGE directions)
      open62541_server_test.go             TestOpen62541Server_*           (C→O)
      open62541_client_test.go             TestGoServer_Open62541Client_*  (O→S)
      milo_server_test.go                  TestMiloServer_*                (C→M)
      milo_client_test.go                  TestGoServer_MiloClient_*       (M→S)

      # Peers with their own ledger (testdata/ledger-<peer>.json); the same
      # file set for asyncopcua_*, nodeopcua_*, asyncua_*, o6python_* and
      # awcullen_*
      dotnet_harness_test.go               DOTNET_IMAGE, image gate, directions
      dotnet_server_test.go                TestDotnetServer_*              (go-client-to-dotnet-server)
      dotnet_client_test.go                TestGoServer_DotnetClient_*     (dotnet-client-to-go-server)
      dotnet_peer_test.go                  capability tests on the shared peer assertions
      dotnet_alarms_test.go                A&C on the shared assertions of alarms_peer_test.go
      dotnet_ledger_validate_test.go       ledger-dotnet.json integrity (no docker)
      dotnet_pubsub_peer_test.go           PubSub against Opc.Ua.PubSub
      dotnet_gds_pull_test.go              GDS pull model against the dotnet-gds adapter (opt-in)
      dotnet_verify_endpoints_test.go      CreateSession serverEndpoints against GetEndpoints, both ways
      dotnet_x509_user_test.go             X.509 user identity tokens, both ways
      optional_peers_test.go               opt-in adapter images (DOTNET_GDS_IMAGE)
      otfabric_self_test.go                this commit against opcua-interop-otfabric, in both roles,
                                           with push, GDS and PubSub gated by capability
      otfabric_features_test.go            the same for what newer images declare, gated by capability
                                           (OPCUA_INTEROP_OTFABRIC_IMAGE; not independent, no ledger)

      # Capability companions (COVERAGE sections)
      events_test.go / events_peer_test.go / events_c2peer_test.go
      history_test.go / history_peer_test.go / history_c2peer_test.go
      history_continuation_peer_test.go / history_data_peer_test.go   (at-time, processed, modified, update, delete)
      history_events_test.go               event history: the go fixture s=History.Events and the
                                           shared assertions; history_events_peer_test.go (open62541,
                                           Milo) and <peer>_history_events_test.go for the others
      subscription_lifecycle_test.go / subscription_lifecycle_peer_test.go
      subscription_recovery_test.go / subscription_handover_test.go   Republish and TransferSubscriptions, all peers
      subscription_reconnect_peer_test.go / tcp_disruptor_test.go
      subscription_timestamps_test.go / subscription_timestamps_peer_test.go
      discovery_peer_test.go / translate_peer_test.go
      security_peer_test.go / method_peer_test.go
      extended_peer_test.go                channel renewal, C→ history continuation,
                                           RegisterNodes, NodeManagement, modify services
      monitored_item_queue_test.go         subscriptions (queue windows)
      index_range_test.go                  attribute (IndexRange edges)
      browse_mask_test.go                  browse (ResultMask bits)
      datachange_filter_peer_test.go       DataChangeFilter deadband (absolute / percent),
                                           trigger, sampling interval — all four directions
      codec_peer_test.go                   JSON / XML DataEncoding round trips (open62541, Milo),
                                           JSON Verbose (Milo)
      c2p_services_peer_test.go            go-opcua client against every peer server: multi-chunk
                                           secured messages, SetTriggering, TransferSubscriptions
                                           identity rules, Add/DeleteReferences, server diagnostics
                                           (shared assertions; the other peers in their own files)
      diagnostics_peer_test.go             every peer client reads EnabledFlag and the session counts
                                           of the go-opcua server's ServerDiagnosticsSummary; the
                                           go-opcua client's diagnostics assertions in process
      units_peer_test.go                   ConformanceUnits of the server against every peer client:
                                           ServerCapabilities, parallel Sessions, SemanticsChanged,
                                           WriteFullArrayOnly, the Publish queue, RolePermissions
      default_certificate_peer_test.go     the server's default certificate, trusted by the peer clients
                                           as the only entry of their trust list, across a restart
                                           (opn_recorder_test.go: the server of the test and the
                                           thumbprint the peer sends; runs without Docker)
      units_c2peer_test.go                 ConformanceUnits of the client against every peer server:
                                           GetEndpoints, FindServers by URI and WatchServers,
                                           KeepAlive, structures, IndexRange of a MonitoredItem,
                                           several Subscriptions, GetMonitoredItems, ResendData,
                                           NodeId IdTypes (<peer>_peer_test.go call the assertions)
      ecc_peer_test.go                     ECC_nistP256 / ECC_nistP384 (open62541), user token,
                                           renewal, unimplemented ECC policies refused;
                                           AEAD policies (AesGcm, ChaChaPoly, curve25519)
      reverse_connect_peer_test.go         reverse connect, both halves, None / RSA / ECC (open62541)
      discovery_lds_peer_test.go           LDS registration, RegisterServer(2),
                                           FindServersOnNetwork, mDNS
      discoverypeer/                       go-opcua server run in a container for the mDNS tests
      transport_peer_test.go               opc.https and opc.wss
      transport_uajson_peer_test.go        their UA JSON mappings against UA-.NETStandard, both directions
                                           (transport_recorder_test.go: the TLS proxy that shows which
                                           mapping the client used; runs without Docker)
      alarms_peer_test.go                  A&C (Part 9): conditions, Acknowledge / Confirm,
                                           ConditionRefresh, both directions
      alarms105_peer_test.go               Part 9 1.05 methods, dialogs, branches, alarm groups,
                                           audit events (peer client → go-opcua server)
      alarms105_timing_peer_test.go        OnDelay / OffDelay, ReAlarm, AudibleSound,
                                           FirstInGroup, AlarmMetrics
      certmgmt_peer_test.go                push certificate management (Part 12 §7)
      certmgmt_call_peer_test.go           push management methods through each peer's `client call`
      certmgmt_groups_peer_test.go         push management: the 1.05 groups and methods
      pubsub_*_test.go                     PubSub (Part 14) against open62541 and through brokers

      # Ledger
      coverage.json / capabilities.json    source of truth
      COVERAGE.md                          generated matrix
      GAPS.md                              generated unverified summary
```

Peer tests:
1. Start the adapter container with `docker run` (server tests) or run the client container (client tests).
2. Wait for the server ready file (`/run/opcua-interop/ready`) via `docker exec`.
3. Exercise the `go-opcua` API under test, or parse the adapter client's JSON output.
4. Assert results.
5. Tear the container down.

Go↔Go companions skip docker and exercise deeper semantics that peers do not yet cover. They never earn a ledger ✅.

No pre-running containers. No manual steps. Tests are gated behind `-tags=interop`.

## Running

```bash
# Build adapter images locally (in opcua-interop)
make -C ../opcua-interop image-open62541 image-milo

# Run against local dev images
OPEN62541_IMAGE=ghcr.io/otfabric/opcua-interop-open62541:dev \
MILO_IMAGE=ghcr.io/otfabric/opcua-interop-milo:dev \
make interop

# The security, ECC and secured reverse connect tests need the test PKI of
# opcua-interop v0.29.0 (an RSA identity per adapter plus ecc-<curve>/ certificates):
(cd ../opcua-interop && certs/generate.sh)        # or: certs/generate.sh --add-ecc on an existing PKI
export OPCUA_INTEROP_PKI_DIR=$PWD/../opcua-interop/certs/test-pki

# Run against the default (digest-pinned) release images
make interop

# Release verification: nothing the images advertise may be skipped
OPCUA_INTEROP_REQUIRE_CAPABILITIES=1 make interop

# One of N slices of the suite, as the CI workflow runs it (sixteen parallel
# jobs, balanced by interop/durations.txt)
make interop-shard SHARD=2 SHARDS=16

# CI — digest pinned (update interop.yml after each release)
OPEN62541_IMAGE=ghcr.io/otfabric/opcua-interop-open62541@sha256:b729c9c162113675661c027ee8e289e681d2dadf763461c9313f24c6c114a9d5 \
MILO_IMAGE=ghcr.io/otfabric/opcua-interop-milo@sha256:0b09ecd29b05d84a7bae42049b8c976a66e5469fdb86d92009ab1a5dbc8d9c70 \
ASYNC_OPCUA_IMAGE=ghcr.io/otfabric/opcua-interop-async-opcua@sha256:8a85442d82dfcf02b3e094241e4e49c4b880dcfb525d8e12bc8b13bf8a8d7564 \
DOTNET_IMAGE=ghcr.io/otfabric/opcua-interop-dotnet@sha256:0b860ee850a2585965354bad20ebf17addac837102eaa1bcf2213e398293ad1a \
NODE_OPCUA_IMAGE=ghcr.io/otfabric/opcua-interop-node-opcua@sha256:027d206ce773de1d211d10caf81c2451b81d033d75b176308699d6d997bc92e9 \
ASYNCUA_IMAGE=ghcr.io/otfabric/opcua-interop-asyncua@sha256:bf6784447949d500d7a046c76e7fb87c3c905e07e194dbf90bc32607e859fb1c \
O6_PYTHON_IMAGE=ghcr.io/otfabric/opcua-interop-o6-python@sha256:ecbfa311ed833f6c43a476290aa36b51c5214d87a4a8d0c4eee3a9d3d9a93a5f \
AWCULLEN_IMAGE=ghcr.io/otfabric/opcua-interop-awcullen@sha256:ccfa16588521bea3bcb9ade4fd2db8205cde289bfd54aadf69c880c13e4d0531 \
make interop
```

## Self-interop

The **Self-interop** workflow, run every week and by hand, tests this commit against
`ghcr.io/otfabric/opcua-interop-otfabric:latest`, the latest go-opcua release behind
the adapter contract (see `own/go-opcua` in opcua-interop). It finds a change on the
wire that breaks an earlier release. Tests of what the image does not declare skip and
say so; point the variable at a locally built image to run them before it is published. It is not independent: a pass is
no evidence for `interop/coverage.json`, and it is no required check.

```sh
OPCUA_INTEROP_OTFABRIC_IMAGE=ghcr.io/otfabric/opcua-interop-otfabric:latest \
    go test -tags=interop -run Otfabric ./interop/
```

The tests skip without the variable.

## Local development (go work)

While iterating between `go-opcua` and `opcua-interop` before a stable release, use the Go workspace to avoid publishing intermediate module versions:

```bash
# From the workspace root (otfabric/)
cat go.work          # go-opcua should be listed

# Build images locally
make -C opcua-interop image-open62541 image-milo

# Run interop tests against the local images
cd go-opcua
OPEN62541_IMAGE=ghcr.io/otfabric/opcua-interop-open62541:dev \
MILO_IMAGE=ghcr.io/otfabric/opcua-interop-milo:dev \
go test -tags=interop -v ./interop/...
```

## Environment variables

| Variable | Description | Default |
|----------|-------------|---------|
| `OPEN62541_IMAGE` | open62541 adapter image | digest pin in `harness_test.go` (see [Current status](#current-status)) |
| `MILO_IMAGE` | Milo (Java) adapter image | digest pin in `harness_test.go` |
| `ASYNC_OPCUA_IMAGE` | async-opcua (Rust) adapter image (see [go-opcua ↔ async-opcua](#go-opcua--async-opcua)) | the v0.29.0 digest `ghcr.io/otfabric/opcua-interop-async-opcua@sha256:8a85442d…8a8d7564` |
| `DOTNET_IMAGE` | UA-.NETStandard (C#) adapter image (see [go-opcua ↔ UA-.NETStandard](#go-opcua--ua-netstandard)) | the v0.29.0 digest `ghcr.io/otfabric/opcua-interop-dotnet@sha256:0b860ee8…8293ad1a` |
| `DOTNET_GDS_IMAGE` | UA-.NETStandard 2.0.4 GDS adapter image (dotnet-gds, opt-in; see [GDS pull model](#gds-pull-model-part-12-6-79)) | the v0.29.0 digest `ghcr.io/otfabric/opcua-interop-dotnet-gds@sha256:4ec1438f…fc9437d6`, used only if present locally |
| `NODE_OPCUA_IMAGE` | node-opcua (TypeScript / Node.js) adapter image (see [go-opcua ↔ node-opcua](#go-opcua--node-opcua)) | the v0.29.0 digest `ghcr.io/otfabric/opcua-interop-node-opcua@sha256:027d206c…97bc92e9` |
| `ASYNCUA_IMAGE` | opcua-asyncio (Python, `asyncua`) adapter image (see [go-opcua ↔ opcua-asyncio](#go-opcua--opcua-asyncio)) | the v0.29.0 digest `ghcr.io/otfabric/opcua-interop-asyncua@sha256:bf678444…e859fb1c` |
| `O6_PYTHON_IMAGE` | o6-python (Python over open62541) adapter image (see [go-opcua ↔ o6-python](#go-opcua--o6-python)) | the v0.29.0 digest `ghcr.io/otfabric/opcua-interop-o6-python@sha256:ecbfa311…d9a93a5f` |
| `AWCULLEN_IMAGE` | awcullen/opcua (Go) adapter image (see [go-opcua ↔ awcullen/opcua](#go-opcua--awcullenopcua)) | the v0.29.0 digest `ghcr.io/otfabric/opcua-interop-awcullen@sha256:ccfa1658…3e4d0531` |
| `OPCUA_INTEROP_OTFABRIC_IMAGE` | The image of go-opcua itself (see [Self-interop](#self-interop)) | unset (those tests skip) |
| `OPCUA_INTEROP_FIXTURE_DIR` | Path to fixture directory containing `baseline.json` | `testdata/` |
| `OPCUA_INTEROP_PKI_DIR` | Root of the test PKI tree generated by `opcua-interop/certs/generate.sh` of the pinned release (an identity per adapter; the ECC tests need `<identity>/ecc-<curve>/cert.crt\|cert.key`) | `../../opcua-interop/certs/test-pki` |
| `OPCUA_INTEROP_REQUIRE_CAPABILITIES` | `1`: fail instead of skip when an image lacks a client operation, a client/server feature or a security profile the suite has evidence for, or when the test PKI is missing | unset (skip) |
| `INTEROP_DEBUG_LOG` | Print the Go server's structured log to stderr in the SecureChannel renewal peer tests | unset |

### Requirements beyond Docker

- **Test PKI.** `opcua-interop/certs/generate.sh` (OpenSSL ≥ 1.1.1 with brainpool, Ed25519 and Ed448) writes the CA, the RSA identities and, per identity, one ECC certificate per curve. The suite never mounts that tree directly: it hands the containers a world-readable copy, because the generator writes private keys with mode `0600` and the adapter images do not run as root (on a Linux Docker host the key would be unreadable; Docker Desktop hides that). The CI workflow checks out `opcua-interop` at the pinned release and generates the PKI before `make interop`.
- **User-defined Docker networks.** mDNS needs both peers on one network segment and Docker Desktop does not route multicast between the host and containers. `TestMulticast_GoAndPeers` therefore creates a bridge network (`docker network create`), runs the open62541 LDS on it and cross-compiles `interop/discoverypeer` (a go-opcua LDS) into a second container on the same network; the Go client reaches both through published ports. The network is removed when the test ends. The Docker daemon must allow creating bridge networks and the Go toolchain must be able to cross-compile for the daemon's architecture (`GOOS=linux`, `CGO_ENABLED=0`).
- **Host reachability from containers.** Adapter clients and reverse-connecting servers reach the Go side through `host.docker.internal` (`--add-host=host.docker.internal:host-gateway`).
- **Default pins must match the suite.** A capability-gated test fails — it does not skip — when the image in use is the default pin and that pin is not the opcua-interop release named by `interopVersion` in `harness_test.go`. An image passed through `OPEN62541_IMAGE` / `MILO_IMAGE` that lacks a feature skips, unless `OPCUA_INTEROP_REQUIRE_CAPABILITIES=1`.

## Test naming

| Prefix | Go role | Adapter counterpart | Ledger direction |
|--------|---------|---------------------|------------------|
| `TestOpen62541Server_` | OPC UA client | open62541 server | C→O |
| `TestGoServer_Open62541Client_` | OPC UA server | open62541 client | O→S |
| `TestMiloServer_` | OPC UA client | Milo server | C→M |
| `TestGoServer_MiloClient_` | OPC UA server | Milo client | M→S |
| `TestAsyncOpcuaServer_` | OPC UA client | async-opcua server | `go-client-to-async-opcua-server` (`ledger-async-opcua.json`) |
| `TestGoServer_AsyncOpcuaClient_` | OPC UA server | async-opcua client | `async-opcua-client-to-go-server` (`ledger-async-opcua.json`) |
| `TestNodeOpcuaServer_` | OPC UA client | node-opcua server | `go-client-to-node-opcua-server` (`ledger-node-opcua.json`) |
| `TestGoServer_NodeOpcuaClient_` | OPC UA server | node-opcua client | `node-opcua-client-to-go-server` (`ledger-node-opcua.json`) |
| `TestAsyncuaServer_` | OPC UA client | opcua-asyncio server | `go-client-to-asyncua-server` (`ledger-asyncua.json`) |
| `TestGoServer_AsyncuaClient_` | OPC UA server | opcua-asyncio client | `asyncua-client-to-go-server` (`ledger-asyncua.json`) |
| `TestO6PythonServer_` | OPC UA client | o6-python server | `go-client-to-o6-python-server` (`ledger-o6-python.json`) |
| `TestGoServer_O6PythonClient_` | OPC UA server | o6-python client | `o6-python-client-to-go-server` (`ledger-o6-python.json`) |
| `TestAwcullenServer_` | OPC UA client | awcullen/opcua server | `go-client-to-awcullen-server` (`ledger-awcullen.json`) |
| `TestGoServer_AwcullenClient_` | OPC UA server | awcullen/opcua client | `awcullen-client-to-go-server` (`ledger-awcullen.json`) |
| `TestGoServer_` (no peer infix) | OPC UA server + client | none (Go↔Go) | companion only |
| `TestGoServer_PeerClient_` | OPC UA server | both adapter clients (subtest per peer) | O→S, M→S |
| `TestCodec_<Peer>Encodes_GoDecodes` / `TestCodec_GoEncodes_<Peer>Decodes` | JSON / XML codec | adapter `codec` | O→S, M→S / C→O, C→M |
| `TestCodec_<Peer>EncodesVerbose_GoDecodes` / `TestCodec_GoEncodesVerbose_<Peer>Decodes` | JSON Verbose codec | adapter `codec --json-mode verbose` | M→S / C→M (and the dotnet directions) |
| `TestOpen62541LDS_` / `TestGoLDS_` | registrant / LDS | open62541 LDS / adapter server or client | C→O / O→S, M→S |
| `TestMulticast_` | LDS in a container | open62541 LDS, both adapter clients | all (see ledger `case`) |
| `TestDotnetServer_` | OPC UA client | UA-.NETStandard server | `go-client-to-dotnet-server` (`ledger-dotnet.json`) |
| `TestGoServer_DotnetClient_` | OPC UA server | UA-.NETStandard client | `dotnet-client-to-go-server` (`ledger-dotnet.json`) |
| `TestDotnetGDSPull_` | GDS client / GDS | UA-.NETStandard GDS / GDS client (dotnet-gds) | both dotnet directions (`ledger-dotnet.json`) |
| `TestCertMgmtPush_`, `TestCertMgmtPushGroups_` | push management client / server | peer servers with push management / node-opcua client | per peer ledger |

For the capabilities that are not a client calling a server (codec, LDS registration, mDNS, reverse connect) the ledger keeps the four direction columns and the capability title says what "C→" and "→S" mean.

Verified peer evidence names in `coverage.json` must exist as `func Test…` in `interop/*_test.go` (`TestCoverageManifestValid` enforces this).


---

## OPC UA compatibility matrix

The directional ledger ([`interop/COVERAGE.md`](interop/COVERAGE.md)) is authoritative for peer ✅.
The human-readable tables below summarize the peer-direction baseline surface.
Capability companions for `events`, `history`, and subscription recovery are tracked only in the ledger (and in the Go↔Go companion files).

Key: ✓ covered · — not yet tested · n/a not applicable · ⚠ known limitation

### go-opcua client ↔ open62541

| Capability | Go→open62541 | open62541→Go |
|-----------|:---:|:---:|
| Connect / disconnect | ✓ | ✓ |
| Namespace discovery | ✓ | ✓ |
| Browse Objects folder | ✓ | ✓ |
| Scalar read — Boolean | ✓ | ✓ |
| Scalar read — SByte | ✓ | ✓ |
| Scalar read — Byte | ✓ | ✓ |
| Scalar read — Int16 | ✓ | ✓ |
| Scalar read — UInt16 | ✓ | ✓ |
| Scalar read — Int32 | ✓ | ✓ |
| Scalar read — UInt32 | ✓ | ✓ |
| Scalar read — Int64 | ✓ | ✓ |
| Scalar read — UInt64 | ✓ | ✓ |
| Scalar read — Float | ✓ | ✓ |
| Scalar read — Double | ✓ | ✓ |
| Scalar read — String (Unicode) | ✓ | ✓ |
| Scalar read — DateTime | ✓ | ✓ |
| Scalar read — Guid | ✓ | ✓ |
| Scalar read — ByteString | ✓ | ✓ |
| Scalar read — XmlElement | ✓ | ✓ |
| Scalar read — NodeId | ✓ | ✓ |
| Scalar read — QualifiedName | ✓ | ✓ |
| Scalar read — LocalizedText | ✓ | ✓ |
| Scalar read — StatusCode | ✓ | ✓ |
| Array read — Int32 | ✓ | ✓ |
| Array read — Empty | ✓ | ✓ |
| Array read — String | ✓ | ✓ |
| Array read — ByteString | ✓ | ✓ |
| Array read — Matrix2D (Double) | ✓ | ✓ |
| Array read — Boolean | ✓ | ✓ |
| Array read — Double | ✓ | ✓ |
| Write and read-back — Int32 | ✓ | ✓ |
| Write and read-back — Boolean | ✓ | ✓ |
| Write and read-back — Float | ✓ | ✓ |
| Write and read-back — String | ✓ | ✓ |
| Dynamic counter read | ✓ | ✓ |
| Batch Read (4 scalars in one request) | ✓ | ✓ |
| Method call — Add (Int32) | ✓ | ✓ |
| Method call — Multiply (Double) | ✓ | ✓ |
| Method call — Echo (String round-trip) | ✓ | ✓ |
| Method call — NoArguments | ✓ | ✓ |
| Method call — MultipleOutputs | ✓ | ✓ |
| Method call — Fail (Bad result) | ✓ | ✓ |
| Subscription — Dynamic.Counter | ✓ | ✓ |
| Subscription — Dynamic.Toggle (bool alternation) | ✓ | ✓ |
| Subscription — Dynamic.Ramp (float64 sawtooth) | ✓ | ✓ |
| Subscription queue size > 1 (batch delivery) | ✓ | ✓ |
| Subscription discard-oldest=false (keep-oldest) | ✓ | ✓ |
| DataValue source + server timestamp | ✓ | ✓ |
| DataValue Uncertain status code | ✓ | ✓ |
| Access.ReadOnly write rejection | ✓ | ✓ |
| Access.WriteOnly read rejection | ✓ | ✓ |
| Browse interop namespace (top-level folders) | ✓ | ✓ |
| Browse Scalars folder (variable node list) | ✓ | ✓ |
| Browse interop Objects folder (node name check) | ✓ | ✓ |
| Browse with BrowseNext pagination | ✓ | ✓ |
| Basic256Sha256 / Sign | ✓ | ✓ |
| Basic256Sha256 / SignAndEncrypt | ✓ | ✓ |
| Aes128_Sha256_RsaOaep / SignAndEncrypt | ✓ | ✓ |
| Aes256_Sha256_RsaPss / SignAndEncrypt | ✓ | ✓ |
| Trusted cert accepted | ✓ | ✓ |
| Untrusted cert rejection | ✓ | ✓ |
| Username / valid credentials | ✓ | ✓ |
| Username / invalid credentials | ✓ | ✓ |
| Batch Write (per-item StatusCodes) | ✓ | ✓ |
| Write type mismatch → BadTypeMismatch | ✓ | ✓ |
| Method validation (count/type/identity) | ✓ | ✓ |
| IndexRange unsupported rejected | ✓ | ✓ |
| IndexRange subset Read/Write (1D + matrix) | ✓ | ✓ |
| Exact QueueSize / DiscardOldest windows | ✓ | ✓* |
| Subscription TimestampsToReturn | ✓ | ✓* |
| TimestampsToReturn honored (Read) | ✓ | ✓* |
| Write EncodingMask / BadWriteNotSupported | ✓ | ✓ |
| Browse ResultMask | ✓ | ✓ |
| BrowseNext early release | ✓ | ✓ |
| Untrusted cert rejected at SecureChannel | ✓ | ✓ |
| Browse filtering (NodeClassMask / IncludeSubtypes) | ✓ | ✓ |
| Invalid NodeId service results | ✓ | ✓ |
| SecureChannel renewal under subscription | ✓ | ✓ |
| HistoryRead continuation points | ✓ | ✓ |
| Historical events: read, continuation, filter, update, delete | n/a (no event store) | ✓ |
| RegisterNodes / UnregisterNodes | ✓ | ✓ |
| AddNodes / DeleteNodes | ✓ | ✓ |
| ModifySubscription | ✓ | n/a |
| SetPublishingMode (queue kept while disabled) | ✓ | ✓ |
| ModifyMonitoredItems | ✓ | n/a |
| SetMonitoringMode (Disabled / Sampling / Reporting) | ✓ | ✓ |
| DataChangeFilter — absolute deadband | ✓ | ✓ |
| DataChangeFilter — percent deadband (AnalogItem EURange) | ✓ | ✓ |
| DataChangeFilter — trigger (Status / StatusValue / StatusValueTimestamp) | ✓ | ✓ |
| Sampling interval honoured | ✓ | ✓ |
| Multi-chunk messages, Basic256Sha256 / Aes256_Sha256_RsaPss SignAndEncrypt | ✓ | n/a |
| SetTriggering / RemoveLinks (linked item in Sampling) | ✓ | n/a |
| TransferSubscriptions: anonymous → anonymous (same certificate); user → other identity refused | ✓ | n/a |
| AddReferences / DeleteReferences | ✓ | n/a |
| ServerDiagnosticsSummary, SessionDiagnosticsArray | ✓ | ✓ |
| ReturnDiagnostics (operation DiagnosticInfos) | ⚠ | n/a |
| ECC_nistP256 / Sign, SignAndEncrypt | ✓ | ✓ |
| ECC_nistP384 / Sign, SignAndEncrypt | ✓ | ✓ |
| ECC_nistP256_AesGcm / SignAndEncrypt | ✓ | ✓ |
| ECC_nistP256_ChaChaPoly / SignAndEncrypt | ✓ | ✓ |
| ECC_curve25519 / SignAndEncrypt | ✓ | ✓ |
| ECC_brainpoolP256r1 / SignAndEncrypt | ✓ | ✓ |
| ECC_brainpoolP384r1 / SignAndEncrypt | ✓ | ✓ |
| ECC_curve448 / SignAndEncrypt | ✓ | ✓ |
| ECC (all eight policies) — subscription, SecurityToken renewal | ✓ | ✓ |
| ECC (all eight policies) — UserName token (EccEncryptedSecret), valid / invalid | ✓ | ✓ |
| ECC policies offered in SignAndEncrypt only (AEAD, Brainpool, curve448) — Write and read back | ✓ | ✓ |
| Reverse connect (ReverseHello) — read, subscription, discovery | ✓ | ✓ |
| Reverse connect secured — Basic256Sha256, ECC_nistP256, ECC_nistP384 | ✓ | ✓ |
| JSON DataEncoding — built-in scalars, arrays, matrix | ✓ | ✓ |
| JSON DataEncoding — DataValue | ✓ | ✓ |
| XML DataEncoding — built-in scalars, arrays, matrix | ✓‡ | ✓‡ |
| XML DataEncoding — DataValue | ⚠ | ⚠ |
| JSON DataEncoding, Verbose form | ⚠ | ⚠ |
| LDS registration (server registers / unregisters) | ✓ | ✓ |
| RegisterServer / RegisterServer2 driven by the peer client | n/a | ✓ |
| RegisterServer2 MdnsDiscoveryConfiguration → FindServersOnNetwork | ✓ | ✓ |
| FindServersOnNetwork | ✓ | ✓ |
| mDNS announce / browse | ✓ | ✓ |

\* Go-client-driven against Go server always; adapter reverse only where CLI exposes the control (`--queue-size`, `--discard-oldest`, `--timestamps` on subscribe).
‡ For the codec rows "Go→open62541" means go-opcua encodes and open62541 decodes, "open62541→Go" the reverse; for LDS registration and mDNS the left column is go-opcua acting towards the open62541 LDS (registering, browsing), the right column open62541 acting towards the go-opcua LDS; for reverse connect the left column is the Go client listening for the open62541 server, the right column the Go server dialling the open62541 client. open62541 1.5.11 cannot decode an XmlElement from XML and cannot encode a matrix to XML; both gaps are listed in `codec_peer_test.go` and asserted to still be there.
⚠ open62541 1.5.11 does not implement DataValue in the XML encoding (`BadNotImplemented`); `encoding.xml.datavalue` is `unsupported` in both open62541 directions.
⚠ open62541 1.5.11 has the compact JSON form only: `encoding.json-verbose.*` is `unsupported` in both open62541 directions. It returns no DiagnosticInfos for a Read with ReturnDiagnostics (`diagnostics.return-diagnostics` C→O `unsupported`).

### go-opcua client ↔ Milo

| Capability | Go→Milo | Milo→Go |
|-----------|:---:|:---:|
| Connect / disconnect | ✓ | ✓ |
| Namespace discovery | ✓ | ✓ |
| Browse Objects folder | ✓ | ✓ |
| Scalar read — Boolean | ✓ | ✓ |
| Scalar read — SByte | ✓ | ✓ |
| Scalar read — Byte | ✓ | ✓ |
| Scalar read — Int16 | ✓ | ✓ |
| Scalar read — UInt16 | ✓ | ✓ |
| Scalar read — Int32 | ✓ | ✓ |
| Scalar read — UInt32 | ✓ | ✓ |
| Scalar read — Int64 | ✓ | ✓ |
| Scalar read — UInt64 | ✓ | ✓ |
| Scalar read — Float | ✓ | ✓ |
| Scalar read — Double | ✓ | ✓ |
| Scalar read — String (Unicode) | ✓ | ✓ |
| Scalar read — DateTime | ✓ | ✓ |
| Scalar read — Guid | ✓ | ✓ |
| Scalar read — ByteString | ✓ | ✓ |
| Scalar read — XmlElement | ✓ | ✓ |
| Scalar read — NodeId | ✓ | ✓ |
| Scalar read — QualifiedName | ✓ | ✓ |
| Scalar read — LocalizedText | ✓ | ✓ |
| Scalar read — StatusCode | ✓ | ✓ |
| Array read — Int32 | ✓ | ✓ |
| Array read — Empty | ✓ | ✓ |
| Array read — String | ✓ | ✓ |
| Array read — ByteString | ✓ | ✓ |
| Array read — Matrix2D (Double) | ✓ | ✓ |
| Array read — Boolean | ✓ | ✓ |
| Array read — Double | ✓ | ✓ |
| Write and read-back — Int32 | ✓ | ✓ |
| Write and read-back — Boolean | ✓ | ✓ |
| Write and read-back — Float | ✓ | ✓ |
| Write and read-back — String | ✓ | ✓ |
| Dynamic counter read | ✓ | ✓ |
| Batch Read (4 scalars in one request) | ✓ | ✓ |
| Method call — Add (Int32) | ✓ | ✓ |
| Method call — Multiply (Double) | ✓ | ✓ |
| Method call — Echo (String round-trip) | ✓ | ✓ |
| Method call — NoArguments | ✓ | ✓ |
| Method call — MultipleOutputs | ✓ | ✓ |
| Method call — Fail (Bad result) | ✓ | ✓ |
| Subscription — Dynamic.Counter | ✓ | ✓ |
| Subscription — Dynamic.Toggle (bool alternation) | ✓ | ✓ |
| Subscription — Dynamic.Ramp (float64 sawtooth) | ✓ | ✓ |
| Subscription queue size > 1 (batch delivery) | ✓ | ✓ |
| Subscription discard-oldest=false (keep-oldest) | ✓ | ✓ |
| DataValue source + server timestamp | ✓ | ✓ |
| DataValue Uncertain status code | ✓ | ✓ |
| Access.ReadOnly write rejection | ✓ | ✓ |
| Access.WriteOnly read rejection | ✓ | ✓ |
| Browse interop namespace (top-level folders) | ✓ | ✓ |
| Browse Scalars folder (variable node list) | ✓ | ✓ |
| Browse interop Objects folder (node name check) | ✓ | ✓ |
| Browse with BrowseNext pagination | ✓ | ✓ |
| Basic256Sha256 / Sign | ✓ | ✓ |
| Basic256Sha256 / SignAndEncrypt | ✓ | ✓ |
| Aes128_Sha256_RsaOaep / SignAndEncrypt | ✓ | ✓ |
| Aes256_Sha256_RsaPss / SignAndEncrypt | ✓ | ✓ |
| Trusted cert accepted | ✓ | ✓ |
| Untrusted cert rejection | ✓ | ✓ |
| Username / valid credentials | ✓ | ✓ |
| Username / invalid credentials | ✓ | ✓ |
| Batch Write (per-item StatusCodes) | ✓ | ✓ |
| Write type mismatch → BadTypeMismatch | ✓ | ✓ |
| Method validation (count/type/identity) | ✓ | ✓ |
| IndexRange unsupported rejected | ✓ | ✓ |
| IndexRange subset Read/Write (1D + matrix) | ✓ | ✓ |
| Exact QueueSize / DiscardOldest windows | ✓ | ✓* |
| Subscription TimestampsToReturn | ✓ | ✓* |
| TimestampsToReturn honored (Read) | ✓ | ✓* |
| Write EncodingMask / BadWriteNotSupported | ⚠ | ✓ |
| Browse ResultMask | ✓ | ✓ |
| BrowseNext early release | ✓ | ✓ |
| Untrusted cert rejected at SecureChannel | ✓ | ✓ |
| Browse filtering (NodeClassMask / IncludeSubtypes) | ✓ | ✓ |
| Invalid NodeId service results | ✓ | ✓ |
| SecureChannel renewal under subscription | ✓ | ✓ |
| HistoryRead continuation points | ✓† | ✓ |
| Historical events: read, continuation, filter, update, delete | n/a (no event history server) | ✓ |
| RegisterNodes / UnregisterNodes | ✓ | ✓ |
| AddNodes / DeleteNodes | ⚠ | ✓ |
| ModifySubscription | ✓ | n/a |
| SetPublishingMode (queue kept while disabled) | ✓ | ✓ |
| ModifyMonitoredItems | ✓ | n/a |
| SetMonitoringMode (Disabled / Sampling / Reporting) | ✓ | ✓ |
| DataChangeFilter — absolute deadband | ✓ | ✓ |
| DataChangeFilter — percent deadband (AnalogItem EURange) | ✓ | ✓ |
| DataChangeFilter — trigger (Status / StatusValue / StatusValueTimestamp) | ✓ | ✓ |
| Sampling interval honoured | ✓ | ✓ |
| Multi-chunk messages, Basic256Sha256 / Aes256_Sha256_RsaPss SignAndEncrypt | ✓ | n/a |
| SetTriggering / RemoveLinks (linked item in Sampling) | ✓ | n/a |
| TransferSubscriptions: anonymous → anonymous (same certificate); user → other identity refused | ✓ | n/a |
| AddReferences / DeleteReferences | ⚠ | n/a |
| ServerDiagnosticsSummary, SessionDiagnosticsArray | ⚠ | ✓ |
| ReturnDiagnostics (operation DiagnosticInfos) | ⚠ | n/a |
| ECC security policies | ⚠ | ⚠ |
| Reverse connect | ⚠ | ⚠ |
| JSON DataEncoding — built-in scalars, arrays, matrix | ✓ | ✓ |
| JSON DataEncoding — DataValue | ✓ | ✓ |
| XML DataEncoding — built-in scalars, arrays, matrix | ✓ | ✓ |
| XML DataEncoding — DataValue | ✓ | ✓ |
| JSON DataEncoding, Verbose form — built-in scalars, arrays, matrix | ✓ | ✓ |
| JSON DataEncoding, Verbose form — DataValue | ✓ | ✓ |
| LDS registration (server registers / unregisters) | ⚠ | ✓ |
| RegisterServer / RegisterServer2 driven by the peer client | n/a | ✓ |
| RegisterServer2 MdnsDiscoveryConfiguration → FindServersOnNetwork | ⚠ | ✓ |
| FindServersOnNetwork | ⚠ | ✓ |
| mDNS announce / browse | ⚠ | ⚠ |

\* Go-client-driven against Go server always; adapter reverse only where CLI exposes the control (`--queue-size`, `--discard-oldest`, `--timestamps` on subscribe).
⚠ Milo soft-accepts EncodingMask-bearing Writes; ledger marks `write.encoding-mask` C→M as `unsupported` (claim requires `BadWriteNotSupported`).
⚠ The Milo reference server does not implement NodeManagement (AddNodes → `BadNotSupported`); `nodemgmt.*` C→M is `unsupported`.
† Paging through continuation points is verified; Milo's SDK does not pass `ReleaseContinuationPoints` to the history backend, so release/reuse is asserted on C→O only.
⚠ The Milo adapter offers the RSA policies only (Eclipse Milo 1.2.0 has the ECC policies with the suffixes `_AesGcm` and `_ChaChaPoly`), and Milo has no ReverseHello: all `security.ecc-*` and `transport.reverse-connect*` rows are `unsupported` for C→M and M→S.
⚠ Eclipse Milo 1.2.0 is no discovery server (RegisterServer, RegisterServer2 and FindServersOnNetwork answer `Bad_ServiceUnsupported`, pinned by `TestMiloServer_DiscoveryServerUnsupported`) and has no mDNS. The Milo server registers with a go-opcua LDS and the Milo client drives its discovery services, so M→S is verified.
Milo reads and writes a JSON DataValue with the Variant members inlined (the Part 6 1.05 form) since 1.2.0, in the Compact and the Verbose form; up to 1.1.8 it nested the Variant in `"Value"`, which go-opcua still decodes.
⚠ The Milo reference server answers AddReferences / DeleteReferences with `BadNotSupported` (pinned by `TestMiloServer_ReferencesUnsupported`), runs with server diagnostics off (`EnabledFlag` false) and returns no DiagnosticInfos: `nodemgmt.*-references`, `diagnostics.*` C→M are `unsupported`.

### go-opcua ↔ async-opcua

[async-opcua](https://github.com/FreeOpcUa/async-opcua) 0.20.1 (Rust) is a third peer, added with the opcua-interop **v0.9.0** adapter `ghcr.io/otfabric/opcua-interop-async-opcua`. Its tests (`interop/asyncopcua_*_test.go`, the async-opcua peers of `TestMulticast_GoAndPeers`) run with every interop run against the digest-pinned v0.29.0 image (`ASYNC_OPCUA_IMAGE` overrides it); a capability-gated test fails rather than skips when the image reports another opcua-interop release than `interopVersion`.

```sh
# in opcua-interop: build the adapter, generate (or extend) the test PKI
make -C ../opcua-interop image-async-opcua
certs/generate.sh                     # or: certs/generate.sh --add-async-opcua
# in go-opcua
ASYNC_OPCUA_IMAGE=ghcr.io/otfabric/opcua-interop-async-opcua:dev \
OPCUA_INTEROP_PKI_DIR=../opcua-interop/certs/test-pki \
go test -tags=interop -run 'AsyncOpcua' -v ./interop/
```

Its evidence is kept in its own ledger, [`interop/testdata/ledger-async-opcua.json`](interop/testdata/ledger-async-opcua.json) (one row per capability for `go-client-to-async-opcua-server` and `async-opcua-client-to-go-server`; LDS evidence names `async-opcua-server-to-go-lds` / `async-opcua-client-to-go-lds` in its `case`), checked without Docker by `TestAsyncOpcuaLedgerValid`. `coverage.json` and `COVERAGE.md` stay open62541 / Milo only.

What async-opcua 0.20.1 does not provide is `unsupported` in the ledger, declared by the adapter (`print-capabilities`) and skipped by the tests, never emulated: ECC security policies, Local Discovery Server and mDNS (the server answers the discovery services with `Bad_ServiceUnsupported`, pinned by `TestAsyncOpcuaServer_DiscoveryServerUnsupported`), PubSub (`TestPubSub_AsyncOpcuaHasNoPubSub`), and the `codec` operation (its JSON Variant is the 1.04 Type/Body form, its XML Variant the NodeSet2 form without the Part 6 `<Value>` element). Its server answers AddReferences / DeleteReferences with `Bad_ServiceUnsupported` (`TestAsyncOpcuaServer_ReferencesUnsupported`; AddNodes / DeleteNodes are verified), runs with server diagnostics off (`EnabledFlag` false) and returns empty DiagnosticInfos for ReturnDiagnostics.

⚠ Stack deviations the suite found (details in `opcua-interop/adapters/async-opcua/README.md`):

- No `EventQueueOverflowEventType` event when an event queue overflows (`event.queue-overflow` C→ is `unsupported`).
- Under trigger `StatusValueTimestamp` a SourceTimestamp change is reported inside a deadband, and a percent-deadband change of exactly the deadband is reported (floating point); both are logged, not asserted, by `TestAsyncOpcuaServer_DataChangeFilter`.
- A Write with a SourceTimestamp is accepted (as Milo does), logged by `TestAsyncOpcuaServer_WriteEncodingMask`.
- The IndexRange of a MonitoredItem is applied twice: `1:2` of `[0 1 -1 …]` reports `[-1]` (`subscription.client.index-range` C→ is `unsupported`).
- The CurrentTime in the ServerStatus Structure is of the start of the server and some milliseconds before its StartTime; the assertions of `read.structure` and `subscription.client.structure` leave it a second.
- Certificates are trusted by exact match only (no CA chains): the v0.29.0 test PKI lists the go-opcua consumer certificate in the async-opcua server's trust list.
- `MaxByteStringLength` is 65535, so `TestAsyncOpcuaServer_ChunkedSecureMessages` writes and reads three ByteStrings of that size in one request (the messages are still split into four chunks).

async-opcua 0.20 no longer has two deviations of 0.19.0: a String written to an Int32 variable answers `Bad_TypeMismatch` (`write.type-mismatch` C→ is verified) and Browse of an unknown NodeId `Bad_NodeIdUnknown`.

### go-opcua ↔ node-opcua

[node-opcua](https://github.com/node-opcua/node-opcua) 2.198.5 (TypeScript / Node.js) is another peer, added with the opcua-interop **v0.9.0** adapter `ghcr.io/otfabric/opcua-interop-node-opcua`. Its tests (`interop/nodeopcua_*_test.go`, the node-opcua peers of `TestMulticast_GoAndPeers`) run with every interop run against the digest-pinned v0.29.0 image (`NODE_OPCUA_IMAGE` overrides it).

```sh
# in opcua-interop: build the adapter, generate (or extend) the test PKI
make -C ../opcua-interop image-node-opcua
certs/generate.sh                     # or: certs/generate.sh --add-node-opcua
# in go-opcua
NODE_OPCUA_IMAGE=ghcr.io/otfabric/opcua-interop-node-opcua:dev \
OPCUA_INTEROP_PKI_DIR=../opcua-interop/certs/test-pki \
go test -tags=interop -run 'NodeOpcua' -v ./interop/
```

Its evidence is kept in [`interop/testdata/ledger-node-opcua.json`](interop/testdata/ledger-node-opcua.json) (directions `go-client-to-node-opcua-server` and `node-opcua-client-to-go-server`; LDS evidence names `node-opcua-server-to-go-lds` / `node-opcua-client-to-go-lds` in its `case`), checked without Docker by `TestNodeOpcuaLedgerValid`. node-opcua validates certificates against the test CA and its CRL, so no per-certificate trust entries are needed. Since opcua-interop v0.21.0 its client adapter checks the certificate of the server against `--trust-list`, with which `TestGoServer_NodeOpcuaClient_DefaultCertificate` trusts the default certificate of a go-opcua server alone.

What node-opcua does not provide is `unsupported` in the ledger, declared by the adapter and skipped or pinned by the tests: ECC security policies (experimental in the stack, not offered by the adapter: `TestNodeOpcuaServer_EccUnsupported`), AddNodes / DeleteNodes on the server (`Bad_ServiceUnsupported`, `TestNodeOpcuaServer_NodeManagementUnsupported`; the node-opcua client's node-management is verified against go-opcua), QueryFirst / QueryNext and HistoryUpdate on the server (`Bad_ServiceUnsupported`), a discovery server in the adapter (`OPCUAServer` answers the LDS services with `Bad_ServiceUnsupported`, `TestNodeOpcuaServer_DiscoveryServerUnsupported`; node-opcua's LDS is a separate application), PubSub (`TestPubSub_NodeOpcuaHasNoPubSub`), the `codec` operation (`TestNodeOpcuaAdapter_CodecUnsupported`), AddReferences / DeleteReferences on the server (`Bad_ServiceUnsupported`, `TestNodeOpcuaServer_ReferencesUnsupported`) and DiagnosticInfos for ReturnDiagnostics (none are returned). ServerDiagnosticsSummary and SessionDiagnosticsArray are verified.

⚠ Stack deviations the suite found (details in `opcua-interop/adapters/node-opcua/README.md`):

- A Read with an IndexRange on a scalar returns `Good` with the scalar instead of `Bad_IndexRangeNoData` (`TestNodeOpcuaServer_IndexRange` skips; array subsets are verified by `TestNodeOpcuaServer_IndexRangeSubset`).
- The queue size of an event monitored item is revised to at least 100, so the event queue overflow cannot be provoked at the fixture's event rate (`TestNodeOpcuaServer_EventQueueOverflow` skips; `event.queue-overflow` C→ is `unsupported`).
- A Write with a SourceTimestamp is accepted (as Milo and async-opcua do), logged by `TestNodeOpcuaServer_WriteEncodingMask`.
- The node-opcua server registers only with an LDS endpoint that has a server certificate, so `TestGoLDS_NodeOpcuaServerRegisters` runs the go-opcua LDS with Basic256Sha256 SignAndEncrypt instead of the None-only LDS of the shared registration test.

### go-opcua ↔ opcua-asyncio

[opcua-asyncio](https://github.com/FreeOpcUa/opcua-asyncio) (PyPI `asyncua` 3.0.1, Python 3.15) is another peer, added with the opcua-interop **v0.9.0** adapter `ghcr.io/otfabric/opcua-interop-asyncua`. Its tests (`interop/asyncua_*_test.go`, the asyncua peers of `TestMulticast_GoAndPeers`) run with every interop run against the digest-pinned v0.29.0 image (`ASYNCUA_IMAGE` overrides it).

```sh
# in opcua-interop: build the adapter, generate (or extend) the test PKI
make -C ../opcua-interop image-asyncua
certs/generate.sh                     # or: certs/generate.sh --add-asyncua
# in go-opcua
ASYNCUA_IMAGE=ghcr.io/otfabric/opcua-interop-asyncua:dev \
OPCUA_INTEROP_PKI_DIR=../opcua-interop/certs/test-pki \
go test -tags=interop -run 'Asyncua' -v ./interop/
```

Its evidence is kept in [`interop/testdata/ledger-asyncua.json`](interop/testdata/ledger-asyncua.json) (directions `go-client-to-asyncua-server` and `asyncua-client-to-go-server`; LDS evidence names `asyncua-server-to-go-lds` / `asyncua-client-to-go-lds` in its `case`), checked without Docker by `TestAsyncuaLedgerValid`. The adapter validates a peer certificate as a chain to the test CA in `trusted/certs` (with `issuers/certs` as intermediates) and the CRLs of `trusted/crl` / `issuers/crl`, like open62541 and Milo; it loads the PKI itself because asyncua's TrustStore reads only `*.der` / `*.pem` files and has no issuer list. The `asyncua-server` / `asyncua-client` identities are new in v0.9.0 (`certs/generate.sh --add-asyncua` adds them to an existing PKI).

What opcua-asyncio does not provide is `unsupported` in the ledger and skipped or pinned by the tests: ECC security policies (asyncua implements RSA policies only), reverse connect with the asyncua client listening (asyncua has a reverse connect client, the adapter does not wire it), mDNS, FindServersOnNetwork on the server (`TestAsyncuaServer_DiscoveryServer`), AddNodes / DeleteNodes and AddReferences / DeleteReferences, which asyncua serves only to its Admin role (`Bad_UserAccessDenied`, `TestAsyncuaServer_NodeManagementUnsupported`, `TestAsyncuaServer_ReferencesUnsupported`), server diagnostics (off in the adapter) and DiagnosticInfos for ReturnDiagnostics, PubSub and the `codec` operation (asyncua 3.0.1 has a PubSub module and a Part 6 JSON encoding, which the adapter does not wire; its XML is nodeset import / export). The adapter declares the `deadband` server feature since opcua-interop v0.25.0 (asyncua compares an absolute deadband with the last reported value), not `percent-deadband`. Since v0.25.0 its server also dials the Go client for reverse connect (`TestAsyncuaServer_ReverseConnect`, `TestAsyncuaServer_ReverseConnect_Secure`). A multi-chunk request cannot be provoked: the server revises `MaxRequestMessageSize` to 65536.

⚠ Stack deviations the suite finds in asyncua 3.0.1 (each a skip with the reason, `asyncuaDeviation`, and an `unsupported` ledger row; details in `opcua-interop/adapters/asyncua/README.md`):

- TimestampsToReturn is ignored for Read and monitored items (both timestamps are always returned).
- IndexRange is ignored by a MonitoredItem (Read honours it since 2.2.0); GetMonitoredItems and ResendData answer `Bad_NothingToDo`; the client keeps one Publish request outstanding for a Subscription.
- A Write with a SourceTimestamp is accepted (`Good`), as Milo, async-opcua and node-opcua do.
- HistoryRead with NumValuesPerNode truncates without a ContinuationPoint.
- ModifyMonitoredItems does not apply a new ClientHandle.
- SetTriggering is served only to the Admin role (`Bad_UserAccessDenied`).
- A percent deadband is accepted but not applied; the SamplingInterval is revised to the publishing interval and every write is reported (`peerDataChangeDeviation`, consulted by `assertPeerDataChangeFilter`).
- No EventQueueOverflowEventType event when an event queue overflows.
- RegisterServer with IsOnline=false is stored like a registration, so an unregistered server stays in FindServers.

asyncua 2.2.0 fixed what 2.1.0 deviated in, and the rows are verified since opcua-interop v0.25.0: IndexRange on Read; Write to an unknown node and Browse of one answer `Bad_NodeIdUnknown`; Browse honours RequestedMaxReferencesPerNode, so BrowseNext and its release work; ModifySubscription applies the requested parameters; MonitoringMode Sampling does not report; Republish of an unknown sequence number answers `Bad_MessageNotAvailable`; the absolute deadband is compared with the last reported value.

asyncua 3.0.1 checks the identity of a TransferSubscriptions (`subscription.client.transfer.other-identity` is verified): another user gets `Bad_UserAccessDenied`, and so do two anonymous sessions on a None channel, which carry nothing to compare (Part 4 §5.14.7). `TestAsyncuaServer_ClientTransferSubscriptions` transfers between two sessions of one user on a secured channel and asserts that refusal.

Two go-opcua bugs found by this peer are fixed in v1.8.1 (a superseded security token was renewed again; a Republish without the requested message rewound the subscription's sequence numbers). go-opcua encodes an empty Go string as a null String, which the asyncua client reads as `None` (`TestGoServer_AsyncuaClient_*` expect that).

---

### go-opcua ↔ o6-python

[o6](https://github.com/o6-automation/o6-python-agpl) 3.1.2 (o6 Automation GmbH, the AGPL edition built from source, CPython 3.15.0) is a peer added with the opcua-interop **v0.24.0** adapter `ghcr.io/otfabric/opcua-interop-o6-python`. Its tests (`interop/o6python_*_test.go`, the o6-python peers of `TestCertMgmtPush_GoClient_PeerServers`, `TestCertMgmtPushGroups_GoClient_PeerServers` and `TestMulticast_GoAndPeers`, and the o6-python client cases of `alarms105_peer_test.go`, `alarms105_timing_peer_test.go` and `certmgmt_call_peer_test.go`) run with every interop run against the digest-pinned v0.29.0 image (`O6_PYTHON_IMAGE` overrides it).

**o6 is not independent of open62541.** It is a Python layer (address space and node API, access control and roles, its asyncio event loop) over an open62541 core that it bundles at master commit `7a932c1d` (2026-12-07; the open62541 adapter runs the release v1.5.11). Encoding, SecureChannel, Session, the services, the history database and push management are open62541's (opcua-interop `versions.yaml`: `engine: open62541`). A verified row of its ledger shows that go-opcua works with o6's Python layer over that core; it is not evidence from a second independent implementation of the capability. The independent evidence for the open62541 engine is the open62541 column of `coverage.json`.

```sh
# in opcua-interop: build the adapter, generate (or extend) the test PKI
make -C ../opcua-interop image-o6-python
certs/generate.sh                     # or: certs/generate.sh --add-o6-python
# in go-opcua
O6_PYTHON_IMAGE=ghcr.io/otfabric/opcua-interop-o6-python:dev \
OPCUA_INTEROP_PKI_DIR=../opcua-interop/certs/test-pki \
go test -tags=interop -run 'O6Python' -v ./interop/
```

Its evidence is kept in [`interop/testdata/ledger-o6-python.json`](interop/testdata/ledger-o6-python.json) (directions `go-client-to-o6-python-server` and `o6-python-client-to-go-server`; LDS evidence names `o6-python-server-to-go-lds` / `o6-python-client-to-go-lds` in its `case`), checked without Docker by `TestO6PythonLedgerValid`: 183 verified, 6 unverified, 248 unsupported, 28 deferred and 47 not applicable of 512 rows. The `o6-python-server` / `o6-python-client` identities are new in v0.24.0 (`certs/generate.sh --add-o6-python` adds them to an existing PKI).

What the adapter does not provide is `unsupported` in the ledger and not declared by `print-capabilities` (`opcua-interop/adapters/o6-python/README.md`, "Not provided"): ECC security policies (the adapter configures the RSA policies only), opc.wss, opc.https and the JSON transport encoding, the `codec` operation, PubSub, Alarms & Conditions on either side, historical events, the client operations `republish`, `transfer-subscriptions`, `push` and `gds-pull`, a Global Discovery Server, and a Local Discovery Server or mDNS: the o6-python server answers RegisterServer with `Bad_ServiceUnsupported` and FindServersOnNetwork with an error (`TestO6PythonServer_DiscoveryServer` pins both). The adapter declares no `percent-deadband` server feature, so a percent deadband is not tested against this server. The server returns no DiagnosticInfos for ReturnDiagnostics.

Known differences the suite records (each an `unsupported` row with the reason, or a test that asserts the behaviour):

- Push management is open62541's (at `7a932c1d`) behind o6's roles: the SecurityAdmin user on a SignAndEncrypt session. The trust list, certificate update, rejected list, access and the DefaultUserTokenGroup are verified. AddCertificate checks the KeyUsage of a certificate for the DefaultApplicationGroup (Part 6 §6.2.2; a self-signed certificate needs keyCertSign as well) and refuses one without it with `Bad_CertificateUseNotAllowed` (adapter finding 1); the push tests add a certificate with that KeyUsage. GetCertificates, CreateSelfSignedCertificate and DeleteCertificate (`Bad_MethodInvalid`), the trust list of the DefaultHttpsGroup, TransactionDiagnostics, the certificate alarms and PFX keys (SupportedPrivateKeyFormats PEM, PKCS8) are not provided, and ResetToServerDefaults answers `Bad_NotImplemented`: `TestCertMgmtPushGroups_GoClient_PeerServers` skips with the reason and the rows are `unsupported`.
- Secured reverse connect, o6-python client → go-opcua server: the client reads the endpoints over the first reverse connection, resets the next one the go-opcua server opens and opens the secured channel to the EndpointUrl of the ReverseHello itself (the open62541 1.5.11 client keeps both on reverse connections). `TestGoServer_O6PythonClient_ReverseConnect_Secure` asserts the subscription and skips with the count of those connections; the row is `unsupported`. Plain reverse connect, and secured reverse connect in the other direction, are verified.
- TransferSubscriptions between two anonymous sessions on a None channel is refused with `Bad_UserAccessDenied`, as UA-.NETStandard does: such sessions have no identity and no application certificate to compare (Part 4 §5.14.7). `TestO6PythonServer_ClientTransferSubscriptions` transfers within one session, as the open62541 test does, and `TestO6PythonServer_TransferSubscriptionsIdentity` checks two anonymous sessions of one application (transferred) and a user's subscription to an anonymous session (refused) on SignAndEncrypt.
- The o6 client hands a null String to Python as an empty `str`, so the Array.String of the go-opcua server reads back with `""` where go-opcua sends a null String (`TestGoServer_O6PythonClient_ReadArrayString`). The adapter prints the encoding of a structure, not the fields o6 decoded (no `structured-values` client feature), so the Units cases that read structures (`info.engineering-units`, `diagnostics.sampling-intervals`) check the encoding only, as for async-opcua.
- AddNodes, DeleteNodes, AddReferences and DeleteReferences are allowed to every session: o6 starts open62541 with `allPermissionsForAnonymous` (adapter finding 10). The adapter declares `node-management` for a test image only.

The adapter's own findings against other peers (`async-opcua-null-session-nonce-o6-python`, `node-opcua-renewal-old-token-o6-python`) concern those peers and do not involve go-opcua.

---

### go-opcua ↔ awcullen/opcua

[awcullen/opcua](https://github.com/awcullen/opcua) 1.5.0 (Go, MIT, commit `e3c6e300`) is a peer added with the opcua-interop **v0.28.0** adapter `ghcr.io/otfabric/opcua-interop-awcullen`. Its tests (`interop/awcullen_*_test.go`) run with every interop run against the digest-pinned v0.29.0 image (`AWCULLEN_IMAGE` overrides it).

**What it is evidence of.** awcullen/opcua is an independent implementation: its encoding, SecureChannel, Session, subscriptions and address space are its own code, not a fork of go-opcua, of gopcua/opcua or of another peer (its `go.mod` names gopcua/opcua for a benchmark only). It shares the language and the cryptography of the Go standard library with go-opcua, so it is no second opinion on those.

```sh
# in opcua-interop: build the adapter, generate (or extend) the test PKI
make -C ../opcua-interop image-awcullen
certs/generate.sh                     # or: certs/generate.sh --add-awcullen
# in go-opcua
AWCULLEN_IMAGE=ghcr.io/otfabric/opcua-interop-awcullen:dev \
OPCUA_INTEROP_PKI_DIR=../opcua-interop/certs/test-pki \
go test -tags=interop -run 'Awcullen' -v ./interop/
```

Its evidence is kept in [`interop/testdata/ledger-awcullen.json`](interop/testdata/ledger-awcullen.json) (directions `go-client-to-awcullen-server` and `awcullen-client-to-go-server`), checked without Docker by `TestAwcullenLedgerValid`: 171 verified, 9 unverified, 261 unsupported, 24 deferred and 47 not applicable of 512 rows. Verified in both directions are the RSA policies the adapter declares (Basic256Sha256 Sign and SignAndEncrypt, Aes128_Sha256_RsaOaep and Aes256_Sha256_RsaPss SignAndEncrypt), user names, X.509 user tokens with the untrusted case, trusted and untrusted application certificates, channel renewal, reverse connect, the Attribute, View and Method services, subscriptions, events, raw history and the reading of event history. Only against the go-opcua server: node management, TransferSubscriptions, Alarms & Conditions, HistoryUpdate of events, the percent deadband and the push-management Methods that are a single Call.

What awcullen/opcua or its adapter does not provide is `unsupported` in the ledger (`opcua-interop/adapters/awcullen/README.md`): ECC security policies, opc.wss, opc.https and the JSON transport encoding, the `codec` operation, PubSub, Query, a Local or Global Discovery Server, mDNS, push management and its client. The server answers AddNodes, DeleteNodes, AddReferences, DeleteReferences, HistoryUpdate, TransferSubscriptions, FindServersOnNetwork and RegisterServer with `Bad_ServiceUnsupported` (`TestAwcullenServer_NodeManagementUnsupported`, `…_HistoryUpdateEvents`, `…_TransferUnsupported`, `…_DiscoveryServerUnsupported`) and has no conditions.

⚠ Stack deviations the suite found in the awcullen/opcua 1.5.0 server (each an `unsupported` row whose test pins the behaviour, or a test that asserts it):

- A percent deadband is accepted without a check of the EURange, and every change is reported (Part 8 §7.2; `TestAwcullenServer_PercentDeadbandNotApplied`). The absolute deadband works with the trigger StatusValue; with StatusValueTimestamp every change of the SourceTimestamp is reported, whatever the deadband (`peerDeadbandSVTDeviation`).
- The WhereClause of an EventFilter evaluates Equals and OfType; any other operator selects no event. Event queues get a size of 1024 whatever was requested, and there is no EventQueueOverflowEventType event (`TestAwcullenServer_EventDeviations`).
- A Write with a SourceTimestamp is accepted (`Good`) and stored with the server's own timestamp (`TestAwcullenServer_Write`).
- A Read of the ServerDiagnosticsSummary structure returns no value; the counters below it can be read (`TestAwcullenServer_Diagnostics`). No DiagnosticInfos for ReturnDiagnostics.
- The session timeout is revised to at least two minutes, so `session.client.keep-alive` is `unverified`: its test would have to idle for three.

On a reverse connection the awcullen/opcua client does not hand out the endpoints it reads, so its adapter refuses `--trust-list` there: `TestGoServer_AwcullenClient_ReverseConnect_Secure` runs without, and the client does not check the certificate of the go-opcua server.

---

### go-opcua ↔ UA-.NETStandard

The OPC Foundation [UA-.NETStandard](https://github.com/OPCFoundation/UA-.NETStandard) stack 2.0.4 (C#, .NET 10) is a fourth peer, added with the opcua-interop **v0.9.0** adapter `ghcr.io/otfabric/opcua-interop-dotnet`. Its tests (`interop/dotnet_*_test.go`, the dotnet peer of `TestMulticast_GoAndPeers`) run with every interop run against the digest-pinned v0.29.0 image (`DOTNET_IMAGE` overrides it).

```sh
# in opcua-interop: build the adapter, generate (or extend) the test PKI
make -C ../opcua-interop image-dotnet
certs/generate.sh                     # or: certs/generate.sh --add-dotnet
# in go-opcua
DOTNET_IMAGE=ghcr.io/otfabric/opcua-interop-dotnet:dev \
OPCUA_INTEROP_PKI_DIR=../opcua-interop/certs/test-pki \
go test -tags=interop -run 'Dotnet' -v ./interop/
```

Its evidence is kept in its own ledger, [`interop/testdata/ledger-dotnet.json`](interop/testdata/ledger-dotnet.json) (one row per capability for `go-client-to-dotnet-server` and `dotnet-client-to-go-server`; LDS evidence names `dotnet-server-to-go-lds` / `dotnet-client-to-go-lds` in its `case`), checked without Docker by `TestDotnetLedgerValid`: known capabilities, a row for every capability in both directions, evidence tests that exist and declare the row's subtest, and a row or case for every `coverage/…` subtest of the dotnet files.

What the dotnet adapter does not offer is `unsupported` in the ledger and declared by `print-capabilities`: reverse connect (the stack has it, the adapter does not wire it), ECC (2.0.4 refuses the test PKI's ECC certificates, which the RSA test CA issues) and the Local Discovery Server and mDNS (pinned by `TestDotnetServer_DiscoveryServerUnsupported`). Its server runs with diagnostics off (`EnabledFlag` false, `diagnostics.server-summary` `unsupported`); ReturnDiagnostics is verified (it is the only peer that returns operation DiagnosticInfos), as are AddReferences / DeleteReferences and the JSON Verbose codec in both directions. Its codec reads namespace-qualified XML only, so open62541's XML documents fail to decode there (an opcua-interop smoke check, not a go-opcua test).

**PubSub (`interop/dotnet_pubsub_peer_test.go`).** Since opcua-interop v0.10.0 the dotnet adapter has the PubSub contract (§14, its .NET limits in §14.13) on the Opc.Ua.PubSub runtime of 2.0.4. Verified in both directions: the UADP and JSON codecs (byte-exact UADP but for the empty String, which .NET writes with length 0 and go-opcua with length -1), UDP unicast with the Variant, DataValue and RawData field encodings, Sign and SignAndEncrypt with static keys (PubSub-Aes128-CTR, PubSub-Aes256-CTR), MQTT 3.1.1 and 5.0 with UADP and JSON (the .NET publisher needs MQTT 5.0: Opc.Ua.PubSub.Mqtt sets the MQTT 5 ContentType on every publication), the go-opcua runtime and TargetVariables, chunk NetworkMessages (`pubsub.uadp.chunk`) and UADP discovery in the .NET layout (`pubsub.uadp.discovery`); UA-.NETStandard sends the DataSetMetaData and DataSetWriterConfiguration answers to the connection address, not to the prober (2.0.1 answered the last peer it heard from), so the test makes the prober the connection address and gives the connection an empty ReaderGroup to receive the probes. KeepAlive DataSetMessages (`pubsub.keepalive`) and `pubsub.receive-timeout` are verified dotnet publisher → go-opcua reader: with `"deltaFrames": true` and a large KeyFrameCount the dotnet writer builds no DataSetMessage over unchanged values and sends KeepAlive messages every KeepAliveTime, which keep the go-opcua reader (MessageReceiveTimeout 1 s) Operational (`TestPubSubRuntime_KeepAlive_DotnetPublishes`); pausing the publisher's container sends the reader to Error and unpausing it brings it back to Operational (`TestPubSubRuntime_ReceiveTimeout_DotnetPublisher`). In the opposite direction the tests read the State of the dotnet DataSetReader (Part 14 §9.1.10), which the adapter shows below PublishSubscribe since opcua-interop v0.22.0 (`pubsub.componentStatus`): the reader (MessageReceiveTimeout 1 s) is in Error before the first message and once the go-opcua WriterGroup is disabled, and Operational with data (`TestPubSubRuntime_ReceiveTimeout_DotnetReader`) or keep-alive messages alone (`TestPubSubRuntime_KeepAlive_GoPublishes_DotnetSubscribes`), also again from Error (§6.2.9.6; the open62541 reader stays in Error). SKS, the PublishSubscribe information model, Ethernet and Actions are `unsupported` because the adapter does not offer them, AMQP because the stack has none; multicast (`--network host`, Linux only) is verified go-opcua publisher → dotnet subscriber (`TestPubSubMulticast_GoPublishes_DotnetSubscribes`); in the other direction (`TestPubSubMulticast_DotnetPublishes_GoSubscribes`) the adapter turns on IP_MULTICAST_LOOP, which UA-.NETStandard has off by default (`UdpTransportOptions.MulticastLoopback`): without it a subscriber on the same host receives nothing. .NET leaves the `UaType` of a DataValue field out when its DataSetMetaData implies it; `jsonmsg.Decode` types such a Value from the metadata (found by these tests).

```sh
DOTNET_IMAGE=ghcr.io/otfabric/opcua-interop-dotnet:dev OPCUA_INTEROP_REQUIRE_CAPABILITIES=1 \
go test -tags=interop -run 'Dotnet|TestPubSubChunk_|TestPubSubDiscovery_' -v ./interop/
```

**Endpoint check and X.509 user tokens (`interop/dotnet_verify_endpoints_test.go`, `interop/dotnet_x509_user_test.go`).** Since opcua-interop v0.26.0 the dotnet client has `--verify-server-endpoints` (client feature `verify-server-endpoints`): UA-.NETStandard 2.0.4 compares the GetEndpoints list of the endpoints of the channel's transport with the serverEndpoints of CreateSession (Part 4 §5.7.2.2) and refuses the Session with `Bad_SecurityChecksFailed` on a difference. `TestGoServer_DotnetClient_VerifyServerEndpoints` reads from the go-opcua server with the flag over opc.tcp None, opc.tcp Basic256Sha256 SignAndEncrypt, and opc.https and opc.wss with a UserName token (the scenarios `verify-endpoints.*` of opcua-interop), and checks that the adapter refuses the flag for `endpoints`, which opens no Session (exit 2); `TestDotnetServer_VerifyServerEndpoints` makes the same check with go-opcua's client (`DiscoveredEndpoints`) against the dotnet server. The dotnet server (with its certificate) and client have X.509 user tokens since v0.26.0 (feature `x509-user-token`): `TestDotnetServer_X509UserToken` and `TestGoServer_DotnetClient_X509UserToken` authenticate with the consumer certificate of the test PKI over Basic256Sha256 and Aes256_Sha256_RsaPss SignAndEncrypt. The go-opcua server validates the user certificate against its DefaultUserTokenGroup (`PushManagement.UserTokenTrustList`, the test CA), the dotnet server against its Users trust list (the stack's `X509Authenticator`, never auto-accepted). Both refuse the untrusted certificate of the test PKI with `Bad_IdentityTokenRejected` (Part 4 §5.7.3.3; `TestDotnetServer_X509UserToken_Untrusted`, `TestGoServer_DotnetClient_X509UserToken_Untrusted`).

UA-.NETStandard found three go-opcua defects, fixed in v1.8.1: the RSA-OAEP-SHA256 plaintext block size (Aes256_Sha256_RsaPss), CreateSession without `ServerEndpoints` for a client that connects with another host name, and client certificate chains in `WithClientCertificateTrustList`. Other behaviour the tests account for: a username token needs an encrypting channel (the dotnet client refuses one over SecurityPolicy None, so the username tests use Basic256Sha256 SignAndEncrypt); TransferSubscriptions needs the same identity in both sessions: two anonymous sessions on a None channel carry nothing to compare and are refused with `Bad_UserAccessDenied` (pinned), two anonymous sessions of the same application certificate over Basic256Sha256 SignAndEncrypt transfer (`TestDotnetServer_TransferSubscriptionsIdentity`), as with every other peer; the end time of a raw history read is exclusive; a continuation-point release answers with a null HistoryData.

---

## Fixtures

`interop/testdata/baseline.json` is a synchronized copy of the canonical fixture from `opcua-interop/fixtures/baseline/fixture.json` (v0.7.0 added the AnalogItems `Analog.Level` / `Analog.Setpoint` with EURange 0..100 and the ECC `securityProfiles`; v0.8.0 the `PubSub` folder of writable variables). Update it alongside the pinned adapter image version when the fixture contract changes. The Go reference server in `harness_test.go` (`startGoServer`) mirrors the fixture's nodes so that both directions assert the same values.

## Current status

The directional compatibility ledger is the source of truth:

- [`interop/coverage.json`](interop/coverage.json) + [`interop/capabilities.json`](interop/capabilities.json) — edit these
- [`interop/COVERAGE.md`](interop/COVERAGE.md) — generated matrix (`go generate ./interop`)
- [`interop/GAPS.md`](interop/GAPS.md) — generated unverified summary (`go run ./internal/cmd/render-interop-coverage -summary -write-gaps=interop/GAPS.md`)

The Profile inventory ([docs/profiles.md](docs/profiles.md), `internal/profiles/inventory.json`) cites verified rows of `coverage.json` and `testdata/ledger-*.json` as evidence of ConformanceUnits; `go test ./internal/profiles` fails when a cited row is no longer verified.

Go↔Go companions never earn a verified checkmark. A row may move to `verified` only after a named peer test runs against the pinned peer environment **without skip** and asserts that exact capability.

A status says what is known, and its `reason` why. The reasons are a controlled vocabulary (`internal/cmd/interopresult/ledger`), and [GAPS.md](interop/GAPS.md) lists the rows of each:

- `unsupported`: the peer stack does not do it (`peer-not-implemented`), or not in a way that conforms (`peer-deviation`; the clause is in [docs/interop-gaps.md](docs/interop-gaps.md)).
- `unverified`: there is no evidence, but not because of the peer stack. Its adapter has no command or fixture for it (`adapter-command-missing`, `adapter-fixture-missing`, `adapter-unreleased`), the test PKI has no certificates that the peer accepts (`test-pki-limit`), the peer has it as an experiment only (`peer-experimental`), only go-opcua itself has exercised it (`self-test-only`), there is no test (`test-missing`), or the test has not passed in a recorded run yet (`test-not-run`).
- `deferred`: outside the current claim, with the same kind of reason.

A row names its `test` and, when only some subtests are the evidence, the `case` (`*` for a part of a name, `{a,b}` for both). `skips` names the subtests that skip in every run because they record a deviation of the peer.

### The result of a run

The Interop workflow runs on every pull request that is not documentation only, every week on `main`, and by hand. Its job "run against the ledgers" compares the output of all shards with the ledgers (`internal/cmd/interopresult`) and fails when

- a verified row was skipped or its test did not run,
- a recorded deviation no longer happens, so that the row has to be promoted,
- a test failed.

The result of every row is kept for 90 days as the artifact `interop-result` (`interop-result.json`, the layout `interop-result-v1` of opcua-interop, with the commit and the pinned release); the logs of the shards are kept for 14 days. A release refers to the run of its commit, or carries the file, which does not expire:

```bash
gh run download <run id> -n interop-result
gh release upload vX.Y.Z interop-result.json
```

Rows with the reason `test-not-run` wait for a run and do not fail the job; its summary lists which of them passed. To make those verified, download the logs and let the tool do it; it changes no other row:

```bash
gh run download <run id> -p 'interop-log-*' -D logs
go run ./internal/cmd/interopresult -promote logs/*/*.log
make coverage-ledger
```

Adapter images are pinned to [opcua-interop v0.29.0](https://github.com/otfabric/opcua-interop/releases/tag/v0.29.0) (digest-pinned below), the release the suite and the ledgers are written against (`interopVersion` in `harness_test.go`, `coverage.json`, `testdata/ledger-*.json`, `render-interop-coverage`). The peer versions are open62541 **1.5.11**, Eclipse Milo **1.2.0**, async-opcua **0.20.1**, UA-.NETStandard **2.0.4**, node-opcua **2.198.5**, opcua-asyncio **3.0.1**, o6-python **3.1.2** (open62541 at master commit `7a932c1d`) and awcullen/opcua **1.5.0**. CI sets `OPCUA_INTEROP_REQUIRE_CAPABILITIES=1` so that missing operations, features, security profiles or a missing test PKI fail rather than skip.

| Image | Tag |
|-------|-----|
| `ghcr.io/otfabric/opcua-interop-open62541` | [`v0.29.0`](https://github.com/otfabric/opcua-interop/releases/tag/v0.29.0) / `@sha256:b729c9c1…c114a9d5` |
| `ghcr.io/otfabric/opcua-interop-milo` | [`v0.29.0`](https://github.com/otfabric/opcua-interop/releases/tag/v0.29.0) / `@sha256:0b09ecd2…bc8d9c70` |
| `ghcr.io/otfabric/opcua-interop-async-opcua` | [`v0.29.0`](https://github.com/otfabric/opcua-interop/releases/tag/v0.29.0) / `@sha256:8a85442d…8a8d7564` |
| `ghcr.io/otfabric/opcua-interop-dotnet` | [`v0.29.0`](https://github.com/otfabric/opcua-interop/releases/tag/v0.29.0) / `@sha256:0b860ee8…8293ad1a` |
| `ghcr.io/otfabric/opcua-interop-node-opcua` | [`v0.29.0`](https://github.com/otfabric/opcua-interop/releases/tag/v0.29.0) / `@sha256:027d206c…97bc92e9` |
| `ghcr.io/otfabric/opcua-interop-asyncua` | [`v0.29.0`](https://github.com/otfabric/opcua-interop/releases/tag/v0.29.0) / `@sha256:bf678444…e859fb1c` |
| `ghcr.io/otfabric/opcua-interop-o6-python` | [`v0.29.0`](https://github.com/otfabric/opcua-interop/releases/tag/v0.29.0) / `@sha256:ecbfa311…d9a93a5f` |
| `ghcr.io/otfabric/opcua-interop-awcullen` | [`v0.29.0`](https://github.com/otfabric/opcua-interop/releases/tag/v0.29.0) / `@sha256:ccfa1658…3e4d0531` |

> **Pins.** The default images in `harness_test.go` and `.github/workflows/interop.yml` are the multi-arch digests of the [v0.29.0 release run](https://github.com/otfabric/opcua-interop/actions/runs/52963701019) (the defaults of the peers after the first two are in their `*_harness_test.go` files). opcua-interop tags are immutable: on a new release update `interopVersion`, the digests, this table, `coverage.json` and `render-interop-coverage` in lockstep. A capability-gated test fails — it does not skip — when a default image is not the release named by `interopVersion`.

> **Local dev images:** Override `OPEN62541_IMAGE`, `MILO_IMAGE`, `ASYNC_OPCUA_IMAGE`, `DOTNET_IMAGE`, `NODE_OPCUA_IMAGE`, `ASYNCUA_IMAGE`, `O6_PYTHON_IMAGE` or `AWCULLEN_IMAGE` when testing unreleased adapter builds.

> The adapter surface the suite relies on — since v0.8.0: open62541 `server --pubsub-config`, client operation `codec` with `pubsub-uadp-*` / `pubsub-json-*`, server feature `pubsub`, client feature `codec-pubsub`, the `PubSub` fixture folder and the Mosquitto broker pin; and since v0.7.0: client operations `codec`, `find-servers-on-network`, `register-server`; client features `deadband`, `reverse-listen`, `ecc-security`, `ecc-user-token`, `register-server2`, `codec-json`, `codec-xml`; server features `deadband`, `percent-deadband`, `reverse-connect`, `ecc-security`, `ecc-user-token`, `lds`, `mdns`, `register-with`; `subscription-lifecycle` with SamplingInterval 0. Older images fail those tests.

**Interop claim rule:** only modes with positive and negative peer tests in the ledger are claimed interoperable.

### Evidence objective

Optimise for accurate evidence, not a zero-unverified quota. The number of rows per status and peer is in [docs/FEATURE-STATUS.md](docs/FEATURE-STATUS.md#how-to-read-the-table), and every row without evidence is in [GAPS.md](interop/GAPS.md) with its reason; both are generated from the ledgers. See [`BUCKET_B.md`](interop/BUCKET_B.md) for the evidence that needed new adapter surface.

### Recently promoted peer rows (core evidence)

| Capability | Directions |
|---|---|
| `discovery.find-servers` | all applicable (C→ + O→S/M→S) |
| `translate.browse-path` | all four |
| `security.cert.trusted` | C→O, C→M |
| `method.validation` | C→O, C→M |
| `subscription.timestamps` | all four |
| `subscription.server.republish` | O→S, M→S |
| `subscription.server.transfer` | O→S, M→S |
| `subscription.client.republish` | C→O, C→M |
| `subscription.client.transfer` | C→O, C→M |
| `subscription.recovery.reconnect` | C→O, C→M |
| `event.subscription` / decode / select | C→ + O→S/M→S (as applicable) |
| `event.filter.of-type` / `severity-threshold` | all four |
| `history.read.raw` | all four |
| `history.read.continuation` | all four (O→S/M→S `--scenario continue`; C→M paging only) |
| `security.channel.renewal` | all four (Basic256Sha256 / SignAndEncrypt, ≥ 3 renewals under a live subscription) |
| `view.register-nodes` | all four |
| `nodemgmt.add-nodes` / `nodemgmt.delete-nodes` | C→O, O→S, M→S |
| `subscription.modify`, `monitoreditem.modify` | C→O, C→M |
| `subscription.publishing-mode`, `monitoreditem.monitoring-mode` | all four |
| `event.filter.where-clause` | C→O, C→M (five comparison operators, matching **and** non-matching operands) |
| `event.queue-overflow` | C→O, C→M (EventQueueOverflowEventType ahead of the queued events) |

### Promoted with opcua-interop v0.8.0 / v0.8.1 (go-opcua v1.7.0)

PubSub (Part 14) against open62541 1.5.11 — profile `pubsub` in the ledger, 52 verified rows; Eclipse Milo 1.2.0 has no PubSub (`unsupported`). Directions: C→O = go-opcua encodes / publishes / acts as client, O→S = open62541 does.

| Capability | Directions |
|---|---|
| `pubsub.uadp.codec`, `pubsub.json.codec` (byte-exact, all header options and field encodings) | C→O, O→S |
| `pubsub.uadp.udp` (Variant, DataValue, RawData), `pubsub.uadp.mqtt`, `pubsub.json.mqtt` | C→O, O→S |
| `pubsub.uadp.udp-multicast` | C→O, O→S (adapter with `--network host`; Linux only, skipped on macOS) |
| `pubsub.uadp.eth` (since go-opcua v1.9.0; Variant, SignAndEncrypt) | C→O, O→S (adapter on a Docker bridge network with a named bridge interface; Linux and root only, run by the Interop job `ethernet`, skipped elsewhere) |
| `pubsub.mqtt5` (since go-opcua v1.9.0; UADP and JSON, go-opcua on MQTT 5.0 with QoS 2, content type and UAMessageType checked by an MQTT 5.0 listener; open62541 on 3.1.1) | C→O, O→S |
| `pubsub.security.*` (Sign, SignAndEncrypt; PubSub-Aes128-CTR, PubSub-Aes256-CTR; wrong keys and unsecured messages rejected) | C→O, O→S |
| `pubsub.sks.*` (GetSecurityKeys, SKS pull, SetSecurityKeys push, Add/RemoveSecurityGroup) | C→O, O→S |
| `pubsub.runtime.*` (go publisher and subscriber, TargetVariables, receive timeout) | C→O, O→S |
| `pubsub.infomodel.*` (configuration methods, browse, Enable / Disable) | C→O (`pubsub/remote`), O→S (adapter `call` / `browse`) |

AMQP 1.0 (`pubsub.amqp`, since go-opcua v1.9.0): open62541 1.5.11 has no AMQP transport, so the ledger rows are `unsupported`; `TestPubSubAMQP_RabbitMQ` and `TestPubSubAMQP_Artemis` run a go-opcua publisher and subscriber through RabbitMQ 4.1.4 (v2 addresses `/queues/<name>`, queues declared through the management API) and ActiveMQ Artemis 2.42.0 (auto-created anycast addresses through the `queue` capability), both with SASL PLAIN: UADP unsecured and SignAndEncrypt, JSON, and a reader that learns the DataSetMetaData from its metadata queue. The broker images are pinned by digest in `interop/pubsub_broker_peer_test.go`.

open62541 limits found by these tests (recorded in opcua-interop's contract): it publishes a ConfigurationVersion it generates itself, so go readers are configured without a MajorVersion; AddDataSetReader cannot target an existing variable; a ReaderGroup added to a running connection needs the connection disabled and enabled again; RemoveDataSetReader needs its group disabled; its reader discards KeepAlive messages.

### Promoted with opcua-interop v0.7.0 (go-opcua v1.6.0)

| Capability | Directions |
|---|---|
| `monitoreditem.deadband`, `monitoreditem.trigger`, `monitoreditem.sampling-interval` | all four |
| `monitoreditem.percent-deadband` | all four (AnalogItem `Analog.Level`, EURange 0..100; rejected without EURange and above 100 %) |
| `security.ecc-nistp256.*`, `security.ecc-nistp384.*` (sign, sign-encrypt, subscription, username.valid / invalid, renewal) | C→O, O→S |
| `security.ecc-nistp256-aesgcm.*`, `security.ecc-nistp256-chachapoly.*`, `security.ecc-curve25519.*` (sign-encrypt, write, subscription, username.valid / invalid, renewal ×5) | C→O, O→S (the adapter offers the AEAD policies in SignAndEncrypt only) |
| `security.ecc.unimplemented-policy` | C→O, O→S (brainpoolP256r1, brainpoolP384r1, curve448: not selectable, refused at once). Retired when go-opcua implemented these policies, see below |
| `transport.reverse-connect`, `.subscription` | C→O (Go client listens), O→S (Go server dials) |
| `transport.reverse-connect.secure` | C→O, O→S (Basic256Sha256, ECC_nistP256, ECC_nistP384) |
| `encoding.json.variant`, `encoding.xml.variant` | all four |
| `encoding.json.datavalue` | C→O, O→S, M→S |
| `encoding.xml.datavalue` | C→M, M→S |
| `discovery.lds-registration` | C→O (go-opcua server → open62541 LDS, over a channel secured with the go-server certificate: open62541 1.5.11 refuses a registration without one), O→S, M→S (peer server → go-opcua LDS) |
| `discovery.register-server` | O→S, M→S (peer client → go-opcua LDS) |
| `discovery.register-server2.mdns` | C→O, O→S, M→S |
| `discovery.find-servers-on-network` | C→O, O→S, M→S |
| `discovery.multicast` | C→O (go-opcua discovers open62541), O→S (open62541 discovers go-opcua) |
| `subscription.publishing-mode` | O→S, M→S assert the exact `[3,4,5]` window again (adapters request SamplingInterval 0) |

### ECC_brainpoolP256r1, ECC_brainpoolP384r1 and ECC_curve448

| Capability | Directions |
|---|---|
| `security.ecc-brainpoolp256r1.*`, `security.ecc-brainpoolp384r1.*`, `security.ecc-curve448.*` (sign-encrypt, write, subscription, username.valid / invalid, renewal; ×5 for curve448) | C→O, O→S against open62541 1.5.11 (OpenSSL); the opcua-interop v0.24.1 adapter offers these policies in SignAndEncrypt only. Milo, asyncua, async-opcua, node-opcua and UA-.NETStandard (adapter) `unsupported` |

The capability `security.ecc.unimplemented-policy` (the three policies refused cleanly) is retired with these rows.

### Historical events (Part 11 §6.5.2, §6.9.4, §6.9.7)

Profile `history`: `history.read.events` (ReadEventDetails forward and reverse, an empty range), `history.read.events.continuation` (NumValuesPerNode paging, release and reuse of a continuation point), `history.read.events.filter` (WhereClause OfType, Severity and both), `history.update.events` (UpdateEventDetails insert / replace / update) and `history.delete.events` (DeleteEventDetails). Since opcua-interop v0.19.0 every adapter has the client operations `history-read-events` and `history-update-events`, and the UA-.NETStandard (`history-events`, `history-events-update`) and asyncua (`history-events`) servers have the fixture `s=History.Events`: five seeded events `hist-evt-0` … `hist-evt-4` from 2026-07-24T10:00:00Z in steps of 5 s, Severity 100 … 500, `hist-evt-3` a SystemEventType (CONTAINER_CONTRACT §17). The go-opcua interop server serves the same fixture (`startGoServerWithEventHistory`, `interop/history_events_test.go`): a writable HistoricalEventNode of the built-in `*Historian` (`EnableEventHistory`, `EnableEvents`, the seed recorded with `RecordEvent`) and the method `s=History.ResetEvents`.

| Direction | read | continuation | filter | update | delete |
|---|---|---|---|---|---|
| open62541, Milo, UA-.NETStandard, node-opcua, asyncua, async-opcua, awcullen client → go-opcua server | ✅ | ✅ | ✅ | ✅ | ✅ |
| go-opcua client → UA-.NETStandard 2.0.4 server | ✅ | ✅ | ✅ | ✅ | ✅ |
| go-opcua client → asyncua 3.0.1 server | ✅ ¹ | ✅ ¹ | ✅ ¹ | N/A ² | N/A ² |
| go-opcua client → awcullen 1.5.0 server | ✅ ⁴ | ✅ ⁴ | ✅ ⁴ | N/A ⁴ | N/A ⁴ |
| go-opcua client → open62541, Milo, async-opcua, node-opcua servers | N/A ³ | N/A ³ | N/A ³ | N/A ³ | N/A ³ |

The peer clients (`TestGoServer_<Peer>Client_HistoryReadEvents`, `…Continuation`, `…Filter`, `…HistoryUpdateEvents`, `…HistoryDeleteEvents`) read forward and in reverse (the reverse range ends at 09:59:00: go-opcua excludes EndTime in both directions), page with `--scenario continue` (pages 2, 2, 1; the release and the reuse of the continuation point the third request consumed are `Bad_ContinuationPointInvalid`), filter (`OfType i=2130`; `Severity >= 300`; both, OfType matching subtypes), and insert, replace, update and delete with the operation results of §17.1; the go-opcua server and UA-.NETStandard answer an unknown EventId to delete with `Bad_NoEntryExists` (Part 11 §6.2.2 Table 25). Milo's status names have an underscore, so the tests compare codes. The go-opcua client (`TestDotnetServer_History*Events*`, `TestAsyncuaServer_History*Events*`) uses `ReadEventHistory`, `ReadEventHistoryAll`, `HistoryReleaseContinuationPoints`, `HistoryUpdateEvents` and `HistoryDeleteEvents`, and calls `s=History.ResetEvents` around the updates.

¹ asyncua 3.0.1 deviations (§17.4), asserted as such: both range ends inclusive, an empty range answers `Good` instead of `Good_NoData`, continuation points are stateless (a released point still continues the read), OfType compares the event type exactly (`OfType BaseEventType` does not match `hist-evt-3`). ² asyncua refuses HistoryUpdate with `Bad_UserAccessDenied` (no handler); `TestAsyncuaServer_HistoryUpdateEvents` pins the refusal. ³ open62541 1.5.11, Milo 1.2.0 and async-opcua 0.20.1 have no event history server (§17.5); node-opcua 2.198.5 historizes variables only and answers ReadEventDetails with the service fault `Bad_HistoryOperationInvalid`, HistoryUpdate with `Bad_ServiceUnsupported` (§17.3). ⁴ awcullen/opcua serves HistoryRead; the event store, its paging and the evaluation of the WhereClause are the adapter's. HistoryUpdate is answered with `Bad_ServiceUnsupported`, pinned by `TestAwcullenServer_HistoryUpdateEvents`.

### Alarms & Conditions (Part 9)

Profile `alarms-conditions`. `alarms.condition-refresh` and `alarms.acknowledgeable` (ConditionRefresh, Acknowledge / Confirm / AddComment against the alarm fixture) are verified in both directions with open62541, UA-.NETStandard and node-opcua, and peer client → go-opcua server with Milo, async-opcua, asyncua and awcullen (their servers have no alarm fixture: `unsupported`; Milo has conditions in its server SDK since 1.2.0, which the adapter does not use). The Part 9 1.05 rows — `alarms.alarm-state-methods`, `.dialog`, `.branches`, `.alarm-groups`, `.audit-events` (`alarms105_peer_test.go`) and `.alarm-timing`, `.audible-sound`, `.first-in-group`, `.alarm-metrics` (`alarms105_timing_peer_test.go`) — are verified peer client → go-opcua server with all eight peers, through their generic `client call`, `client event-subscribe` and `client read` operations. In the go-opcua client direction the UA-.NETStandard server verifies `.alarm-state-methods`, `.dialog`, `.branches`, `.alarm-groups`, `.audible-sound` (`TestDotnetServer_Alarms105`) and `.audit-events` (`TestDotnetServer_AlarmAudit`), the node-opcua server `.branches`, `.audible-sound` and `.audit-events`; the other rows are `unsupported`, as the peers do not implement the feature or their adapters have no fixture for it, and covered in process by `conformance/alarms`. `TestNodeOpcuaServer_AlarmAudit`: node-opcua raises the AuditConditionAcknowledge / Confirm / Comment events of the fixture alarm without an auditing switch and delivers them only to SecurityAdmin sessions, so the test adds a SecurityAdmin user to the fixture and subscribes over SignAndEncrypt with `opcua.NewAuditConditionEventFilter`. node-opcua leaves MethodId / InputArguments null, sends the Status of Acknowledge and Confirm as a StatusCode instead of a Boolean, reports the EventId after the call as the ConditionEventId of Acknowledge, raises the AddComment audit event on the Server object (SourceName `Method/AddComment`) and raises one for Confirm as well (`Method/Confirm`).

### Push certificate management (Part 12 §7)

Profile `certificate-management`: `certmgmt.push.trust-list`, `.certificate-update`, `.rejected-list`, `.access`. `TestCertMgmtPush_GoClient_PeerServers` drives package `gds` against open62541 1.5.11 (UA_ENABLE_GDS_PUSHMANAGEMENT), UA-.NETStandard 2.0.4, node-opcua 2.198.5 and o6-python 3.1.2 (open62541 at `7a932c1d`); `TestCertMgmtPush_NodeOpcuaClient_GoServer` drives node-opcua's ClientPushCertificateManagement (adapter `client push`) against `server.WithPushManagement`. They need opcua-interop v0.13.0 or later (serverFeatures `push-management`, client operation `push`, contract §15): on older images they skip, or fail with `OPCUA_INTEROP_REQUIRE_CAPABILITIES=1`. The Milo 1.2.0, async-opcua 0.20.1, asyncua 3.0.1 and awcullen 1.5.0 servers have no push management (`unsupported`).

The Part 12 1.05 additions have rows of their own: `certmgmt.push.get-certificates`, `.create-self-signed`, `.delete-certificate`, `.reset-to-defaults`, `.https-group`, `.usertoken-group`, `.pfx`, `.transaction-diagnostics` and `.alarms` (CertificateExpired / TrustListOutOfDate). `TestCertMgmtPushGroups_GoClient_PeerServers` verifies all of them against UA-.NETStandard 2.0.4 but ResetToServerDefaults (`unsupported`), and the DefaultUserTokenGroup against open62541 and node-opcua, and GetCertificates against node-opcua (since 2.198.5); the others are `unsupported` where the peer server lacks the method or object.

Peer client → go-opcua server, the methods that are a single call are verified with every peer's generic `client call` (and `client translate` / `client read` for the alarms; `certmgmt_call_peer_test.go`, one test per peer, `TestCertMgmtPush_<Peer>ClientCall_GoServer`), as the SecurityAdmin user over Basic256Sha256 SignAndEncrypt:

| Capability | What the peer client checks | Peers |
|---|---|---|
| `.rejected-list` | GetRejectedList returns the self-signed certificate of a client the server refused just before | open62541, Milo, asyncua, async-opcua, UA-.NETStandard, o6-python, awcullen (node-opcua: `client push`) |
| `.access` | GetRejectedList answers Bad_UserAccessDenied to an anonymous session and Bad_SecurityModeInsufficient on a Sign-only channel | open62541, Milo, asyncua, async-opcua, UA-.NETStandard, o6-python, awcullen (node-opcua: `client push`) |
| `.get-certificates` | GetCertificates (NodeId input) of the DefaultApplicationGroup returns RsaSha256ApplicationCertificateType and the server's certificate | all eight |
| `.reset-to-defaults` | ResetToServerDefaults drops a certificate the go-opcua `gds` client added; the trust list is the configured one again | all eight |
| `.alarms` | CertificateExpired of the DefaultApplicationGroup is active (an ExpirationLimit longer than the certificate's life) and reports the certificate; TrustListOutOfDate is inactive (UpdateFrequency one hour) | all eight |

The Milo adapter prints the elements of a ByteString array as the Java object `{"bytes": <Base64>, …}` instead of a Base64 string (contract §7); the test accepts both. The UA-.NETStandard adapter cannot load the key of the test PKI's `untrusted` identity (a CA certificate), so the rejected client uses a self-signed application certificate made by the test. The methods with structured inputs or several steps — the trust list file methods, CreateSigningRequest / UpdateCertificate, CreateSelfSignedCertificate, DeleteCertificate, the HTTPS and user token groups, PFX and the transaction diagnostics — still wait for a push client (→S `adapter-command-missing`: UA-.NETStandard's push client has no 2.0.1 package, open62541 has no push client API, the Milo, asyncua, async-opcua and awcullen adapters have no `client push`, and node-opcua's does not cover them); the go-opcua server side is covered by `conformance/certmgmt` and `chaos/certmgmt`.

### GDS pull model (Part 12 §6, §7.9)

Profiles `discovery` and `certificate-management`: `gds.pull.directory`, `gds.pull.certificate-request`, `gds.pull.trust-list`, `gds.pull.revocation`, `gds.pull.finish-request-client-certificate`, `gds.pull.revoke-replaced`. open62541 1.5.11, Milo 1.2.0, node-opcua 2.198.5, asyncua 3.0.1 and async-opcua 0.20.1 have no Global Discovery Server (`unsupported`). Since opcua-interop v0.15.0 the open62541, Milo, asyncua, async-opcua and dotnet adapters have a `client gds-pull` built on plain method calls (CONTAINER_CONTRACT §16.2): `TestGDSPull_<Peer>Client_GoServer` runs it against `gds/gdsserver`, so their client rows are `verified`; node-opcua has none (`adapter-command-missing`). UA-.NETStandard's Global Discovery Server and GDS client (Opc.Ua.Gds.Server / .Gds.Client 2.0.4) run in the separate opcua-interop adapter **dotnet-gds** (CONTAINER_CONTRACT §16), an opt-in peer (`DOTNET_GDS_IMAGE`, default the v0.29.0 image by digest, `ghcr.io/otfabric/opcua-interop-dotnet-gds@sha256:4ec1438f…fc9437d6`; without the variable the tests run only when that image is present locally, and skip otherwise. The Interop workflow pulls it, so CI runs them). `TestDotnetGDSPull_GoClient_DotnetServer` drives `gds.PullClient` against its GlobalDiscoverySampleServer (register / find / update / query / unregister, a P-256 CSR, a new key pair delivered as PFX, the trust list, revocation and the CRL) and `TestDotnetGDSPull_DotnetClient_GoServer` its GlobalDiscoveryServerClient (`client gds-pull`) against `gds/gdsserver`. `TestDotnetGDSPull_GoClient_DotnetServerRequests` checks that the 2.0.3 GDS refuses FinishRequest over another application certificate than that of the request with `Bad_UserAccessDenied` (Part 12 §7.9.5; the second client is the same administrator with a certificate of the test CA that the test issues) and revokes a certificate that a renewal replaced (Part 12 §7.9.6; 2.0.2 answered `Bad_InvalidArgument`). Ten dotnet GDS ledger rows are `verified` against the published image; the two →S rows of the new capabilities wait for an option of `client gds-pull`:

```bash
docker pull ghcr.io/otfabric/opcua-interop-dotnet-gds@sha256:4ec1438f5f50783c2f7ea9b3b48d72a505f07ca0f8e253cd40a096abfc9437d6
OPCUA_INTEROP_REQUIRE_CAPABILITIES=1 go test -tags=interop -run 'TestDotnetGDSPull' ./interop/
```

The go side is also covered by `conformance/certmgmt/gds_pull_test.go` and `gds_pull_groups_test.go` (the address space with the three certificate groups, a request lifecycle, the HTTPS group, Brainpool, PFX, a FileStore and the audit events over the wire), `gds/pull_test.go` (an enrolled server and client connect) and `chaos/gdspull`.

### Remaining gaps (summary)

[GAPS.md](interop/GAPS.md) has all of them. The larger groups:

- **ECC beyond open62541 and Milo:** Eclipse Milo 1.2.0 has `ECC_nistP256_AesGcm` and `ECC_nistP256_ChaChaPoly` in both roles, and their tests run with opcua-interop v0.29.0; it has none of the other ECC policies. UA-.NETStandard refuses ECC certificates that an RSA CA issued, as the test PKI does (`test-pki-limit`); node-opcua has ECC as an experiment.
- **History of data:** at-time, processed and modified reads, updates and deletes are tested with the clients of Milo and awcullen/opcua. The other adapters have no command for them. As servers, node-opcua, UA-.NETStandard and o6-python have a history store for some of them that their adapters do not enable; the other peers have none.
- **opc.wss and opc.https:** UA-.NETStandard is the only peer with these transports. Its server offers SecurityMode None only on them unless the client has a TLS certificate, so signing and encryption over opc.wss is tested with its client.
- **Behaviour of a peer:** [docs/interop-gaps.md](docs/interop-gaps.md).
- **Known representation limits** (asserted, not claimed away): go-opcua has no null String (`""` is the null String in binary and `""` in JSON / XML); open62541 cannot decode XmlElement from XML nor encode a matrix to XML; Milo's XML decoder keeps a DateTime to the millisecond.
- **Deferred:** NodeSet2 import, custom DataTypes and their dynamic decoding, Query, IssuedIdentityToken, custom event emission, the WhereClause and queue overflow of events with some peer clients; each row has its reason. Not in the ledger: advanced HA, and registration with a secured LDS of a peer.

### Server defects found by peer evidence

Peer tests are the only place these showed up — the Go client tolerated all of them:

| Defect | Peer symptom | Fix |
|---|---|---|
| Server renewed SecurityTokens in place (same TokenId, new keys, keys swapped on the live instance) | open62541 / Milo: `could not verify signature` on the first message after renewal — any peer session died at 75% of the channel lifetime | Renewal issues a new TokenId on a fresh instance; old token stays valid until it expires (`uasc/secure_channel_renew.go`) |
| Server rejected an OpenSecureChannel renewal carrying a session AuthenticationToken | open62541: `BadSecureChannelTokenUnknown`, then `SecurityToken timed out` | Token is ignored for this service |
| Server never revised the requested token lifetime and never expired tokens | — (hygiene) | Lifetime capped at the configured maximum, `0` → server default; expired tokens are retired, un-renewed channels closed |
| AddNodes ignored `NodeAttributes` | open62541 / Milo: added Variable read back `null` | VariableAttributes applied (unset mask read as "all", as open62541 clients send it) |

Codec and client defects found the same way with v0.7.0:

| Defect | Peer symptom | Fix |
|---|---|---|
| The XML encoder wrote the content of an XmlElement as raw markup into a document whose default namespace is the OPC UA types namespace | Milo decoded `<compat>test</compat>` as `<compat xmlns="http://opcfoundation.org/UA/2008/02/Types.xsd">test</compat>` | Unprefixed top-level elements of the fragment get `xmlns=""`; the decoder removes it again (`ua/xml_encode.go`, `TestXMLElementNamespace`) |
| A client told to use an endpoint with a policy that is not implemented failed with whatever broke first | open62541 brainpool / Ed448 endpoints: `x509: unsupported elliptic curve`, `unsupported public key type <nil>` | `uasc.NewSecureChannel` returns `ErrUnsupportedSecurityPolicy` for a client channel before anything else (`uapolicy.IsSupported`) |

Since v1.29.4 the Go server does not compare the **port** of the EndpointUrl in a Hello, so a go-opcua server in a container can be published on another port (`-p 5000:4840`). Before that it answered `Bad_TcpEndpointUrlInvalid`.

#### events — Go↔Go companions

All tests in `interop/events_test.go` exercise a Go server + Go client with no peer adapter:

| Test | What it covers |
|---|---|
| `TestGoServer_EventSubscription_BasicLifecycle` | CreateMonitoredItems + EmitBaseEvent + Publish delivery |
| `TestGoServer_EventFilter_InvalidReject` | Rejection of missing/empty filter; lenient acceptance of unsupported Where ops |
| `TestGoServer_EventMultipleEmissions` | Five events delivered in severity order |
| `TestGoServer_CustomEventSubtype` | User-defined `ObjectType` node accepted as `OfType` operand; non-matching type suppressed |
| `TestGoServer_WhereClause_SeverityFilter` | `GreaterThanOrEqual` WhereClause operator filters events by `Severity` |
| `TestGoServer_CustomEventFields` | User fields from `BaseEvent.Fields` selected by name and delivered |
| `TestGoServer_ModifyMonitoredItem_EventFilter` | ModifyMonitoredItems updates the live event filter; post-modify filter enforced |

Peer event subscription, BaseEvent emission, SelectClauses, OfType, and severity-threshold filters are verified since the v0.6.0 adapters. WhereClause comparison operators are verified C→O / C→M; the adapter clients expose only `--of-type` / `--min-severity`, so the general WhereClause surface stays deferred for O→S / M→S, as does custom event emission.

#### custom-types — Go↔Go companions

Tests in `conformance/customtypes_test.go` exercise registered custom DataTypes locally. Cross-stack custom DataType fixture peer verification is `deferred`. Dynamic structure decoding is `deferred`.
