# Feature status

What go-opcua implements and how each area is verified. The sources of truth are the service matrix in the [features](features.md#service-support-matrix) and the ledger [interop/COVERAGE.md](../interop/COVERAGE.md); this page summarises them per area. What is out of scope or unverified is in [LIMITATIONS.md](../LIMITATIONS.md).

Nothing here is a conformance claim: no OPC Foundation certification has been attempted.

## Versions and platforms

| Item | Status |
|---|---|
| Go | 1.26 or later; CI runs 1.26 and 1.27 |
| Tested in CI | Linux amd64, with the race detector; real AF_PACKET sockets on a veth pair for the Ethernet PubSub transport |
| Tested in CI without the race detector | Linux 386 (without `uafx`), Linux arm64, macOS arm64 and Windows amd64: the unit tests and the tests of Go client against Go server. No fuzzing, no interop, no conformance suite |
| Long runs | nightly on Linux amd64: 30 minutes of client turnover, each chaos scenario for 5 minutes, and the tests on a quarter of a processor (`soak.yml`) |
| Other platforms | `make cross` builds them, by hand; no test runs there |
| Real mDNS multicast | Verified on Linux only |

## How to read the table

The columns count ledger capabilities against open62541 and Eclipse Milo, the two peers of `interop/coverage.json`. A capability counts for **Client** when go-opcua's client has a verified direction against either peer, and for **Server** when either peer's client has one against go-opcua's server. **Not verified** counts capabilities with no verified direction there: the peers cannot exercise them, or they are deferred. Go-to-Go tests never count. async-opcua, UA-.NETStandard, node-opcua, asyncua, awcullen/opcua and o6-python keep ledgers of their own in `interop/testdata/ledger-*.json`; totals per peer are in the [README](../README.md#interop-evidence).

<!-- Counts of the interop ledgers: written by go generate ./interop, do not edit. -->

Ledgers of opcua-interop v0.29.0.

| Area | Capabilities | Client verified | Server verified | Not verified |
|---|---:|---:|---:|---:|
| Alarms and conditions | 11 | 2 | 11 | 0 |
| Attribute services | 17 | 15 | 12 | 1 |
| Browse | 7 | 7 | 5 | 0 |
| Certificate management (GDS) | 18 | 5 | 16 | 2 |
| Custom types | 2 | 0 | 0 | 2 |
| Diagnostics | 3 | 1 | 2 | 1 |
| Discovery | 11 | 9 | 8 | 0 |
| Encoding | 6 | 6 | 6 | 0 |
| Events | 9 | 7 | 5 | 1 |
| History | 12 | 2 | 6 | 5 |
| Information model | 8 | 0 | 7 | 1 |
| Method | 2 | 2 | 2 | 0 |
| Node management | 5 | 5 | 2 | 0 |
| PubSub | 35 | 30 | 29 | 5 |
| Query | 2 | 0 | 0 | 2 |
| Security | 65 | 58 | 59 | 5 |
| Session | 5 | 3 | 3 | 1 |
| Subscriptions | 28 | 19 | 13 | 5 |
| Transport | 8 | 4 | 3 | 4 |
| View | 2 | 2 | 2 | 0 |
| **Total** | **256** | **177** | **191** | **35** |

Rows (a capability in one direction) of each ledger:

| Ledger | Rows | Verified | Unverified | Unsupported | Deferred | Not applicable | Blocked |
|---|---:|---:|---:|---:|---:|---:|---:|
| open62541 + Milo | 1024 | 549 | 91 | 251 | 39 | 94 | 0 |
| async-opcua | 512 | 184 | 23 | 238 | 20 | 47 | 0 |
| asyncua | 512 | 170 | 113 | 158 | 24 | 47 | 0 |
| awcullen | 512 | 163 | 26 | 261 | 15 | 47 | 0 |
| dotnet | 512 | 283 | 150 | 8 | 24 | 47 | 0 |
| node-opcua | 512 | 190 | 140 | 117 | 18 | 47 | 0 |
| o6-python | 512 | 172 | 224 | 45 | 24 | 47 | 0 |

<!-- End of the counts of the interop ledgers. -->

OPC UA FX (Part 81) is not in the ledger: go-opcua reads (`uafx.Inspect`) and serves (`uafx/fxserver`) its information model and establishes and closes connections with PubSub and ControlGroups, tested Go to Go only, since none of the pinned references of opcua-interop implements UAFX; the ConnectionManager (`uafx/fxcm`: validation, files, edit, and a `Manager` that establishes, enables, disables and removes the Connections of ConnectionConfigurationSets, unicast and multicast) is served on a server by `fxserver.EnableConnectionManager` with its sets, EditConnectionConfigurationSets, ProcessConnectionConfigurationSets, events and file (F.3). Persistence (design docs/design/uafx-persistent-connections.md, stages C3.1–C3.3, Go to Go only): persistent ConnectionEndpoints restored by the AutomationComponent after a restart (`ConnectionOptions.Store`), and a ConnectionManager that keeps its sets, endpoint records and run journal (`Options.Store`), re-proves its records after a restart, completes the work it owes through Process and Reconcile and keeps proven endpoints in place; crash-tested by killing a subprocess at each failure window of the journal ([docs/uafx.md](uafx.md#persistence-of-the-connectionmanager)).

The counts are those of the ledgers; `make check-gen` fails when they differ. A row counted as not verified is not necessarily missing: the per-row reason is in the ledger and in [interop/GAPS.md](../interop/GAPS.md), and the other peers may verify it.

## Test evidence

| Level | Where |
|---|---|
| Unit and service | `go test` per package; 90 % per library package, `make coverage-pkg-check` |
| Conformance (Go to Go) | `conformance/` |
| Chaos and parallelism | `chaos/`, CI job `chaos` |
| Fuzz | `make fuzz`, every target in CI |
| Independent stacks | `interop/`: open62541, Milo, async-opcua, UA-.NETStandard, node-opcua, asyncua, awcullen/opcua, all in every interop run, and o6-python, a Python layer over open62541 that is not independent of it ([INTEROP.md](../INTEROP.md)) |
