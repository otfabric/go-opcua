# Testing go-opcua

How to run each tier. How to work with the suites: [CONTRIBUTING.md](CONTRIBUTING.md#running-tests). Peers, images and the full interop setup: [INTEROP.md](INTEROP.md).

## Tiers

| Tier | Command | Prerequisites | In CI |
|---|---|---|---|
| Unit, API | `make test` | none | yes, Go 1.26 and 1.27, with `-race`; the root package, `server`, `uafx/fxcm`, `uafx/fxserver`, `conformance/security` and `ua uasc pubsub gds/gdsserver uafx` in the `server` job |
| Crash | the `TestCrash` tests of `uafx/fxserver` and `uafx/fxcm`, part of `make test`: a subprocess on a FileStore killed at each failure window, then restarted | none | yes |
| End-to-end | `make e2e` (alias of `make selfintegration`): Go client against the in-process Go server | none | no |
| Integration | `make integration`: Go client against the FreeOpcUa Python server | Python 3.11 or later, `make install-py-opcua` | no |
| Other platforms | `go test` without `-race` | none | yes, `test-32bit` (linux/386, without `uafx`) and `platforms` (Linux arm64, macOS, Windows) jobs |
| Soak | `CHAOS_DURATION=30m go test -run TestSoakClientTurnover ./chaos`, each chaos package for 5 minutes, the tests on a quarter of a processor | none | nightly, `soak.yml` |
| Conformance | `./conformance/...`, part of `make coverage` | none | yes |
| Chaos, parallelism | `make chaos` (`CHAOS_DURATION`, default 30s; `CHAOS_SEED`) | none | yes, `chaos` job |
| Fuzz | `make fuzz` (`FUZZTIME`, default 10s; targets discovered) | none | yes, 10s per target, about 16 minutes in all |
| Benchmarks | `make bench` | none | no |
| Interop | `make interop`, `make interop-shard SHARD=n SHARDS=m` | Docker | Interop workflow |
| Examples | `go test ./examples/...`: also builds each program of `examples/` and runs it | none | yes, `examples` job |
| Cross-compile | `make cross` | none | no |
| Generated code | `make check-gen` | none | yes, `gen-drift` job |
| Callback inventory | `make callback-inventory` (part of `make check`): the sites where the library calls application code, each classified and reviewed ([design](docs/design/callback-isolation.md)) | none | yes, `Callback inventory` job |

`go test ./...` does not run the tiers behind the `integration` and `interop` build tags.

## What the suites cover

- **Chaos and parallelism tests** (Go client vs Go server in one process, no Docker; part of `go test ./...` with a short fault phase): `make chaos` runs them with a 30 s fault phase per scenario (`CHAOS_DURATION`, `CHAOS_SEED`, `CHAOS_LOG`). `chaos/` covers the unsecured state machines, `chaos/secure` the RSA, ECC and AEAD security policies (incl. bit flips, replayed, lost and reordered chunks), `chaos/datachange` DataChangeFilter and sampling, `chaos/reverse` reverse connect, `chaos/discovery` the LDS, registration and mDNS, `chaos/codec` the JSON / XML codecs and the shared NodeSet values, `chaos/certmgmt` push certificate management, `chaos/gdspull` the Global Discovery Server and the pull client, `chaos/pubsub` PubSub over lossy UDP and in-memory networks, Ethernet, MQTT 3.1.1 / 5.0 and AMQP 1.0 broker faults, key rotation and the SKS, chunks, discovery, Actions and diagnostics, and many runtimes on shared brokers, `chaos/session` what changes under the sessions of a server (access rights, issued tokens, subscriptions that move or whose client is lost, serial Methods, Views), `chaos/uafx` the OPC UA FX inspection under connection faults and model changes and the connection Methods in parallel and under faults. Every randomized scenario logs its seed and the command that replays it; see [`chaos/doc.go`](chaos/doc.go).
- **Fuzz tests**: `ua/fuzz_test.go`, `ua/codec_fuzz_test.go` (JSON and XML decoders), `uasc/fuzz_test.go`, `uacp/fuzz_test.go`, the WebSocket framing, messages and handshake (`internal/websocket`), JSON service messages (`uasc`), HTTPS request bodies, binary and JSON (`server`), the condition state machine and condition events (`server`, `opcua`), trust list updates and encodings (`server`, `gds`), certificates, signing requests, CRLs and PFX files (`uapolicy`), mDNS messages and discovery URLs (`internal/mdns`); PubSub: the UADP, JSON, chunk, discovery and Action decoders (`pubsub/uadp`, `pubsub/jsonmsg`), the runtime receive path and connection validation (`chaos/pubsub`), the MQTT and AMQP clients (`internal/mqtt`, `internal/amqp`) and the Ethernet frame, URL and BPF parsers (`pubsub/transport/eth`); OPC UA FX: `uafx.Inspect` against a hostile server, the UAFX structures and the EstablishConnections arguments (`uafx`) and the reader and namespace mapping of NodeSet documents (`internal/nodeset`).
- **Conformance tests** (part of `go test ./...`): the go-opcua client against an in-process go-opcua server over a loopback secure channel, in `conformance/` and its packages `addrspace`, `subscription`, `session`, `security`, `transport`, `history`, `alarms`, `certmgmt`, `discovery`, `pubsub` and `eccext` (see [`conformance/doc.go`](conformance/doc.go)); `conformance/matrix_test.go` fails when an exported client method or a client or server option is exercised by none of them.
- **PubSub end to end**: `conformance/pubsub/pubsub_*_test.go` run server-to-server PubSub configured by OPC UA clients through the PublishSubscribe methods, over UDP (plain, secured, chunked), MQTT 5.0, AMQP 1.0 and an in-memory Ethernet link, with discovery and diagnostics read through a client.
- **Examples**: the Example functions of the packages are part of `go test ./...`; the programs of `examples/` and their smoke tests run in the `examples` job, with a test that the quick start of the README is the code of `examples/quickstart`.

## Environment variables

| Variable | Effect |
|---|---|
| `CHAOS_DURATION`, `CHAOS_SEED` | Length of the chaos phase; replays a printed seed |
| `OPCUA_INTEROP_REQUIRE_CAPABILITIES=1` | Fails instead of skipping when an image lacks a capability |
| `GO_OPCUA_ETH_REQUIRE=1` | Turns the skips of the real Ethernet tests into failures |

The interop images and PKI variables are listed in [INTEROP.md](INTEROP.md#environment-variables).

## Coverage

Two gates. `make coverage` measures `COVER_PKGS`, conformance tests included, and fails below 90; the `coverage-merged` job of `.github/workflows/ci.yml` requires `COVERAGE_MIN` (94, `make coverage-merged-check`) on the merged profile of the shared jobs and the five `coverage-server` jobs, with the same `coverpkg`. `COVER_PKGS` has every library package with statements outside generated code; add a new package to `COVER_PKGS` in the Makefile and to both lists of `.github/workflows/ci.yml` (`coverpkg`, `COVERPKG`), or Codecov does not see it. The tests of `internal/cmd/coverage-gate` fail when a list differs or a package is missing. `make coverage-pkg-check` requires `COVER_PKG_MIN` (90) per library package, generated code excluded; CI runs it in four shards (`make coverage-pkg-profile SHARD=1..4`, then `make coverage-pkg-merge`). `cmd/`, `examples/`, `tests/`, `interop/`, `chaos/` and `conformance/` are test or tool code and are not library packages.

## Fixtures of parallel tests

Register test cleanups with `cleanup.Register(t, f)` (`internal/testutil/cleanup`), not `t.Cleanup(f)`: the tests of every package, the chaos, conformance and interop suites and the test helpers use nothing else, and `make lint-ci` (golangci-lint's `forbidigo`, in the lint job of CI) rejects a `Cleanup` call on a `testing.T`, `B`, `F` or `TB` anywhere but in `Register` itself. The testing package keeps a parallel test, and the cleanup functions it registered, until its parent test ends, which for a top-level test is the end of the binary: a cleanup that closes a server keeps the closed server reachable until then. `Register` lets go of `f` once it has run. With `t.Cleanup`, the live heap of `uafx/fxcm` reached 5.8 GB and that of `uafx/fxserver` 5.1 GB; with `Register` it peaks at 330 MB and 470 MB, that of `server` at 194 MB (602 MB) and that of `gds/gdsserver` at 163 MB (856 MB).

## Fuzz regressions

A failing input is written to `testdata/fuzz/<target>/` of the package. Commit it with the fix: `go test` replays it from then on.

## When CI runs

| Event | Workflow | What runs |
|---|---|---|
| Pull request | `pr.yml` | `docs.yml` (docsync, otfabric-policy) always; `ci.yml`, `interop.yml` unless every changed file is documentation; then `OT Fabric Required Checks` |
| Push to a branch | none | nothing; dispatch `ci.yml`, `interop.yml` to test a branch without a pull request |
| Push to `main` | `docs.yml` | the light checks; the merged commit was tested as the pull request's merge commit |
| Schedule | `schema-check.yml`, `soak.yml` | the scheduled runs, on `main` |
| Release | `release.yml` | the release workflow tests the release commit again |

Documentation means an added or modified `*.md` file outside `.github/`, `testdata/` and `vendor/`, other than `AGENTS.md` and `CLAUDE.md`. A deleted or renamed document, or any other file, runs everything. `OT Fabric Required Checks` fails unless every job that applies succeeded; its summary lists them.
