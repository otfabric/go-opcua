# Contributing to otfabric/go-opcua

Thank you for your interest in contributing. This document explains how to get started.

## Development setup

- **Go**: 1.26 or later.
- **Python**: 3.11+ (optional, for the integration tests against the FreeOpcUa Python server; `make install-py-opcua`).
- **Docker**: optional, for the interop tests.

```sh
git clone https://github.com/otfabric/go-opcua.git
cd go-opcua
go mod download
```

## Running tests

- **Unit and API tests**: `make test` (runs tests with race detector).
- **Coverage**: `make coverage` to generate `coverage.out`; `make cover` to view the report in the browser.
- **Integration tests** (tag-gated):
  - `make integration` — Go client vs FreeOpcUa Python server.
  - `make selfintegration` — Go client vs in-process server.

- **Chaos and parallelism tests**: the packages under `chaos/` run with `make test` (short fault-injection phase) and, for longer, with `make chaos` (`CHAOS_DURATION=10m CHAOS_SEED=42 make chaos`). A failing randomized scenario prints its seed and the command to replay it. They are bug-finding tests: when one fails, fix the product and pin the defect with a small deterministic regression test; do not loosen the invariant. See `chaos/doc.go`.

- **Interop tests** (tag-gated, need Docker): `make interop` runs `go test -tags=interop ./interop/...` against the opcua-interop adapter images of the eight peer stacks; see [INTEROP.md](INTEROP.md). A new capability needs an entry in `interop/capabilities.json`, rows in `interop/coverage.json` and in every `interop/testdata/ledger-*.json`, then `go generate ./interop/` to regenerate `interop/COVERAGE.md` and `interop/GAPS.md` (never edit those by hand). `go test ./interop/` checks the ledgers without Docker.
- **Self-interop** (the Self-interop workflow, run by hand): `OPCUA_INTEROP_OTFABRIC_IMAGE=ghcr.io/otfabric/opcua-interop-otfabric:latest go test -tags=interop -run Otfabric ./interop/` runs this commit against the latest published image of go-opcua itself, in both roles, and needs the test PKI like the secured peer tests. The tests skip without the variable. A pass is not independent verification.

By default, `go test ./...` does not run integration or interop tests; use the targets above.

CI runs `go test -race -timeout=120s` per package on a small runner. Keep every test package well below that (about 40 s locally with `-race`): put a new group of slow tests into a package of its own rather than growing `conformance/` or `chaos/`.

## Code style and linting

- Format code: `make fmt` (gofmt).
- Lint: `make lint` (staticcheck) and `make lint-ci` (golangci-lint; install with `go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest`).

Please run `make fmt` and `make lint` before submitting a PR.

## Code generation

All generated code (`*_gen.go` files) is produced by a Go-based driver at
`internal/cmd/gen/main.go`. To regenerate:

```sh
make gen          # or: go generate ./...
```

The driver:
- checks the vendored inputs against `schema/manifest.json` (`internal/cmd/schemamanifest verify`), so code is only generated from the pinned upstream files
- runs each generator under `cmd/` in order, overwriting its output in place (stringer type-checks `./ua` and the root package, so the generated files are not deleted first)
- discovers enum types in `ua/enums*.go` via Go's parser and runs `stringer`
- uses `go tool stringer` (version pinned in `go.mod` via the `tool` directive)
- rewrites the range check of each generated `String` method to compare the value as a `uint64` before it becomes an index, so a value of an unsigned type gives `Type(n)` where `int` has 32 bits too; `TestGeneratedStringersAreBounded` fails when a generated file misses it
- does not install tools or run `go mod tidy`

Generators under `cmd/`:

| Generator | Input | Output |
|-----------|-------|--------|
| `cmd/id` | `schema/NodeIds.csv` | `id/id_*_gen.go`, `id/id_names_gen.go` |
| `cmd/status` | `schema/StatusCode.csv` | `ua/status_gen.go` |
| `cmd/attrid` | `schema/AttributeIds.csv` | `ua/enums_attribute_id_gen.go` |
| `cmd/capability` | `schema/ServerCapabilities.csv` | `ua/server_capabilities_gen.go` |
| `cmd/permissions` | `schema/Opc.Ua.NodeIds.permissions.csv` | `server/default_permissions_gen.go` |
| `cmd/service` | `schema/Opc.Ua.Types.bsd` | `ua/enums_gen.go`, `ua/extobjs_gen.go`, `ua/service_gen.go`, `ua/register_extobjs_gen.go` |
| `cmd/uafx` | the UAFX NodeSets in `schema/` | `uafx/types_gen.go`, `codec_gen.go`, `enums_gen.go`, `structs_gen.go`, `schema_gen_test.go` |
| `cmd/methods` | the NodeSets of `schema/manifest.json` | the Method contracts of `uamethod`, `gds/gdsmethod`, `di/dimethod` and `uafx/fxmethod` |

`cmd/id` also writes `gds/gdsid`, `di/diid`, `uafx/fxdataid`, `uafx/fxacid` and
`uafx/fxcmid`, and `internal/cmd/profiles`, last, writes `docs/profiles.md` and
`server/server_profiles_gen.go`.

All generators use the shared naming formatter at `internal/goname` for
idiomatic Go identifier normalization. A generator that reads a NodeSet2
document (`cmd/uafx`) reads it with `internal/nodeset.Parse`, the reader of
`server.ImportNodeSetXML` too, and declares no XML types of its own.

Every generated file is named `*_gen.go` or `*_gen_test.go` and is listed
in `generatedFiles` of the driver (`TestGeneratedFileList` checks both).
`make check-gen` regenerates and fails on a changed file and on a new
untracked generated file.

### Schema inputs

The inputs come from the OPC Foundation
[UA-Nodeset](https://github.com/OPCFoundation/UA-Nodeset) repository, all
at one commit recorded in `schema/manifest.json`: per input the upstream
path, the commit, the SHA-256 and, for a NodeSet, its Models (ModelUri,
Version, ModelVersion, PublicationDate) with their RequiredModels. The list
of inputs is in `internal/cmd/schemamanifest/manifest.go`.

```sh
./schema/update-schema.sh          # the pinned commit again: no diff
./schema/update-schema.sh latest   # move the pin to a branch, tag or commit
make gen
```

`schemamanifest verify` (run by `make gen` and by
`TestVendoredInputs`) checks the SHA-256 and Models of every input and that
every RequiredModel is satisfied by a vendored model with the same
ModelUri: the same or a later ModelVersion, an equal ModelVersion decided
by the PublicationDate, the PublicationDate when neither has a
ModelVersion (OPC 10000-6 §F.2, Table F.1; Version is not compared, it is
"not intended for programmatic comparisons"). The weekly
`schema-check.yml` workflow downloads the head of `latest` and opens an
issue that lists the inputs whose content changed and the version,
publication date and RequiredModels of each model that changed.

## Submitting changes

1. Open an issue or pick an existing one to discuss the change.
2. Fork the repo, create a branch, and make your changes.
3. Add or update tests as needed.
4. Run `make test`, `make lint`, and (if applicable) `make integration` / `make selfintegration`.
5. Open a pull request with a clear description and reference to the issue.

## Error handling

Prefer sentinel errors from `errors/sentinel.go` and wrap with `%w` so callers can use `errors.Is` / `errors.As`.

## Documentation

When you change **public API signatures** (function parameters, return types, or exported types), update:

- **[API.md](API.md)** — keep function and type signatures in sync.
- **docs/*.md** — update any examples or prose that show the old signature (e.g. [docs/architecture.md](docs/architecture.md) for handler types, [docs/server-guide.md](docs/server-guide.md) and [docs/client-guide.md](docs/client-guide.md) for usage).
- **[README.md](README.md)** — if it references the changed API. Its quick start is the code of `examples/quickstart`; a test compares them.
- **Examples** — a new capability gets an Example function in the test files of its package (`internal/testutil/examplekit` has a secured server and client), or a program in `examples/`, and a line in [examples/README.md](examples/README.md). Examples are secure by default; one without security says so.

Also keep doc comments on exported symbols in sync with behavior.
