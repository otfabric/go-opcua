# Self-documented Makefile (https://marmelab.com/blog/2016/02/29/auto-documented-makefile.html)
# Run 'make' or 'make help' to list targets.

.DEFAULT_GOAL := help

# A parent go.work must not change this module's dependencies.
export GOWORK := off

# docsync release of docs-check (DOC-008).
DOCSYNC_VERSION := v0.6.1
# The version of the shared CI workflow.
GOVULNCHECK_VERSION := v1.9.0
# The version that the release workflow pins (gorelease-version of
# go-package-release.yml): move it with that workflow.
GORELEASE_VERSION := v0.0.0-20261014143641-f0251eb4aa3e

# Library packages measured by `make coverage`: every package of LIB_PKGS (below)
# with statements outside generated code, and some with generated code only. Both
# coverage lists of .github/workflows/ci.yml repeat COVER_PKGS; the tests of
# internal/cmd/coverage-gate fail when a list differs or a package is missing.
COVER_PKGS := github.com/otfabric/go-opcua,github.com/otfabric/go-opcua/ua,github.com/otfabric/go-opcua/uacp,github.com/otfabric/go-opcua/uasc,github.com/otfabric/go-opcua/uapolicy,github.com/otfabric/go-opcua/server,github.com/otfabric/go-opcua/server/attrs,github.com/otfabric/go-opcua/server/refs,github.com/otfabric/go-opcua/server/aggregate,github.com/otfabric/go-opcua/server/pushstore,github.com/otfabric/go-opcua/server/pubsubstore,github.com/otfabric/go-opcua/server/rolestore,github.com/otfabric/go-opcua/uamethod,github.com/otfabric/go-opcua/filetransfer,github.com/otfabric/go-opcua/rolemgmt,github.com/otfabric/go-opcua/monitor,github.com/otfabric/go-opcua/errors,github.com/otfabric/go-opcua/id,github.com/otfabric/go-opcua/internal/decodemem,github.com/otfabric/go-opcua/internal/stats,github.com/otfabric/go-opcua/internal/mdcache,github.com/otfabric/go-opcua/internal/mdns,github.com/otfabric/go-opcua/internal/websocket,github.com/otfabric/go-opcua/pubsub,github.com/otfabric/go-opcua/pubsub/message,github.com/otfabric/go-opcua/pubsub/uadp,github.com/otfabric/go-opcua/pubsub/jsonmsg,github.com/otfabric/go-opcua/pubsub/transport,github.com/otfabric/go-opcua/pubsub/transport/udp,github.com/otfabric/go-opcua/pubsub/transport/eth,github.com/otfabric/go-opcua/pubsub/transport/mqtt,github.com/otfabric/go-opcua/pubsub/transport/amqp,github.com/otfabric/go-opcua/pubsub/security,github.com/otfabric/go-opcua/pubsub/sks,github.com/otfabric/go-opcua/pubsub/sksstore,github.com/otfabric/go-opcua/pubsub/remote,github.com/otfabric/go-opcua/gds,github.com/otfabric/go-opcua/gds/gdsmethod,github.com/otfabric/go-opcua/gds/gdsserver,github.com/otfabric/go-opcua/internal/mqtt,github.com/otfabric/go-opcua/internal/amqp,github.com/otfabric/go-opcua/di/dimethod,github.com/otfabric/go-opcua/uafx,github.com/otfabric/go-opcua/uafx/fxserver,github.com/otfabric/go-opcua/uafx/fxcm,github.com/otfabric/go-opcua/uafx/fxmethod,github.com/otfabric/go-opcua/uafx/fxstore,github.com/otfabric/go-opcua/uafx/fxstore/storetest,github.com/otfabric/go-opcua/internal/appcert,github.com/otfabric/go-opcua/internal/nodeset,github.com/otfabric/go-opcua/internal/fakeclock,github.com/otfabric/go-opcua/internal/goid,github.com/otfabric/go-opcua/internal/goname,github.com/otfabric/go-opcua/internal/profiles,github.com/otfabric/go-opcua/internal/qos,github.com/otfabric/go-opcua/internal/receipt,github.com/otfabric/go-opcua/internal/methodargs,github.com/otfabric/go-opcua/internal/unreachable,github.com/otfabric/go-opcua/internal/channelsec,github.com/otfabric/go-opcua/internal/credentials,github.com/otfabric/go-opcua/uafx/internal/fxredact,github.com/otfabric/go-opcua/internal/keyservices,github.com/otfabric/go-opcua/internal/trustlist,github.com/otfabric/go-opcua/internal/extobj,github.com/otfabric/go-opcua/internal/nodeids,github.com/otfabric/go-opcua/internal/nsindex,github.com/otfabric/go-opcua/internal/reqhandle,github.com/otfabric/go-opcua/internal/publisherid,github.com/otfabric/go-opcua/internal/secobs,github.com/otfabric/go-opcua/internal/callback,github.com/otfabric/go-opcua/internal/signercache,github.com/otfabric/go-opcua/internal/keysrc,github.com/otfabric/go-opcua/internal/pushhook,github.com/otfabric/go-opcua/internal/spacehook,github.com/otfabric/go-opcua/internal/appcall
comma := ,
TEST_PKGS := $(patsubst github.com/otfabric/go-opcua%,.%,$(subst $(comma), ,$(COVER_PKGS)))
COVER_TEST_PKGS := $(TEST_PKGS) ./conformance/...

.PHONY: help all test test-norace coverage cover lint lint-ci vuln fmt vet verify integration selfintegration interop interop-shard chaos examples test-race install-py-opcua gen check-gen coverage-ledger coverage-check coverage-merged-check coverage-pkg-check coverage-pkg-profile coverage-pkg-merge cross fuzz bench e2e docs-check callback-inventory

help: ## Show this help
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z0-9_-]+:.*?## / {printf "\033[36m%-22s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

all: ## Format, test, integration tests, and build examples
	@echo "Running all: fmt, test, integration, selfintegration, examples"
	@$(MAKE) fmt test integration selfintegration examples

test-norace: ## Run unit tests without race detector
	@echo "Running unit tests"
	@go test -count=1 ./...

test: ## Run unit tests with race detector
	@echo "Running unit tests (race detector)"
	@go test -count=1 -race ./...

lint: ## Run staticcheck
	@echo "Running staticcheck"
	@staticcheck ./...

lint-ci: ## Run golangci-lint
	@echo "Running golangci-lint"
	@golangci-lint run ./...

vuln: ## Run govulncheck
	@echo "Running govulncheck"
	@go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

fmt: ## Format Go code with go fmt
	@echo "Running go fmt"
	@go fmt ./...

vet: ## Run go vet on project packages
	@echo "Running go vet"
	@go vet ./...

# Core local/CI gate: unit, race, vet, and interop (requires Docker + pinned images).
verify: vet test-norace test interop ## go vet + unit + race + interop

integration: ## Run integration tests (Go client vs FreeOpcUa Python server)
	@echo "Running integration tests (Go client vs FreeOpcUa Python server)"
	@go test -count=1 -race -v -tags=integration ./tests/python...

selfintegration: ## Run integration tests (Go client vs in-process Go server)
	@echo "Running integration tests (Go client vs in-process Go server)"
	@go test -count=1 -race -v -tags=integration ./tests/go...

interop: ## Run interop tests against opcua-interop adapter images (-tags=interop)
	@echo "Running interop tests (the adapter images of the pinned peers)"
	# Suite is ~10m locally / slower on CI GHA runners; keep headroom under the
	# workflow job timeout-minutes (45). Do not use 600s — it flakes at the edge.
	@go test -count=1 -tags=interop -timeout 45m ./interop/...

# One of SHARDS slices of the interop tests (SHARD = 1..SHARDS), for parallel
# CI jobs: the top-level tests are sorted by name and dealt out round-robin,
# so related (and similarly slow) tests land on different shards.
SHARDS ?= 1
SHARD  ?= 1
# The tests are dealt out by their durations in interop/durations.txt
# (internal/cmd/interopshard), so the shards take about equally long; a test
# without a recorded duration still runs, in exactly one shard.
interop-shard: ## Run shard SHARD of SHARDS of the interop tests (e.g. SHARD=2 SHARDS=6)
	@tests=$$(go test -tags=interop -list '.*' ./interop/ \
		| go run ./internal/cmd/interopshard -shard $(SHARD) -shards $(SHARDS)); \
	if [ -z "$$tests" ]; then echo "interop shard $(SHARD)/$(SHARDS): no tests"; exit 0; fi; \
	echo "interop shard $(SHARD)/$(SHARDS): $$(echo "$$tests" | tr '|' '\n' | wc -l | tr -d ' ') tests"; \
	go test -v -count=1 -tags=interop -timeout 45m -run "^($$tests)$$" ./interop/

# Chaos-monkey and parallelism suites: chaos/ and its sub-packages secure,
# datachange, reverse, discovery, codec, pubsub, certmgmt, gdspull, session and uafx (see chaos/doc.go). They also run, with a
# short fault-injection phase, as part of `make test`. Override the knobs on
# the command line, e.g. `make chaos CHAOS_DURATION=10m CHAOS_SEED=42`.
CHAOS_DURATION ?= 30s
chaos: ## Run the chaos-monkey and parallelism suites with the race detector (CHAOS_DURATION, CHAOS_SEED)
	@echo "Running chaos suites (CHAOS_DURATION=$(CHAOS_DURATION))"
	@CHAOS_DURATION=$(CHAOS_DURATION) CHAOS_SEED=$(CHAOS_SEED) go test -race -count=1 -timeout 60m ./chaos/...

examples: ## Build all examples into bin/
	@echo "Building examples"
	@go build -o bin/ ./examples/...

test-race: ## Run all tests (unit + both integration suites) with race detector
	@echo "Running all tests with race detector (unit + integration)"
	@go test -count=1 -race ./...
	@go test -count=1 -race -v -tags=integration ./tests/python...
	@go test -count=1 -race -v -tags=integration ./tests/go...

coverage: ## Run tests with coverage on core library only (writes coverage.out)
	@echo "Running coverage"
	@go test -count=1 -race -timeout=20m -coverprofile=coverage.out -covermode=atomic \
		-coverpkg=$(COVER_PKGS) $(COVER_TEST_PKGS)
	@pct=$$(go tool cover -func=coverage.out | awk '/^total:/ {gsub(/%/,""); print $$3}'); \
	echo "Total coverage: $$pct%"; \
	awk -v p="$$pct" 'BEGIN { if (p+0 < 90) { printf "ERROR: coverage %.1f%% is below 90%% threshold\n", p; exit 1 } }'

coverage-check: coverage ## Alias of coverage: fail below the 90 % total

# Repository coverage minimum for CI: the coverage-merged job of ci.yml merges
# the shared go-ci profile with the server package's and runs this gate on it.
COVERAGE_MIN := 94
PROFILE ?= coverage.out

coverage-merged-check: ## Fail when the total of PROFILE (a merged CI profile) is below COVERAGE_MIN%
	@pct=$$(go tool cover -func=$(PROFILE) | awk '/^total:/ {gsub(/%/,""); print $$3}'); \
	echo "Total coverage: $$pct% (minimum $(COVERAGE_MIN)%)"; \
	awk -v p="$$pct" -v m="$(COVERAGE_MIN)" 'BEGIN { if (p+0 < m+0) { printf "ERROR: coverage %.1f%% is below %s%%\n", p, m; exit 1 } }'

# Every library package must reach COVER_PKG_MIN percent on its own, generated
# code excluded (internal/cmd/coverage-gate). The coverage of a package counts
# what any test in the module exercises (conformance and chaos included).
COVER_PKG_MIN := 90
LIB_PKGS = $(shell go list ./... | grep -Ev '/(cmd|examples|tests|interop|chaos|conformance)(/|$$)|/internal/(testutil|cmd)(/|$$)')
GATE_PKGS = $(shell go list ./... | grep -Ev '/(cmd|examples)(/|$$)')
GATE_TEST = go test -count=1 -timeout=600s -covermode=atomic -coverpkg=$$(echo $(LIB_PKGS) | tr ' ' ',')
coverage-pkg-check: ## Per-package coverage gate: every library package >= COVER_PKG_MIN% (generated code excluded)
	@echo "Running coverage gate (min $(COVER_PKG_MIN)% per package)"
	@$(GATE_TEST) -coverprofile=coverage-gate.out $(GATE_PKGS)
	@go run ./internal/cmd/coverage-gate -profile coverage-gate.out -min $(COVER_PKG_MIN)

# The same gate as CI runs it: the test packages in four shards on four
# runners (coverage-pkg-profile SHARD=1..4), their profiles merged and gated
# by coverage-pkg-merge. Shards 1 to 3 hold the slowest packages, shard 4
# every other one, so each test package is in exactly one shard.
MODULE := github.com/otfabric/go-opcua
GATE_SHARD_1 := $(MODULE)/server
GATE_SHARD_2 := $(MODULE)/uafx/fxserver
GATE_SHARD_3 := $(MODULE)/uafx/fxcm $(MODULE)/uasc $(MODULE)
coverage-pkg-profile: ## Coverage profile coverage-gate-SHARD.out of shard SHARD (1-4) of the per-package gate
	@case "$(SHARD)" in \
	1) pkgs="$(GATE_SHARD_1)" ;; 2) pkgs="$(GATE_SHARD_2)" ;; 3) pkgs="$(GATE_SHARD_3)" ;; \
	4) pkgs=$$(printf '%s\n' $(GATE_PKGS) | grep -vxF $(foreach p,$(GATE_SHARD_1) $(GATE_SHARD_2) $(GATE_SHARD_3),-e $(p))) ;; \
	*) echo "SHARD must be 1 to 4" >&2; exit 2 ;; esac; \
	$(GATE_TEST) -coverprofile=coverage-gate-$(SHARD).out $$pkgs

PROFILES ?= coverage-gate-*.out
coverage-pkg-merge: ## Merge the shard profiles (PROFILES) and run the per-package gate on them
	@{ echo "mode: atomic"; for f in $(PROFILES); do tail -n +2 "$$f"; done; } > coverage-gate.out
	@go run ./internal/cmd/coverage-gate -profile coverage-gate.out -min $(COVER_PKG_MIN)

cover: coverage ## Open coverage report in browser
	@echo "Opening coverage report"
	@go tool cover -html=coverage.out

install-py-opcua: ## Install Python opcua package (for integration tests)
	@echo "Installing Python opcua package"
	@pip3 install --require-hashes -r tests/python/requirements-build.txt
	@pip3 install --require-hashes --no-build-isolation -r tests/python/requirements.txt

gen: ## Regenerate code (stringer, go generate)
	@echo "Regenerating code"
	@go generate ./...

coverage-ledger: ## Validate and regenerate interop/COVERAGE.md from coverage.json
	@echo "Rendering interop coverage ledger"
	@go run ./internal/cmd/render-interop-coverage
	@go test -count=1 ./interop -run TestCoverageManifestValid

# The generated files are named *_gen.go or *_gen_test.go (the gen driver's
# TestGeneratedFileList checks it); the interop ledger renders COVERAGE.md and
# GAPS.md, internal/cmd/profiles docs/profiles.md.
GENERATED_PATHS := '*_gen.go' '*_gen_test.go' interop/COVERAGE.md interop/GAPS.md docs/profiles.md

check-gen: gen ## Verify generated files are up to date (changed, or new and untracked)
	@echo "Checking for generation drift"
	@if ! git diff --quiet; then \
		echo "ERROR: Generated files are out of date. Run 'make gen' and commit."; \
		git diff --stat; \
		exit 1; \
	fi
	@untracked=$$(git status --porcelain --untracked-files=all -- $(GENERATED_PATHS)); \
	if [ -n "$$untracked" ]; then \
		echo "ERROR: make gen wrote files that are not committed: commit them."; \
		echo "$$untracked"; \
		exit 1; \
	fi

CROSS_PLATFORMS := linux/amd64 linux/arm64 linux/arm darwin/arm64 windows/amd64

cross: ## Cross-compile without cgo for the supported platforms
	@for p in $(CROSS_PLATFORMS); do \
		echo "Building for $$p"; \
		CGO_ENABLED=0 GOOS=$${p%/*} GOARCH=$${p#*/} go build ./... || exit 1; \
	done

FUZZTIME ?= 10s

fuzz: ## Run every Fuzz target for FUZZTIME (targets discovered, never listed)
	@for pkg in $$(go list ./... | grep -Ev '/(cmd|examples)(/|$$)'); do \
		for t in $$(go test -list '^Fuzz' $$pkg | grep '^Fuzz'); do \
			echo "fuzz $$pkg $$t"; \
			go test -run '^$$' -fuzz "^$$t$$" -fuzztime $(FUZZTIME) $$pkg || exit 1; \
		done; \
	done

bench: ## Benchmarks
	@go test -count=1 -run '^$$' -bench . -benchmem . ./ua ./uasc ./server ./pubsub/uadp

e2e: selfintegration ## Alias of selfintegration: Go client against the in-process Go server

check: fmt lint lint-ci vuln verify coverage docs-check callback-inventory ## Run lint + vet + vuln + unit/race/interop + coverage + docs + callback inventory

callback-inventory: ## The callback inventory is in sync, its kinds classified and no site open (CONC-R01/R02), as CI checks it
	@echo "Checking the callback inventory"
	@go test -count=1 -timeout=10m ./internal/cmd/callbackinventory
	@go run ./internal/cmd/callbackinventory -check

# The exported API against the last release, as the release workflow checks it
# before it tags (ADR-0017). The version is that of the first notes of
# RELEASE.md, or the next minor when those are of the last release. gorelease
# counts main packages and the values of exported constants too; it needs the
# tags, and a checkout without changes.
.PHONY: api-check
api-check: ## Check that the exported API is compatible with the last release
	@base=$$(git describe --tags --abbrev=0 --match 'v[0-9]*' HEAD) || exit 1; \
	version=$$(awk '/^## v[0-9]/ {print $$2; exit}' RELEASE.md); \
	if [ "$$version" = "$$base" ]; then version=$$(echo "$$base" | awk -F. '{print $$1 "." $$2+1 ".0"}'); fi; \
	echo "Checking $$version against $$base"; \
	go run golang.org/x/exp/cmd/gorelease@$(GORELEASE_VERSION) -base="$$base" -version="$$version"

# The documents against the code (DOC-008): docsync, as docs-check.yml runs it.
docs-check: ## Check that the documents agree with the code (docsync)
	@go run github.com/otfabric/docsync@$(DOCSYNC_VERSION) check .
