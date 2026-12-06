.PHONY: build build-backend build-agents build-agents-dev build-frontend \
       test test-backend test-race test-agents test-frontend test-mcp \
       e2e coverage complexity complexity-update lint \
       docker-up docker-down \
       gen-env config-check \
       verify verify-proofs verify-simulate verify-all \
       release-local install-local smoke-install smoke-negative freeze-deps check-lockfile \
       cwe-corpus cwe-corpus-full build-tools \
       test-cli coverage-0110 coverage-0110-python coverage-0110-go e2e-ui-0110 e2e-ui-0110-update install-matrix-0110

# Build targets (parallel)
build:
	$(MAKE) -j3 build-backend build-agents build-frontend

build-backend:
	cd backend && go build -o bin/vulture ./cmd/vulture/

# Python environments come only from the hashed lockfiles, through
# scripts/locked-venv.sh (its header says why): make never runs pip itself. Each
# venv is rebuilt when its lockfile changes and left alone otherwise, so `make
# test` reinstalls nothing while the parallel Go tests run. The first-party
# packages load from the checkout, so a code change needs no rebuild.
#   agents/.venv      the runtime set the launcher runs (build-agents, via build.sh)
#   agents/.venv-dev  the same pins plus the agents' test tools (the test targets)
#   mcp/.venv         vulture-mcp's dependencies plus its test tools (test-mcp)
#   .venv-tools       ruff and pip-audit (build-tools; lint, and CI's lint and audits)
AGENT_DIRS := $(patsubst %/pyproject.toml,%,$(wildcard agents/*/pyproject.toml))
AGENTS_DEV_PY := $(CURDIR)/agents/.venv-dev/bin/python

build-agents:
	scripts/build.sh agents

build-agents-dev:
	scripts/locked-venv.sh agents/.venv-dev agents/requirements-dev-frozen.txt $(AGENT_DIRS)

build-tools:
	scripts/locked-venv.sh .venv-tools scripts/requirements-tools-frozen.txt

build-frontend:
	cd frontend && npm ci && npm run build

# Test targets (parallel)
test:
	$(MAKE) -j3 test-backend test-cli test-agents test-frontend test-mcp

test-backend:
	cd backend && go test ./...

# The CI client module (cli/: `vulture scan`, `prove`, `check`). Feature 0110
# D21: no Make target ran its tests before.
test-cli:
	cd cli && go test ./...

# MCP server tests in mcp/.venv, built from mcp/requirements-dev-frozen.txt:
# vulture-mcp needs the mcp SDK 1.x, and the agents' set pins 2.x.
MCP_PY := $(CURDIR)/mcp/.venv/bin/python
test-mcp:
	scripts/locked-venv.sh mcp/.venv mcp/requirements-dev-frozen.txt mcp
	cd mcp && $(MCP_PY) -m pytest tests/ -q

# Race detector on the concurrency-bearing packages. Feature 0071 added a
# per-audit event broadcaster with a fan-out goroutine per subscriber; none of
# its failure modes (lost history/tail seam, subscriber map races) are visible to
# a non-race run, so this is a separate gate rather than a flag on test-backend
# (which would roughly triple the whole suite's runtime).
test-race:
	cd backend && go test -race ./internal/handler/... ./internal/service/... ./internal/agui/...

# Runs in agents/.venv-dev: the agents import each other (e.g. chaos_agent imports
# `shared`), and that venv loads every agent package from the checkout. Without
# it, cross-package imports fail at collection ("No module named 'shared'").
test-agents: build-agents-dev
	cd agents/shared && $(AGENTS_DEV_PY) -m pytest tests/unit/ -v
	cd agents/chaos_engineering && $(AGENTS_DEV_PY) -m pytest tests/unit/ -v
	cd agents/owasp && $(AGENTS_DEV_PY) -m pytest tests/unit/ -v
	cd agents/soc2 && $(AGENTS_DEV_PY) -m pytest tests/unit/ -v
	cd agents/cwe && $(AGENTS_DEV_PY) -m pytest tests/unit/ -v
	cd agents/prove && $(AGENTS_DEV_PY) -m pytest tests/unit/ -v
	cd agents/xss && $(AGENTS_DEV_PY) -m pytest tests/unit/ -v
	cd agents/ssdf && $(AGENTS_DEV_PY) -m pytest tests/unit/ -v
	cd agents/discover && $(AGENTS_DEV_PY) -m pytest tests/unit/ -v
	cd agents/do178c && $(AGENTS_DEV_PY) -m pytest tests/unit/ -v
	cd agents/asvs && $(AGENTS_DEV_PY) -m pytest tests/unit/ -v
	cd agents/cbom && $(AGENTS_DEV_PY) -m pytest tests/unit/ -v

test-frontend:
	cd frontend && npm test

# E2E tests
e2e: build-agents-dev
	cd backend && go test ./test/e2e/ -v -tags=e2e
	cd agents/shared && $(AGENTS_DEV_PY) -m pytest tests/e2e/ -v
	cd agents/chaos_engineering && $(AGENTS_DEV_PY) -m pytest tests/e2e/ -v
	cd agents/owasp && $(AGENTS_DEV_PY) -m pytest tests/e2e/ -v
	cd agents/soc2 && $(AGENTS_DEV_PY) -m pytest tests/e2e/ -v
	cd agents/cwe && $(AGENTS_DEV_PY) -m pytest tests/e2e/ -v
	cd agents/prove && $(AGENTS_DEV_PY) -m pytest tests/e2e/ -v
	cd agents/xss && $(AGENTS_DEV_PY) -m pytest tests/e2e/ -v
	cd agents/ssdf && $(AGENTS_DEV_PY) -m pytest tests/e2e/ -v
	cd agents/discover && $(AGENTS_DEV_PY) -m pytest tests/e2e/ -v
	cd agents/do178c && $(AGENTS_DEV_PY) -m pytest tests/e2e/ -v
	cd agents/asvs && $(AGENTS_DEV_PY) -m pytest tests/e2e/ -v
	cd agents/cbom && $(AGENTS_DEV_PY) -m pytest tests/e2e/ -v
	cd frontend && npx playwright test

# Coverage verification (100% required)
coverage: build-agents-dev
	cd backend && go test ./... -coverprofile=coverage.out -covermode=atomic && \
		go tool cover -func=coverage.out | grep total | awk '{print $$3}' | grep -q "100.0%"
	cd agents && $(AGENTS_DEV_PY) -m pytest tests/ --cov=. --cov-report=term --cov-fail-under=100
	cd frontend && npm test -- --coverage --coverageThreshold='{"global":{"lines":100,"branches":100,"functions":100,"statements":100}}'

# ─── Feature 0110 (CBOM agent): coverage of the code 0110 adds ──────────
# Python: line + branch coverage of the new modules, measured over the cbom
# suites, the shared 0110 suites and the CWE 0098 offline-runner tests (run
# unedited), appended into one data file and reported once at 100%.
COV_0110_DIR := $(CURDIR)/dist/coverage-0110
COV_0110_PY_FILE := $(COV_0110_DIR)/python.coverage
COV_0110_PY_PKGS := --cov=cbom_agent --cov=shared.offline --cov=shared.sbom \
	--cov=shared.crypto --cov=shared.tools.codeowners --cov=shared.text_safety \
	--cov=shared.transport
COV_0110_PYTEST := COVERAGE_FILE=$(COV_0110_PY_FILE) $(AGENTS_DEV_PY) -m pytest -q \
	$(COV_0110_PY_PKGS) --cov-branch --cov-append --cov-report=
# Reported: every new module, plus shared/transport/__init__.py (the lazy
# transport, 0110 S0). The rest of shared.transport and audit_runner are
# existing files 0110 only changes, so they are not held to 100% as a whole.
COV_0110_PY_INCLUDE := */cbom_agent/*,*/shared/offline/*,*/shared/sbom/*,*/shared/crypto/*,*/shared/tools/codeowners.py,*/shared/text_safety.py,*/shared/transport/__init__.py

# Go: statements of the new packages and new files. `vulture check` and the CLI
# usage run main() in a child test process, so the two packages that spawn one
# run as -cover test binaries with GOCOVERDIR set: each child writes its own
# counters there, and `go tool covdata` merges them with the parent's. (`go
# test` points a child's GOCOVERDIR at its own temp dir, so it cannot be used.)
COV_0110_GO_DATA := $(COV_0110_DIR)/go-data
COV_0110_GO_PROFILE := $(COV_0110_DIR)/go.out
COV_0110_BACKEND_PKGS := ./cmd/vulture/,./pkg/agentregistry/,./pkg/cbomcsv/,./pkg/findingid/,./pkg/fileutil/,./pkg/pyruntime/,./pkg/report/...,./pkg/textutil/
COV_0110_CLI_PKGS := github.com/vulture/cli,github.com/vulture/backend/pkg/cbomcsv,github.com/vulture/backend/pkg/findingid,github.com/vulture/backend/pkg/pyruntime,github.com/vulture/backend/pkg/report/...
COV_0110_GO_FILES := /pkg/(cbomcsv|findingid|pyruntime|report)/|/cmd/vulture/check[a-z_]*\.go|/pkg/fileutil/atomic\.go|/cli/(check|output|scan_output)\.go

coverage-0110: coverage-0110-python coverage-0110-go

coverage-0110-python: build-agents-dev
	mkdir -p $(COV_0110_DIR) && rm -f $(COV_0110_PY_FILE)
	cd agents/cbom && $(COV_0110_PYTEST) tests/
	cd agents/shared && $(COV_0110_PYTEST) tests/unit/offline tests/unit/test_0110_*.py
	cd agents/cwe && $(COV_0110_PYTEST) tests/unit/test_0098_*.py
	COVERAGE_FILE=$(COV_0110_PY_FILE) $(AGENTS_DEV_PY) -m coverage report \
		--include='$(COV_0110_PY_INCLUDE)' --show-missing --skip-covered --fail-under=100

coverage-0110-go:
	mkdir -p $(COV_0110_GO_DATA) && rm -f $(COV_0110_GO_DATA)/covmeta.* $(COV_0110_GO_DATA)/covcounters.*
	cd backend && go test -count=1 -cover -covermode=atomic -coverpkg=$(COV_0110_BACKEND_PKGS) \
		./pkg/agentregistry/ ./pkg/cbomcsv/ ./pkg/findingid/ ./pkg/fileutil/ ./pkg/pyruntime/ \
		./pkg/report/... ./pkg/textutil/ -args -test.gocoverdir=$(COV_0110_GO_DATA)
	cd backend && go test -c -cover -covermode=atomic -coverpkg=$(COV_0110_BACKEND_PKGS) \
		-o $(COV_0110_DIR)/vulture.test ./cmd/vulture/
	cd backend/cmd/vulture && GOCOVERDIR=$(COV_0110_GO_DATA) $(COV_0110_DIR)/vulture.test \
		-test.gocoverdir=$(COV_0110_GO_DATA)
	cd cli && go test -c -cover -covermode=atomic -coverpkg=$(COV_0110_CLI_PKGS) \
		-o $(COV_0110_DIR)/cli.test .
	cd cli && GOCOVERDIR=$(COV_0110_GO_DATA) $(COV_0110_DIR)/cli.test -test.gocoverdir=$(COV_0110_GO_DATA)
	go tool covdata textfmt -i=$(COV_0110_GO_DATA) -pkg=github.com/vulture/backend/... -o $(COV_0110_GO_PROFILE).backend
	go tool covdata textfmt -i=$(COV_0110_GO_DATA) -pkg=github.com/vulture/cli -o $(COV_0110_GO_PROFILE).cli
	@ROWS=$$( (cd backend && go tool cover -func=$(COV_0110_GO_PROFILE).backend; \
		cd ../cli && go tool cover -func=$(COV_0110_GO_PROFILE).cli) | grep -E '$(COV_0110_GO_FILES)'); \
		if [ -z "$$ROWS" ]; then echo "FAIL: no 0110 Go function in the coverage profile"; exit 1; fi; \
		MISSING=$$(printf '%s\n' "$$ROWS" | awk '$$NF != "100.0%"'); \
		if [ -n "$$MISSING" ]; then echo "$$MISSING"; echo "FAIL: 0110 Go statements not fully covered"; exit 1; fi; \
		echo "0110 Go coverage OK (100% of statements in the new packages and files)"

# UI (0110 §9): the CBOM browser specs. Every API call is mocked, so only the
# dev server is needed; Playwright starts it locally (in CI the job starts it).
# Runs chromium, firefox and webkit, plus Google Chrome when it is installed.
# Browser specs run in the official Playwright image (scripts/tests/docker/e2e-ui.sh),
# so screenshots match on every machine and in CI. Keep the tag equal to the
# @playwright/test version in frontend/package-lock.json (scripts/tests/docker/e2e-ui.sh refuses a mismatch).
PLAYWRIGHT_IMAGE := mcr.microsoft.com/playwright:v1.65.1-noble

e2e-ui-0110:
	scripts/tests/docker/e2e-ui.sh $(PLAYWRIGHT_IMAGE) e2e/cbom-agent.spec.ts

# Regenerate the visual snapshots of the CBOM specs (review the PNG diff before committing).
e2e-ui-0110-update:
	scripts/tests/docker/e2e-ui.sh $(PLAYWRIGHT_IMAGE) --update-snapshots=all e2e/cbom-agent.spec.ts

# Install matrix (0110 §7): build a release tarball that bundles CPython 3.12,
# then install it and run `vulture check --types cbom` in bare distro images
# with no network (scripts/tests/docker/cbom-check-matrix.sh). One PASS/FAIL
# line per image; any failure fails the target.
MATRIX_0110_VERSION := v0.0.0-0110matrix
install-matrix-0110:
	VULTURE_BUNDLE_PBS=1 scripts/build-release.sh $(MATRIX_0110_VERSION)
	bash -c 'tb=$$(ls dist/vulture-$(MATRIX_0110_VERSION)-linux-*.tar.gz | head -1); \
	         scripts/tests/docker/cbom-check-matrix.sh "$$tb"'

# Complexity ratchet: product functions (Go in backend/ and cli/, Python in
# agents/; tests left out) must be below 5. The functions already at 5+ when
# the rule began are listed in scripts/complexity_baseline.txt; the gate fails
# on any other, on a listed one that grew, and on a listed one now fixed (run
# complexity-update to drop it). Needs gocyclo v0.6.0 on PATH (or ~/go/bin)
# and the agents' dev venv for radon.
complexity: build-agents-dev
	agents/.venv-dev/bin/python scripts/complexity_gate.py

complexity-update: build-agents-dev
	agents/.venv-dev/bin/python scripts/complexity_gate.py --update

# Lint
lint: build-tools
	cd backend && golangci-lint run ./...
	cd agents && $(CURDIR)/.venv-tools/bin/ruff check .
	cd frontend && npm run lint

# Config: generate .env from config.ini
gen-env:
	@bash scripts/gen-env.sh config.ini .env

config-check:
	@test -f config.ini || (echo "ERROR: config.ini not found at project root" && exit 1)
	@bash scripts/gen-env.sh config.ini /tmp/vulture-config-check.env && echo "config.ini OK"

# Docker (gen-env runs first to ensure .env is fresh)
docker-up: gen-env
	docker build -t vulture-agent-base:latest -f agents/Dockerfile.base agents/
	docker compose up -d --build

docker-down:
	docker compose down

# Formal verification (independent of app code)
verify:
	$(MAKE) -C verification conformance

verify-proofs:
	$(MAKE) -C verification check-proofs

verify-simulate:
	$(MAKE) -C verification simulate

verify-agents:
	$(MAKE) -C verification agent-verify

verify-all:
	$(MAKE) -C verification all

# ─── Feature 0044: native installer (Mode E) ─────────────────────────────
# Build a per-platform installer tarball using the current host's OS/arch.
release-local:
	scripts/build-release.sh v0.0.0-dev

# Build a tarball and install it into a temp VULTURE_HOME for testing.
install-local: release-local
	bash -c 'tb=$$(ls dist/vulture-*-$$(uname -s | tr A-Z a-z)-*.tar.gz | head -1); \
	         scripts/smoke-install.sh "$$tb"'

# Run the smoke + negative tests as a single make target.
smoke-install:
	scripts/build-release.sh v0.0.0-dev
	bash -c 'tb=$$(ls dist/vulture-*.tar.gz | head -1); scripts/smoke-install.sh "$$tb"'

smoke-negative:
	scripts/smoke-negative.sh

# Re-generate the single hash-pinned agent lockfile (feature 0055 B1).
# Aggregates third-party deps across the agents' pyprojects (first-party
# vulture-* excluded; they load via PYTHONPATH) into agents/requirements-frozen.txt.
# UPGRADE=1 refreshes to latest in-range; UPGRADE_PKG=<name> bumps one.
freeze-deps:
	@if [ -n "$(UPGRADE_PKG)" ]; then scripts/gen-lockfile.sh --upgrade-pkg "$(UPGRADE_PKG)"; \
	 elif [ "$(UPGRADE)" = "1" ]; then scripts/gen-lockfile.sh --upgrade; \
	 else scripts/gen-lockfile.sh; fi

# Fail if the committed lockfile is stale (CI + vulture.sh release gate).
check-lockfile:
	scripts/check-lockfile.sh

# ─── Feature 0057 Phase 5e (R17): CWE corpus gate lanes ──────────────────
# The corpus runner is DETERMINISTIC (regex skills + signatures, NO live LLM).
#
# CWE_CORPUS_FRAGMENTS is the CURATED PR subset: the signature + skill manifest
# fragments only. It is an EXPLICIT list (passed via `--fragments`) so the PR
# lane stays pinned and fast (<~60s) — a future full-Juliet fragment dropped
# into manifest.d/ does NOT silently leak onto the PR lane (R17: full Juliet,
# 64,295 cases, MUST NOT hit the PR lane; it runs on the nightly lane only).
# The `_golden` slice is excluded (it backs the unit tests, never production N).
CWE_CORPUS_FRAGMENTS := injection sig_a sig_b signatures_a signatures_b skill_c
CWE_CORPUS_DIR := agents/cwe/tests/corpus

# Interpreter: agents/.venv-dev, as for the agent tests (locally and in CI).
CWE_CORPUS_PY := $(AGENTS_DEV_PY)

# PR lane: run the curated subset deterministically + fail on a stale golden.
# Fast (<~60s) and deterministic — safe for every PR.
cwe-corpus: build-agents-dev
	cd $(CWE_CORPUS_DIR) && $(CWE_CORPUS_PY) corpus_runner.py --fragments $(CWE_CORPUS_FRAGMENTS)
	cd $(CWE_CORPUS_DIR) && $(CWE_CORPUS_PY) report_coverage.py --check

# Nightly / label lane: the FULL deterministic sweep (every production fragment,
# Juliet included once vendored) + the stale-golden gate. Slower; never on PRs.
cwe-corpus-full: build-agents-dev
	cd $(CWE_CORPUS_DIR) && $(CWE_CORPUS_PY) corpus_runner.py
	cd $(CWE_CORPUS_DIR) && $(CWE_CORPUS_PY) report_coverage.py --check
