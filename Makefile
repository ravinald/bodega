BINARY     := bodega
CMD_PKG    := ./cmd/bodega
BUILD_DIR  := ./dist
VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || date -u '+%Y%m%d-%H%M%S')
COMMIT     ?= $(shell git rev-parse HEAD 2>/dev/null || echo none)
BUILD_DATE ?= $(shell date -u '+%Y-%m-%dT%H:%M:%SZ')
LDFLAGS    := -ldflags "-s -w \
                -X main.version=$(VERSION) \
                -X main.commit=$(COMMIT) \
                -X main.buildDate=$(BUILD_DATE)"
GOFLAGS    := -trimpath

GO_VERSION := $(shell awk '/^go / {print $$2; exit}' go.mod)
GO_INSTALL := /usr/local/go/bin/go

# A shell command ci-drift runs last, for a checkout whose merge gate is driven
# by a local tool with its own copy of the job list. Empty here on purpose:
# local.mk is not committed, so a clone gates on CI and `check` alone.
LOCAL_DRIFT_CHECK ?= true
-include local.mk

# The CI jobs the release build gates on, and the one list `check` and ci.yml
# are both read against. `make ci-drift` fails when the two disagree, so a job
# added to CI cannot reach main without also reaching the merge gate — which
# is how gofmt drift shipped through a green gate once already.
CI_GATE_JOBS := vet lint fmt tidy test test-server harness

# Each CI job paired with the `check` leg that runs it. The names differ by
# convention (fmt > fmt-check), so without the pairing a job sits in
# CI_GATE_JOBS and in ci.yml with nothing running it and the gate still passes.
#
# Written out rather than derived: deriving `check`'s prerequisites from
# CI_GATE_JOBS runs them in that list's order, which puts lint ahead of
# fmt-check and costs the cheapest-first ordering CHECK_LEGS holds.
CI_GATE_TARGETS := vet=vet lint=lint fmt=fmt-check tidy=tidy-check test=test test-server=test-server harness=harness

# CI gate jobs no leg of `check` can run, each with the reason. ci-drift accepts
# these in ci.yml's needs: without a CI_GATE_TARGETS entry, and refuses one that
# also has a leg, so the exemption cannot outlive the reason for it.
#
#   test-freebsd  boots a FreeBSD VM to run `go test ./...` on a FreeBSD kernel;
#                 a workstation or a Linux runner has no such kernel to offer.
#   reproducible  runs the full GoReleaser pipeline twice, which needs the
#                 pinned goreleaser and syft that `depend` does not install,
#                 and minutes `check` should not spend on every edit.
#   vuln          answers from the vulnerability database as published that
#                 minute, so a local leg would fail an unrelated edit the day
#                 an advisory lands; CI is where that verdict belongs.
CI_ONLY_GATE_JOBS := test-freebsd reproducible vuln

# The legs `check` runs, in order. `check` runs nothing outside this list, so
# it is what ran, and `ci-drift` reads CI_GATE_TARGETS against it.
CHECK_LEGS := ci-drift pin-check fmt-check tidy-check harness vet build lint test test-server

# The last legs of CHECK_LEGS, run side by side once the rest have passed.
# internal/server is one package of mostly serial tests and takes about 14
# minutes on its own, while `test` spreads every other package across the
# cores in about 5, so running them one after the other spent those 5 minutes
# for nothing.
CHECK_CONCURRENT_LEGS := test test-server

# shfmt and goimports each change their output between releases, so a copy
# found on PATH makes this gate's verdict depend on what the host's package
# manager last installed. `go run` at an exact version builds the tool from
# the module cache, checked against the Go checksum database, and CI runs
# these same lines. E2E_SHELL is expanded on use, not on every make
# invocation, because expanding it runs shfmt.
SHFMT_VERSION := v3.14.0
GOIMPORTS_VERSION := v0.50.0
SHFMT := go run mvdan.cc/sh/v3/cmd/shfmt@$(SHFMT_VERSION)
GOIMPORTS := go run golang.org/x/tools/cmd/goimports@$(GOIMPORTS_VERSION)

# golangci-lint is pinned the same way. Upstream recommends its release binary
# over a source build, because a build against other dependency versions can
# report differently. `go run` at a version builds the dependencies that
# release's own go.sum names, checked against the Go checksum database, so
# every workstation and CI lint with the same code.
GOLANGCI_VERSION := v2.14.0
GOLANGCI := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION)

# shellcheck is Haskell, so the script fetches the release archive once into
# .tools/ and checks it against a recorded SHA-256. Its version and digests
# live in the script, because one cannot change without the others.
SHELLCHECK := scripts/shellcheck.sh

# Every shell file in the tree. `shfmt -f` finds them by shebang and by
# shell= directive, so a suite added without touching this line is still
# linted. test/e2e/results is gitignored run output, and a run or a review may
# leave a script there that sources files relative to where it was written.
E2E_SHELL = $(filter-out test/e2e/results/%,$(shell $(SHFMT) -f test/e2e 2>/dev/null))
SETUP_SHELL := internal/server/client_setup.sh internal/server/osquery_ship.sh
RELEASE_SHELL := scripts/verify-release.sh scripts/verify-release_test.sh
CI_SHELL := scripts/freebsd-timeout-check.sh scripts/freebsd-timeout-check_test.sh scripts/shellcheck.sh scripts/shellcheck_test.sh scripts/ci-gate.sh scripts/ci-gate_test.sh

# ---- Install paths ---------------------------------------------------------
# `make install` writes to $(DESTDIR)$(BINDIR). Defaults are auto-detected
# from the host OS so `make install` does the right thing without flags:
#
#   macOS Apple Silicon (Homebrew present)  -> /opt/homebrew/bin
#   macOS Intel / Linux / *BSD              -> /usr/local/bin
#
# Override either knob to install elsewhere:
#
#   make install PREFIX=$$(go env GOPATH)   # -> $$GOPATH/bin (no sudo)
#   make install PREFIX=$$HOME/.local        # -> ~/.local/bin (no sudo)
#   make install BINDIR=/opt/bodega/bin      # -> /opt/bodega/bin
#   make install DESTDIR=/tmp/stage          # -> /tmp/stage$(BINDIR) (packagers)
#
# sudo is invoked only when the target directory isn't writable by the
# current user — least-privilege by default.
UNAME_S := $(shell uname -s 2>/dev/null || echo unknown)
ifeq ($(UNAME_S),Darwin)
  ifneq ($(wildcard /opt/homebrew/bin),)
    DEFAULT_PREFIX := /opt/homebrew
  else
    DEFAULT_PREFIX := /usr/local
  endif
else
  DEFAULT_PREFIX := /usr/local
endif

PREFIX  ?= $(DEFAULT_PREFIX)
BINDIR  ?= $(PREFIX)/bin
DESTDIR ?=

.PHONY: all depend build install uninstall test test-verbose test-apt oci-conformance bench lint vet fmt fmt-check clean tidy tidy-check ci-drift pin-check check cross harness e2e help

all: build

## depend: Install build dependencies (Go toolchain)
depend:
	@echo "--- Installing build dependencies ---"
	@# Go toolchain
	@if command -v go >/dev/null 2>&1 && go version | grep -q "go$(GO_VERSION)"; then \
		echo "  go $(GO_VERSION): already installed"; \
	else \
		echo "  go $(GO_VERSION): installing..."; \
		curl -fSL --progress-bar "https://go.dev/dl/go$(GO_VERSION).linux-amd64.tar.gz" -o /tmp/go.tar.gz; \
		sudo rm -rf /usr/local/go; \
		sudo tar -C /usr/local -xzf /tmp/go.tar.gz; \
		rm -f /tmp/go.tar.gz; \
		echo "  go $(GO_VERSION): installed to /usr/local/go"; \
		printf '%s\n' \
			'export GOROOT=/usr/local/go' \
			'export GOPATH=$$HOME/go' \
			'export PATH=/usr/local/go/bin:$$GOPATH/bin:$$PATH' \
			| sudo tee /etc/profile.d/golang.sh >/dev/null; \
		echo "  go: wrote /etc/profile.d/golang.sh (GOROOT, GOPATH, PATH)"; \
		export GOROOT=/usr/local/go; \
		export GOPATH=$$HOME/go; \
		export PATH=/usr/local/go/bin:$$GOPATH/bin:$$PATH; \
	fi
	@echo "--- Dependencies ready ---"
	@if ! command -v go >/dev/null 2>&1 || ! go version 2>/dev/null | grep -q "go$(GO_VERSION)"; then \
		echo ""; \
		echo "NOTE: Run this in your current shell to pick up the new Go:"; \
		echo ""; \
		echo "  export PATH=/usr/local/go/bin:\$$PATH"; \
		echo ""; \
	fi

## build: Compile the bodega binary to ./dist/bodega
build:
	@mkdir -p $(BUILD_DIR)
	go build $(GOFLAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY) $(CMD_PKG)
	@echo "Built: $(BUILD_DIR)/$(BINARY) (version: $(VERSION))"

# CROSS_TARGETS is every server platform bodega ships a release archive for,
# minus darwin, which `make build` already covers on the workstation. arm64 is
# here because every development guest is arm64, and an amd64-only target
# failed on them as "cannot execute binary file", which reads as a broken
# upload rather than as the wrong architecture. Override to narrow it:
#   make cross CROSS_TARGETS=freebsd/arm64
CROSS_TARGETS ?= linux/amd64 linux/arm64 freebsd/amd64 freebsd/arm64

## cross: Cross-compile for every pair in CROSS_TARGETS (run on macOS workstation)
cross:
	@mkdir -p $(BUILD_DIR)
	@for target in $(CROSS_TARGETS); do \
		goos=$${target%%/*}; goarch=$${target##*/}; \
		out="$(BUILD_DIR)/$(BINARY)-$$goos-$$goarch"; \
		GOOS=$$goos GOARCH=$$goarch go build $(GOFLAGS) $(LDFLAGS) -o "$$out" $(CMD_PKG) || exit 1; \
		echo "Built: $$out (version: $(VERSION))"; \
	done

## install: Install bodega to $(BINDIR) (sudo only if needed; override PREFIX/BINDIR)
install: build
	@target_dir="$(DESTDIR)$(BINDIR)"; \
	target="$$target_dir/$(BINARY)"; \
	if [ ! -d "$$target_dir" ]; then \
		if mkdir -p "$$target_dir" 2>/dev/null; then :; \
		else \
			echo "Creating $$target_dir requires elevated privileges; using sudo..."; \
			sudo mkdir -p "$$target_dir"; \
		fi; \
	fi; \
	if [ -w "$$target_dir" ]; then \
		install -m 0755 "$(BUILD_DIR)/$(BINARY)" "$$target"; \
	else \
		echo "Writing to $$target_dir requires elevated privileges; using sudo..."; \
		sudo install -m 0755 "$(BUILD_DIR)/$(BINARY)" "$$target"; \
	fi; \
	echo "Installed: $$target (version: $(VERSION))"; \
	case ":$$PATH:" in \
		*":$(BINDIR):"*) ;; \
		*) printf '\nNOTE: %s is not on your $$PATH.\n  Add to your shell profile:\n    export PATH="%s:$$PATH"\n\n' "$(BINDIR)" "$(BINDIR)" ;; \
	esac

## uninstall: Remove bodega from $(BINDIR)
uninstall:
	@target="$(DESTDIR)$(BINDIR)/$(BINARY)"; \
	if [ ! -e "$$target" ]; then \
		echo "Not installed at $$target"; \
		exit 0; \
	fi; \
	if [ -w "$$(dirname "$$target")" ]; then \
		rm -f "$$target"; \
	else \
		echo "Removing $$target requires elevated privileges; using sudo..."; \
		sudo rm -f "$$target"; \
	fi; \
	echo "Removed: $$target"

# internal/server holds 497 test functions and three calls to t.Parallel(), so
# it runs serially and takes longer than every other package put together.
# Split so CI runs the two beside each other instead of end to end; a local
# `check` still runs both, in sequence.
#
# GO_TEST_TIMEOUT bounds a hang, not a normal run. internal/server took 308s to
# 462s on CI with -race and -coverprofile in October 2026, and crossed go test's
# 10m default once tests were added rather than any one of them hanging. By
# November it took about 19.5 minutes, so 20m failed runs that had not hung,
# with a test 0s into its run named at the timeout. At 30m the same thing
# happened again: main alone took 1,739s on CI, and the next branch to add
# tests timed out with nothing hung. At 45m it did once more: main ran 1,717s
# to 2,212s on CI in early December 2026, and a branch adding 2s of tests was
# still past 2,700s on a slower runner, at test 1,222 of 1,354. ci.yml
# runs both targets through make, so CI and a local run share this value.
# The test-freebsd job is the exception: these targets are built on -race,
# which that job cannot run, so it calls go test directly and carries the same
# value on its own line. A change to one is made to both; `harness` fails when
# they differ.
# TEST_FLAGS carries what only CI adds, such as -coverprofile.
GO_TEST_TIMEOUT := 60m
TEST_FLAGS ?=

## test: Run every package but internal/server, with the race detector
#
# site is a module of its own, so `go list ./...` never names it and its tests
# need a run of their own. They build the whole site from this checkout, which
# is what fails a pull request that breaks a link or edits the vendored API
# viewer without recording it.
test:
	go list ./... | grep -v '/internal/server$$' | xargs go test -race -count=1 -timeout $(GO_TEST_TIMEOUT) $(TEST_FLAGS)
	cd site && go test -race -count=1 ./...

## test-server: Run internal/server with the race detector
test-server:
	go test -race -count=1 -timeout $(GO_TEST_TIMEOUT) $(TEST_FLAGS) ./internal/server/...

## test-verbose: Run all tests with verbose output
test-verbose:
	go test -race -count=1 -v ./...

## test-apt: Drive a real apt against a filtered codename in a container (needs docker)
# Out of `check` on purpose: it pulls an image, installs dpkg-dev inside it and
# reaches archive.ubuntu.com. It is the only assertion of what apt does with a
# filtered index rather than what the index says.
test-apt:
	go test -tags apt_integration -count=1 -timeout 20m -run TestRealApt ./internal/server/

## oci-conformance: Run the OCI distribution conformance suite against push
# Out of `check` on purpose: it downloads the suite at the commit the
# distribution-spec v1.1.1 tag names (checksum-verified against the Go checksum
# database) and compiles it. docs/usage.md records the last result.
oci-conformance:
	go test -tags oci_conformance -count=1 -v -run TestOCIDistributionConformance ./internal/server/

## harness: Lint the e2e harness and run its own tests (no VM needed)
#
# The e2e suites and the served scripts (setup.sh and the osquery shipper) are
# the only shell in the tree, so without a leg here they are the one thing
# `make check` does not read. The served scripts are held to -s sh because
# hosts run them under dash and FreeBSD's sh.
# shellcheck runs with -x so it follows the sourced libraries; without it
# every suite reports its shared globals as unassigned and the real findings
# hide among them.
#
# The self-test matters more than the lint. A bug that turned every verdict
# into PASS would lint clean and report a perfect run against a broken server.
harness:
	$(SHELLCHECK) -x $(E2E_SHELL)
	$(SHELLCHECK) -s sh $(SETUP_SHELL)
	$(SHFMT) -d $(E2E_SHELL) $(SETUP_SHELL)
	test/e2e/run.sh --self-test
	$(SHELLCHECK) -x $(RELEASE_SHELL)
	$(SHFMT) -d $(RELEASE_SHELL)
	scripts/verify-release_test.sh
	$(SHELLCHECK) -x $(CI_SHELL)
	$(SHFMT) -d $(CI_SHELL)
	scripts/shellcheck_test.sh
	scripts/freebsd-timeout-check_test.sh
	scripts/ci-gate_test.sh
	scripts/freebsd-timeout-check.sh $(GO_TEST_TIMEOUT)

## e2e: Drive the full end-to-end suite against the two dev guests
#
# Out of `check` on purpose: it needs both guests powered on, installs
# ecosystem clients, and ends in a destructive suite. See
# test/e2e/README.md for what it expects to find.
e2e:
	test/e2e/run.sh $(E2E_ARGS)

## bench: Run benchmarks
bench:
	go test -bench=. -benchmem ./...

## vet: Run go vet
vet:
	go vet ./...

# The Go files a clone would hold once committed: tracked, plus untracked but
# not ignored, so a new file is formatted before its first commit. Walking `.`
# instead reaches ignored trees CI never sees, such as review evidence saved
# as .go files, and a gate that checks more than CI does fails on work CI
# would pass.
GO_SOURCES = git ls-files -z --cached --others --exclude-standard -- '*.go'

# A review's regression test is committed as the reviewer wrote it, so the
# evidence cannot be edited to pass, and that includes its import grouping:
# goimports neither checks nor rewrites these. gofmt still checks them.
VERBATIM_GO := cmd/bodega/review47_test.go
GOIMPORTS_SOURCES = $(GO_SOURCES) $(addprefix ':(exclude)',$(VERBATIM_GO))

## fmt: Format all Go source files with the pinned goimports
fmt:
	@$(GOIMPORTS_SOURCES) | xargs -0 $(GOIMPORTS) -w

## fmt-check: Fail if gofmt or goimports would rewrite a file (CI's fmt job)
fmt-check:
	@out=$$($(GO_SOURCES) | xargs -0 gofmt -l); \
	if [ -n "$$out" ]; then \
		echo "gofmt drift in:"; echo "$$out"; \
		echo "run 'make fmt'"; \
		exit 1; \
	fi
	@out=$$($(GOIMPORTS_SOURCES) | xargs -0 $(GOIMPORTS) -l); \
	if [ -n "$$out" ]; then \
		echo "goimports drift in:"; echo "$$out"; \
		echo "run 'make fmt'"; \
		exit 1; \
	fi

## lint: Run the pinned golangci-lint
lint:
	$(GOLANGCI) run --timeout=5m ./...

## tidy: Tidy and verify the module graph
tidy:
	go mod tidy
	go mod verify

## tidy-check: Fail if go mod tidy would change go.mod or go.sum (CI's tidy job)
#
# go mod tidy has no dry-run, so this runs it against a saved copy and puts the
# originals back either way. CI can afford to leave a rewritten go.mod behind on
# a throwaway runner; a developer running the gate cannot.
tidy-check:
	@tmp=$$(mktemp -d); cp go.mod go.sum "$$tmp/"; \
	rc=0; \
	if ! go mod tidy; then \
		echo "go mod tidy failed; skipped the drift comparison, which reads clean whenever tidy did not run"; \
		rc=1; \
	elif ! cmp -s go.mod "$$tmp/go.mod" || ! cmp -s go.sum "$$tmp/go.sum"; then \
		echo "go.mod / go.sum out of sync; run 'make tidy'"; \
		diff -u "$$tmp/go.mod" go.mod || true; \
		diff -u "$$tmp/go.sum" go.sum || true; \
		rc=1; \
	fi; \
	cp "$$tmp/go.mod" "$$tmp/go.sum" .; rm -rf "$$tmp"; \
	if [ $$rc -eq 0 ] && ! go mod verify; then \
		echo "go mod verify failed; a module in the cache no longer matches go.sum"; \
		rc=1; \
	fi; \
	exit $$rc

## ci-drift: Fail if `check` and ci.yml no longer gate on the same jobs
#
# The two lists that must not diverge: the jobs ci.yml's build stage needs, and
# CI_GATE_JOBS, which is what `make check` runs a leg for, plus the
# CI_ONLY_GATE_JOBS no leg can run. Adding a job to CI without adding it here
# fails the gate on the very branch that added it.
ci-drift:
	@for job in $(CI_ONLY_GATE_JOBS); do \
		case " $(CI_GATE_JOBS) " in \
			*" $$job "*) echo "'$$job' is in both CI_GATE_JOBS and CI_ONLY_GATE_JOBS; a job with a local leg is not CI-only"; \
			   exit 1;; \
		esac; \
	done
	@# gate's needs: alone, minus changes: every other job needs changes to
	@# learn its scope, and changes decides which jobs run rather than gating.
	@ci=$$(sed -n '/^  gate:/,$$p' .github/workflows/ci.yml | sed -n 's/^ *needs: *\[\(.*\)\].*$$/\1/p' | tr -d ' ' | tr ',' '\n' | grep -vx changes | sort | tr '\n' ' '); \
	mine=$$(printf '%s\n' $(CI_GATE_JOBS) $(CI_ONLY_GATE_JOBS) | sort | tr '\n' ' '); \
	if [ "$$ci" != "$$mine" ]; then \
		echo ".github/workflows/ci.yml gates on:         $$ci"; \
		echo "Makefile CI_GATE_JOBS + CI_ONLY_GATE_JOBS: $$mine"; \
		echo "a job in one and not the other is a green gate that CI rejects; reconcile both"; \
		exit 1; \
	fi
	@# Branch protection requires gate alone. Without always(), a failed job
	@# skips gate and GitHub counts the skip as a pass.
	@if ! sed -n '/^  gate:/,$$p' .github/workflows/ci.yml | grep -q '^    if: always()$$'; then \
		echo ".github/workflows/ci.yml: the gate job lacks 'if: always()'; a failed gate job would skip it, and branch protection accepts a skipped gate"; \
		exit 1; \
	fi
	@# CI_GATE_JOBS names CI jobs, `check` runs make targets, and the two name
	@# sets are joined by CI_GATE_TARGETS alone. CHECK_LEGS is `check`'s own
	@# prerequisite list, so checking the mapping against it is checking what
	@# ran rather than what a second list claims ran.
	@for job in $(CI_GATE_JOBS); do \
		target=$$(printf '%s\n' $(CI_GATE_TARGETS) | sed -n "s/^$$job=//p"); \
		if [ -z "$$target" ]; then \
			echo "CI gate job '$$job' has no CI_GATE_TARGETS entry; add '$$job=<make target>'"; \
			exit 1; \
		fi; \
		case " $(CHECK_LEGS) " in \
			*" $$target "*) ;; \
			*) echo "CI gate job '$$job' maps to '$$target', which is not a leg of 'check': $(CHECK_LEGS)"; \
			   exit 1;; \
		esac; \
	done
	@for pair in $(CI_GATE_TARGETS); do \
		case " $(CI_GATE_JOBS) " in \
			*" $${pair%%=*} "*) ;; \
			*) echo "CI_GATE_TARGETS maps '$${pair%%=*}', which is not a CI gate job: $(CI_GATE_JOBS)"; \
			   exit 1;; \
		esac; \
	done
	@# A checkout driven by a local tool that runs `make check` on its behalf
	@# has a third list to keep in step, and that tool's config is not in the
	@# repository. local.mk sets LOCAL_DRIFT_CHECK where it exists. Skipping it
	@# in CI costs nothing: CI is the side that cannot silently under-report.
	@$(LOCAL_DRIFT_CHECK)

## pin-check: Fail on any workflow `uses:` not pinned to a full commit SHA
#
# A tag is a pointer its owner, or anyone holding the owner's token, can move
# to new code, and the release job hands whatever runs there an OIDC token that
# signs bodega's artifacts. A 40-hex SHA names the code itself. The trailing
# version comment is what Dependabot rewrites alongside the SHA, and what a
# reader checks the pin against. A ./ reference is a workflow in this
# repository at the commit being run, so it carries no tag to move.
pin-check:
	@bad=$$(grep -nE '^[[:space:]]*(-[[:space:]]+)?uses:' .github/workflows/*.yml \
		| grep -vE "uses:[[:space:]]*[\"']?\./" \
		| grep -vE "uses:[[:space:]]*[\"']?[^@[:space:]\"']+@[0-9a-f]{40}[\"']?[[:space:]]+#[[:space:]]*v?[0-9]"); \
	if [ -n "$$bad" ]; then \
		printf '%s\n' "$$bad"; \
		echo "each uses: above needs a full 40-hex commit SHA and a trailing '# vX.Y.Z' comment naming the tag it resolves to"; \
		exit 1; \
	fi

## check: The full merge gate — every job CI blocks on, in one target
#
# Cheapest legs first: a gofmt slip should cost two seconds, not a full race
# test run. A local gate calls this and nothing else, so its config and the CI
# job list stay one edit apart.
#
# The concurrent legs stream with each line prefixed by its leg's name, and
# each leg's exit status goes through a file because /bin/sh has no pipefail.
# This works under the make 3.81 macOS ships, which has no --output-sync.
check: $(filter-out $(CHECK_CONCURRENT_LEGS),$(CHECK_LEGS))
	@rc=$$(mktemp -d); \
	for leg in $(CHECK_CONCURRENT_LEGS); do \
		{ $(MAKE) --no-print-directory $$leg 2>&1; echo $$? > $$rc/$$leg; } | sed "s/^/[$$leg] /" & \
	done; \
	wait; \
	failed=; \
	for leg in $(CHECK_CONCURRENT_LEGS); do \
		[ "$$(cat $$rc/$$leg)" = 0 ] || failed="$$failed $$leg"; \
	done; \
	rm -rf $$rc; \
	if [ -n "$$failed" ]; then echo "check: failed:$$failed"; exit 1; fi
	@echo "check: $(words $(CHECK_LEGS)) legs passed locally: $(CHECK_LEGS)"

## clean: Remove build artifacts
clean:
	rm -rf $(BUILD_DIR)
	go clean -testcache

## help: Show this help
help:
	@echo "Available targets:"
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## /  /'
