.PHONY: build install build-c8s build-c8s-node \
       test test-podmesh-netns test-integration test-integration-cluster test-node-guest-image-gpu-cc test-node-guest-image-scratch test-node-guest-image-containerd-data-disk test-node-guest-image-cloud-init test-e2e-cw-label-policy test-e2e-allowlist-enforcement test-e2e-components-ready test-e2e-cw-workload mutation-check mutation-full vet fmt lint clean \
       manifests generate check-crd-chart install-controller-gen require-controller-gen \
       proto check-proto

CONTROLLER_GEN         ?= controller-gen
CONTROLLER_GEN_VERSION ?= v0.20.1
BUF_VERSION            ?= v1.73.0

# CRD YAMLs land in the helm chart's crds/ folder — the install vector.
CRD_OUT_DIR    ?= ./charts/control-plane/crds

VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
BUILD_DIR  = ./build
MODULE     = github.com/confidential-dot-ai/confidential-kubernetes

LDFLAGS = -s -w -X $(MODULE)/internal/version.Version=$(VERSION)

# --- All binaries ---

build: build-c8s

# Build the c8s CLI and install it onto PATH via `go install`. The day-2 CLI
# (install, attest, ops) is meant to run on an operator's machine, so it lands
# in GOBIN (else GOPATH/bin) rather than ./build.
install:
	go install -ldflags="$(LDFLAGS)" ./cmd/c8s
	@bindir="$$(go env GOBIN)"; [ -n "$$bindir" ] || bindir="$$(go env GOPATH)/bin"; \
		echo "Installed c8s to $$bindir/c8s"

# --- c8s multi-mode binary (the canonical artifact each per-role image
# COPYs in). Per-role Dockerfiles set ENTRYPOINT ["/c8s", "<name>"].
#
# -trimpath keeps the build machine's paths out of every binary below, so the
# same clean checkout and Go version build the same bytes on any runner.

build-c8s:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 \
		go build -trimpath -ldflags="$(LDFLAGS)" \
		-o $(BUILD_DIR)/c8s ./cmd/c8s
	@echo "Built $(BUILD_DIR)/c8s"

# Slim variant for node-side images (nri-image-policy, armtls-mesh, get-cert):
# omits 'operator' and 'install' subcommands so the
# binary doesn't pull controller-runtime or the embedded helm chart.
build-c8s-node:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		go build -trimpath -tags c8s_node \
		-ldflags="-s -w -X $(MODULE)/internal/version.Version=$(VERSION)" \
		-o $(BUILD_DIR)/c8s-node ./cmd/c8s
	@echo "Built $(BUILD_DIR)/c8s-node"

# --- Tests ---

# C8S_TEST_COUNT= lets CI use Go's content-addressed test cache; the local
# default keeps forced reruns.
C8S_TEST_COUNT ?= -count=1
# `work` covers every go.work module; ./... stops at the root module.
test:
	go test -race $(C8S_TEST_COUNT) -timeout=600s work

.PHONY: test-worker-router-api
test-worker-router-api:
	C8S_REQUIRE_ENVTEST=1 go test -race -count=1 -run '^TestWorkerRouterPlacementAPI$$' ./internal/cmds/nri-image-policy

# The pod ruleset installs over netlink into a network namespace the test
# creates, so it needs uid 0 there: the test binary runs under sudo unless this
# shell is already root. C8S_REQUIRE_NFT=1 turns a namespace it cannot create
# into a failure instead of a skip.
test-podmesh-netns:
	@runner="env C8S_REQUIRE_NFT=1"; [ "$$(id -u)" = 0 ] || runner="sudo -n $$runner"; \
		go test -race -count=1 -exec "$$runner" -run InTheNamespace ./internal/podmesh/ruleset ./internal/cmds/nri-image-policy

# The same tests in the development build that simulates a session guest's
# TEE in software (the c8s_simtee tag: docs/session-performance.md), over
# the packages the tag changes. No release build is made with it.
C8S_SIMTEE_PACKAGES = ./internal/simtee/... ./internal/version/... ./pkg/session/... ./internal/sessiond/... ./internal/keyservice/... \
	./internal/sessionagent/... ./internal/sessionlauncher/... \
	./internal/cmds/sessionagent/... ./internal/cmds/sessioncli/... ./internal/cmds/sessioninit/... \
	./internal/cmds/sessionkeyservice/... ./internal/cmds/sessionlauncher/... ./test/session/...
.PHONY: test-simtee
test-simtee:
	go vet -tags c8s_simtee $(C8S_SIMTEE_PACKAGES)
	go test -race -tags c8s_simtee $(C8S_TEST_COUNT) -timeout=120s $(C8S_SIMTEE_PACKAGES)

# The router's nginx.conf under the pinned nginx image, with PROXY protocol
# peers. make test skips it without a docker daemon; this target fails instead.
.PHONY: test-router-nginx
test-router-nginx:
	C8S_REQUIRE_DOCKER=1 go test -count=1 -run '^TestRouterNginxProxyProtocol$$' ./internal/helmchart

test-integration:
	./test/integration/run.sh

# Full cluster operation in a single-node kind cluster (no TEE hardware):
# install, admission, NRI image policy, workload certs, mesh, adoption,
# uninstall. Needs kind/kubectl/helm/docker; CI runs it in the
# Integration (cluster) job.
test-integration-cluster:
	./test/integration/cluster/run.sh

# Selection durability of the site collateral importer, with a stand-in verifier.
test-site-collateral-import:
	python3 -B -m unittest discover -s scripts/airgap -p test_import.py

test-node-guest-image-gpu-cc:
	./images/node-guest/tests/gpu-cc-enforce-test.sh

test-node-guest-image-scratch:
	./images/node-guest/tests/scratch-enforce-test.sh

test-node-guest-image-containerd-data-disk:
	./images/node-guest/tests/containerd-data-disk-test.sh

# AppArmor configuration and byte-exact boot-gate regression tests.
# Needs Docker and CONFOS_RELEASE from the pinned confos base configuration.
.PHONY: test-node-guest-image-apparmor
test-node-guest-image-apparmor:
	bash test/e2e/lib-test.sh
	bash images/node-guest/tests/apparmor-config-test.sh
	bash images/node-guest/tests/apparmor-enforce-test.sh

# Needs root (private mount namespace) and a ./confos checkout.
test-node-guest-image-cloud-init:
	./images/node-guest/tests/cloud-init-disabled.sh

# Needs root on disposable Linux and a ./confos checkout (or CONFOS_DIR).
# Executes the pinned initrd with real overlays; stops before systemd/TEE boot.
.PHONY: test-node-guest-image-immutable-root
test-node-guest-image-immutable-root:
	bash images/node-guest/tests/immutable-root-test.sh

# The worker image's invariants — kernel configuration, boot gates, baked
# programs and the staging dependency of every host unit — each exercised
# against a copy of the profile. The profile's own consistency, including the
# measured runtime wrapper, is checked in Go. Needs a ./confos checkout (or
# CONFOS_DIR) and Go.
.PHONY: test-node-guest-image-invariants
test-node-guest-image-invariants:
	bash images/node-guest/tests/worker-invariants-test.sh
	go test -count=1 ./images/node-guest/worker

# The worker's host units under real systemd, with stubbed payloads. Needs
# only docker.
.PHONY: test-node-guest-image-systemd
test-node-guest-image-systemd:
	bash images/node-guest/tests/worker-systemd-test.sh

# Every ordinary-pod handler in the worker's containerd configuration runs the
# measured wrapper. Needs Go.
.PHONY: test-node-guest-image-containerd
test-node-guest-image-containerd:
	bash images/node-guest/tests/worker-containerd-test.sh

# Each image's finalize hook gives its attester a node-local bind. Needs
# docker and a ./confos checkout (or CONFOS_DIR).
.PHONY: test-node-guest-image-attester-finalize
test-node-guest-image-attester-finalize:
	bash images/node-guest/tests/attester-finalize-test.sh

# Advisory mutation testing of code changed vs BASE (default origin/main).
mutation-check:
	./scripts/mutation-check.sh run "$${BASE:-origin/main}"
	./scripts/mutation-check.sh summary

# Mutation-test every covered mutant in the module (slow; linux only).
mutation-full:
	./scripts/mutation-check.sh full
	./scripts/mutation-check.sh summary

# Live-cluster check of the cw-label integrity admission policy. Needs
# kubectl pointed at a cluster with the C8s chart installed. Also runs
# installed.
test-e2e-cw-label-policy:
	./test/e2e/cw-label-policy.sh

# Live-cluster check that image admission is fail-closed and that a signed
# allowlist write opens it. Needs kubectl pointed at a cluster with C8s
# installed, plus C8S_ALLOWLIST_URL, C8S_MEASUREMENTS and C8S_OPERATOR_KEY.
test-e2e-allowlist-enforcement:
	./test/e2e/allowlist-enforcement.sh

# Live-cluster check that every c8s-system pod is Running and Ready. Needs
# kubectl pointed at a cluster with C8s installed.
test-e2e-components-ready:
	./test/e2e/components-ready.sh

# Live-cluster check that the sample confidential workload runs with the
# injected c8s-cert sidecar. Needs kubectl pointed at a cluster with C8s
# installed; under a fail-closed floor also C8S_OPERATOR_KEY,
# C8S_ALLOWLIST_URL and C8S_MEASUREMENTS.
test-e2e-cw-workload:
	./test/e2e/cw-workload.sh

# Hardware test of confidential sessions on one host: a key service in a TD,
# the session daemon, and sessions that are each a TD of their own, with the
# refusals invalid evidence must get. Needs a TDX host with QEMU, a quoting
# service and passwordless sudo; C8S_SESSION_IMAGE and C8S_KEY_SERVICE_IMAGE
# from session-guest-image/build; and, for locked images, C8S_SANDBOX_STORE
# from test/session/sandboximage. Not CI-wired: no lane runs its own TDs.
.PHONY: test-session-hardware
test-session-hardware:
	./test/session/hardware.sh

# Timing of a session's warm start on the same host and setup
# (docs/session-performance.md): one session a round, each step timed, and
# stock Firecracker sampled between the rounds when C8S_FIRECRACKER names a
# directory written by test/session/firecracker-setup.sh. Needs, besides what
# the hardware test needs, C8S_WARMSTART from go build
# ./test/session/warmstart. Not CI-wired.
.PHONY: bench-session-warmstart
bench-session-warmstart:
	./test/session/timing.sh

# --- Linting ---

vet:
	go vet work

# gofmt over tracked Go files only.
fmt:
	@test -z "$$(git ls-files '*.go' | xargs gofmt -l)" || (echo "files need formatting:"; git ls-files '*.go' | xargs gofmt -l; exit 1)

lint: fmt vet

# --- CRD generation ---

install-controller-gen:
	go install sigs.k8s.io/controller-tools/cmd/controller-gen@$(CONTROLLER_GEN_VERSION)

require-controller-gen:
	@command -v $(CONTROLLER_GEN) >/dev/null 2>&1 || { \
		echo "controller-gen not found. Install with:"; \
		echo "  go install sigs.k8s.io/controller-tools/cmd/controller-gen@$(CONTROLLER_GEN_VERSION)"; \
		exit 1; \
	}

manifests: require-controller-gen
	@mkdir -p $(CRD_OUT_DIR)
	$(CONTROLLER_GEN) crd paths=./api/... output:crd:dir=$(CRD_OUT_DIR)

check-crd-chart: require-controller-gen
	@set -eu; \
	tmp="$$(mktemp -d)"; \
	trap 'rm -rf "$$tmp"' EXIT; \
	$(CONTROLLER_GEN) crd paths=./api/... output:crd:dir="$$tmp"; \
	diff -ruN "$(CRD_OUT_DIR)" "$$tmp"

generate: require-controller-gen
	$(CONTROLLER_GEN) object paths=./api/...

# --- Session API generation ---

# Regenerates the Go code of api/**/*.proto. buf.gen.yaml pins the plugins.
proto:
	GOWORK=off go run github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION) generate

check-proto:
	@set -eu; \
	tmp="$$(mktemp -d)"; \
	trap 'rm -rf "$$tmp"' EXIT; \
	GOWORK=off go run github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION) generate -o "$$tmp"; \
	(cd "$$tmp/api" && find . -name '*.pb.go' | sort) | while read -r f; do \
		diff -u "api/$$f" "$$tmp/api/$$f"; \
	done

# --- Cleanup ---

clean:
	rm -rf $(BUILD_DIR)
