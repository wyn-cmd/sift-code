VERSION := $(shell git describe --tags --always 2>/dev/null | sed 's/^studio-//' || echo dev)
BUILD_TIME_UTC := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
GIT_COMMIT := $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w \
	-X main.version=$(VERSION) \
	-X main.gitCommit=$(GIT_COMMIT) \
	-X main.buildTimeUTC=$(BUILD_TIME_UTC)
GOEXE := $(shell go env GOEXE)
# One pin for the Makefile and the CI lint job; see .github/workflows/ci.yml.
GOLANGCI_VERSION := $(shell cat .golangci-version)

.PHONY: build vet fmt lint lint-go lint-install lint-cross lint-update coverage-gate coverage-gate-update pricecheck realbin acp-conformance check test sdk-test sdk-test-race hooks cross release-assets clean

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o bin/sift-code$(GOEXE) ./cmd/reasonix
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o bin/sift-code-plugin-example$(GOEXE) ./cmd/reasonix-plugin-example

vet:
	go vet ./...


fmt:
	gofmt -w .

# Both gates CI runs, at the version CI pins. Skipping golangci-lint locally
# trades a second here for a ten-minute CI round trip: `modernize` findings in
# particular never surface in `go vet`.
lint: lint-go
	go run ./tools/repolint

lint-go:
	@command -v golangci-lint >/dev/null || { echo "golangci-lint not installed; run: make lint-install"; exit 1; }
	@have=$$(golangci-lint version --short 2>/dev/null); want=$$(echo "$(GOLANGCI_VERSION)" | sed 's/^v//'); \
		[ "$$have" = "$$want" ] || echo "warning: local golangci-lint $$have, CI pins $$want (make lint-install)"
	golangci-lint run --timeout=5m ./...

# CGO_ENABLED=0 keeps the install working where a stray clang on PATH shadows
# the toolchain and breaks runtime/cgo.
lint-install:
	CGO_ENABLED=0 go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION)

# repolint over what the working tree changed. It exists as a target rather than
# a command to paste because the host recognizes `make check` as a verification
# it can read the result of, while an arbitrary `go run ./tools/...` is an
# unknown program it must assume writes; so only this form can be cited as
# evidence that the standards gate passed.
check:
	go run ./tools/repolint -changed

lint-update:
	go run ./tools/repolint -update

# The paths the project declared sensitive, held to the coverage they already
# have. It runs their tests, so it is its own target rather than part of the
# fast `make lint`. -update records the current numbers; lowering one needs
# -allow-drop, the way widening a repolint budget does.
coverage-gate:
	go run ./tools/covergate

coverage-gate-update:
	go run ./tools/covergate -update

# The vendors publish their rates on pages this reads and compares the table
# against. It reaches the network, so it stays out of lint and out of CI: run it
# before touching a rate and when a vendor announces a change. A page it cannot
# read exits non-zero; unread never counts as agreement.
pricecheck:
	go run ./tools/pricecheck

# Runs the sift adapters against real, pinned binaries in a container, then the
# ones needing live services on the host. Needs podman (or SIFT_REALBIN_RUNTIME=docker),
# uv & the network, so it stays out of CI.
realbin:
	./scripts/realbin/run.sh
	./scripts/realbin/services.sh

# Linting one GOOS leaves every //go:build windows and darwin file unchecked.
lint-cross:
	@for t in "linux ." "darwin ." "windows ."; do \
		set -- $$t; \
		echo "== golangci-lint GOOS=$$1 ($$2)"; \
		(cd $$2 && GOOS=$$1 golangci-lint run --timeout=5m ./...) || exit 1; \
	done

test: sdk-test
	go test ./...

# Drives `sift-code acp` with the official ACP TypeScript SDK and holds every
# message it writes to the schema that SDK ships. Needs node and network for
# `npm ci`, which runs without install scripts against a lockfile.
acp-conformance: build
	cd tools/acp-conformance && npm ci --ignore-scripts --no-audit --no-fund
	cd tools/acp-conformance && REASONIX_BIN=$(CURDIR)/bin/sift-code$(GOEXE) npm test

sdk-test:
	cd sdk/go && go test ./...

sdk-test-race:
	cd sdk/go && go test -race ./...

hooks:
	@git config core.hooksPath .githooks
	@echo "installed: core.hooksPath -> .githooks (pre-push runs go vet)"

cross:
	@mkdir -p dist
	@for p in darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64; do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "build $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -ldflags "$(LDFLAGS)" -o dist/sift-code-$$os-$$arch$$ext ./cmd/reasonix; \
	done

# Packages the cross builds as the installers & "sift-code upgrade" expect them:
# a tarball or zip per platform holding one sift-code binary, plus SHA256SUMS.
# Tag the release commit first: the binaries take their version from git describe.
release-assets: cross
	@cd dist && rm -rf pkg sift-code-*.tar.gz sift-code-*.zip SHA256SUMS && mkdir pkg && \
	for p in darwin-amd64 darwin-arm64 linux-amd64 linux-arm64; do \
		cp sift-code-$$p pkg/sift-code && tar -C pkg -czf sift-code-$$p.tar.gz sift-code && rm pkg/sift-code; \
	done && \
	for p in windows-amd64 windows-arm64; do \
		cp sift-code-$$p.exe pkg/sift-code.exe && (cd pkg && zip -q ../sift-code-$$p.zip sift-code.exe) && rm pkg/sift-code.exe; \
	done && rmdir pkg && \
	{ command -v sha256sum >/dev/null && sha256sum sift-code-*.tar.gz sift-code-*.zip || shasum -a 256 sift-code-*.tar.gz sift-code-*.zip; } > SHA256SUMS
	@cat dist/SHA256SUMS

clean:
	rm -rf bin dist
