SHELL := /bin/sh
BINARY := revertly
BIN_DIR := bin
CMD_PKG := ./cmd/revertly

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

GOLANGCI_LINT_VERSION := v2.15.0
GOLANGCI_LINT := $(shell command -v golangci-lint 2>/dev/null)
VACUUM_VERSION := v0.43.0

.PHONY: lint openapi-lint test fuzz-smoke build build-all test-docker clean

lint: openapi-lint
	go vet ./...
ifdef GOLANGCI_LINT
	$(GOLANGCI_LINT) fmt --diff ./...
	$(GOLANGCI_LINT) run ./...
else
	GOTOOLCHAIN=go1.27.4 go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) fmt --diff ./...
	GOTOOLCHAIN=go1.27.4 go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...
endif

openapi-lint:
	go test -race -count=1 -run '^(TestOpenAPISpecValid|TestContractFailsOnSpecDeviation)$$' ./internal/api
	GOTOOLCHAIN=go1.27.4 go run github.com/daveshanley/vacuum@$(VACUUM_VERSION) lint -r .vacuum.yaml -n warn --min-score 80 -b -q --no-update-check schemas/openapi.yaml

test:
	go test -race -count=1 ./...

fuzz-smoke:
	@found=0; \
	for pkg in $$(go list ./...); do \
		targets=$$(go test -list '^Fuzz' "$$pkg" | grep '^Fuzz' || true); \
		for target in $$targets; do \
			found=1; \
			echo "Fuzzing $$pkg $$target (10s)..."; \
			go test -run='^$$' -fuzz="^$$target$$" -fuzztime=10s "$$pkg" || exit 1; \
		done; \
	done; \
	if [ "$$found" -eq 0 ]; then \
		echo "No fuzz targets found; fuzz-smoke passed."; \
	fi

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY) $(CMD_PKG)

build-all:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY)-darwin-arm64 $(CMD_PKG)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY)-linux-amd64 $(CMD_PKG)

test-docker:
	@if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then \
		echo "Docker daemon unavailable; running unit tests and skipping container tests."; \
		go test -race -count=1 ./internal/executor/docker ./spikes/04-docker-worktree ./test/acceptance; \
	else \
		docker build -t revertly-runner:test -f docker/runner.Dockerfile docker && \
		REVERTLY_TEST_DOCKER=1 REVERTLY_DOCKER_IMAGE=revertly-runner:test go test -race -count=1 -v ./internal/executor/docker ./spikes/04-docker-worktree ./test/acceptance; \
	fi

clean:
	rm -rf $(BIN_DIR)
