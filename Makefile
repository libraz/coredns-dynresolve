# coredns-dynresolve Makefile
# Builds a custom CoreDNS binary with the dynresolve plugin

.PHONY: help build test test-verbose lint format format-check clean coverage \
        pkg-rpm-el9 pkg-rpm-el10 pkg-rpm-all \
        pkg-deb-jammy pkg-deb-noble pkg-deb-all \
        pkg-all \
        pkg-test-rpm-el9 pkg-test-rpm-el10 \
        pkg-test-deb-jammy pkg-test-deb-noble

# CoreDNS version to build against
COREDNS_VERSION ?= v1.15.0

# Plugin module path
PLUGIN_MODULE := github.com/libraz/coredns-dynresolve/plugin/dynresolve

# Build directory
BUILD_DIR := build

# Version from git tag or environment variable
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.0.0")

# Default target
.DEFAULT_GOAL := build

help: ## Show this help message
	@echo "coredns-dynresolve Build System"
	@echo ""
	@echo "Available targets:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

# =============================================================================
# Development
# =============================================================================

test: ## Run tests with race detector
	go test -race ./...

test-verbose: ## Run tests with verbose output
	go test -race -v ./...

coverage: ## Run tests with coverage report
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out
	@echo ""
	@echo "HTML report: go tool cover -html=coverage.out"

integration-test: ## Run integration tests (requires 'make build' first)
	go test -race -tags integration -v ./...

lint: ## Run golangci-lint
	golangci-lint run ./...

format: ## Format code with gofmt
	gofmt -w .

format-check: ## Check code formatting (CI)
	@test -z "$$(gofmt -l .)" || (echo "Files need formatting:"; gofmt -l .; exit 1)

# =============================================================================
# Build
# =============================================================================

build: ## Build custom CoreDNS binary with dynresolve plugin
	@mkdir -p $(BUILD_DIR)
	@if [ ! -d "$(BUILD_DIR)/coredns" ]; then \
		echo "Cloning CoreDNS $(COREDNS_VERSION)..."; \
		git clone --depth 1 --branch $(COREDNS_VERSION) \
			https://github.com/coredns/coredns.git $(BUILD_DIR)/coredns; \
	fi
	@echo "Injecting dynresolve plugin..."
	@if ! grep -q "dynresolve" $(BUILD_DIR)/coredns/plugin.cfg; then \
		awk '/^hosts:hosts$$/{print; print "dynresolve:$(PLUGIN_MODULE)"; next}1' \
			$(BUILD_DIR)/coredns/plugin.cfg > $(BUILD_DIR)/coredns/plugin.cfg.tmp && \
		mv $(BUILD_DIR)/coredns/plugin.cfg.tmp $(BUILD_DIR)/coredns/plugin.cfg; \
	fi
	@echo "Configuring go.mod to use local plugin source..."
	@cd $(BUILD_DIR)/coredns && \
		go get $(PLUGIN_MODULE)@v0.0.0 2>/dev/null || true && \
		echo "replace github.com/libraz/coredns-dynresolve => ../../" >> go.mod && \
		go generate && \
		go mod tidy && \
		CGO_ENABLED=0 go build -o ../../coredns -ldflags="-s -w"
	@echo ""
	@echo "Build complete: ./coredns"

clean: ## Clean build artifacts
	rm -rf $(BUILD_DIR)
	rm -f coredns
	rm -f coverage.out

# =============================================================================
# Packaging - RPM
# =============================================================================

pkg-rpm-el9: ## Build RPM for EL9
	@support/rpm/test-rpm-build.sh --el-version 9

pkg-rpm-el10: ## Build RPM for EL10
	@support/rpm/test-rpm-build.sh --el-version 10

pkg-rpm-all: pkg-rpm-el9 pkg-rpm-el10 ## Build all RPM packages

# =============================================================================
# Packaging - DEB
# =============================================================================

pkg-deb-jammy: ## Build DEB for Ubuntu 22.04 (Jammy)
	@support/deb/test-deb-build.sh --ubuntu-version 22.04

pkg-deb-noble: ## Build DEB for Ubuntu 24.04 (Noble)
	@support/deb/test-deb-build.sh --ubuntu-version 24.04

pkg-deb-all: pkg-deb-jammy pkg-deb-noble ## Build all DEB packages

# =============================================================================
# Packaging - All
# =============================================================================

pkg-all: pkg-rpm-all pkg-deb-all ## Build all packages

# =============================================================================
# Package Testing
# =============================================================================

pkg-test-rpm-el9: ## Test RPM installation on EL9
	@support/testing/test-pkg-verify.sh --distro el9

pkg-test-rpm-el10: ## Test RPM installation on EL10
	@support/testing/test-pkg-verify.sh --distro el10

pkg-test-deb-jammy: ## Test DEB installation on Ubuntu 22.04
	@support/testing/test-pkg-verify.sh --distro jammy

pkg-test-deb-noble: ## Test DEB installation on Ubuntu 24.04
	@support/testing/test-pkg-verify.sh --distro noble
