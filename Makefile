# PROJECT_NAME and PROJECT_ORG: IDEA.md project variables first (the same source as {project_name}), then the git remote, then the directory path (NEVER hardcode)
PROJECT_NAME := $(shell sed -n 's/^project_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_NAME),)
PROJECT_NAME := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)$$|\1|; s|\.git$$||' || basename "$$(pwd)")
endif
PROJECT_ORG := $(shell sed -n 's/^project_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_ORG),)
PROJECT_ORG := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)/[^/]+(\.git)?$$|\1|' || basename "$$(dirname "$$(pwd)")")
endif

# INTERNAL_NAME: the frozen identity from IDEA.md (internal_name), PROJECT_NAME on first run (PART 0)
INTERNAL_NAME := $(shell sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(INTERNAL_NAME),)
INTERNAL_NAME := $(PROJECT_NAME)
endif

# Keep build and test artifacts in one stable project-scoped OS temp root.
TMP_ROOT ?= $(if $(TMPDIR),$(TMPDIR),$(HOME)/.local/tmp)
PROJECT_TMP_DIR := $(TMP_ROOT)/$(PROJECT_ORG)/$(INTERNAL_NAME)

# Local builds only: VERSION env (user override, AI never sets it) > non-empty release.txt > devel rule (short commit id, "devel" outside git)
VERSION ?= $(shell v=; [ -r release.txt ] && v=$$(tr -d '[:space:]' < release.txt); if [ -n "$$v" ]; then echo "$$v"; else git rev-parse --short=7 HEAD 2>/dev/null || echo devel; fi)

# BuildEpoch — Unix build timestamp (seconds, UTC); the single captured time
# source. Lets the updater detect a newer devel build; BUILD_DATE below is
# derived from it, not captured independently.
BUILD_EPOCH := $(shell date -u +%s)
# Build info — ISO 8601 / RFC 3339 UTC per version_conventions.md, derived from BUILD_EPOCH
# Format: "2025-12-04T13:05:13Z"
BUILD_DATE := $(shell date -u -d @$(BUILD_EPOCH) +"%Y-%m-%dT%H:%M:%SZ")
COMMIT_ID := $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo "N/A")
# COMMIT_ID used directly - no VCS_REF alias

# Official site URL (OPTIONAL - never guess or assume)
# Sources (in order of precedence):
#   1. File: site.txt in project root (single line, URL only)
#   2. Environment variable: OFFICIAL_SITE=<url>
#   3. Empty (self-hosted projects - users must use --server flag)
# NEVER infer from project name, domain, or any other source
OFFICIAL_SITE := $(shell [ -f site.txt ] && cat site.txt || echo "$${OFFICIAL_SITE:-}")

# Linker flags to embed build info
# BuildDate is NOT embedded here - it is derived from BuildEpoch in the app's init()
LDFLAGS := -s -w \
	-X 'main.Version=$(VERSION)' \
	-X 'main.CommitID=$(COMMIT_ID)' \
	-X 'main.BuildEpoch=$(BUILD_EPOCH)' \
	-X 'main.OfficialSite=$(OFFICIAL_SITE)'

DEBUG_LDFLAGS := \
	-X 'main.Version=$(VERSION)' \
	-X 'main.CommitID=$(COMMIT_ID)' \
	-X 'main.BuildEpoch=$(BUILD_EPOCH)' \
	-X 'main.OfficialSite=$(OFFICIAL_SITE)'
DEBUG_GCFLAGS := all=-N -l

# Directories
BINDIR ?= $(PROJECT_TMP_DIR)/go/bin
RELDIR ?= $(PROJECT_TMP_DIR)/go/release

# Go directories (persistent across builds)
# GO_CACHE: module download cache — safe to share across concurrent builds (Go file-locks writes)
# GO_BUILD: compile cache — scoped per project to prevent corruption when multiple projects build concurrently
GO_CACHE  ?= $(PROJECT_TMP_DIR)/go/mod
GO_BUILD  ?= $(PROJECT_TMP_DIR)/go/build
# Size cap for the project-scoped compile cache, in megabytes.
GO_BUILD_MAX_MB ?= 20480
# Clear an oversized compile cache inside the toolchain container before building.
TRIM_GO_BUILD = { [ $$(du -sm $$GOCACHE | cut -f1) -lt $(GO_BUILD_MAX_MB) ] || go clean -cache; }

# Build targets (space-separated — consumed by shell for-loops; all 8 platforms)
PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64

# Resource limits — overrideable; prevents any single container from starving concurrent agent builds
# 8g, not 4g or 6g: full tests are killed at 4g; govulncheck peaked near 8.4 GiB, so it is bounded below with GOMEMLIMIT=4GiB.
DOCKER_MEM  ?= 8g
DOCKER_CPUS ?= 2

# CPU weight under contention (Docker's default is 1024): a build never starves the host's other work
DOCKER_CPU_SHARES ?= 256

# Hard ceiling in seconds for ONE container run, so a hung step can never hold a container for hours (raise it for a very long cross-compile)
DOCKER_TIMEOUT ?= 3600

# Docker - Set REGISTRY based on your platform (ghcr.io, registry.gitlab.com, git.example.com)
REGISTRY ?= ghcr.io/$(PROJECT_ORG)/$(PROJECT_NAME)
# Absolute BINDIR overrides are mounted at the same container path for isolated builds.
GO_DOCKER_OUTPUT_MOUNT := $(if $(filter /%,$(BINDIR)),-v $(abspath $(BINDIR)):$(abspath $(BINDIR)),)
# GO_DOCKER_RUN: shared docker run prefix (no image) so targets can add mounts before the image
# --rm: never leave an exited container behind; --no-healthcheck: the toolchain image's service HEALTHCHECK must not poll a one-shot build container;
# timeout: a hung run is stopped after DOCKER_TIMEOUT seconds (the signal is forwarded to the container, which stops)
GO_DOCKER_RUN := timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck \
	--name $(PROJECT_NAME)-$$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8) \
	--memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	$(GO_DOCKER_OUTPUT_MOUNT) \
	-v $(GO_CACHE):/usr/local/share/go/pkg/mod \
	-v $(GO_BUILD):/usr/local/share/go/cache \
	-w /app \
	-e CGO_ENABLED=0 \
	-e GOFLAGS=-buildvcs=false \
	-e GOMODCACHE=/usr/local/share/go/pkg/mod \
	-e GOCACHE=/usr/local/share/go/cache
GO_DOCKER := $(GO_DOCKER_RUN) casjaysdev/go:latest
# CGO_ENABLED=0 and GOFLAGS=-buildvcs=false are casjaysdev/go:latest defaults; set explicitly for clarity

.DEFAULT_GOAL := help
.PHONY: build release docker test lint clean help

# =============================================================================
# BUILD - Debug binaries for all platforms (via Docker with cached modules)
# =============================================================================
build: clean
	@mkdir -p $(BINDIR) $(GO_CACHE) $(GO_BUILD)
	@echo "Building debug binaries, version $(VERSION)..."

	# Tidy, download, local build and every platform in ONE container (one sh -c loop, never a container per platform)
	@set -e; umask 077; mkdir -p "$(PROJECT_TMP_DIR)/runs"; \
	RUN_DIR=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/$(INTERNAL_NAME)-XXXXXX"); \
	trap 'if [ -d "$$RUN_DIR" ]; then rm -r -- "$$RUN_DIR" || exit 1; fi' EXIT INT TERM; \
	SOURCE_DIR="$$RUN_DIR/source"; mkdir -p "$$SOURCE_DIR"; \
	git -C "$(CURDIR)" ls-files -co --exclude-standard -z >"$$RUN_DIR/source-files.list"; \
	tar -C "$(CURDIR)" --ignore-failed-read --warning=no-failed-read -cf - --null -T "$$RUN_DIR/source-files.list" | tar -C "$$SOURCE_DIR" -xf -; \
	$(GO_DOCKER_RUN) -v "$$SOURCE_DIR:/app" -e BUILD_LDFLAGS="$(DEBUG_LDFLAGS)" -e BUILD_GCFLAGS="$(DEBUG_GCFLAGS)" casjaysdev/go:latest sh -c ' \
		set -e; \
		$(TRIM_GO_BUILD); \
		go mod tidy; \
		go mod download; \
		echo "Building $(PROJECT_NAME) (local platform)..."; \
		GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME) ./src; \
		if [ -d src/client ]; then \
			echo "Building $(PROJECT_NAME)-cli (local platform)..."; \
			GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-cli ./src/client; \
		fi; \
		for platform in $(PLATFORMS); do \
			OS=$${platform%/*}; \
			ARCH=$${platform#*/}; \
			EXT=""; \
			if [ "$$OS" = "windows" ]; then EXT=".exe"; fi; \
			echo "Building server $$OS/$$ARCH..."; \
			GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT ./src; \
			if [ -d src/client ]; then \
				echo "Building CLI $$OS/$$ARCH..."; \
				GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT ./src/client; \
			fi; \
			if [ -d src/agent ]; then \
				echo "Building agent $$OS/$$ARCH..."; \
				GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-agent-$$OS-$$ARCH$$EXT ./src/agent; \
			fi; \
		done'

	@echo "Build complete: $(BINDIR)/"

# =============================================================================
# RELEASE - Production binaries for all platforms, source archive and checksums
# =============================================================================
# Local artifact preparation only. CI/CD owns tags, publishing, and release creation.
release:
	@mkdir -p $(GO_CACHE) $(GO_BUILD)
	@if [ -d "$(RELDIR)" ]; then rm -r -- "$(RELDIR)"; fi
	@mkdir -p "$(RELDIR)"
	@echo "Building production binaries, version $(VERSION)..."
	@set -e; umask 077; mkdir -p "$(PROJECT_TMP_DIR)/runs"; \
	RUN_DIR=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/$(INTERNAL_NAME)-XXXXXX"); \
	trap 'if [ -d "$$RUN_DIR" ]; then rm -r -- "$$RUN_DIR" || exit 1; fi' EXIT INT TERM; \
	SOURCE_DIR="$$RUN_DIR/source"; mkdir -p "$$SOURCE_DIR"; \
	git -C "$(CURDIR)" ls-files -co --exclude-standard -z >"$$RUN_DIR/source-files.list"; \
	tar -C "$(CURDIR)" --ignore-failed-read --warning=no-failed-read -cf - --null -T "$$RUN_DIR/source-files.list" | tar -C "$$SOURCE_DIR" -xf -; \
	$(GO_DOCKER_RUN) -v "$$SOURCE_DIR:/app" -v "$(abspath $(RELDIR)):$(abspath $(RELDIR))" -e BUILD_LDFLAGS="$(LDFLAGS)" casjaysdev/go:latest sh -c ' \
		set -e; \
		$(TRIM_GO_BUILD); \
		go mod tidy; \
		go mod download; \
		for platform in $$(echo "$(PLATFORMS)" | tr "," " "); do \
			OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; \
			if [ "$$OS" = "windows" ]; then EXT=".exe"; fi; \
			GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT ./src; \
			if [ -d src/client ]; then GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT ./src/client; fi; \
		done'
	@echo "$(VERSION)" > $(RELDIR)/version.txt
	@umask 077; mkdir -p "$(PROJECT_TMP_DIR)/runs"; \
	RUN_DIR=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/$(INTERNAL_NAME)-XXXXXX"); \
	trap 'if [ -d "$$RUN_DIR" ]; then rm -r -- "$$RUN_DIR" || exit 1; fi' EXIT INT TERM; \
	git -C "$(CURDIR)" ls-files -co --exclude-standard -z >"$$RUN_DIR/source-files.list"; \
	tar -C "$(CURDIR)" --ignore-failed-read --warning=no-failed-read --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='binaries' --exclude='releases' --exclude='*.tar.gz' -czf "$(RELDIR)/$(PROJECT_NAME)-$(VERSION)-source.tar.gz" --null -T "$$RUN_DIR/source-files.list"
	@cd $(RELDIR) && rm -f sha256.txt sha512.txt && sha256sum $(PROJECT_NAME)-* version.txt > sha256.txt && sha512sum $(PROJECT_NAME)-* version.txt > sha512.txt
	@echo "Release build complete: $(RELDIR)/"

# =============================================================================
# DOCKER - Build the host-platform container image locally (no push)
# =============================================================================
# Uses multi-stage Dockerfile - Go compilation happens inside Docker
# No pre-built binaries needed
docker:
	@echo "Building Docker image $(VERSION)..."

	# Ensure buildx is available
	@docker buildx version > /dev/null 2>&1 || (echo "docker buildx required" && exit 1)

	# Create/use the ONE shared builder (never one per project: every builder is a long-lived buildkit container)
	@docker buildx create --name multiarch-builder --use 2>/dev/null || \
		docker buildx use multiarch-builder

	# Build the host platform locally and load it for the required runtime image check.
	@docker buildx build \
		-f docker/Dockerfile \
		--load \
		--build-arg VERSION="$(VERSION)" \
		--build-arg BUILD_DATE="$(BUILD_DATE)" \
		--build-arg BUILD_EPOCH="$(BUILD_EPOCH)" \
		--build-arg COMMIT_ID="$(COMMIT_ID)" \
		--build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" \
		-t $(REGISTRY):$(VERSION) \
		-t $(REGISTRY):latest \
		.
	@./scripts/verify-docker-image.sh $(REGISTRY):$(VERSION)

	@echo "Docker build complete: $(REGISTRY):$(VERSION)"

# =============================================================================
# LINT - Static analysis and shell checks without running tests
# =============================================================================
lint:
	@mkdir -p $(GO_CACHE) $(GO_BUILD)
	@echo "Running Go and shell lint checks..."
	@umask 077 && mkdir -p "$(PROJECT_TMP_DIR)/runs" && \
	RUN_DIR=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/$(INTERNAL_NAME)-XXXXXX") && \
	trap 'if [ -d "$$RUN_DIR" ]; then rm -r -- "$$RUN_DIR" || exit 1; fi' EXIT INT TERM && \
	SOURCE_DIR="$$RUN_DIR/source" && mkdir -p "$$SOURCE_DIR" && \
	git -C "$(CURDIR)" ls-files -co --exclude-standard -z >"$$RUN_DIR/source-files.list" && \
	tar -C "$(CURDIR)" --ignore-failed-read --warning=no-failed-read -cf - --null -T "$$RUN_DIR/source-files.list" | tar -C "$$SOURCE_DIR" -xf - && \
	$(GO_DOCKER_RUN) -v "$$SOURCE_DIR:/app" casjaysdev/go:latest sh -c ' \
		go mod download && \
		go vet ./... && \
		staticcheck ./... && \
		if ls tests/*.sh >/dev/null 2>&1; then shellcheck tests/*.sh && shfmt -d -i 2 -ci tests/*.sh; fi'

# =============================================================================
# TEST - Run all tests with coverage enforcement (via Docker)
# =============================================================================
test:
	@mkdir -p $(GO_CACHE) $(GO_BUILD)
	@echo "Running lint, security, unit, and coverage checks..."
	@umask 077 && mkdir -p "$(PROJECT_TMP_DIR)/runs" && \
	RUN_DIR=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/$(INTERNAL_NAME)-XXXXXX") && \
	trap 'if [ -d "$$RUN_DIR" ]; then rm -r -- "$$RUN_DIR" || exit 1; fi' EXIT INT TERM && \
	SOURCE_DIR="$$RUN_DIR/source" && mkdir -p "$$SOURCE_DIR" && \
	mkdir -p "$$RUN_DIR/test-tmp" && \
	git -C "$(CURDIR)" ls-files -co --exclude-standard -z >"$$RUN_DIR/source-files.list" && \
	tar -C "$(CURDIR)" --ignore-failed-read --warning=no-failed-read -cf - --null -T "$$RUN_DIR/source-files.list" | tar -C "$$SOURCE_DIR" -xf - && \
	COVDIR="$$RUN_DIR/coverage" && \
	mkdir -p "$$COVDIR/data" && \
	$(GO_DOCKER_RUN) -v "$$SOURCE_DIR:/app" -v "$$RUN_DIR:$$RUN_DIR" --tmpfs "$$RUN_DIR/test-tmp:rw,exec,size=2g" -e COVDIR="$$COVDIR" -e TMPDIR="$$RUN_DIR/test-tmp" casjaysdev/go:latest sh -c ' \
		$(TRIM_GO_BUILD) && \
		go mod download && \
		go vet ./... && \
		staticcheck ./... && \
		GOMEMLIMIT=4GiB govulncheck ./... && \
		if ls tests/*.sh >/dev/null 2>&1; then shellcheck tests/*.sh && shfmt -d -i 2 -ci tests/*.sh; fi && \
		go test -p=1 -timeout 30m -cover ./... -args -test.gocoverdir="$$COVDIR/data" && \
		go tool covdata textfmt -i="$$COVDIR/data" -o="$$COVDIR/coverage.out" && \
		COVERAGE=$$(go tool cover -func="$$COVDIR/coverage.out" | grep "^total:" | awk "{print \$$3}" | sed "s/%//") && \
		echo "Coverage: $$COVERAGE%" && \
		if [ $$(echo "$$COVERAGE < 60" | bc -l) -eq 1 ]; then \
			echo "ERROR: Coverage is $$COVERAGE%, must be >= 60%"; exit 1; \
		fi && \
		echo "Tests complete - Coverage: $$COVERAGE% (>= 60% required) ✓"' && \
	cd "$(CURDIR)" && ./tests/run_tests.sh

# =============================================================================
# CLEAN - Remove build artifacts
# =============================================================================
clean:
	@if [ -d "$(BINDIR)" ]; then rm -r -- "$(BINDIR)"; fi
	@if [ -d "$(RELDIR)" ]; then rm -r -- "$(RELDIR)"; fi

# =============================================================================
# HELP - List the supported targets
# =============================================================================
help:
	@echo "Targets:"
	@echo "  build    Debug binaries for all platforms to $(BINDIR)/"
	@echo "  lint     Go and shell static checks without tests"
	@echo "  test     Lint, vulnerability scan, unit tests, then binary checks"
	@echo "  release  Production binaries, source archive, and checksums to $(RELDIR)/"
	@echo "  docker   Host-platform container image (no push)"
	@echo "  clean    Remove $(BINDIR)/ and $(RELDIR)/"
	@echo "  help     Show this list"
