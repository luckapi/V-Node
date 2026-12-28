VERSION ?= $(shell cat VERSION)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.buildTime=$(BUILD_TIME) -X main.commit=$(or $(COMMIT),unknown)
NODE_TAGS := with_quic with_utls with_wireguard with_acme with_clash_api
REQUIRED_NODE_TAGS := $(NODE_TAGS)
BUILD_DIR ?= .
KERNEL_TEST_PACKAGES := github.com/sagernet/sing-box/adapter github.com/xtls/xray-core/features/bandwidth github.com/xtls/xray-core/app/dispatcher github.com/xtls/xray-core/common/mux github.com/ohmycggk/nowhere-go/wire github.com/ohmycggk/nowhere-go/dgram github.com/ohmycggk/nowhere-go/morph
KERNEL_TEST_PACKAGES += github.com/SUDOKU-ASCII/sudoku/apis github.com/SUDOKU-ASCII/sudoku/internal/tunnel github.com/SUDOKU-ASCII/sudoku/pkg/obfs/sudoku

.PHONY: deps build clean test docker install build-linux build-linux-arm64 build-all

deps:
	GO111MODULE=off go run scripts/prepare-kernels.go

# Build for current platform
build: deps
	go build -ldflags "$(LDFLAGS)" -tags "$(NODE_TAGS)" -o vnode ./cmd/vnode
	sh scripts/check-node-build-tags.sh vnode $(REQUIRED_NODE_TAGS)
	go build -ldflags "$(LDFLAGS)" -o vctl ./cmd/vctl

# Build for Linux amd64
build-linux: deps
	mkdir -p "$(BUILD_DIR)"
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -tags "$(NODE_TAGS)" -o "$(BUILD_DIR)/vnode-linux-amd64" ./cmd/vnode
	sh scripts/check-node-build-tags.sh "$(BUILD_DIR)/vnode-linux-amd64" $(REQUIRED_NODE_TAGS)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o "$(BUILD_DIR)/vctl-linux-amd64" ./cmd/vctl

# Build for Linux arm64
build-linux-arm64: deps
	mkdir -p "$(BUILD_DIR)"
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -tags "$(NODE_TAGS)" -o "$(BUILD_DIR)/vnode-linux-arm64" ./cmd/vnode
	sh scripts/check-node-build-tags.sh "$(BUILD_DIR)/vnode-linux-arm64" $(REQUIRED_NODE_TAGS)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o "$(BUILD_DIR)/vctl-linux-arm64" ./cmd/vctl

# Build all platforms
build-all: build-linux build-linux-arm64

# Run tests
test: deps
	go test -v -race -count=1 -tags "$(NODE_TAGS)" ./internal/... ./cmd/... ./pkg/... $(KERNEL_TEST_PACKAGES)

# Clean build artifacts
clean:
	rm -f vnode vctl vnode-linux-* vctl-linux-*

# Build Docker image
docker:
	docker build -t vnode:$(VERSION) -t vnode:latest .

install: build
	sudo bash install.sh --binary ./vnode --vctl-binary ./vctl $(INSTALL_ARGS)
