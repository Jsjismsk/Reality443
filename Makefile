GO ?= /Users/zhangqintao/.local/share/mise/installs/go/1.26.4/bin/go
ifeq ($(wildcard $(GO)),)
GO := go
endif

.PHONY: all web build build-linux cli test clean

all: web build cli test

web:
	cd web && npm run build

build: web
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o bin/r4-controller ./cmd/r4-controller
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o bin/r4-agent ./cmd/r4-agent

build-linux: web
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags="-s -w" -o bin/r4-controller-linux-amd64 ./cmd/r4-controller
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags="-s -w" -o bin/r4-agent-linux-amd64 ./cmd/r4-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags="-s -w" -o bin/r4-controller-linux-arm64 ./cmd/r4-controller
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags="-s -w" -o bin/r4-agent-linux-arm64 ./cmd/r4-agent

cli:
	python3 tools/build.py

test:
	python3 -m unittest discover -s tests -v
	$(GO) test -v ./internal/...

clean:
	rm -rf bin web/dist
