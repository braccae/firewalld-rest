SHELL := /bin/bash

GO ?= go
BIN ?= bin/firewalld-dbus-rest
MCP_VENV ?= .venv-mcp
MCP_PYTEST := $(abspath $(MCP_VENV))/bin/pytest

.PHONY: build test test-go test-mcp lint fmt smoke container clean

build:
	mkdir -p $(dir $(BIN))
	$(GO) build -trimpath -ldflags="-s -w" -o $(BIN) ./cmd/firewalld-dbus-rest

test: test-go test-mcp

test-go:
	$(GO) test ./...

$(MCP_PYTEST): mcp/requirements.lock mcp/pyproject.toml
	python3 -m venv $(MCP_VENV)
	$(MCP_VENV)/bin/pip install --upgrade pip
	$(MCP_VENV)/bin/pip install -r mcp/requirements.lock pytest
	touch $(MCP_PYTEST)

test-mcp: $(MCP_PYTEST)
	cd mcp && $(MCP_PYTEST) -q

lint:
	test -z "$$(gofmt -l cmd internal)"
	$(GO) vet ./...

fmt:
	gofmt -w cmd internal

smoke: build
	sudo ./scripts/smoke-test.sh

container:
	podman build -f mcp/Containerfile -t localhost/firewalld-rest-mcp:latest mcp

clean:
	rm -rf bin .venv-mcp
	find . -type d \( -name __pycache__ -o -name .pytest_cache \) -prune -exec rm -rf {} +
