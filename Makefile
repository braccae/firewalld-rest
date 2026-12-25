SHELL := /bin/bash

GO ?= go
BIN ?= bin/firewalld-dbus-rest

.PHONY: build test lint fmt smoke clean

build:
	mkdir -p $(dir $(BIN))
	$(GO) build -trimpath -ldflags="-s -w" -o $(BIN) ./cmd/firewalld-dbus-rest

test:
	$(GO) test ./...

lint:
	test -z "$$(gofmt -l cmd internal)"
	$(GO) vet ./...

fmt:
	gofmt -w cmd internal

smoke: build
	sudo ./scripts/smoke-test.sh

clean:
	rm -rf bin
