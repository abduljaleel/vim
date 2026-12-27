# VIM — Vulnerability Inheritance Map
# Developer makefile

BIN ?= bin

.PHONY: help build test fmt vet lint check security-scan clean dev-up dev-down dev-logs dev-reset

# Default target
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

## --- Go ---

build: ## Build vim-cli into bin/
	go build -o $(BIN)/vim-cli ./cmd/vim-cli

test: ## Run Go tests with the race detector and coverage
	go test -race -coverprofile=coverage.out -covermode=atomic ./...

# The demo corpus is left out on purpose: reformatting it would change the
# file hashes and distances the demo and docs rely on.
fmt: ## Format Go code
	gofmt -s -w *.go cmd pkg

vet: ## Run go vet
	go vet ./...

lint: ## Run linters (needs golangci-lint)
	golangci-lint run ./...

## --- Quality ---

check: fmt vet lint test ## Run all pre-commit checks

security-scan: ## Run security scans (needs osv-scanner, trivy and gitleaks)
	osv-scanner scan source --lockfile=go.mod
	trivy fs --scanners vuln,misconfig,secret .
	gitleaks detect --source . --verbose

## --- Infrastructure for the planned storage backend (nothing uses it yet) ---

dev-up: ## Start the planned backend's databases locally
	docker compose -f deploy/docker/docker-compose.yml up -d

dev-down: ## Stop the local databases
	docker compose -f deploy/docker/docker-compose.yml down

dev-logs: ## Tail logs from the local databases
	docker compose -f deploy/docker/docker-compose.yml logs -f

dev-reset: ## Stop the local databases and delete their data
	docker compose -f deploy/docker/docker-compose.yml down -v

## --- Release ---

clean: ## Clean build artifacts
	rm -rf bin/ coverage.out coverage.html
