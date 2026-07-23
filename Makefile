# maSSO developer tasks.
# `make help` lists targets. CI should run at least `make check`.

BINARY := masso
PKG    := ./...

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

.PHONY: build
build: ## Compile the maSSO binary
	go build -o $(BINARY) .

.PHONY: fmt
fmt: ## Format all Go code
	gofmt -w .

.PHONY: fmt-check
fmt-check: ## Fail if any Go file is not gofmt-clean
	@out=$$(gofmt -l main.go dashboard storage interceptor oidcmeta scim samlx); \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

.PHONY: vet
vet: ## Run go vet
	go vet $(PKG)

.PHONY: test
test: ## Run the fast, hermetic unit + functional test suite
	go test $(PKG)

.PHONY: test-v
test-v: ## Run the test suite verbosely
	go test -v $(PKG)

.PHONY: test-race
test-race: ## Run tests under the race detector (requires CGO + a C compiler)
	CGO_ENABLED=1 go test -race $(PKG)

.PHONY: test-e2e
test-e2e: build ## Run end-to-end tests against the compiled binary (spawns real servers)
	go test -tags e2e -run TestE2E -v -timeout 300s .

.PHONY: check
check: fmt-check vet test ## Pre-commit gate: format check, vet, and tests

.PHONY: clean
clean: ## Remove build artifacts
	rm -f $(BINARY)
