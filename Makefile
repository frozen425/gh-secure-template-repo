BINARY := bin/gh-secure
MODULE := github.com/frozen425/gh-secure-template-repo
GOLANGCI_LINT_VERSION := v2.15.0
GOVULNCHECK_VERSION := v1.10.0

# Safely single-quote user-supplied CLI arguments so shell metacharacters cannot expand.
sq = '$(subst ','\'',$(1))'

.PHONY: build test vet lint vulncheck check clean run login logout help

## build: Compile the binary
build:
	@mkdir -p bin
	go build -trimpath -o $(BINARY) ./

## test: Run all tests with race detector and coverage
test:
	go test -race -cover -count=1 ./...

## vet: Run go vet
vet:
	go vet ./...

## lint: Run go vet + golangci-lint (PATH, GOPATH/bin, or pinned go run fallback)
lint: vet
	@GOPATH_BIN="$$(go env GOPATH)/bin"; \
	if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	elif [ -x "$$GOPATH_BIN/golangci-lint" ]; then \
		"$$GOPATH_BIN/golangci-lint" run ./...; \
	else \
		go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...; \
	fi

## vulncheck: Scan Go dependencies and call graph for known vulnerabilities
vulncheck:
	@GOPATH_BIN="$$(go env GOPATH)/bin"; \
	if command -v govulncheck >/dev/null 2>&1; then \
		govulncheck ./...; \
	elif [ -x "$$GOPATH_BIN/govulncheck" ]; then \
		"$$GOPATH_BIN/govulncheck" ./...; \
	else \
		go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...; \
	fi

## check: Run full verification suite (verify, lint, race tests, vulncheck, build)
check:
	go mod verify
	$(MAKE) lint
	$(MAKE) test
	$(MAKE) vulncheck
	$(MAKE) build

## clean: Remove build and coverage artifacts
clean:
	rm -rf bin coverage.out

## run: Build and run an assess scan (requires OWNER and NAME, e.g. make run OWNER=frozen425 NAME=gh-secure-template-repo)
run: build
	@test -n $(call sq,$(OWNER)) || { echo "Error: OWNER is required (e.g. make run OWNER=frozen425 NAME=gh-secure-template-repo)" >&2; exit 2; }
	@test -n $(call sq,$(NAME)) || { echo "Error: NAME is required (e.g. make run OWNER=frozen425 NAME=gh-secure-template-repo)" >&2; exit 2; }
	./$(BINARY) --owner $(call sq,$(OWNER)) --name $(call sq,$(NAME))

## login: Authenticate via OAuth device flow (requires CLIENT_ID)
login: build
	@test -n $(call sq,$(CLIENT_ID)) || { echo "Error: CLIENT_ID is required (e.g. make login CLIENT_ID=Iv1.xxx)" >&2; exit 2; }
	./$(BINARY) --login --client-id $(call sq,$(CLIENT_ID))

## logout: Clear cached auth token
logout: build
	./$(BINARY) --logout

## help: Show this help
help:
	@grep -E '^## ' Makefile | sed 's/## //' | column -t -s ':'
