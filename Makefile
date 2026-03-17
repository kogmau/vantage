.PHONY: build release test vet deps tidy clean dvwa

VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT    ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
DATE      ?= $(shell date -u +%Y-%m-%d)
LDFLAGS    = -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
BINARY     = vantage

build:
	go build -o $(BINARY) .

# Stripped, version-tagged release binary for distribution.
release:
	go build -ldflags "$(LDFLAGS) -s -w" -trimpath -o $(BINARY) .
	@echo "Built $(BINARY) $(VERSION) ($(COMMIT)) $(DATE)"

# Cross-compile release for common targets.
release-all:
	GOOS=linux   GOARCH=amd64 go build -ldflags "$(LDFLAGS) -s -w" -trimpath -o dist/$(BINARY)-linux-amd64  .
	GOOS=linux   GOARCH=arm64 go build -ldflags "$(LDFLAGS) -s -w" -trimpath -o dist/$(BINARY)-linux-arm64  .
	GOOS=darwin  GOARCH=arm64 go build -ldflags "$(LDFLAGS) -s -w" -trimpath -o dist/$(BINARY)-darwin-arm64 .
	GOOS=windows GOARCH=amd64 go build -ldflags "$(LDFLAGS) -s -w" -trimpath -o dist/$(BINARY)-windows-amd64.exe .
	@echo "Binaries written to dist/"

test:
	go test ./... -count=1

vet:
	go vet ./...

deps:
	go mod tidy

tidy: deps

clean:
	rm -f $(BINARY)
	rm -rf dist/

# Quick end-to-end dry-run — exercises full pipeline without live requests.
dryrun: build
	./$(BINARY) scan http://localhost --dry-run --verbose

# Test against DVWA running locally.
dvwa: build
	./$(BINARY) scan http://localhost --verbose

# Install to $GOPATH/bin.
install:
	go install -ldflags "$(LDFLAGS) -s -w" -trimpath .
