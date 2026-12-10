VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse HEAD 2>/dev/null)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS  = -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
IMAGE   ?= ghcr.io/shipnines/reachable:$(VERSION)

.PHONY: build test lint docs snapshot image image-test image-multiarch clean lab lab-down

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/reachable ./cmd/reachable

test:
	go test -race ./...

# Regenerate the check catalog; TestChecksDocUpToDate fails when it is stale.
docs:
	go run ./cmd/reachable list --format md > docs/checks.md

lint:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "gofmt needed" && exit 1)
	go vet ./...

PLATFORMS ?= linux/amd64,linux/arm64

image:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) -t $(IMAGE) .

# Multi-arch build with buildx (no push; add --push in the release pipeline).
image-multiarch:
	docker buildx build --platform $(PLATFORMS) --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) -t $(IMAGE) .

# Prove the image runs with no capabilities, no privilege escalation, a
# read-only root filesystem and an arbitrary non-root UID.
image-test: image
	docker run --rm --cap-drop=ALL --security-opt no-new-privileges --read-only --user 65532:65532 $(IMAGE) version
	docker run --rm --cap-drop=ALL --security-opt no-new-privileges --read-only --user 12345:12345 --network none $(IMAGE) scan --no-network --format json > /dev/null

# Local dry run of the release (needs goreleaser v2); publishes nothing.
snapshot:
	goreleaser release --snapshot --clean --skip=publish

# Demo lab: misconfigured services + the scanner on one Compose network.
# Writes lab/out/report.json and checks it against lab/expected.json. The
# scanner is built in its own step and run with quiet progress: its stdout
# is the report, so no build or Compose output may reach it.
LAB = docker compose -f lab/docker-compose.yml

lab:
	$(LAB) up -d --wait redis postgres mongo grafana ollama
	$(LAB) --profile scan build scanner
	mkdir -p lab/out
	$(LAB) --progress quiet run --rm -T --no-deps scanner > lab/out/report.json
	go run ./lab/check lab/expected.json lab/out/report.json

lab-down:
	$(LAB) down -v --remove-orphans

clean:
	rm -rf bin dist lab/out
