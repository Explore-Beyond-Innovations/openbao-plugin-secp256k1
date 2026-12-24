# Builds and tests run in the pinned Go image (see Dockerfile) for reproducible results.
GO_IMAGE ?= golang:1.26.12-alpine3.24@sha256:331a6c8bb44067c328e5bf9b1dece056b1583432ece8f14fd160166c12fc98ef
GOVULNCHECK ?= golang.org/x/vuln/cmd/govulncheck@v1.9.0
STATICCHECK ?= honnef.co/go/tools/cmd/staticcheck@2026.2.2
GOSEC ?= github.com/securego/gosec/v2/cmd/gosec@v2.31.0
RUN = docker run --rm --network none -v "$(CURDIR):/src" -w /src -e GOTOOLCHAIN=local -e GOFLAGS=-mod=vendor -e CGO_ENABLED=0 $(GO_IMAGE)
# Updating dependencies needs the network and re-vendors: review the vendor/ diff.
deps:
	docker run --rm -v "$(CURDIR):/src" -w /src -e GOTOOLCHAIN=local $(GO_IMAGE) sh -c 'go mod tidy && go mod verify && go mod vendor'

.PHONY: deps test vuln build image sha256 repro live up down audit
test:
	$(RUN) sh -c 'test -z "$$(gofmt -l main.go backend)" && go vet ./... && go test -count=1 ./...'
vuln:
	docker run --rm -v "$(CURDIR):/src" -w /src -e GOTOOLCHAIN=local $(GO_IMAGE) go run $(GOVULNCHECK) ./...
build:
	docker build --target export --output type=local,dest=dist .
image:
	docker build -t openbao-plugin-secp256k1:dev .
sha256: build
	cd dist && sha256sum secp256k1 2>/dev/null || shasum -a 256 secp256k1
# Builds twice with no cache and fails if the two sha256 values differ.
repro:
	sh scripts/repro-check.sh
# Runs the built plugin in a real OpenBao and signs for Anvil. Needs `make build` and `npm ci` in test/live.
live:
	sh test/live/run.sh
# The same stack as `live`, left running to try by hand; `down` removes it.
up:
	sh test/live/run.sh up
down:
	sh test/live/run.sh down
# Static analysis of our own code: staticcheck and gosec (security rules). Needs the network for the tools.
audit:
	docker run --rm -v "$(CURDIR):/src" -w /src -e GOTOOLCHAIN=local -e CGO_ENABLED=0 $(GO_IMAGE) sh -c \
	  'go install $(STATICCHECK) && go install $(GOSEC) && export GOFLAGS=-mod=vendor && staticcheck ./... && gosec -quiet -exclude-dir=vendor -exclude-dir=test ./...'
