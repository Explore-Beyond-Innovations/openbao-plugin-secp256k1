# syntax=docker/dockerfile:1.10
# Reproducible, offline build of the plugin binary: pinned toolchain, vendored modules
# (checked against go.sum by `go mod vendor`), no network during the build, -trimpath and
# an empty build id. The same commit gives the same sha256, which is what OpenBao registers.
ARG GO_IMAGE=golang:1.26.12-alpine3.24@sha256:331a6c8bb44067c328e5bf9b1dece056b1583432ece8f14fd160166c12fc98ef
ARG RUNTIME_IMAGE=alpine:3.24.2@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6

FROM ${GO_IMAGE} AS build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS="-mod=vendor -trimpath" GOPROXY=off
WORKDIR /src
COPY . .
RUN --network=none test -z "$(gofmt -l main.go backend)" && go vet ./... && go test -count=1 ./... \
 && go build -ldflags="-s -w -buildid=" -o /out/secp256k1 . \
 && sha256sum /out/secp256k1 | cut -d' ' -f1 > /out/secp256k1.sha256

FROM scratch AS export
COPY --from=build /out/ /

# Init-container image: copies the binary into OpenBao's plugin_directory after checking
# the sha256 pinned by the operator (PLUGIN_SHA256).
FROM ${RUNTIME_IMAGE}
RUN adduser -D -u 65532 plugin
COPY --from=build /out/secp256k1 /out/secp256k1.sha256 /plugin/
COPY LICENSE NOTICE /plugin/
USER 65532
ENTRYPOINT ["/bin/sh", "-c", "set -eu; test \"$(sha256sum /plugin/secp256k1 | cut -d' ' -f1)\" = \"${PLUGIN_SHA256:?set PLUGIN_SHA256}\"; cp /plugin/secp256k1 \"${PLUGIN_DIR:-/openbao/plugins}/secp256k1\"; echo installed secp256k1"]
