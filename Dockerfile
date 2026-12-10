# syntax=docker/dockerfile:1
#
# Static, non-root image. The binary needs no capabilities, no shell and
# no writable filesystem: run it with --cap-drop=ALL --read-only.

# Build on the native platform and cross-compile for the target one, so
# multi-arch builds (buildx --platform linux/amd64,linux/arm64) are fast.
FROM --platform=$BUILDPLATFORM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS build
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=
ARG DATE=
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" -o /out/reachable ./cmd/reachable

FROM gcr.io/distroless/static-debian12:nonroot
ARG VERSION=dev
LABEL org.opencontainers.image.title="reachable" \
      org.opencontainers.image.description="Read-only scanner: what can an attacker reach from this pod, container or VM?" \
      org.opencontainers.image.source="https://github.com/shipnines/reachable" \
      org.opencontainers.image.licenses="FSL-1.1-ALv2" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/reachable /reachable
USER 65532:65532
ENTRYPOINT ["/reachable"]
CMD ["scan"]
