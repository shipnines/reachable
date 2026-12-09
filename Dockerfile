FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/reachable ./cmd/reachable

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/reachable /reachable
USER 65532:65532
ENTRYPOINT ["/reachable"]
CMD ["scan"]
