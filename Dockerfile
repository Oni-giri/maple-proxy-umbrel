# syntax=docker/dockerfile:1
# Builds the Go front service (cross-compiled) and the small Rust helper that
# fetches Maple's public /v1/models list over an attested Transport V2 session,
# then copies both binaries into distroless/cc-debian12:nonroot (glibc + CA
# certificates, no shell).
ARG GO_IMAGE=golang:1.24.7-alpine@sha256:fc2cff6625f3c1c92e6c85938ac5bd09034ad0d4bc2dfb08278020b68540dbb5
ARG RUST_IMAGE=rust:1.89-slim-bookworm@sha256:d7fc7de78bb8c1469933aeecbf801314d30d7d6e9f0578bba4cfa285bfa37fe6
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS go-build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY ui ./ui
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/maple-proxy-umbrel .

FROM ${RUST_IMAGE} AS rust-build
WORKDIR /src/maple-models
COPY maple-models/Cargo.toml maple-models/Cargo.lock ./
COPY maple-models/src ./src
RUN cargo build --locked --release --bin maple-models \
    && cp target/release/maple-models /out-maple-models

FROM ${RUNTIME_IMAGE}
COPY --from=go-build /out/maple-proxy-umbrel /maple-proxy-umbrel
COPY --from=rust-build /out-maple-models /maple-models
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --retries=5 CMD ["/maple-proxy-umbrel", "healthcheck"]
ENTRYPOINT ["/maple-proxy-umbrel"]
