# syntax=docker/dockerfile:1
# Cross-compiles on the build platform (no QEMU), then copies one static
# binary into distroless/static, which has CA certificates and no shell.
ARG GO_IMAGE=golang:1.24.7-alpine@sha256:fc2cff6625f3c1c92e6c85938ac5bd09034ad0d4bc2dfb08278020b68540dbb5
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY ui ./ui
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/maple-proxy-umbrel .

FROM ${RUNTIME_IMAGE}
COPY --from=build /out/maple-proxy-umbrel /maple-proxy-umbrel
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --retries=5 CMD ["/maple-proxy-umbrel", "healthcheck"]
ENTRYPOINT ["/maple-proxy-umbrel"]
