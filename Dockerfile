# BurrowScope in a locked-down container: a static binary on an empty
# image, run as a non-root user with nothing writable. See docs/container.md
# for the run command; it publishes the port to the host's loopback only.

# golang:1.27.5-alpine, pinned by digest. It runs on the build machine's
# platform and cross-compiles for the target, so the Arm image (make
# docker-images) needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/burrowscope/burrowscope/internal/version.Version=${VERSION} -X github.com/burrowscope/burrowscope/internal/version.Commit=${COMMIT}" \
      -o /out/burrowscope ./cmd/burrowscope

FROM scratch
ARG VERSION=dev
ARG COMMIT=unknown
LABEL org.opencontainers.image.title="BurrowScope" \
      org.opencontainers.image.description="Read-only vSphere inventory and health, in your browser" \
      org.opencontainers.image.source="https://github.com/burrowscope/burrowscope" \
      org.opencontainers.image.licenses="FSL-1.1-ALv2" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}"
# CA certificates so vCenters with a publicly trusted certificate verify;
# self-signed ones are pinned in the app as usual.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/burrowscope /burrowscope
# The licenses of what the image holds: BurrowScope's, the software built
# into it (also burrowscope -notices) and the CA certificates' (MPL-2.0).
COPY LICENSE.md notices/THIRD_PARTY_NOTICES.txt packaging/licenses/MPL-2.0.txt packaging/licenses/ca-certificates.txt /licenses/
USER 65532:65532
# Opts in to -container (see app/app.go). Run with -p 127.0.0.1:…, never
# with --network host: container mode listens on every interface it sees.
ENV BURROWSCOPE_CONTAINER=1
EXPOSE 7600
ENTRYPOINT ["/burrowscope", "-container"]
