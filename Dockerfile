# BurrowScope in a locked-down container: a static binary on an empty
# image, run as a non-root user with nothing writable. See docs/container.md
# for the run command; it publishes the port to the host's loopback only.

# golang:1.27.3-alpine, pinned by digest.
FROM golang:1.27.3-alpine@sha256:fa3d596898d9f126af7c01d14ee7597bab3f39cccf392ef36b69fe77cd681f18 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/burrowscope/burrowscope/internal/version.Version=${VERSION} -X github.com/burrowscope/burrowscope/internal/version.Commit=${COMMIT}" \
      -o /out/burrowscope ./cmd/burrowscope

FROM scratch
# CA certificates so vCenters with a publicly trusted certificate verify;
# self-signed ones are pinned in the app as usual.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/burrowscope /burrowscope
USER 65532:65532
# Opts in to -container (see app/app.go). Run with -p 127.0.0.1:…, never
# with --network host: container mode listens on every interface it sees.
ENV BURROWSCOPE_CONTAINER=1
EXPOSE 7600
ENTRYPOINT ["/burrowscope", "-container"]
