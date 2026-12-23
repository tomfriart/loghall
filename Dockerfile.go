# The build stage runs on the builder's own platform and cross-compiles for
# the target (CGO is off), so multi-platform images need no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-bookworm AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go/go.mod go/go.sum ./
COPY go/*.go ./
RUN go mod download
# Stamp build number (epoch seconds) + build datetime into the binary.
# Lives with the build step so any source change also refreshes the stamp.
RUN BN=$(date -u +%s) && BD=$(date -u +%Y-%m-%dT%H:%M:%SZ) && \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build \
      -ldflags="-s -w -X main.BUILD_NUM=${BN} -X main.BUILD_DATE=${BD}" \
      -o /loghall .
COPY cmd/healthcheck/ /src/cmd/healthcheck/
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -ldflags="-s -w" -o /healthcheck ./cmd/healthcheck/

FROM debian:bookworm-slim
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /loghall /loghall
COPY --from=build /healthcheck /healthcheck
COPY static/ /static/
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/healthcheck"]
LABEL org.opencontainers.image.title="loghall" \
      org.opencontainers.image.description="Syslog server with web UI, alerting, and forwarding" \
      org.opencontainers.image.source="https://github.com/tomfriart/loghall" \
      org.opencontainers.image.url="https://github.com/tomfriart/loghall" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="loghall" \
      org.opencontainers.image.icon="https://i.imgur.com/zmU6hdy.png" \
      net.unraid.docker.icon="https://i.imgur.com/zmU6hdy.png"
EXPOSE 5514/udp 5514/tcp 8080
# Starts as root only to give the data folder to PUID:PGID (default 99:100,
# Unraid's nobody:users), then drops to that user before opening anything,
# so a new, root-created data folder works. Ports inside the container are
# >1024, so no capabilities are needed. To never start as root, run with
# --user 99:100 and a data folder that user can write.
ENV PUID=99 PGID=100
ENTRYPOINT ["/loghall"]
