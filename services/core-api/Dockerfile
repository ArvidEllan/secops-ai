# SecOps AI core API — Go, single static binary.
# Build:  docker build -t secops-core-api -f services/core-api/Dockerfile .
# Run:    docker run -p 8080:8080 secops-core-api   (mount data/, logs/, apps/ or bake them)

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/core-api ./cmd/server

FROM alpine:3.20
RUN apk add --no-cache ca-certificates wget \
 && addgroup -g 10001 secops && adduser -u 10001 -G secops -D -H secops

WORKDIR /app
COPY --from=build /out/core-api /app/core-api

# Bake defaults so the image also runs standalone; compose overrides with bind mounts.
COPY apps    /app/apps
COPY context /app/context
COPY data    /app/data

RUN mkdir -p /app/logs/mcp-audit /app/reports/weekly /app/data/runtime \
 && chown -R secops:secops /app

USER secops

ENV SECOPS_BIND=0.0.0.0 \
    SECOPS_HTTP_PORT=8080

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/api/health >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/app/core-api"]
