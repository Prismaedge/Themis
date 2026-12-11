FROM golang:1.26-alpine AS build
WORKDIR /src
COPY agent/go.mod agent/go.sum ./
RUN go mod download
COPY agent/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/themis-agent ./cmd/themis

FROM alpine:3.22
RUN apk add --no-cache curl && addgroup -S themis && adduser -S -G themis themis
COPY --from=build /out/themis-agent /usr/local/bin/themis-agent
COPY --chown=themis:themis rules/published /app/rules/published
COPY --chmod=755 deploy/gateway-entrypoint.sh /usr/local/bin/themis-gateway-start
RUN mkdir -p /tls /public /var/lib/themis /tmp/themis-logs && chown -R themis:themis /tls /public /var/lib/themis /tmp/themis-logs
USER themis
EXPOSE 8888 8766
ENTRYPOINT ["/usr/local/bin/themis-gateway-start"]
