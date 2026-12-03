FROM golang:1.26-alpine AS build
WORKDIR /src
COPY agent/go.mod agent/go.sum ./
RUN go mod download
COPY agent/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/atlas-agent ./cmd/atlas

FROM alpine:3.22
RUN apk add --no-cache curl && addgroup -S atlas && adduser -S -G atlas atlas
COPY --from=build /out/atlas-agent /usr/local/bin/atlas-agent
COPY --chown=atlas:atlas rules/published /app/rules/published
COPY --chmod=755 deploy/gateway-entrypoint.sh /usr/local/bin/atlas-gateway-start
RUN mkdir -p /tls /public /var/lib/atlas /tmp/atlas-logs && chown -R atlas:atlas /tls /public /var/lib/atlas /tmp/atlas-logs
USER atlas
EXPOSE 8888 8766
ENTRYPOINT ["/usr/local/bin/atlas-gateway-start"]
