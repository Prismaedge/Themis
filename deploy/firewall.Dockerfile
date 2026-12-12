FROM golang:1.26-alpine AS build
WORKDIR /src
COPY agent/go.mod agent/go.sum ./
RUN go mod download
COPY agent/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/themis-agent ./cmd/themis-firewall

FROM alpine:3.22
RUN addgroup -S themis && adduser -S -G themis themis && mkdir -p /var/lib/themis && chown themis:themis /var/lib/themis
COPY --from=build /out/themis-agent /usr/local/bin/themis-agent
COPY --chown=themis:themis rules/published /app/rules/published
COPY --chmod=755 deploy/firewall-entrypoint.sh /usr/local/bin/themis-firewall-start
USER themis
EXPOSE 8765
ENTRYPOINT ["/usr/local/bin/themis-firewall-start"]
CMD []
