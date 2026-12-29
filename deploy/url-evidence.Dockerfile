FROM golang:1.26-alpine AS build
WORKDIR /src
COPY agent/go.mod agent/go.sum ./
RUN go mod download
COPY agent/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/themis-url-evidence ./cmd/themis-url-evidence

FROM alpine:3.22
RUN apk add --no-cache curl && addgroup -S themis && adduser -S -G themis themis
COPY --from=build /out/themis-url-evidence /usr/local/bin/themis-url-evidence
COPY --chmod=755 deploy/url-evidence-entrypoint.sh /usr/local/bin/themis-url-evidence-start
COPY --chmod=755 deploy/url-evidence-healthcheck.sh /usr/local/bin/themis-url-evidence-healthcheck
RUN mkdir -p /tls && chown -R themis:themis /tls
USER themis
EXPOSE 8791
ENTRYPOINT ["/usr/local/bin/themis-url-evidence-start"]
