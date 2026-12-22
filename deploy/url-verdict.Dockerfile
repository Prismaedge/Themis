FROM golang:1.26-alpine AS build
WORKDIR /src
COPY agent/go.mod agent/go.sum ./
RUN go mod download
COPY agent/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/themis-url-verdict ./cmd/themis-url-verdict

FROM alpine:3.22
RUN apk add --no-cache curl && addgroup -S themis && adduser -S -G themis themis
COPY --from=build /out/themis-url-verdict /usr/local/bin/themis-url-verdict
COPY --chmod=755 deploy/url-verdict-entrypoint.sh /usr/local/bin/themis-url-verdict-start
COPY --chmod=755 deploy/url-verdict-healthcheck.sh /usr/local/bin/themis-url-verdict-healthcheck
RUN mkdir -p /data /tls && chown -R themis:themis /data
USER themis
EXPOSE 8790
ENTRYPOINT ["/usr/local/bin/themis-url-verdict-start"]
