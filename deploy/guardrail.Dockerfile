FROM golang:1.26-alpine AS build
WORKDIR /src
COPY agent/go.mod agent/go.sum ./
RUN go mod download
COPY agent/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/themis-guardrail ./cmd/themis-guardrail

FROM alpine:3.22
RUN addgroup -S themis && adduser -S -G themis themis
COPY --from=build /out/themis-guardrail /usr/local/bin/themis-guardrail
COPY --chown=themis:themis rules/published /app/rules/published
USER themis
ENV THEMIS_RULES_DIR=/tmp/themis-rules
EXPOSE 9080
CMD ["sh", "-c", "mkdir -p /tmp/themis-rules && cp -R /app/rules/published/. /tmp/themis-rules/ && exec /usr/local/bin/themis-guardrail"]
