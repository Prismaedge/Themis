FROM golang:1.26-alpine AS build
WORKDIR /src
COPY agent/go.mod agent/go.sum ./
RUN go mod download
COPY agent/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/atlas-guardrail ./cmd/atlas-guardrail

FROM alpine:3.22
RUN addgroup -S atlas && adduser -S -G atlas atlas
COPY --from=build /out/atlas-guardrail /usr/local/bin/atlas-guardrail
COPY --chown=atlas:atlas rules/published /app/rules/published
USER atlas
ENV ATLAS_RULES_DIR=/tmp/atlas-rules
EXPOSE 9080
CMD ["sh", "-c", "mkdir -p /tmp/atlas-rules && cp -R /app/rules/published/. /tmp/atlas-rules/ && exec /usr/local/bin/atlas-guardrail"]
