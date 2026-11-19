FROM golang:1.26-alpine AS build
WORKDIR /src
COPY agent/go.mod agent/go.sum ./
RUN go mod download
COPY agent/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/atlas-agent ./cmd/atlas

FROM alpine:3.22
RUN addgroup -S atlas && adduser -S -G atlas atlas
COPY --from=build /out/atlas-agent /usr/local/bin/atlas-agent
COPY --chown=atlas:atlas rules/published /app/rules/published
USER atlas
EXPOSE 8765
ENTRYPOINT ["/usr/local/bin/atlas-agent"]
CMD ["serve", "--listen", "0.0.0.0:8765", "--rules", "/app/rules/published", "--management-url", "http://management:8787/api/events"]
