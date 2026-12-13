FROM node:26-alpine
ENV NODE_ENV=production
WORKDIR /app
RUN addgroup -S themis && adduser -S -G themis themis
COPY --chmod=0644 management/server/edge.mjs ./edge.mjs
COPY --chmod=0644 management/server/edge-healthcheck.mjs ./edge-healthcheck.mjs
USER themis
EXPOSE 8443
CMD ["node", "edge.mjs"]
