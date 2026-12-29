FROM node:26-alpine AS browser-build
WORKDIR /browser-extension
COPY browser-extension/package.json browser-extension/package-lock.json ./
RUN npm ci
COPY browser-extension/ ./
RUN npm run build

FROM node:26-alpine AS build
WORKDIR /app/management
COPY management/package.json management/package-lock.json ./
RUN npm ci
COPY management/ ./
RUN npm run build

FROM node:26-alpine
ENV NODE_ENV=production \
    THEMIS_MANAGEMENT_HOST=0.0.0.0 \
    THEMIS_DATA_DIR=/data
WORKDIR /app
COPY management/package.json management/package-lock.json ./
# persistence.mjs imports pg and the S3 client at startup, even when the
# optional store is disabled. Install only the production runtime dependencies.
RUN npm ci --omit=dev && npm cache clean --force
RUN addgroup -S themis && adduser -S -G themis themis \
    && mkdir -p /data /public-keys /downloads /semantic-keys && chown themis:themis /data /public-keys /downloads /semantic-keys
COPY --from=build --chown=themis:themis /app/management/dist ./dist
COPY --chown=themis:themis management/server ./server
COPY --chown=themis:themis skills /skills
COPY --chown=themis:themis schemas/observability/v1 /schemas/observability/v1
COPY --chown=themis:themis schemas/observability/v2 /schemas/observability/v2
COPY --chown=themis:themis agent/themis/presidio-entities.json ./server/presidio-entities.json
COPY --from=browser-build --chown=themis:themis /browser-extension/manifest.json /browser-extension/manifest.json
COPY --from=browser-build --chown=themis:themis /browser-extension/dist /browser-extension/dist
COPY --from=browser-build --chown=themis:themis /browser-extension/assets /browser-extension/assets
COPY --from=browser-build --chown=themis:themis /browser-extension/navigation-gate.html /browser-extension/navigation-gate.css /browser-extension/
USER themis
EXPOSE 8787
VOLUME ["/data"]
CMD ["node", "server/index.mjs"]
