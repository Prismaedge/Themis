FROM node:24-alpine AS build
WORKDIR /app/management
COPY management/package.json management/package-lock.json ./
RUN npm ci
COPY management/ ./
RUN npm run build

FROM node:24-alpine
ENV NODE_ENV=production \
    ATLAS_MANAGEMENT_HOST=0.0.0.0 \
    ATLAS_DATA_DIR=/data
WORKDIR /app
COPY management/package.json management/package-lock.json ./
# persistence.mjs imports pg and the S3 client at startup, even when the
# optional store is disabled. Install only the production runtime dependencies.
RUN npm ci --omit=dev && npm cache clean --force
RUN addgroup -S atlas && adduser -S -G atlas atlas \
    && mkdir -p /data /public-keys /downloads && chown atlas:atlas /data /public-keys /downloads
COPY --from=build --chown=atlas:atlas /app/management/dist ./dist
COPY --chown=atlas:atlas management/server ./server
COPY --chown=atlas:atlas agent/atlas/presidio-entities.json ./server/presidio-entities.json
USER atlas
EXPOSE 8787
VOLUME ["/data"]
CMD ["node", "server/index.mjs"]
