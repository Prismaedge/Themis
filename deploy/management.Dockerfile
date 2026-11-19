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
RUN addgroup -S atlas && adduser -S -G atlas atlas \
    && mkdir /data && chown atlas:atlas /data
COPY --from=build --chown=atlas:atlas /app/management/dist ./dist
COPY --chown=atlas:atlas management/server ./server
USER atlas
EXPOSE 8787
VOLUME ["/data"]
CMD ["node", "server/index.mjs"]
