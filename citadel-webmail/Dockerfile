# syntax=docker/dockerfile:1.7

FROM node:20-alpine AS dependencies
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

FROM node:20-alpine AS runtime
RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx \
    && addgroup -g 10001 -S cyrus \
    && adduser -S -D -H -u 10001 -G cyrus cyrus

ENV NODE_ENV=production \
    PORT=3000 \
    NPM_CONFIG_UPDATE_NOTIFIER=false

WORKDIR /app

COPY --from=dependencies --chown=cyrus:cyrus /app/node_modules ./node_modules
COPY --chown=cyrus:cyrus package.json ./
COPY --chown=cyrus:cyrus src ./src
COPY --chown=cyrus:cyrus public ./public

USER 10001:10001
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
  CMD wget -q -O- http://127.0.0.1:3000/health >/dev/null || exit 1

STOPSIGNAL SIGTERM
CMD ["node", "src/server.js"]
