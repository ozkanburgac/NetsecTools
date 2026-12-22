# NetSec Security Suite & On-Premise Syslog SIEM Collector
FROM node:22-slim

# Install build tools required for better-sqlite3 native compilation and curl for healthchecks
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    make \
    g++ \
    curl \
    ca-certificates \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install dependencies first for optimal Docker layer caching
COPY package.json package-lock.json* ./
RUN npm ci || npm install

# Copy application source
COPY . .

# Build production Vite frontend bundle
RUN npm run build

# Ensure persistent SQLite data directory exists and is owned by non-root user
RUN mkdir -p /app/data && chown -R node:node /app

USER node

ENV NODE_ENV=production
ENV PORT=3000
ENV SYSLOG_BIND_HOST=0.0.0.0
ENV SYSLOG_UDP_PORT=1514
ENV SYSLOG_TCP_PORT=1514
ENV SYSLOG_TLS_PORT=6514

# Web UI & API (3000) + On-Premise Syslog SIEM Receivers (1514/udp, 1514/tcp, 6514/tcp TLS)
EXPOSE 3000/tcp
EXPOSE 1514/udp
EXPOSE 1514/tcp
EXPOSE 6514/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS http://localhost:3000/api/siem/syslog/status || exit 1

CMD ["npx", "tsx", "server.ts"]
