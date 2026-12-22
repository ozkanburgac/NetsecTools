# NetSec Enterprise Hybrid Security Testing & On-Premise SIEM Collector
FROM node:22-slim

# Install build tools for better-sqlite3, healthcheck curl, and containerized network audit utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    make \
    g++ \
    curl \
    ca-certificates \
    openssl \
    nmap \
    tcpdump \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install dependencies first for optimal Docker layer caching
COPY package.json package-lock.json* ./
RUN npm ci || npm install

# Copy application source
COPY . .

# Build production Vite frontend bundle
RUN npm run build

# Ensure persistent SQLite data and TLS cert directories exist and are owned by non-root user
RUN mkdir -p /app/data /app/certs && chown -R node:node /app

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
