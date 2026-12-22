FROM node:22-alpine

WORKDIR /srv/mirror
COPY server.mjs ./server.mjs

USER node
ENV PORT=8085
EXPOSE 8085/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8085/health || exit 1

CMD ["node", "server.mjs"]
