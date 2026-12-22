FROM node:22-alpine

WORKDIR /srv/mirror
COPY server.mjs ./server.mjs

RUN mkdir -p /data/bundles && chown -R node:node /srv/mirror /data/bundles
USER node

ENV PORT=8088
EXPOSE 8088/tcp

CMD ["node", "server.mjs"]
