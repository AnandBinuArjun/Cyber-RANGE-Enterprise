FROM node:22-alpine

WORKDIR /app

RUN addgroup -S cyberrange && adduser -S cyberrange -G cyberrange

COPY package.json /app/package.json
COPY public /app/public
COPY src /app/src
COPY server.mjs /app/server.mjs

USER cyberrange

EXPOSE 3000

HEALTHCHECK --interval=15s --timeout=5s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:3000/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "server.mjs"]
