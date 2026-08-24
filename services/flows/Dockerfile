# SecOps AI flows worker — Node.js, zero external dependencies.
FROM node:22-alpine

WORKDIR /app
COPY package.json ./
COPY src ./src
COPY test ./test

# runtime writable dirs (compose bind-mounts override these)
RUN mkdir -p /app/logs/mcp-audit /app/reports/weekly /app/data/runtime \
 && chown -R node:node /app

USER node

ENV FLOWS_PORT=9090 \
    SECOPS_API_URL=http://api:8080

EXPOSE 9090

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:9090/healthz >/dev/null 2>&1 || exit 1

CMD ["node", "src/index.js"]
