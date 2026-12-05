# ---- build stage: install, test, build. Any failing RUN aborts the image build. ----
FROM oven/bun:1.4.5 AS build

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends util-linux \
    && rm -rf /var/lib/apt/lists/*

# Node runs the test suite (node --test, native .ts type stripping for server.ts).
COPY --from=node:24-slim /usr/local/bin/node /usr/local/bin/node

COPY package.json bun.lock ./
RUN bun install --frozen-lockfile

COPY . .

# Gate 1: tests. No production secrets are passed; tests use synthetic fixtures and temp dirs.
RUN node --import tsx --test tests/*.test.mjs

# Gate 2: application build.
RUN bun run build

# ---- production stage: runtime dependencies + built output only ----
FROM oven/bun:1.4.5 AS production

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends util-linux \
    && rm -rf /var/lib/apt/lists/*

COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production

COPY --from=build /app/dist ./dist
COPY --from=build /app/server.ts ./server.ts
COPY --from=build /app/server ./server
COPY --from=build /app/src ./src
COPY --from=build /app/public ./public
COPY --from=build /app/index.html /app/vite.config.ts /app/tsconfig.json ./

ENV NODE_ENV=production
ENV PORT=3000
ENV FX1_DATA_DIR=/data

RUN mkdir -p /data && chmod 700 /data

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD bun -e "fetch('http://127.0.0.1:3000/livez').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["bun", "run", "server.ts"]
