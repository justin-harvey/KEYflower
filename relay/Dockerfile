FROM node:24-alpine

WORKDIR /app

COPY package.json ./
COPY cli.mjs keyflower.mjs ratchet.mjs session.mjs living.mjs storage.mjs migration.mjs garden.mjs identity.mjs handshake.mjs ./
COPY src ./src
COPY tunnel ./tunnel
COPY site/flowers/lib ./site/flowers/lib

USER node

ENV PORT=8080
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8080)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["sh", "-c", "exec node cli.mjs relay serve --listen 0.0.0.0:${PORT:-8080}"]
