FROM node:24-alpine

WORKDIR /app

COPY package.json ./
# Everything cli.mjs loads (test/relay-rooms.mjs starts the relay from these files).
COPY cli.mjs keyflower.mjs ratchet.mjs session.mjs living.mjs storage.mjs migration.mjs garden.mjs identity.mjs handshake.mjs stego.mjs stego-cli.mjs pack-signature.mjs picture-keys.mjs ./
COPY src ./src
COPY tunnel ./tunnel
COPY agent ./agent
COPY site/flowers/lib ./site/flowers/lib
COPY site/lib ./site/lib

USER node

ENV PORT=8080
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8080)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["sh", "-c", "exec node cli.mjs relay serve --listen 0.0.0.0:${PORT:-8080}"]
