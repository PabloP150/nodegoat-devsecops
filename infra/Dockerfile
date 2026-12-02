# syntax=docker/dockerfile:1
# NodeGoat endurecido. Build desde la raiz: docker build -f infra/Dockerfile -t nodegoat:local .
# Base fijada por version + digest del indice multi-arch (amd64 runner / arm64 Mac).

# --- Etapa 1: dependencias de produccion (sin scripts de instalacion) ---
FROM node:24.23.0-alpine3.24@sha256:da569d43a16b0fb87cfd57abdbf55e8bf7175a19683ebca4328bbddb68061a4c AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund

# --- Etapa 2: runtime minimo, sin npm/npx/yarn, codigo de solo lectura ---
FROM node:24.23.0-alpine3.24@sha256:da569d43a16b0fb87cfd57abdbf55e8bf7175a19683ebca4328bbddb68061a4c
ENV NODE_ENV=production
WORKDIR /app
# El npm empaquetado en la imagen base no lo usa la app y trae sus propios CVE
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
           /opt/yarn-* /usr/local/bin/yarn /usr/local/bin/yarnpkg
# Archivos propiedad de root (sin --chown): el proceso no puede modificar su codigo
COPY --from=deps /app/node_modules ./node_modules
COPY package.json server.js ./
COPY app ./app
COPY config ./config
COPY artifacts/db-reset.js ./artifacts/db-reset.js
# Usuario no root numerico (node = 1000 en la imagen oficial): evita DL3066 y sirve para runAsNonRoot
USER 1000:1000
EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
  CMD ["node", "-e", "require('http').get('http://127.0.0.1:4000/login', r => process.exit(r.statusCode === 200 ? 0 : 1)).on('error', () => process.exit(1))"]
CMD ["node", "server.js"]
