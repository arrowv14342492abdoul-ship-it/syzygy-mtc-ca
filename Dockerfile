FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY bin ./bin
COPY src ./src
USER node
ENTRYPOINT ["node", "bin/mtc-ca.mjs"]
CMD ["selftest"]
