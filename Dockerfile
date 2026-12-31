FROM node:22-alpine

WORKDIR /app

COPY package.json index.mjs ./

RUN chmod +x /app/index.mjs

USER node

ENTRYPOINT ["node", "/app/index.mjs"]
