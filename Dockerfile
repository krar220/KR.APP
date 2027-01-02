FROM node:22-slim

WORKDIR /app

ENV NODE_ENV=production
ENV PORT=3000

COPY package.json ./
COPY server ./server
COPY scripts ./scripts
COPY www ./www

EXPOSE 3000

CMD ["node", "server/server.js"]
