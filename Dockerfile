FROM node:24-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev --ignore-scripts && mkdir /data && chown node:node /data
COPY server.cjs ssh.cjs web.cjs ./
COPY public ./public
USER node
ENV VPS_DATA=/data VPS_HOST=0.0.0.0
CMD ["node", "web.cjs"]
