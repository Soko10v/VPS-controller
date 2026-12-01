FROM node:24-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev --ignore-scripts && mkdir /data && chown node:node /data
COPY server.cjs ssh.cjs terminal.cjs vpn.cjs vpn.py web.cjs ./
COPY public ./public
RUN chmod a+r package.json package-lock.json server.cjs ssh.cjs terminal.cjs vpn.cjs vpn.py web.cjs && chmod -R a+rX public
USER node
ENV VPS_DATA=/data VPS_HOST=0.0.0.0
CMD ["node", "web.cjs"]
