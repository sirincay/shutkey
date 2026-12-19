FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY packages ./packages
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4100
ENV DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 4100
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 4100) + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"
CMD ["node", "packages/hub/server.js"]
