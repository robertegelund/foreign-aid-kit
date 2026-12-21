# syntax=docker/dockerfile:1

# Local development only: the Vite dev server with hot reload.
# Production is built and hosted by GitHub Pages (.github/workflows/deploy.yml),
# so there is no production image. The source is mounted from the host by
# compose.yaml, so only the package files are copied in.

FROM node:24.24.0-alpine
WORKDIR /app
RUN mkdir -p node_modules .svelte-kit && chown -R node:node /app
USER node
COPY --chown=node:node package.json package-lock.json ./
RUN npm ci
EXPOSE 5174
CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0"]
