# syntax=docker/dockerfile:1

# Static SvelteKit site: no database or backend.
#   dev  Vite dev server with hot reload (docker compose up dev)
#   web  the production build served by nginx (docker compose up web)

FROM node:24.24.0-alpine AS dev
WORKDIR /app
RUN mkdir -p node_modules .svelte-kit && chown -R node:node /app
USER node
COPY --chown=node:node package.json package-lock.json ./
RUN npm ci
COPY --chown=node:node . .
EXPOSE 5173
CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0"]

FROM dev AS build
# The token is mounted as a build secret, so it is not stored in any image layer.
RUN --mount=type=secret,id=mapbox_api_key,env=MAPBOX_API_KEY,uid=1000 npm run build

FROM nginxinc/nginx-unprivileged:1.30.6-alpine AS web
COPY docker/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/build /usr/share/nginx/html
EXPOSE 8080
