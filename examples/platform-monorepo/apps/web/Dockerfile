FROM node:26-alpine AS build
WORKDIR /app
COPY src ./src
RUN node src/build.mjs

FROM cgr.dev/chainguard/node@sha256:cea8f53ea13b69521f845cf988e06b21c7b29ec7873e4d130706b6541c18b094
WORKDIR /app
COPY --from=build /app/dist ./dist
COPY src ./src
USER nonroot
EXPOSE 3000
ENTRYPOINT ["/usr/bin/node", "src/server.mjs"]
