FROM node:22-bookworm-slim AS web
WORKDIR /workspace/apps/web
COPY apps/web/package.json apps/web/pnpm-lock.yaml apps/web/pnpm-workspace.yaml ./
RUN npm install --global pnpm@11.25.0 && pnpm install --frozen-lockfile
COPY apps/web/ ./
RUN pnpm build

FROM rust:1.95.0-bookworm AS api
WORKDIR /workspace
COPY Cargo.toml Cargo.lock ./
COPY apps/api/ apps/api/
RUN cargo build --locked --release -p portable-compliance-api

FROM debian:bookworm-slim
WORKDIR /opt/portable-compliance
COPY --from=api /workspace/target/release/portable-compliance-api /usr/local/bin/
COPY --from=web /workspace/apps/web/dist ./web
ENV APP_BIND=0.0.0.0:3000 WEB_DIST=/opt/portable-compliance/web
USER 10001:10001
EXPOSE 3000
ENTRYPOINT ["portable-compliance-api"]
