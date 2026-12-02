FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS web
WORKDIR /workspace/apps/web
COPY apps/web/package.json apps/web/pnpm-lock.yaml apps/web/pnpm-workspace.yaml ./
RUN npm install --global pnpm@11.25.0 && pnpm install --frozen-lockfile
COPY apps/web/ ./
RUN pnpm build

FROM rust:1.95.0-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS api
WORKDIR /workspace
COPY Cargo.toml Cargo.lock ./
COPY apps/api/ apps/api/
RUN cargo build --locked --release -p portable-compliance-api

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
WORKDIR /opt/portable-compliance
COPY --from=api /workspace/target/release/portable-compliance-api /usr/local/bin/
COPY --from=web /workspace/apps/web/dist ./web
ENV APP_BIND=0.0.0.0:3000 WEB_DIST=/opt/portable-compliance/web
USER 10001:10001
EXPOSE 3000
ENTRYPOINT ["portable-compliance-api"]
