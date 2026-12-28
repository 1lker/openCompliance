FROM node:26-bookworm-slim@sha256:4a5807762790d6e489c993634938788d597859e636be4c5219f4f3690119ba2f AS web
WORKDIR /workspace/apps/web
# Node 25 and later no longer ship corepack, so install it first, from a lockfile checked by hash.
COPY deploy/docker/corepack/package.json deploy/docker/corepack/package-lock.json /opt/corepack/
ENV PATH=/opt/corepack/node_modules/.bin:$PATH
COPY apps/web/package.json apps/web/pnpm-lock.yaml apps/web/pnpm-workspace.yaml ./
RUN npm ci --prefix /opt/corepack --ignore-scripts --no-audit --no-fund \
    && corepack enable \
    && corepack prepare --activate \
    && pnpm install --frozen-lockfile --ignore-scripts
COPY apps/web/ ./
RUN pnpm build

FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS rust
WORKDIR /workspace

# The manifests of every workspace member with an empty source file each, enough for cargo to build
# the dependencies. This stage runs again after any source change, but it yields the same files until
# a manifest changes, so the dependency layer below stays cached.
FROM rust AS manifests
COPY Cargo.toml Cargo.lock ./
COPY apps/cli/ apps/cli/
COPY apps/api/ apps/api/
RUN find apps -type f ! -name Cargo.toml -delete \
    && find apps -type d -empty -delete \
    && for manifest in apps/cli/Cargo.toml apps/api/Cargo.toml apps/api/crates/*/Cargo.toml; do \
        mkdir "${manifest%/*}/src" && touch "${manifest%/*}/src/lib.rs" || exit 1; \
    done \
    && printf 'fn main() {}\n' > apps/api/src/main.rs \
    && cp apps/api/src/main.rs apps/cli/src/main.rs

# The compiled dependencies. The image workflow keeps this stage between builds.
FROM rust AS dependencies
# Optional, for builders with little memory: --build-arg CARGO_BUILD_JOBS=2
ARG CARGO_BUILD_JOBS
# Cache dependencies independently of application sources and SQL migrations, then drop what the
# empty sources of our own crates built.
COPY --from=manifests /workspace/ ./
# hadolint ignore=SC2046
RUN cargo build --locked --release -p open-compliance-api \
    && cargo clean --release $(sed -n 's/^name = "\(open-compliance-[a-z0-9-]*\)"$/-p \1/p' apps/api/Cargo.toml apps/api/crates/*/Cargo.toml) \
    && rm -r apps/api/src apps/api/crates/*/src

FROM dependencies AS api
ARG CARGO_BUILD_JOBS
COPY apps/api/ apps/api/
COPY apps/web/src/languages.json apps/web/src/
COPY apps/web/src/access-reviews/role-reach.json apps/web/src/access-reviews/
COPY apps/web/src/i18n/en/notices.json apps/web/src/i18n/en/test-titles.json apps/web/src/i18n/en/trust-mail.json apps/web/src/i18n/en/
COPY apps/web/src/i18n/tr/notices.json apps/web/src/i18n/tr/test-titles.json apps/web/src/i18n/tr/trust-mail.json apps/web/src/i18n/tr/
COPY apps/web/src/i18n/de/notices.json apps/web/src/i18n/de/test-titles.json apps/web/src/i18n/de/trust-mail.json apps/web/src/i18n/de/
COPY apps/web/src/i18n/fr/notices.json apps/web/src/i18n/fr/test-titles.json apps/web/src/i18n/fr/trust-mail.json apps/web/src/i18n/fr/
COPY apps/web/src/i18n/es/notices.json apps/web/src/i18n/es/test-titles.json apps/web/src/i18n/es/trust-mail.json apps/web/src/i18n/es/
COPY apps/web/src/i18n/it/notices.json apps/web/src/i18n/it/test-titles.json apps/web/src/i18n/it/trust-mail.json apps/web/src/i18n/it/
COPY apps/web/src/i18n/pt-BR/notices.json apps/web/src/i18n/pt-BR/test-titles.json apps/web/src/i18n/pt-BR/trust-mail.json apps/web/src/i18n/pt-BR/
COPY apps/web/src/i18n/nl/notices.json apps/web/src/i18n/nl/test-titles.json apps/web/src/i18n/nl/trust-mail.json apps/web/src/i18n/nl/
COPY apps/web/src/i18n/ja/notices.json apps/web/src/i18n/ja/test-titles.json apps/web/src/i18n/ja/trust-mail.json apps/web/src/i18n/ja/
COPY deploy/github/app-manifest.json deploy/github/
RUN cargo build --locked --release -p open-compliance-api
# The licence notices of the Rust libraries in the binary, from the sources it was built from.
COPY LICENSE ./
COPY deploy/docker/licenses/ deploy/docker/licenses/
COPY deploy/docker/bundle-rust-licenses.sh deploy/docker/
RUN deploy/docker/bundle-rust-licenses.sh licenses

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
# Apply Debian security updates published after the base digest and install CA roots
# so the AWS SDK verifies AWS TLS certificates against the system trust store.
RUN apt-get update \
    && apt-get upgrade --yes --no-install-recommends \
    && apt-get install --yes --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/open-compliance
COPY --from=api /workspace/target/release/open-compliance-api /usr/local/bin/
COPY --from=web /workspace/apps/web/dist ./web
# Full changelog in the Help menu.
COPY CHANGELOG.md ./web/changelog.md
COPY --from=api /workspace/licenses ./licenses
ENV APP_BIND=0.0.0.0:3000 WEB_DIST=/opt/open-compliance/web
# The release the server reports on /api/health, in check-deployment and in About. The image
# workflow passes the tag (0.1.2) or main-<commit>; any other build is "dev".
ARG OPEN_COMPLIANCE_RELEASE=dev
ENV OPEN_COMPLIANCE_RELEASE=$OPEN_COMPLIANCE_RELEASE
RUN install -d -m 0700 -o 10001 -g 10001 /var/lib/open-compliance/evidence
USER 10001:10001
EXPOSE 3000
# The server answers only after its migrations, which can take minutes on a large database: until the
# start period ends the container stays "starting", not "unhealthy". It turns healthy with the first
# good answer, and unhealthy at once when the process exits. compose.yaml inherits both periods.
HEALTHCHECK --start-period=30m --start-interval=5s CMD ["open-compliance-api", "healthcheck"]
ENTRYPOINT ["open-compliance-api"]
