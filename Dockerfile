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

FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS api
WORKDIR /workspace
# Optional, for builders with little memory: --build-arg CARGO_BUILD_JOBS=2
ARG CARGO_BUILD_JOBS
COPY Cargo.toml Cargo.lock ./
COPY apps/cli/ apps/cli/
COPY apps/api/Cargo.toml apps/api/
COPY apps/api/crates/core/Cargo.toml apps/api/crates/core/
COPY apps/api/crates/github-client/Cargo.toml apps/api/crates/github-client/
COPY apps/api/crates/google-workspace/Cargo.toml apps/api/crates/google-workspace/
COPY apps/api/crates/migrations/Cargo.toml apps/api/crates/migrations/
COPY apps/api/crates/connectors/Cargo.toml apps/api/crates/connectors/
COPY apps/api/crates/github/Cargo.toml apps/api/crates/github/
COPY apps/api/crates/google/Cargo.toml apps/api/crates/google/
COPY apps/api/crates/azure/Cargo.toml apps/api/crates/azure/
COPY apps/api/crates/google-cloud/Cargo.toml apps/api/crates/google-cloud/
COPY apps/api/crates/email-domain/Cargo.toml apps/api/crates/email-domain/
COPY apps/api/crates/slack/Cargo.toml apps/api/crates/slack/
COPY apps/api/crates/identity/Cargo.toml apps/api/crates/identity/
COPY apps/api/crates/controls/Cargo.toml apps/api/crates/controls/
COPY apps/api/crates/remediation/Cargo.toml apps/api/crates/remediation/
COPY apps/api/crates/audit/Cargo.toml apps/api/crates/audit/
COPY apps/api/crates/views/Cargo.toml apps/api/crates/views/
COPY apps/api/crates/aws/Cargo.toml apps/api/crates/aws/
COPY apps/api/crates/entra/Cargo.toml apps/api/crates/entra/
COPY apps/api/crates/okta/Cargo.toml apps/api/crates/okta/
COPY apps/api/crates/hr/Cargo.toml apps/api/crates/hr/
COPY apps/api/crates/jumpcloud/Cargo.toml apps/api/crates/jumpcloud/
COPY apps/api/crates/supabase/Cargo.toml apps/api/crates/supabase/
COPY apps/api/crates/vercel/Cargo.toml apps/api/crates/vercel/
COPY apps/api/crates/cloudflare/Cargo.toml apps/api/crates/cloudflare/
COPY apps/api/crates/netlify/Cargo.toml apps/api/crates/netlify/
COPY apps/api/crates/render/Cargo.toml apps/api/crates/render/
COPY apps/api/crates/digitalocean/Cargo.toml apps/api/crates/digitalocean/
COPY apps/api/crates/mongodb-atlas/Cargo.toml apps/api/crates/mongodb-atlas/
COPY apps/api/crates/intune/Cargo.toml apps/api/crates/intune/
COPY apps/api/crates/jamf-pro/Cargo.toml apps/api/crates/jamf-pro/
COPY apps/api/crates/kandji/Cargo.toml apps/api/crates/kandji/
COPY apps/api/crates/fleet/Cargo.toml apps/api/crates/fleet/
COPY apps/api/crates/personio/Cargo.toml apps/api/crates/personio/
COPY apps/api/crates/auth0/Cargo.toml apps/api/crates/auth0/
COPY apps/api/crates/tailscale/Cargo.toml apps/api/crates/tailscale/
COPY apps/api/crates/sentinelone/Cargo.toml apps/api/crates/sentinelone/
COPY apps/api/crates/oci/Cargo.toml apps/api/crates/oci/
COPY apps/api/crates/anthropic/Cargo.toml apps/api/crates/anthropic/
COPY apps/api/crates/openai/Cargo.toml apps/api/crates/openai/
COPY apps/api/crates/clerk/Cargo.toml apps/api/crates/clerk/
COPY apps/api/crates/doppler/Cargo.toml apps/api/crates/doppler/
COPY apps/api/crates/kubernetes/Cargo.toml apps/api/crates/kubernetes/
COPY apps/api/crates/sentry/Cargo.toml apps/api/crates/sentry/
COPY apps/api/crates/posthog/Cargo.toml apps/api/crates/posthog/
COPY apps/api/crates/notion/Cargo.toml apps/api/crates/notion/
COPY apps/api/crates/confluence/Cargo.toml apps/api/crates/confluence/
COPY apps/api/crates/zendesk/Cargo.toml apps/api/crates/zendesk/
COPY apps/api/crates/azure-devops/Cargo.toml apps/api/crates/azure-devops/
COPY apps/api/crates/bitbucket/Cargo.toml apps/api/crates/bitbucket/
COPY apps/api/crates/gitlab/Cargo.toml apps/api/crates/gitlab/
COPY apps/api/crates/crowdstrike-falcon/Cargo.toml apps/api/crates/crowdstrike-falcon/
COPY apps/api/crates/microsoft-defender-endpoint/Cargo.toml apps/api/crates/microsoft-defender-endpoint/
COPY apps/api/crates/datadog/Cargo.toml apps/api/crates/datadog/
COPY apps/api/crates/knowbe4/Cargo.toml apps/api/crates/knowbe4/
COPY apps/api/crates/onepassword/Cargo.toml apps/api/crates/onepassword/
COPY apps/api/crates/pagerduty/Cargo.toml apps/api/crates/pagerduty/
COPY apps/api/crates/jira/Cargo.toml apps/api/crates/jira/
COPY apps/api/crates/linear/Cargo.toml apps/api/crates/linear/
COPY apps/api/crates/snyk/Cargo.toml apps/api/crates/snyk/
COPY apps/api/crates/sophos-central/Cargo.toml apps/api/crates/sophos-central/
COPY apps/api/crates/snowflake/Cargo.toml apps/api/crates/snowflake/
COPY apps/api/crates/tenable-vm/Cargo.toml apps/api/crates/tenable-vm/
COPY apps/api/crates/qualys-vmdr/Cargo.toml apps/api/crates/qualys-vmdr/
COPY apps/api/crates/parsers/Cargo.toml apps/api/crates/parsers/
# Cache dependencies independently of application sources and SQL migrations. Every workspace
# member gets a stub source so cargo can load the workspace.
RUN mkdir -p apps/api/src && printf 'fn main() {}\n' > apps/api/src/main.rs \
    && touch apps/api/src/lib.rs \
    && for member in core github-client google-workspace migrations connectors github google azure google-cloud email-domain slack identity controls remediation audit views aws entra okta hr jumpcloud supabase vercel cloudflare netlify render digitalocean mongodb-atlas intune jamf-pro kandji fleet personio auth0 tailscale sentinelone anthropic oci openai clerk doppler kubernetes sentry posthog notion confluence zendesk azure-devops bitbucket gitlab crowdstrike-falcon microsoft-defender-endpoint datadog knowbe4 onepassword pagerduty jira linear snyk sophos-central snowflake tenable-vm qualys-vmdr parsers; do \
        mkdir -p apps/api/crates/$member/src && touch apps/api/crates/$member/src/lib.rs; \
    done \
    && cargo build --locked --release -p open-compliance-api \
    && cargo clean --release -p open-compliance-api -p open-compliance-core \
        -p open-compliance-github-client -p open-compliance-google-workspace \
        -p open-compliance-migrations -p open-compliance-connectors -p open-compliance-github \
        -p open-compliance-google -p open-compliance-azure -p open-compliance-google-cloud \
        -p open-compliance-email-domain -p open-compliance-slack -p open-compliance-identity \
        -p open-compliance-controls -p open-compliance-remediation -p open-compliance-audit \
        -p open-compliance-views -p open-compliance-aws -p open-compliance-entra \
        -p open-compliance-okta -p open-compliance-hr -p open-compliance-jumpcloud \
        -p open-compliance-supabase -p open-compliance-vercel \
        -p open-compliance-cloudflare -p open-compliance-netlify \
        -p open-compliance-render \
        -p open-compliance-digitalocean -p open-compliance-mongodb-atlas \
        -p open-compliance-intune -p open-compliance-jamf-pro -p open-compliance-kandji -p open-compliance-fleet -p open-compliance-personio -p open-compliance-auth0 -p open-compliance-tailscale -p open-compliance-sentinelone -p open-compliance-anthropic -p open-compliance-oci -p open-compliance-openai -p open-compliance-clerk -p open-compliance-doppler -p open-compliance-kubernetes -p open-compliance-sentry -p open-compliance-posthog -p open-compliance-notion -p open-compliance-confluence -p open-compliance-zendesk \
        -p open-compliance-azure-devops -p open-compliance-bitbucket -p open-compliance-gitlab \
        -p open-compliance-crowdstrike-falcon -p open-compliance-microsoft-defender-endpoint \
        -p open-compliance-datadog -p open-compliance-knowbe4 \
        -p open-compliance-onepassword -p open-compliance-pagerduty \
        -p open-compliance-jira -p open-compliance-linear -p open-compliance-snyk \
        -p open-compliance-sophos-central -p open-compliance-snowflake \
        -p open-compliance-tenable-vm -p open-compliance-qualys-vmdr \
        -p open-compliance-parsers \
    && rm -r apps/api/src apps/api/crates/*/src
COPY apps/api/ apps/api/
COPY apps/web/src/languages.json apps/web/src/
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
