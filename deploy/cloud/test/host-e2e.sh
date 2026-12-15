#!/bin/bash
# Runs the host script's steps against a real Docker with a real image, without a cloud: secrets,
# the placeholder certificate, Compose settings, the stack behind the HTTPS proxy, the first
# administrator's link or code, a backup, a certificate deployment, a second run, and a connector
# secret file installed as deploy/cloud/README.md says.
# Needs root, Docker with Compose, curl and openssl. It does not install packages, touch disks or
# call Let's Encrypt.
#   sudo deploy/cloud/test/host-e2e.sh IMAGE TAG
set -euo pipefail
image=${1:?image, such as ghcr.io/1lker/opencompliance}
tag=${2:?tag}
repo=$(cd "$(dirname "$0")/../../.." && pwd)
root=$(mktemp -d)
domain=compliance.test.example
failures=0

cleanup() {
    (cd "$root/src" 2>/dev/null && docker compose down -v --remove-orphans >/dev/null 2>&1) || true
    rm -rf "$root"
}
trap cleanup EXIT

check() {
    local description=$1; shift
    if "$@"; then printf 'ok   %s\n' "$description"; else printf 'FAIL %s\n' "$description"; failures=$((failures + 1)); fi
}

mkdir -p "$root/etc" "$root/data" "$root/lib"
# A copy of the checkout, as on a server, so the generated .env stays out of the repository.
mkdir -p "$root/src"
# Without -p and under umask 077, as cloud-init and git leave a checkout on a server.
(umask 077 && cd "$repo" && git ls-files -z | xargs -0 -I{} cp --parents {} "$root/src/")
cat >"$root/etc/deploy.env" <<CFG
OC_CLOUD='generic'
OC_DOMAIN='$domain'
OC_ADMIN_EMAIL='admin@example.com'
OC_IMAGE='$image'
OC_VERSION='$tag'
CFG
export OC_CONFIG="$root/etc/deploy.env" OC_SRC="$root/src" OC_DATA="$root/data"
# shellcheck source=deploy/cloud/host/install.sh
. "$repo/deploy/cloud/host/install.sh"
cli="$root/src/deploy/cloud/host/opencompliance"

ready() { curl -fsS -k --noproxy "*" --max-time 10 --resolve "$domain:443:127.0.0.1" "https://$domain/api/health/ready" >/dev/null; }

load_config
ensure_secrets
ensure_placeholder_certificate app "$OC_DOMAIN"
readable_checkout
write_compose_env
check "the proxy can read its entrypoint" test "$(stat -c '%a' "$OC_SRC/deploy/nginx/entrypoint.sh")" = 644
check "the encryption secret belongs to the app user only" \
    test "$(stat -c '%u %a' "$OC_DATA/secrets/encryption-secret")" = "10001 400"
check "the TLS key belongs to the proxy user only" test "$(stat -c '%u %a' "$OC_DATA/tls/app/privkey.pem")" = "101 400"
check "the Compose settings are readable by root only" test "$(stat -c '%a' "$OC_SRC/.env")" = 600

start_stack
check "the app is ready behind the HTTPS proxy" ready
check "the web app loads" sh -c "curl -fsS -k --noproxy \"*\" --resolve '$domain:443:127.0.0.1' 'https://$domain/' | grep -qF '<title>Open Compliance</title>'"
check "another host name is refused" \
    test "$(curl -sS -k --noproxy "*" -o /dev/null -w '%{http_code}' --resolve "other.example:443:127.0.0.1" https://other.example/)" = 421
check "evidence needs a session" \
    test "$(curl -sS -k --noproxy "*" -o /dev/null -w '%{http_code}' --resolve "$domain:443:127.0.0.1" "https://$domain/api/check-summaries")" = 401
no_app_port() { ! curl -s --noproxy "*" --max-time 3 -o /dev/null http://127.0.0.1:3000/api/health/live; }
check "the app publishes no port of its own" no_app_port

output=$("$cli" setup-link 2>&1 || true)
printf '%s\n' "$output" | sed -E 's/[A-Za-z0-9_-]{24,}/<redacted>/g'
check "the first administrator gets a setup link or an access code" grep -qiE 'https://|code' <<<"$output"

check "a backup is taken" "$cli" backup
backup=$(find "$OC_DATA/backups" -mindepth 1 -maxdepth 1 -type d | sort | tail -1)
check "the backup holds the database, the evidence and a manifest" \
    sh -c "test -s '$backup/database.dump' && test -s '$backup/evidence.tar' && ls '$backup' | grep -q manifest"

# A certificate as certbot would deliver it, through the deploy hook.
lineage="$root/letsencrypt/live/opencompliance-app"
mkdir -p "$lineage"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 5 -subj "/CN=$domain" \
    -addext "subjectAltName=DNS:$domain" -keyout "$lineage/privkey.pem" -out "$lineage/fullchain.pem" 2>/dev/null
RENEWED_LINEAGE=$lineage "$root/src/deploy/cloud/host/certificate-deployed.sh"
compose up -d --wait --wait-timeout 120 >/dev/null
served=$(echo | openssl s_client -connect 127.0.0.1:443 -servername "$domain" 2>/dev/null | openssl x509 -noout -fingerprint -sha256)
check "the proxy serves the newly deployed certificate" \
    test "$served" = "$(openssl x509 -noout -fingerprint -sha256 -in "$lineage/fullchain.pem")"

# A second run changes nothing and keeps the data.
before=$(cat "$OC_DATA/secrets/postgres-password")
ensure_secrets
write_compose_env
start_stack
check "a second run keeps the generated secrets" test "$before" = "$(cat "$OC_DATA/secrets/postgres-password")"
check "the app is still ready after a second run" ready

# A connector secret file as deploy/cloud/README.md tells an operator to install it: on the data
# disk, owned by the app user (UID 10001), mode 0400, named in settings.env with its overlay. The
# connector itself stays off without shared sign-in, so the app reads the file in a one-off
# container started from the same Compose files rather than in the running stack.
connector_secret="$OC_DATA/secrets/snyk-api-token"
openssl rand -hex 24 >"$root/lib/snyk-api-token"
install -o 10001 -g 10001 -m 0400 "$root/lib/snyk-api-token" "$connector_secret"
printf 'OC_CONNECTORS=snyk\nOPEN_COMPLIANCE_SNYK_API_TOKEN_FILE=%s\n' "$connector_secret" >"$OC_DATA/settings.env"
load_config
write_compose_env
check "OC_CONNECTORS adds the connector's overlay" grep -q '^COMPOSE_FILE=.*deploy/compose/snyk.yaml' "$OC_SRC/.env"
check "the app user reads the connector secret file the server installed" \
    sh -c "test \"\$(cd '$OC_SRC' && docker compose run --rm --no-deps -T --entrypoint cat app /run/secrets/snyk_api_token)\" = \"\$(cat '$root/lib/snyk-api-token')\""

[ "$failures" = 0 ] || { printf '%s check(s) failed\n' "$failures"; compose logs --tail 50; exit 1; }
printf 'all checks passed\n'
