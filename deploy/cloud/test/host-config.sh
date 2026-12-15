#!/bin/bash
# Checks deploy/cloud/host/install.sh without a server: it renders the Compose settings from sample
# deploy.env files and asks Docker Compose to merge them, then checks the settings that matter.
# Needs bash, docker compose and jq. Run from anywhere: deploy/cloud/test/host-config.sh
set -euo pipefail
repo=$(cd "$(dirname "$0")/../../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
check() {
    local description=$1; shift
    if "$@"; then printf 'ok   %s\n' "$description"; else printf 'FAIL %s\n' "$description"; failures=$((failures + 1)); fi
}

# A source tree with the repository's Compose files and deploy directory, so .env lands in $work.
make_tree() {
    local tree=$1
    mkdir -p "$tree"
    for file in "$repo"/compose*.yaml; do ln -s "$file" "$tree/"; done
    ln -s "$repo/deploy" "$tree/deploy"
}

# A server's deploy.env, settings.env, generated secrets and certificates, as install.sh finds them.
make_case() {
    local name=$1 settings=$2 extra=${3:-}
    local tree="$work/$name"
    make_tree "$tree/src"
    mkdir -p "$tree/data/secrets" "$tree/data/tls/app" "$tree/data/tls/trust" "$tree/etc"
    printf '%s\n' "$settings" >"$tree/etc/deploy.env"
    printf 'p%.0s' {1..48} >"$tree/data/secrets/postgres-password"
    printf 's%.0s' {1..64} >"$tree/data/secrets/encryption-secret"
    for dir in app trust; do touch "$tree/data/tls/$dir/fullchain.pem" "$tree/data/tls/$dir/privkey.pem"; done
    [ -z "$extra" ] || printf '%s\n' "$extra" >"$tree/etc/settings.env"
}

# Writes the .env file install.sh would write for that case.
write_env() {
    local tree="$work/$1"
    OC_CONFIG="$tree/etc/deploy.env" OC_SETTINGS="$tree/etc/settings.env" OC_SRC="$tree/src" OC_DATA="$tree/data" \
        bash -c '. "$1/deploy/cloud/host/install.sh" && load_config && write_compose_env' _ "$repo"
}

render() {
    make_case "$@"
    write_env "$1"
    (cd "$work/$1/src" && docker compose config --format json) >"$work/$1/config.json"
}

# install.sh refuses the case, and its message contains the expected words.
write_refused() {
    local name=$1 expected=$2 output
    output=$(write_env "$name" 2>&1) && return 1
    [[ "$output" == *"$expected"* ]]
}

base="OC_CLOUD='gcp'
OC_DOMAIN='compliance.example.com'
OC_ADMIN_EMAIL='admin@example.com'
OC_IMAGE='ghcr.io/1lker/opencompliance'
OC_VERSION='1.2.3'"

render plain "$base"
config="$work/plain/config.json"
check "the app runs the published image at the chosen version" \
    test "$(jq -r '.services.app.image' "$config")" = "ghcr.io/1lker/opencompliance:1.2.3"
check "the app is not built on the server" test "$(jq -r '.services.app.build // "none"' "$config")" = none
check "the app origin is the HTTPS domain" \
    test "$(jq -r '.services.app.environment.APP_ORIGIN' "$config")" = "https://compliance.example.com"
check "sign-in uses invitation links by default" \
    test "$(jq -r '.services.app.environment.OPEN_COMPLIANCE_AUTH_MODE' "$config")" = preview
check "the encryption secret is mounted" \
    test "$(jq -r '.services.app.environment.OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE' "$config")" = /run/secrets/encryption_secret
check "evidence has its own volume" \
    test "$(jq -r '.services.app.environment.OPEN_COMPLIANCE_EVIDENCE_DIRECTORY' "$config")" = /var/lib/open-compliance/evidence
check "the proxy publishes 443" test "$(jq -r '.services.proxy.ports[0].published' "$config")" = 443
check "the app publishes no port of its own" test "$(jq -r '.services.app.ports // [] | length' "$config")" = 0
check "every service restarts after a reboot" \
    test "$(jq -r '[.services[] | .restart] | unique | join(",")' "$config")" = unless-stopped
check "the app trusts only the proxy's forwarded address" \
    test "$(jq -r '.services.app.environment.OPEN_COMPLIANCE_TRUSTED_PROXY_IPS' "$config")" = "172.16.0.0/12,192.168.0.0/16"
check "the database password is not the empty default" \
    test "$(jq -r '.services.db.environment.POSTGRES_PASSWORD' "$config")" = "$(printf 'p%.0s' {1..48})"

render settings "$base" "OPEN_COMPLIANCE_SMTP_HOST=smtp.example.com
OPEN_COMPLIANCE_AUTH_MODE=oidc"
check "settings.env adds and overrides settings" \
    test "$(jq -r '.services.app.environment | .OPEN_COMPLIANCE_SMTP_HOST + " " + .OPEN_COMPLIANCE_AUTH_MODE' "$work/settings/config.json")" = "smtp.example.com oidc"

render connectors "$base" "OC_CONNECTORS=github slack
OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE=/var/lib/opencompliance/secrets/github-app.pem
OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE=/var/lib/opencompliance/secrets/slack-client-secret"
check "OC_CONNECTORS in settings.env mounts each named connector's secret file" \
    test "$(jq -r '.services.app.environment | .OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE + " " + .OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE' "$work/connectors/config.json")" = "/run/secrets/github_app_private_key /run/secrets/slack_client_secret"
check "a connector overlay keeps the installed server's own files" \
    test "$(jq -r '.services.app.environment.OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE + " " + (.services.proxy.ports[0].published | tostring)' "$work/connectors/config.json")" = "/run/secrets/encryption_secret 443"
render missing "$base"
printf '%s\n' "OC_CONNECTORS=slack" >"$work/missing/etc/settings.env"
check "a connector without its secret file's setting is refused, naming the setting" \
    write_refused missing OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE
lacks() { ! grep -q "$1" "$2"; }
check "a refused connector leaves the running server's .env as it was" lacks slack.yaml "$work/missing/src/.env"

if [ -f "$repo/compose.trust-center.yaml" ]; then
    render trust "$base
OC_TRUST_DOMAIN='trust.example.com'"
    check "the Trust Center gets its own origin" \
        test "$(jq -r '.services.app.environment.OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN' "$work/trust/config.json")" = "https://trust.example.com"
else
    render trust "$base
OC_TRUST_DOMAIN='trust.example.com'"
    check "a Trust Center address is ignored where this version has no overlay" \
        test "$(jq -r '.services.app.environment.OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN // ""' "$work/trust/config.json")" = ""
fi

render demo "$base
OC_DEMO='true'
OC_TRUST_DOMAIN='trust.example.com'"
if [ -f "$repo/compose.public-example.yaml" ]; then
    check "the demo serves the example read-only" \
        test "$(jq -r '.services.app.environment | .APPROVAL_EXAMPLE + " " + .PUBLIC_EXAMPLE' "$work/demo/config.json")" = "true true"
    check "the demo is not the minimal sample-data demo" \
        test "$(jq -r '.services.app.environment | (.PUBLIC_DEMO // "unset") + " " + (.PUBLIC_DEMO_HOSTED // "unset")' "$work/demo/config.json")" = "unset unset"
else
    check "the demo serves fictional records" \
        test "$(jq -r '.services.app.environment | .DEMO_DATA + " " + .PUBLIC_DEMO' "$work/demo/config.json")" = "true true"
    check "the demo may answer on its HTTPS address" \
        test "$(jq -r '.services.app.environment.PUBLIC_DEMO_HOSTED' "$work/demo/config.json")" = true
fi
check "the demo keeps the deployment's project name" test "$(jq -r '.name' "$work/demo/config.json")" = opencompliance
check "the demo publishes no Trust Center site" \
    test "$(jq -r '.services.app.environment.OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN // ""' "$work/demo/config.json")" = ""
check "a regular install is not the demo" \
    test "$(jq -r '.services.app.environment.PUBLIC_DEMO // "unset"' "$config")" = unset

refused() {
    local settings=$1
    mkdir -p "$work/refused"
    printf '%s\n' "$settings" >"$work/refused/deploy.env"
    ! OC_CONFIG="$work/refused/deploy.env" bash -c '. "$1/deploy/cloud/host/install.sh" && load_config' _ "$repo" 2>/dev/null
}
check "a domain with a quote is refused" refused "OC_DOMAIN=\"a'b.example.com\"
OC_ADMIN_EMAIL='admin@example.com'"
check "a missing admin email is refused" refused "OC_DOMAIN='compliance.example.com'"
check "the same name for app and Trust Center is refused" refused "OC_DOMAIN='a.example.com'
OC_TRUST_DOMAIN='a.example.com'
OC_ADMIN_EMAIL='admin@example.com'"
check "an unknown cloud is refused" refused "OC_CLOUD='azure'
OC_ADMIN_EMAIL='admin@example.com'"
check "a connector overlay outside deploy/compose is refused" refused "OC_DOMAIN='compliance.example.com'
OC_ADMIN_EMAIL='admin@example.com'
OC_CONNECTORS='../../compose.demo'"
check "a non-connector overlay is refused as a connector" refused "OC_DOMAIN='compliance.example.com'
OC_ADMIN_EMAIL='admin@example.com'
OC_CONNECTORS='external-postgres'"
make_case unknown "$base" "OC_CONNECTORS=no-such-connector"
check "a connector this version has no overlay for is refused" \
    write_refused unknown "has no deploy/compose/no-such-connector.yaml"
make_case pattern "$base" "OC_CONNECTORS=*"
check "a file pattern in OC_CONNECTORS is not expanded" write_refused pattern "without .yaml: *"

# An update moves the checkout to the image's commit. A file edited by hand there is saved as a patch
# and put back as released, instead of stopping the update. docker is stubbed to name that commit.
updater="$work/updater"
mkdir -p "$updater/data"
git init --quiet "$updater/origin"
git -C "$updater/origin" config uploadpack.allowAnySHA1InWant true
printf 'server {}\n' >"$updater/origin/proxy.conf"
git -C "$updater/origin" add proxy.conf
git -C "$updater/origin" -c user.name=t -c user.email=t@example.com commit --quiet -m one
git clone --quiet "$updater/origin" "$updater/src"
printf 'server { listen 443; }\n' >"$updater/origin/proxy.conf"
git -C "$updater/origin" -c user.name=t -c user.email=t@example.com commit --quiet -am two
released=$(git -C "$updater/origin" rev-parse HEAD)
printf 'server { hand edit; }\n' >"$updater/src/proxy.conf"
align_output=$(OC_SRC="$updater/src" OC_DATA="$updater/data" REVISION="$released" bash -c '
    . "$1/deploy/cloud/host/install.sh"
    docker() { printf "%s\n" "$REVISION"; }
    OC_IMAGE=example OC_VERSION=1.2.3 align_checkout' _ "$repo" 2>&1) || true
check "an update with a hand-edited file moves the checkout to the image's commit" \
    test "$(git -C "$updater/src" rev-parse HEAD)" = "$released"
check "the hand-edited file is put back as released" test "$(cat "$updater/src/proxy.conf")" = "server { listen 443; }"
saved=$(find "$updater/data/local-changes" -name '*.patch' 2>/dev/null | head -1)
check "the hand edit is saved as a patch on the data disk" grep -qF 'hand edit' "${saved:-/dev/null}"
names_edit() { grep -qF "  proxy.conf" <<<"$align_output" && grep -qF "${saved:-no patch}" <<<"$align_output"; }
check "the update names the edited file and the patch" names_edit

# `update --verify` refuses an image whose provenance does not verify. gh and docker are stubbed.
verify() {
    OC_ATTESTED=$1 bash -c '
        . "$1/deploy/cloud/host/install.sh"
        docker() { printf "example.org/oc@sha256:%064d\n" 0; }
        gh() { printf "%s\n" "$*" >&2; [ "$OC_ATTESTED" = yes ]; }
        OC_IMAGE=example.org/oc OC_VERIFY_REPOSITORY=owner/repo verify_image 1.2.3' _ "$repo" 2>&1
}
verified=$(verify yes) || verified="refused: $verified"
check "a verified image passes, checked by its digest against the project's image workflow" \
    grep -qF "oci://example.org/oc@sha256:$(printf '%064d' 0) --bundle-from-oci --repo owner/repo --signer-workflow owner/repo/.github/workflows/image.yml" <<<"$verified"
refused_image() { ! verify no >/dev/null; }
check "an image whose provenance does not verify is refused" refused_image
check "a malformed verification repository is refused" refused "OC_DOMAIN='compliance.example.com'
OC_ADMIN_EMAIL='admin@example.com'
OC_VERIFY_REPOSITORY='owner/repo; rm -rf /'"

for script in install.sh opencompliance certificate-deployed.sh; do
    check "host/$script is executable" test -x "$repo/deploy/cloud/host/$script"
done

# Every cloud keeps an identical copy of the first-boot script.
for copy in "$repo"/deploy/cloud/*/cloud-init.sh.tftpl; do
    check "$(basename "$(dirname "$copy")")/cloud-init.sh.tftpl matches host/" cmp -s "$copy" "$repo/deploy/cloud/host/cloud-init.sh.tftpl"
done

[ "$failures" = 0 ] || { printf '%s check(s) failed\n' "$failures"; exit 1; }
printf 'all checks passed\n'
