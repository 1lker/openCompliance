#!/usr/bin/env bash
# Shows that this repository's image workflow built the published image for a version, and prints the
# version with the exact image behind it, for Docker Compose, Helm or your own pipeline.
#
#   scripts/verify-image.sh 0.4.0            prints 0.4.0@sha256:...
#   scripts/verify-image.sh --update 0.4.0   Docker Compose: checks, then writes that to .env and starts it
#
# Without a version it takes the one in .env. It needs jq and the GitHub CLI (https://cli.github.com),
# but no GitHub account. A refused image changes nothing. Take a backup before --update.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
# The cloud installs' own check: which run of the workflow may sign which version is written once, there.
. "$root/deploy/cloud/host/install.sh"
log() { printf '%s\n' "$*" >&2; }
say_how_to_go_on() { log 'Nothing was changed.'; }

update=false
if [ "${1:-}" = --update ]; then update=true; shift; fi
[ "$#" -le 1 ] || fail 'usage: scripts/verify-image.sh [--update] [VERSION]'

saved() { [ ! -r "$root/.env" ] || sed -n "s/^$1=//p" "$root/.env" | tail -n 1 | tr -d "'\""; }
version=${1:-$(saved OPEN_COMPLIANCE_VERSION)}
version=${version:-latest}
version=${version%@*}
[[ "$version" =~ ^[A-Za-z0-9._-]+$ ]] || fail "not an image tag: $version"
OC_IMAGE=${OPEN_COMPLIANCE_IMAGE:-$(saved OPEN_COMPLIANCE_IMAGE)}
OC_IMAGE=${OC_IMAGE:-ghcr.io/1lker/opencompliance}
OC_VERIFY_REPOSITORY=${OPEN_COMPLIANCE_VERIFY_REPOSITORY:-1lker/openCompliance}

for tool in gh jq; do command -v "$tool" >/dev/null || fail "Install $tool first."; done
if [ "$update" = true ]; then
    [ -f "$root/.env" ] || fail '--update needs the .env that scripts/setup.sh wrote.'
    # The file is replaced below, so the new one must keep its owner and stay the same file for others.
    [ ! -L "$root/.env" ] && [ -O "$root/.env" ] && [ -r "$root/.env" ] \
        || fail '.env must be a file of your own, not a link: run this as the user who owns it. Nothing was changed.'
    [ -z "${OPEN_COMPLIANCE_VERSION:-}" ] || fail 'OPEN_COMPLIANCE_VERSION is set in this terminal and would win over .env; unset it first.'
fi

digest=$(verify_image "$version") || exit 1
[ "$update" = true ] || { printf '%s@%s\n' "$version" "$digest"; exit 0; }

cd "$root"
image="$version@$digest"
images=$(OPEN_COMPLIANCE_VERSION=$image docker compose config --images)
grep -qxF "$OC_IMAGE:$image" <<<"$images" \
    || fail "This server does not run $OC_IMAGE: COMPOSE_FILE in .env needs compose.image.yaml. Nothing was changed."
docker pull -q "$OC_IMAGE:$image" >/dev/null
umask 077
next=$(mktemp .env.XXXXXX)
trap 'rm -f "$next"' EXIT
# sed, unlike grep, fails only when it can't read the file.
sed '/^OPEN_COMPLIANCE_VERSION=/d' .env >"$next"
[ -z "$(tail -c 1 "$next")" ] || printf '\n' >>"$next"
printf 'OPEN_COMPLIANCE_VERSION=%s\n' "$image" >>"$next"
mv "$next" .env
docker compose up -d --wait
log "Open Compliance runs $image"
