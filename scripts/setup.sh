#!/usr/bin/env bash
# Prepares this checkout to run Open Compliance with Docker Compose:
#
#   scripts/setup.sh
#   docker compose up -d --wait
#
# It writes .env (the database password, the release to run and the Compose files) and the server's
# encryption secret in secrets/encryption-secret, so document uploads and saved connector
# credentials work from the first start and every later `docker compose` command finds the same
# settings. It starts nothing. A value that is there already is kept, so running it again is safe.
#
# On a server that was installed without it, it keeps the running database's password and adds what
# is missing. It stops, and changes nothing, when it cannot do that safely.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
umask 077

guide="docs/install.md"
secret_file="secrets/encryption-secret"
full_files="compose.yaml:compose.image.yaml:compose.evidence-store.yaml:compose.encryption-secret.yaml"

say() { printf '%s\n' "$*"; }
fail() {
    printf '%s\n' "$*" "Nothing was changed." >&2
    exit 1
}

# The value of a setting in .env, without quotes. Compose takes the last one when a name repeats.
saved() {
    [ -f .env ] || return 0
    sed -n "s/^[[:space:]]*$1=//p" .env | tail -n 1 | tr -d "\"'[:space:]"
}

command -v openssl >/dev/null 2>&1 || fail "Install OpenSSL first; it makes the password and the secret."
docker info >/dev/null 2>&1 \
    || fail "Docker does not answer. Start it, or run this and the docker commands with sudo if your user may not use Docker."

project=$(COMPOSE_FILE="" docker compose -f compose.yaml config 2>/dev/null | sed -n 's/^name: //p' | head -n 1 | tr -d "\"'")
[ -n "$project" ] || fail "Docker Compose cannot read compose.yaml. Docker Engine 28 or newer with Compose is needed."

# The newest container of a service of this project, running or not.
container() {
    docker ps -aq --filter "label=com.docker.compose.project=$project" \
        --filter "label=com.docker.compose.oneoff=False" \
        --filter "label=com.docker.compose.service=$1" | head -n 1
}
container_setting() {
    docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$1" | sed -n "s/^$2=//p" | head -n 1
}
database_volume=$(docker volume ls -q --filter "label=com.docker.compose.project=$project" \
    --filter "label=com.docker.compose.volume=db-data")

password=$(saved OPEN_COMPLIANCE_POSTGRES_PASSWORD)
files=$(saved COMPOSE_FILE)
version=$(saved OPEN_COMPLIANCE_VERSION)
saved_secret=$(saved OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE)
own_secret=${saved_secret:-${OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE:-}}
password_in_shell=${OPEN_COMPLIANCE_POSTGRES_PASSWORD:-}
new_files=$full_files

if [ -n "$password" ] && [ -n "$password_in_shell" ] && [ "$password" != "$password_in_shell" ]; then
    fail "This shell sets another OPEN_COMPLIANCE_POSTGRES_PASSWORD than .env, and Compose would use it. Run: unset OPEN_COMPLIANCE_POSTGRES_PASSWORD"
fi

if [ -n "$database_volume" ]; then
    # Someone's records are here: never make a new password or replace a secret they may be sealed with.
    if [ -n "$files" ]; then
        [ -n "$password" ] || fail "The project \"$project\" has a database, but .env no longer has its password. See \"The database password is lost\" in $guide."
        case ":$files:" in
            *:compose.encryption-secret.yaml:*)
                [ -n "$own_secret" ] || [ -f "$secret_file" ] \
                    || fail "$secret_file is missing. Put your copy of it back; a new one could not open the saved credentials." ;;
        esac
    else
        app=$(container app)
        db=$(container db)
        [ -n "$app" ] && [ -n "$db" ] && [ "$(docker inspect -f '{{.State.Running}}' "$db")" = true ] \
            || fail "The project \"$project\" is installed already, but it is not running. Start it the way you usually do, then run this again. See \"Add storage to a server you already have\" in $guide."
        new_files="compose.yaml"
        while IFS= read -r file; do
            case "${file##*/}" in
                compose.yaml) ;;
                compose.image.yaml) new_files="compose.yaml:compose.image.yaml" ;;
                *) fail "The project \"$project\" runs with ${file##*/} too. Put your copy of .env back, or add the settings by hand: see \"Add storage to a server you already have\" in $guide." ;;
            esac
        done < <(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$app" | tr ',' '\n')
        new_files="$new_files:compose.evidence-store.yaml:compose.encryption-secret.yaml"
        for name in OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE OPEN_COMPLIANCE_ENCRYPTION_SOURCE OPEN_COMPLIANCE_EVIDENCE_DIRECTORY; do
            [ -z "$(container_setting "$app" "$name")" ] \
                || fail "The running server sets $name already. Add the settings by hand: see \"Add storage to a server you already have\" in $guide."
        done
        [ -n "$password" ] || password=${password_in_shell:-$(container_setting "$db" POSTGRES_PASSWORD)}
        # Over the network address, because the image trusts connections from inside the container.
        docker exec -e PGPASSWORD="$password" "$db" sh -c \
            'psql -h "$(hostname -i)" -U portable -d portable -qAtc "SELECT 1"' >/dev/null 2>&1 \
            || fail "The database does not accept the password this server was started with. See \"The database password is lost\" in $guide."
    fi
fi

additions=""
add() { additions="$additions$1=$2
"; }

[ -n "$(saved OPEN_COMPLIANCE_POSTGRES_PASSWORD)" ] \
    || add OPEN_COMPLIANCE_POSTGRES_PASSWORD "${password:-${password_in_shell:-$(openssl rand -hex 24)}}"
if [ -z "$version" ]; then
    # The Compose files and the image come from the same release.
    version=${OPEN_COMPLIANCE_VERSION:-$(git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null | sed 's/^v//' || true)}
    version=${version:-main}
    add OPEN_COMPLIANCE_VERSION "$version"
fi
if [ -z "$files" ]; then
    files=$new_files
    add COMPOSE_FILE "$files"
fi

[ "$own_secret" = "$saved_secret" ] || add OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE "$own_secret"

case ":$files:" in
    *:compose.encryption-secret.yaml:*)
        if [ -z "$own_secret" ] && [ ! -s "$secret_file" ]; then
            mkdir -p secrets
            openssl rand -base64 32 >"$secret_file.new"
            # The app reads it as user 10001. The folder, which only you can open, protects it here.
            chmod 0444 "$secret_file.new"
            mv "$secret_file.new" "$secret_file"
            say "Made the encryption secret: $secret_file"
        fi ;;
esac

if [ -z "$additions" ]; then
    say "This checkout is set up already; nothing was changed."
else
    if [ -s .env ] && [ -n "$(tail -c 1 .env)" ]; then additions="
$additions"; fi
    printf '%s' "$additions" >>.env
    say "Saved the settings: .env (Open Compliance $version)"
fi
say "Keep a copy of .env and $secret_file in your password manager: a backup cannot be opened without the secret." \
    "Start the server with: docker compose up -d --wait"
