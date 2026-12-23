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
# is missing. When anything suggests an earlier install that it does not know how to complete, it
# stops before it writes. `scripts/setup.sh --new` makes a new server beside the data of another
# project; it never skips a check of this folder.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
umask 077

here=$(pwd -P)
guide="docs/install.md"
by_hand="Add the settings by hand: see \"Add storage to a server you already have\" in $guide."
secret_file="secrets/encryption-secret"
# The bytes of `openssl rand -base64 32`, with its line break.
secret_size=45
full_files="compose.yaml:compose.image.yaml:compose.evidence-store.yaml:compose.encryption-secret.yaml"
# The example workspaces. They have a project of their own and no records to keep.
examples=" open-compliance-demo open-compliance-approval-example "

say() { printf '%s\n' "$*"; }
fail() {
    printf '%s\n' "$*" "Nothing was changed." >&2
    exit 1
}

case "$*" in
    "") new_server=false ;;
    --new) new_server=true ;;
    *) fail "Usage: scripts/setup.sh [--new]" ;;
esac

# Sets $value to a setting's value in .env. Compose takes the last line when a name repeats, and also
# reads `export NAME=value` and `NAME = value`. A value it would change (a variable, an escape) stops
# the script, which would otherwise work with another value than Compose does.
read_saved() {
    local name=$1 line="" text single="^'([^'\\\\]*)'[[:space:]]*(#.*)?\$" double='^"([^"\\$`]*)"[[:space:]]*(#.*)?$'
    value=""
    [ -e .env ] || return 0
    while IFS= read -r text || [ -n "$text" ]; do
        if [[ $text =~ ^[[:space:]]*(export[[:space:]]+)?$name[[:space:]]*[=:][[:space:]]*(.*)$ ]]; then
            line=${BASH_REMATCH[2]}
            line=${line%$'\r'}
        elif [[ $text =~ ^[[:space:]]*(export[[:space:]]+)?$name([^A-Za-z0-9_]|$) ]]; then
            fail "This script cannot read the $name line in .env. Write it as $name='value', then run this again."
        fi
    done <.env
    [[ $line =~ ^(.*[^[:space:]])[[:space:]]*$ ]] && line=${BASH_REMATCH[1]}
    if [[ $line =~ $single ]] || [[ $line =~ $double ]]; then
        value=${BASH_REMATCH[1]}
    else
        line=${line%%[[:space:]]#*}
        [[ $line =~ ^(.*[^[:space:]])[[:space:]]*$ ]] && line=${BASH_REMATCH[1]}
        case "$line" in
            \#* | *[\'\"\\\$\`]*) fail "This script cannot read the $name line in .env. Write it as $name='value', then run this again." ;;
        esac
        value=$line
    fi
}

# A setting as a line of .env that Compose reads back unchanged.
additions=""
add() {
    case "$2" in
        *[\'\\]* | *$'\n'* | *$'\r'*) fail "$1 has a quote, a backslash or a line break, which .env cannot hold safely. $by_hand" ;;
        *[!A-Za-z0-9._:/-]*) additions="$additions$1='$2'"$'\n' ;;
        *) additions="$additions$1=$2"$'\n' ;;
    esac
}

command -v openssl >/dev/null 2>&1 || fail "Install OpenSSL first; it makes the password and the secret."
docker info >/dev/null 2>&1 \
    || fail "Docker does not answer. Start it, or run this and the docker commands with sudo if your user may not use Docker."
if [ -e .env ] && ! { [ -f .env ] && [ -r .env ] && [ -w .env ]; }; then
    fail "Your user cannot read and change .env. Run this as the user who owns it."
fi

# --- What is saved, and what this shell would put over it -------------------------------------------

read_saved OPEN_COMPLIANCE_POSTGRES_PASSWORD; password=$value
read_saved COMPOSE_FILE; files=$value
read_saved OPEN_COMPLIANCE_VERSION; version=$value
read_saved OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE; saved_secret=$value
saved_password=$password

# Compose prefers the shell's value to the one in .env, but only in this terminal.
same_in_shell() {
    local in_shell=${!1:-}
    if [ -n "$in_shell" ] && [ -n "$2" ] && [ "$in_shell" != "$2" ]; then
        fail "This shell sets another $1 than $3, and Compose would use it. Run this, then the script again: unset $1"
    fi
}
tag=$(git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null | sed 's/^v//' || true)
same_in_shell OPEN_COMPLIANCE_POSTGRES_PASSWORD "$password" .env
same_in_shell OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE "$saved_secret" .env
same_in_shell OPEN_COMPLIANCE_VERSION "$version" .env
[ -n "$version" ] || same_in_shell OPEN_COMPLIANCE_VERSION "$tag" "this checkout (v$tag)"
[ -z "${COMPOSE_FILE:-}" ] || [ "$COMPOSE_FILE" = "$files" ] \
    || fail "This shell sets COMPOSE_FILE, and Compose would use it instead of the list in .env. Run this, then the script again: unset COMPOSE_FILE"
password_in_shell=${OPEN_COMPLIANCE_POSTGRES_PASSWORD:-}
own_secret=${saved_secret:-${OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE:-}}

if [ -e "$secret_file" ] || [ -L "$secret_file" ]; then
    [ -f "$secret_file" ] && [ -s "$secret_file" ] \
        || fail "$secret_file is there but holds no secret. Put your copy of it back. Only if this server never had one, delete it and run this again."
fi

# --- What Docker knows of this folder ---------------------------------------------------------------

project=$(COMPOSE_FILE="" docker compose -f compose.yaml config 2>/dev/null | sed -n 's/^name: //p' | head -n 1 | tr -d "\"'") || project=""
[ -n "$project" ] || fail "Docker Compose cannot read compose.yaml and .env. Docker Engine 28 or newer with Compose is needed."

# One line for every container of a Compose project, running or not: project, service, id, folder, files.
containers=$(docker ps -a --no-trunc --filter "label=com.docker.compose.project" --filter "label=com.docker.compose.oneoff=False" \
    --format '{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.service"}}|{{.ID}}|{{.Label "com.docker.compose.project.working_dir"}}|{{.Label "com.docker.compose.project.config_files"}}') \
    || fail "Docker does not list its containers."
volumes=$(docker volume ls --filter "label=com.docker.compose.volume=db-data" --format '{{.Label "com.docker.compose.project"}}') \
    || fail "Docker does not list its volumes."

app="" db="" app_files="" projects=" "
while IFS='|' read -r owner service id folder config_files; do
    [ -n "$owner" ] || continue
    projects="$projects$owner "
    real_folder=$(cd "$folder" 2>/dev/null && pwd -P) || real_folder=""
    if [ "$owner" = "$project" ]; then
        [ -z "$real_folder" ] || [ "$real_folder" = "$here" ] \
            || fail "The project \"$project\" already runs from $folder. Run this there, or give the server in this folder a name of its own: add COMPOSE_PROJECT_NAME=another-name to .env."
        case "$service" in
            app) [ -n "$app" ] || { app=$id; app_files=$config_files; } ;;
            db) [ -n "$db" ] || db=$id ;;
        esac
    elif [ "$real_folder" = "$here" ] && [[ $examples != *" $owner "* ]]; then
        fail "A server was started from this folder under the project name \"$owner\", running or stopped, and this script does not know its settings. Do not remove its containers: they may hold the only copy of its database password. $by_hand"
    fi
done <<<"$containers"

has_database=false
while IFS= read -r owner; do
    [ -n "$owner" ] || continue
    if [ "$owner" = "$project" ]; then
        has_database=true
    elif [ "$new_server" = false ] && [[ $owner =~ ^open-?compliance ]] && [[ $examples$projects != *" $owner "* ]]; then
        fail "Docker still has the database of an Open Compliance server under the project name \"$owner\", without its containers. If that is this server, do not make new secrets. $by_hand If you want a new server beside it, run: scripts/setup.sh --new"
    fi
done <<<"$volumes"

container_setting() {
    docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$1" | sed -n "s/^$2=//p" | head -n 1
}

# --- An installed server: never a new password, never a second secret -------------------------------

new_files=$full_files
if [ "$has_database" = true ] && [ -n "$files" ]; then
    [ -n "$password" ] || fail "The project \"$project\" has a database, but .env no longer has its password. See \"The database password is lost\" in $guide."
elif [ "$has_database" = true ]; then
    [ -n "$app" ] && [ -n "$db" ] && [ "$(docker inspect -f '{{.State.Running}}' "$db")" = true ] \
        || fail "The project \"$project\" is installed already, but it is not running. Start it the way you usually do, then run this again. See \"Add storage to a server you already have\" in $guide."
    new_files="compose.yaml"
    while IFS= read -r file; do
        case "${file##*/}" in
            compose.yaml) ;;
            compose.image.yaml) new_files="compose.yaml:compose.image.yaml" ;;
            *) fail "The project \"$project\" runs with ${file##*/} too. Put your copy of .env back if you have one. $by_hand" ;;
        esac
    done < <(tr ',' '\n' <<<"$app_files")
    new_files="$new_files:compose.evidence-store.yaml:compose.encryption-secret.yaml"
    for name in OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE OPEN_COMPLIANCE_ENCRYPTION_SOURCE OPEN_COMPLIANCE_EVIDENCE_DIRECTORY; do
        [ -z "$(container_setting "$app" "$name")" ] || fail "The running server sets $name already. $by_hand"
    done
    # Settings that were only exported in the terminal of the first start would be gone in the next one.
    exported=()
    while IFS= read -r name; do exported+=(-u "$name"); done < <(compgen -e | grep -E '^(OPEN|PORTABLE)_COMPLIANCE_' || true)
    next=$(env ${exported[@]+"${exported[@]}"} OPEN_COMPLIANCE_POSTGRES_PASSWORD=unused COMPOSE_FILE="${new_files%:compose.evidence-store.yaml*}" \
        docker compose config app 2>/dev/null) || fail "Docker Compose cannot read the settings in .env."
    unsaved=""
    while IFS='=' read -r name current; do
        [ -n "$current" ] || continue
        case "$name" in
            APP_ORIGIN)
                grep -qxF "      APP_ORIGIN: $current" <<<"$next" || unsaved="$unsaved OPEN_COMPLIANCE_PORT or OPEN_COMPLIANCE_ORIGIN (now $current)," ;;
            OPEN_COMPLIANCE_*)
                if grep -qxE "      $name: (null|\"\")" <<<"$next"; then unsaved="$unsaved $name,"; fi ;;
        esac
    done < <(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$app")
    if [[ $new_files == *:compose.image.yaml:* ]]; then
        image_now=$(docker inspect -f '{{.Config.Image}}' "$app")
        grep -qF "    image: ${image_now%:*}:" <<<"$next" || unsaved="$unsaved OPEN_COMPLIANCE_IMAGE (now ${image_now%:*}),"
    fi
    [ -z "$unsaved" ] || fail "The running server has settings that .env does not, and the next start from another terminal would lose them:${unsaved%,}. Add them to .env, one NAME='value' on each line, then run this again."
    if [ -z "$version" ] && [ -z "$tag" ] && [[ $new_files == *:compose.image.yaml:* ]]; then
        # A checkout that is no release says nothing about the image: keep the one that runs.
        version_now=$(docker inspect -f '{{.Config.Image}}' "$app")
        [[ $version_now =~ ^[^@]+:([^:/@]+)$ ]] || fail "The release of the running server ($version_now) was not recognised. $by_hand"
        version_now=${BASH_REMATCH[1]}
    fi
    [ -n "$password" ] || password=${password_in_shell:-$(container_setting "$db" POSTGRES_PASSWORD)}
    [ -n "$password" ] || fail "The database password was not found. See \"The database password is lost\" in $guide."
    # Over the network address, because the image trusts connections from inside the container.
    # The password goes through the environment, not the command line.
    PGPASSWORD="$password" docker exec -e PGPASSWORD "$db" sh -c \
        'psql -h "$(hostname -i)" -U portable -d portable -qAtc "SELECT 1"' >/dev/null 2>&1 \
        || fail "The database does not accept the password this server was started with. See \"The database password is lost\" in $guide."
elif [ -n "$app" ]; then
    fail "The project \"$project\" is installed already, without the bundled database. $by_hand"
fi

uses_own_file=false
case ":${files:-$new_files}:" in
    *:compose.encryption-secret.yaml:*) [ -n "$own_secret" ] || uses_own_file=true ;;
esac
if [ -n "$files" ] && [ "$uses_own_file" = true ] && [ ! -e "$secret_file" ]; then
    # This script makes the secret before it saves the list of files, so there was one.
    fail "$secret_file is missing, although .env says this server uses it. Put your copy of it back; a new one could not open the saved credentials."
fi

# --- Nothing was written up to here -----------------------------------------------------------------

if [ -z "$saved_password" ]; then
    password=${password:-$password_in_shell}
    if [ -z "$password" ]; then
        password=$(openssl rand -hex 24) || password=""
        [ "${#password}" -eq 48 ] || fail "OpenSSL could not make a password."
    fi
    add OPEN_COMPLIANCE_POSTGRES_PASSWORD "$password"
fi
if [ -z "$version" ]; then
    # The Compose files and the image come from the same release.
    version=${OPEN_COMPLIANCE_VERSION:-${tag:-${version_now:-main}}}
    add OPEN_COMPLIANCE_VERSION "$version"
elif [ -n "$tag" ] && [ "$version" != "$tag" ]; then
    say "Note: .env runs Open Compliance $version, and this checkout is v$tag. To run $tag, change OPEN_COMPLIANCE_VERSION in .env."
fi
[ -n "$files" ] || add COMPOSE_FILE "$new_files"
[ "$own_secret" = "$saved_secret" ] || add OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE "$own_secret"

if [ "$uses_own_file" = true ] && [ ! -e "$secret_file" ]; then
    mkdir -p secrets
    if ! openssl rand -base64 32 >"$secret_file.new" || [ "$(wc -c <"$secret_file.new")" -ne "$secret_size" ]; then
        rm -f "$secret_file.new"
        rmdir secrets 2>/dev/null || true
        fail "OpenSSL could not make the encryption secret."
    fi
    # The app reads it as user 10001. The folder, which only you can open, protects it here.
    chmod 0700 secrets
    chmod 0444 "$secret_file.new"
    mv "$secret_file.new" "$secret_file"
    say "Made the encryption secret: $secret_file"
fi

if [ -z "$additions" ]; then
    say "This checkout is set up already; no setting was changed."
else
    if [ -s .env ] && [ -n "$(tail -c 1 .env)" ]; then additions=$'\n'$additions; fi
    printf '%s' "$additions" >>.env
    say "Saved the settings: .env (Open Compliance $version)"
fi
# It holds the database password.
chmod 0600 .env
say "Keep a copy of .env and ${own_secret:-$secret_file} in your password manager: a backup cannot be opened without the secret." \
    "Start the server with: docker compose up -d --wait"
