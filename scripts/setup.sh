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
# It makes secrets only on a machine without any trace of an Open Compliance server. On a server that
# the README's quick start of an earlier release started from this folder, it keeps the running
# database's password and adds what is missing. In every other case it stops before it writes, and
# lists what it found. `scripts/setup.sh --new` makes one more server beside those.
#
# Chosen here, for a new server or later for one this script set up:
#
#   --https HOST                        serve https://HOST with a certificate that renews itself. HOST
#                                       must lead to this server, and ports 80 and 443 must be open to
#                                       the internet. It is free and asks for no email address; using it
#                                       accepts the terms of Let's Encrypt.
#   --https HOST --certificate FILE --key FILE
#                                       the same with a certificate of your own, for a server the
#                                       internet does not reach.
#   --nightly-backup FOLDER             back up the database and the documents every night into FOLDER, an
#                                       empty folder of its own, best on another disk, and keep 14 of them.
#                                       The encryption secret is not in it: keep that somewhere else.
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
examples="^(open-compliance-demo|open-compliance-approval-example)$"
# The bundled database, as compose.yaml has the app reach it.
bundled_database="^postgres://portable:.*@db:5432/portable$"

say() { printf '%s\n' "$*"; }
fail() {
    printf '%s\n' "$*" "Nothing was changed." >&2
    exit 1
}

usage="Usage: scripts/setup.sh [--new] [--https HOST [--certificate FILE --key FILE]] [--nightly-backup FOLDER]"
new_server=false https_host="" certificate="" certificate_key="" backup_folder=""
while [ $# -gt 0 ]; do
    case "$1" in
        --new) new_server=true; shift; continue ;;
        --https | --certificate | --key | --nightly-backup) [ -n "${2:-}" ] || fail "$usage" ;;
        *) fail "$usage" ;;
    esac
    case "$1" in
        --https) https_host=$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]') ;;
        --certificate) certificate=$2 ;;
        --key) certificate_key=$2 ;;
        --nightly-backup) backup_folder=$2 ;;
    esac
    shift 2
done
host_name='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$'
if [ -n "$https_host" ] && { ! [[ $https_host =~ $host_name ]] || [ "${#https_host}" -gt 253 ]; }; then
    fail "--https takes the host name people will open, such as compliance.example.com, without https:// or a port."
fi
if [ -n "$certificate$certificate_key" ]; then
    [ -n "$https_host" ] && [ -n "$certificate" ] && [ -n "$certificate_key" ] || fail "$usage"
    for file in "$certificate" "$certificate_key"; do
        case "$file" in /*) ;; *) fail "Give the full path of $file, starting with a slash." ;; esac
        [ -f "$file" ] || fail "$file is not there."
    done
fi

if [ -n "$backup_folder" ]; then
    case "$backup_folder" in /*) ;; *) fail "Give the full path of the backup folder, starting with a slash." ;; esac
    [ -d "$backup_folder" ] || fail "$backup_folder is not there. Mount its disk if it has one, make the folder, then run this again."
    backup_folder=$(cd "$backup_folder" && pwd -P) || fail "Your user cannot open the backup folder."
    [ -w "$backup_folder" ] || fail "Your user cannot write to $backup_folder."
fi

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
additions="" added_https=false added_backup=false replace_env=false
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
read_saved COMPOSE_PROJECT_NAME; saved_project=$value
saved_host="" saved_sign_in="" saved_backup_folder=""
if [ -n "$https_host" ]; then
    read_saved OPEN_COMPLIANCE_HTTPS_AUTHORITY; saved_host=$value
    read_saved OPEN_COMPLIANCE_AUTH_MODE; saved_sign_in=$value
fi
if [ -n "$backup_folder" ]; then
    read_saved OPEN_COMPLIANCE_BACKUP_DIRECTORY; saved_backup_folder=$value
fi
read_saved OPEN_COMPLIANCE_DATABASE_URL; own_database=${value:-${OPEN_COMPLIANCE_DATABASE_URL:-}}
read_saved OPEN_COMPLIANCE_DATABASE_URL_FILE; own_database=$own_database${value:-${OPEN_COMPLIANCE_DATABASE_URL_FILE:-}}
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
same_in_shell COMPOSE_PROJECT_NAME "$saved_project" .env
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

# --- What Docker has of Open Compliance on this machine ----------------------------------------------

project=$(COMPOSE_FILE="" docker compose -f compose.yaml config 2>/dev/null | sed -n 's/^name: //p' | head -n 1 | tr -d "\"'") || project=""
[ -n "$project" ] || fail "Docker Compose cannot read compose.yaml and .env. Docker Engine 28 or newer with Compose is needed."

label() { printf '{{index .Config.Labels "com.docker.compose.%s"}}|' "$1"; }
ids=$(docker ps -aq --no-trunc) || fail "Docker does not list its containers."
containers=""
if [ -n "$ids" ]; then
    # shellcheck disable=SC2086 # one argument for each container
    containers=$(docker inspect -f "$(label project)$(label service)$(label oneoff)$(label project.working_dir)$(label project.config_files){{.Id}}|{{.Name}}|{{.State.Status}}|{{range .Config.Env}}{{println .}}{{end}}" $ids) \
        || fail "Docker does not describe its containers. Run this again."
    containers=${containers//<no value>/}
fi
volumes=$(docker volume ls --filter "label=com.docker.compose.project" \
    --format '{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.volume"}}') \
    || fail "Docker does not list its volumes."

app="" db="" app_files="" app_folder="" own_volume=false others="" from_here="" ours=$'\n' foreign=$'\n'
note() {
    # Once for each server; $1 is its project or container name, $2 what was found.
    [[ $ours == *$'\n'"$1"$'\n'* ]] && return 0
    ours="$ours$1"$'\n'
    others="$others  $1 ($2)"$'\n'
}
described=0 owner="" service="" oneoff="" folder="" config_files="" id="" name="" state="" first=""
while IFS= read -r text; do
    if [[ $text =~ ^([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([0-9a-f]{64})\|/([^|]*)\|([a-z]+)\|(.*)$ ]]; then
        owner=${BASH_REMATCH[1]} service=${BASH_REMATCH[2]} oneoff=${BASH_REMATCH[3]} folder=${BASH_REMATCH[4]}
        config_files=${BASH_REMATCH[5]} id=${BASH_REMATCH[6]} name=${BASH_REMATCH[7]} state=${BASH_REMATCH[8]} text=${BASH_REMATCH[9]}
        described=$((described + 1))
        foreign="$foreign$owner"$'\n'
        real_folder=$(cd "${folder:-/nowhere}" 2>/dev/null && pwd -P) || real_folder=""
        if [ "$owner" = "$project" ] && [ "$oneoff" != True ]; then
            app_folder=${real_folder:-$folder}
            case "$service" in
                app) app=$id app_files=$config_files ;;
                db) db=$id ;;
            esac
        elif [ "$real_folder" = "$here" ] && ! [[ $owner =~ $examples ]]; then
            from_here=$owner
            note "$owner" "started from this folder, $state"
        fi
    fi
    # Every server of ours has a setting of ours in the app, and this user in the bundled database.
    if [[ $text == OPEN_COMPLIANCE_* || $text == POSTGRES_USER=portable ]] \
        && { [ "$owner" != "$project" ] || [ -z "$owner" ]; } && ! [[ $owner =~ $examples ]]; then
        note "${owner:-$name}" "${folder:+$folder, }$state"
    fi
done <<<"$containers"
[ "$described" -eq "$(printf '%s' "$ids" | grep -c . || true)" ] || fail "Not every container of this machine could be read. $by_hand"
while IFS='|' read -r owner name; do
    case "$name" in db-data | evidence-data | app-tmp) ;; *) continue ;; esac
    if [ "$owner" = "$project" ]; then
        own_volume=true
    elif ! [[ $owner =~ $examples ]] && [[ $foreign != *$'\n'"$owner"$'\n'* ]]; then
        note "$owner" "only its volumes are left"
    fi
done <<<"$volumes"

if [ -n "$app_folder" ] && [ "$app_folder" != "$here" ]; then
    fail "The project \"$project\" belongs to $app_folder. If that folder was renamed or moved to this one: $by_hand For one more server, give this folder a name of its own: add COMPOSE_PROJECT_NAME=another-name to .env."
fi
if [ -n "$from_here" ]; then
    fail "This folder has a server under the project name \"$from_here\". Do not remove its containers: they may hold the only copy of its database password. $by_hand"
fi

container_setting() {
    docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$1" | sed -n "s/^$2=//p" | head -n 1
}

# --- Docker before 28 lets the local network reach a port published on 127.0.0.1 only ---------------

docker_needed=28
docker_version=$(docker version -f '{{.Server.Version}}' 2>/dev/null) || docker_version=""
if [[ $docker_version =~ ^([0-9]+)\. ]] && [ "${BASH_REMATCH[1]}" -lt "$docker_needed" ]; then
    old_docker="Docker Engine $docker_version is older than $docker_needed: other machines on this network can reach the server, although it listens on 127.0.0.1 only. Update Docker: https://docs.docker.com/engine/install/"
    # A server that is there already keeps working and only gets the warning.
    [ -n "$files$app$db" ] || [ "$own_volume" = true ] || fail "$old_docker"
    say "Warning: $old_docker"
fi

# --- An installed server: never a new password, never a second secret -------------------------------

new_files=$full_files
if [ -z "$app$db" ] && [ "$own_volume" = false ] && [ -n "$others" ] && [ "$new_server" = false ]; then
    fail "This machine already has Open Compliance:
${others}If one of these is your server, do not make new secrets. $by_hand
To make one more server beside them, run: scripts/setup.sh --new"
elif [ -n "$files" ]; then
    [ -n "$password$own_database" ] || fail ".env has the list of Compose files, but no database password. See \"The database password is lost\" in $guide."
elif [ -n "$own_database" ]; then
    fail "This server uses a database of its own (OPEN_COMPLIANCE_DATABASE_URL). $by_hand"
elif [ -n "$app$db" ] || [ "$own_volume" = true ]; then
    [ -n "$app" ] && [ -n "$db" ] && [ "$(docker inspect -f '{{.State.Running}}' "$db")" = true ] \
        || fail "The project \"$project\" is installed already, but its app and database are not both there and running. Start it the way you usually do, then run this again. If it uses a database of its own: $by_hand"
    [[ $(container_setting "$app" DATABASE_URL) =~ $bundled_database ]] \
        || fail "The running app uses a database of its own, not the bundled one. $by_hand"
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
fi

uses_own_file=false
case ":${files:-$new_files}:" in
    *:compose.encryption-secret.yaml:*) [ -n "$own_secret" ] || uses_own_file=true ;;
esac
if [ -n "$files" ] && [ "$uses_own_file" = true ] && [ ! -e "$secret_file" ]; then
    # This script makes the secret before it saves the list of files, so there was one.
    fail "$secret_file is missing, although .env says this server uses it. Put your copy of it back; a new one could not open the saved credentials."
fi

# --- What was chosen: Compose files of their own, at the end of the list ------------------------------

all_files=${files:-$new_files}
if [ -n "$https_host" ]; then
    https_file=compose.auto-https.yaml
    [ -z "$certificate" ] || https_file=compose.https.yaml
    case ":$all_files:" in
        *":$https_file:"*)
            [ "$saved_host" = "$https_host" ] \
                || fail "This server has HTTPS at $saved_host already. To change the address, change OPEN_COMPLIANCE_HTTPS_AUTHORITY in .env." ;;
        *:compose.https.yaml:* | *:compose.auto-https.yaml:*)
            fail "This server has HTTPS already, with its certificate from another place. See \"Run shared deployments over HTTPS\" in docs/self-hosting.md." ;;
        *)
            # Settings from an earlier try by hand would win or lose by their place in .env.
            [ -z "$saved_host" ] || [ "$saved_host" = "$https_host" ] \
                || fail ".env has OPEN_COMPLIANCE_HTTPS_AUTHORITY=$saved_host already. Remove that line, then run this again."
            all_files="$all_files:$https_file"
            [ -n "$saved_host" ] || add OPEN_COMPLIANCE_HTTPS_AUTHORITY "$https_host"
            # Behind HTTPS the server starts only with this choice made. It stands for invitation links,
            # passwords and passkeys; a server with shared sign-in has its own value here already.
            [ -n "$saved_sign_in" ] || add OPEN_COMPLIANCE_AUTH_MODE preview
            if [ -n "$certificate" ]; then
                add OPEN_COMPLIANCE_TLS_CERT_FILE "$certificate"
                add OPEN_COMPLIANCE_TLS_KEY_FILE "$certificate_key"
            fi
            added_https=true ;;
    esac
fi

if [ -n "$backup_folder" ]; then
    backup_file=deploy/compose/nightly-backup.yaml
    # The backup only works in a folder with this file. A disk that is not mounted does not have it.
    marker="$backup_folder/.open-compliance-backups"
    secret_path=${own_secret:-$here/$secret_file}
    case "$secret_path" in /*) ;; *) secret_path="$here/$secret_path" ;; esac
    case "$backup_folder/" in
        "$here"/*) fail "Choose a backup folder outside $here, which holds the encryption secret and goes when this folder goes." ;;
    esac
    case "$secret_path" in
        "${backup_folder%/}"/*) fail "The encryption secret is inside $backup_folder. Whoever gets the backups would get it too: choose another folder." ;;
    esac
    case ":$all_files:" in
        *":$backup_file:"*)
            [ "$saved_backup_folder" = "$backup_folder" ] \
                || fail "This server makes its nightly backups in $saved_backup_folder already. See \"Back up every night\" in docs/workspace-recovery.md to change that." ;;
        *)
            [ -z "$own_database" ] || fail "This server uses a database of its own, which the nightly backup does not reach. Use the backups of your database provider, and see docs/workspace-recovery.md for the documents."
            case ":$all_files:" in
                *:compose.evidence-store.yaml:*) ;;
                *) fail "The nightly backup needs the document storage. $by_hand" ;;
            esac
            [ -z "$saved_backup_folder" ] || [ "$saved_backup_folder" = "$backup_folder" ] \
                || fail ".env has OPEN_COMPLIANCE_BACKUP_DIRECTORY=$saved_backup_folder already. Remove that line, then run this again."
            # Two servers in one folder would remove each other's backups. lost+found is on every new disk.
            [ -z "$(find "$backup_folder" -mindepth 1 -maxdepth 1 ! -name lost+found ! -name "${marker##*/}" | head -n 1)" ] \
                || fail "$backup_folder is not empty. Choose an empty folder for the backups of this server alone."
            [ ! -L "$marker" ] && { [ ! -e "$marker" ] || [ -f "$marker" ]; } \
                || fail "$marker is not a regular file. Remove it, then run this again."
            all_files="$all_files:$backup_file"
            [ -n "$saved_backup_folder" ] || add OPEN_COMPLIANCE_BACKUP_DIRECTORY "$backup_folder"
            added_backup=true ;;
    esac
fi

# --- Nothing was written up to here -----------------------------------------------------------------

if [ -z "$saved_password" ] && [ -z "$files" ]; then
    password=${password:-$password_in_shell}
    if [ -z "$password" ]; then
        password=$(openssl rand -hex 24) || password=""
        [ "${#password}" -eq 48 ] || fail "OpenSSL could not make a password."
    fi
    add OPEN_COMPLIANCE_POSTGRES_PASSWORD "$password"
fi
if [ -z "$version" ] && [ -z "$files" ]; then
    # The Compose files and the image come from the same release.
    version=${OPEN_COMPLIANCE_VERSION:-${tag:-${version_now:-main}}}
    add OPEN_COMPLIANCE_VERSION "$version"
elif [ -n "$tag" ] && [ "$version" != "$tag" ]; then
    say "Note: .env runs Open Compliance ${version:-latest}, and this checkout is v$tag. To run $tag, change OPEN_COMPLIANCE_VERSION in .env."
fi
if [ -n "$files" ] && [ "$all_files" != "$files" ]; then
    # The one saved value this script changes, and it only makes the list longer.
    [ ! -L .env ] || fail ".env is a link to another file. Set COMPOSE_FILE=$all_files there yourself."
    # The copy holds the database password: an interrupted run must not leave it behind.
    trap 'rm -f .env.new' EXIT
    trap 'exit 1' HUP INT TERM
    grep -vE '^[[:space:]]*(export[[:space:]]+)?COMPOSE_FILE[[:space:]]*[=:]' .env >.env.new || true
    replace_env=true
fi
[ "$all_files" = "$files" ] || add COMPOSE_FILE "$all_files"
[ -n "$saved_project" ] || [ -z "${COMPOSE_PROJECT_NAME:-}" ] || add COMPOSE_PROJECT_NAME "$COMPOSE_PROJECT_NAME"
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

if [ "$added_backup" = true ]; then
    # Always a new file: somebody else may own the folder, and this must never write into another file through it.
    rm -f "$marker"
    (set -C; printf 'Backups of the Open Compliance server in %s. It makes none here without this file.\n' "$here" >"$marker") \
        || fail "$marker could not be written."
    # Run with sudo, the file is root's: it goes to the owner of the folder, who may move both. A network share may refuse.
    [ "$(id -u)" -ne 0 ] || chown -h "$(stat -c %u:%g "$backup_folder" 2>/dev/null || stat -f %u:%g "$backup_folder")" "$marker" 2>/dev/null \
        || say "Note: $marker belongs to root. Copy it with sudo if you move the backups to another folder."
fi

if [ -z "$additions" ]; then
    say "This checkout is set up already; no setting was changed."
else
    env_file=.env
    [ "$replace_env" = false ] || env_file=.env.new
    if [ -s "$env_file" ] && [ -n "$(tail -c 1 "$env_file")" ]; then additions=$'\n'$additions; fi
    printf '%s' "$additions" >>"$env_file"
    if [ "$replace_env" = true ]; then
        # Run with sudo, the copy is root's: it goes back to the owner of .env. GNU's stat, then that of macOS.
        [ "$(id -u)" -ne 0 ] || chown "$(stat -c %u:%g .env 2>/dev/null || stat -f %u:%g .env)" .env.new
        mv .env.new .env
    fi
    say "Saved the settings: .env (Open Compliance ${version:-latest})"
fi
build=""
case ":$all_files:" in *:compose.image.yaml:*) ;; *) build=" --build" ;; esac
# It holds the database password.
chmod 0600 .env
say "Keep a copy of .env and ${own_secret:-$secret_file} in your password manager: a backup cannot be opened without the secret." \
    "Start the server with: docker compose up$build -d --wait"
if [ "$added_https" = true ]; then
    say "The app will answer at https://$https_host only."
    if [ -z "$certificate" ]; then
        say "Before you start it, point $https_host at this server in your DNS and let the internet reach ports 80 and 443."
        say "The proxy registers this server at Let's Encrypt and accepts its terms for you. Read them first: https://letsencrypt.org/repository/"
        say "Let's Encrypt then issues the certificate within a minute. If it does not: docker compose logs proxy"
    fi
    if [ -n "$app$db" ] || [ "$own_volume" = true ]; then
        say "At a new address the server first takes itself for a copy and pauses connectors and email." \
            "After the start, confirm that it is the same server:"
        say "docker compose exec -T app open-compliance-api confirm-instance production"
    fi
fi
if [ "$added_backup" = true ]; then
    say "Every night at 02:30 UTC it backs up to $backup_folder and keeps the newest 14. The first backup starts right away."
    say "The backups are not encrypted, and the encryption secret is NOT in them: without your own copy of it, saved credentials and signing keys are lost with this server."
    say "They protect against a broken server only if $backup_folder is on another disk, or you copy it elsewhere."
fi
