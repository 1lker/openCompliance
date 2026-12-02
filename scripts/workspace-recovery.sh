#!/usr/bin/env sh
set +x
set -eu
umask 077

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

if [ "$#" -lt 2 ] || [ -z "$2" ]; then
    fail 'Usage: scripts/workspace-recovery.sh backup|restore DIRECTORY [Compose global options...]'
fi
operation=$1
case "$2" in /*) directory=$2 ;; *) directory="./$2" ;; esac
shift 2
case "$operation" in backup|restore) ;; *) fail 'Choose backup or restore.' ;; esac
command -v python3 >/dev/null 2>&1 || fail 'Install Python 3 to check the Compose database settings.'

database_container=$(python3 - "$operation" "$@" <<'PY'
import json
import subprocess
import sys
from urllib.parse import unquote, urlsplit

operation, *options = sys.argv[1:]

def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=True).stdout

def compose(*args):
    return docker("compose", *options, *args)

def container_env(container):
    values = json.loads(docker("inspect", "--format", "{{json .Config.Env}}", container))
    return dict(value.split("=", 1) for value in values if "=" in value)

def points_to_bundled_database(value, database):
    url = urlsplit(value)
    return (
        url.scheme in ("postgres", "postgresql")
        and url.hostname == "db"
        and url.port in (None, 5432)
        and unquote(url.path) == "/" + database
        and not (url.query or url.fragment)
    )

try:
    services = json.loads(compose("config", "--format", "json"))["services"]
    database = services["db"]["environment"]["POSTGRES_DB"]
    if not points_to_bundled_database(services["app"]["environment"]["DATABASE_URL"], database):
        sys.exit("Recovery requires the bundled Compose database. Check the configured database URL.")

    containers = compose("ps", "-aq", "db").split()
    if len(containers) != 1:
        sys.exit("Start one bundled Compose db container before backup or restore.")
    if container_env(containers[0]).get("POSTGRES_DB") != database:
        sys.exit("The deployed db does not match the configured Compose database.")

    if operation == "backup":
        for container in compose("ps", "-aq", "app").split():
            if not points_to_bundled_database(container_env(container).get("DATABASE_URL", ""), database):
                sys.exit("The deployed app is not using the bundled Compose database.")
    print(containers[0])
except (KeyError, TypeError, ValueError, subprocess.CalledProcessError):
    sys.exit("Could not verify the configured and deployed Compose database. Check the project and Compose files.")
PY
)

archive="$directory/database.dump"
manifest="$directory/manifest"
format=open-compliance-postgres-v1

case "$operation" in
    backup)
        initialized=$(docker exec --user postgres "$database_container" sh -ec '
            psql -X -qAt --no-password --host=/var/run/postgresql \
                --username="$POSTGRES_USER" --dbname="$POSTGRES_DB" \
                --set=ON_ERROR_STOP=1 \
                --command="SELECT COALESCE(bool_and(success), false) FROM public._sqlx_migrations"
        ') || fail 'The bundled Compose database has no valid Open Compliance migration history.'
        [ "$initialized" = t ] || fail 'The bundled Compose database has no valid Open Compliance migration history.'

        mkdir -p "$(dirname "$directory")"
        mkdir "$directory" || fail 'Choose a backup directory that does not exist.'
        trap 'rm -f "$manifest" "$archive"; rmdir "$directory"' EXIT
        trap 'exit 129' HUP
        trap 'exit 130' INT
        trap 'exit 143' TERM

        docker exec --user postgres "$database_container" sh -ec '
            exec pg_dump --format=custom --no-password --host=/var/run/postgresql \
                --username="$POSTGRES_USER" --dbname="$POSTGRES_DB" \
                --exclude-table-data=public.access_codes --exclude-table-data=public.sessions \
                --exclude-table-data=public.oidc_login_attempts
        ' >"$archive"

        if command -v sha256sum >/dev/null 2>&1; then
            checksum=$(sha256sum <"$archive")
        else
            checksum=$(shasum -a 256 <"$archive")
        fi
        printf '%s %s\n' "$format" "${checksum%% *}" >"$manifest"
        trap - EXIT HUP INT TERM
        printf 'Backup written to %s\n' "$directory"
        ;;
    restore)
        [ -f "$archive" ] && [ -f "$manifest" ] || fail 'The backup is missing database.dump or manifest.'
        size=$(wc -c <"$manifest")
        [ "$size" -le 128 ] || fail 'Invalid backup manifest.'
        IFS= read -r header <"$manifest" || fail 'Invalid backup manifest.'
        [ "$size" -eq "$((${#header} + 1))" ] || fail 'Invalid backup manifest.'
        [ "${header%% *}" = "$format" ] || fail 'Unsupported backup format.'
        digest=${header#* }
        case "$digest" in *[!0-9a-f]*) fail 'Invalid backup checksum.' ;; esac
        [ "${#digest}" -eq 64 ] || fail 'Invalid backup checksum.'

        active_app=$(docker compose "$@" ps -aq --status running --status restarting --status paused app)
        [ -z "$active_app" ] || fail 'Stop the app service before restoring into the bundled Compose database.'

        docker exec -i --user postgres "$database_container" sh -ec '
            umask 077
            scratch=$(mktemp -d)
            trap '\''rm -f "$scratch/database.dump"; rmdir "$scratch"'\'' EXIT
            trap '\''exit 129'\'' HUP
            trap '\''exit 130'\'' INT
            trap '\''exit 143'\'' TERM
            cat >"$scratch/database.dump"
            checksum=$(sha256sum <"$scratch/database.dump")
            if [ "${checksum%% *}" != "$1" ]; then
                printf "%s\n" "Backup checksum does not match database.dump." >&2
                exit 1
            fi
            contents=$(pg_restore --format=custom --list "$scratch/database.dump")
            if printf "%s\n" "$contents" | grep -Eq "^[0-9]+; +[0-9]+ +[0-9]+ +TABLE DATA public (access_codes|sessions|oidc_login_attempts) "; then
                printf "%s\n" "Backup contains transient sign-in data." >&2
                exit 1
            fi
            if ! printf "%s\n" "$contents" | grep -Eq "^[0-9]+; +[0-9]+ +[0-9]+ +TABLE DATA public _sqlx_migrations "; then
                printf "%s\n" "Backup does not contain Open Compliance migration history." >&2
                exit 1
            fi

            set -- --no-password --host=/var/run/postgresql --username="$POSTGRES_USER" --dbname="$POSTGRES_DB"
            empty=$(psql "$@" -X -qAt --set=ON_ERROR_STOP=1 --command="
                SELECT NOT (
                    EXISTS (SELECT FROM pg_catalog.pg_namespace
                        WHERE nspname NOT IN ('\''public'\'', '\''information_schema'\'') AND nspname !~ '\''^pg_'\'') OR
                    EXISTS (SELECT FROM pg_catalog.pg_class WHERE relnamespace = '\''public'\''::regnamespace) OR
                    EXISTS (SELECT FROM pg_catalog.pg_proc WHERE pronamespace = '\''public'\''::regnamespace) OR
                    EXISTS (SELECT FROM pg_catalog.pg_type WHERE typnamespace = '\''public'\''::regnamespace) OR
                    EXISTS (SELECT FROM pg_catalog.pg_extension WHERE extname <> '\''plpgsql'\'') OR
                    EXISTS (SELECT FROM pg_catalog.pg_largeobject_metadata)
                )")
            if [ "$empty" != t ]; then
                printf "%s\n" "Restore requires an empty database. Use a new Compose project and volume." >&2
                exit 1
            fi

            pg_restore "$@" --format=custom --single-transaction --no-owner --no-privileges "$scratch/database.dump"
        ' sh "$digest" <"$archive"
        printf 'Database restored from %s\n' "$directory"
        ;;
esac
