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

deployment=$(python3 - "$operation" "$@" <<'PY'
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

def refuse_file_database_url(environment):
    if environment.get("DATABASE_URL_FILE") is not None:
        sys.exit("Bundled recovery does not support file-configured PostgreSQL. Use your external database backup and restore tools.")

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
    model = json.loads(compose("config", "--format", "json"))
    services = model["services"]
    app = services["app"]
    environment = app["environment"]
    refuse_file_database_url(environment)
    if "db" not in services:
        sys.exit("Recovery requires the bundled Compose database. Use your external database backup and restore tools.")
    database = services["db"]["environment"]["POSTGRES_DB"]
    if not points_to_bundled_database(environment.get("DATABASE_URL") or "", database):
        sys.exit("Recovery requires the bundled Compose database. Use your external database backup and restore tools.")
    directory = environment.get("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY") or ""
    volume_name = None
    if directory:
        mounts = [mount for mount in app.get("volumes", []) if mount["target"] == directory]
        if len(mounts) != 1 or mounts[0]["type"] != "volume" or mounts[0].get("read_only"):
            sys.exit("Recovery requires a writable named volume for the private evidence directory.")
        volume_name = model["volumes"][mounts[0]["source"]]["name"]

    for container in compose("ps", "-aq", "app").split():
        deployed = container_env(container)
        refuse_file_database_url(deployed)
        if not points_to_bundled_database(deployed.get("DATABASE_URL", ""), database):
            sys.exit("The deployed app is not using the bundled Compose database.")
        if operation == "backup":
            if (deployed.get("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY") or "") != directory:
                sys.exit("The deployed app evidence directory does not match the Compose configuration.")
            if directory:
                actual = json.loads(docker("inspect", "--format", "{{json .Mounts}}", container))
                if not any(m.get("Destination") == directory and m.get("Name") == volume_name for m in actual):
                    sys.exit("The deployed private evidence volume does not match the Compose configuration.")

    containers = compose("ps", "-aq", "db").split()
    if len(containers) != 1:
        sys.exit("Start one bundled Compose db container before backup or restore.")
    if container_env(containers[0]).get("POSTGRES_DB") != database:
        sys.exit("The deployed db does not match the configured Compose database.")
    print(containers[0], "external" if directory else "inline")
except (KeyError, TypeError, ValueError, subprocess.CalledProcessError):
    sys.exit("Could not verify the configured and deployed Compose database. Check the project and Compose files.")
PY
)
database_container=${deployment%% *}
storage_mode=${deployment#* }

archive="$directory/database.dump"
evidence="$directory/evidence.tar"
manifest="$directory/manifest"
format_inline=open-compliance-postgres-v1
format_split=open-compliance-postgres-evidence-v2

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        checksum=$(sha256sum <"$1")
    else
        checksum=$(shasum -a 256 <"$1")
    fi
    printf '%s' "${checksum%% *}"
}

check_digest() {
    case "$1" in *[!0-9a-f]*) fail 'Invalid backup checksum.' ;; esac
    [ "${#1}" -eq 64 ] || fail 'Invalid backup checksum.'
}

capture_digests() {
    docker exec -i --user postgres "$database_container" sh -ec '
        set -o pipefail
        pg_restore --format=custom --data-only --table=github_change_captures \
            --table=evidence_document_versions --table=external_finding_report_files \
            --file=- | awk -F "\t" "$1"
    ' sh '
        /^COPY public\.(github_change_captures|evidence_document_versions|external_finding_report_files) \(/ {
            wanted = ($0 ~ /^COPY public\.github_change_captures /) ? "artifact_digest" : "content_digest"
            column_list = $0
            sub(/^.*\(/, "", column_list)
            sub(/\).*$/, "", column_list)
            count = split(column_list, columns, ", ")
            for (i = 1; i <= count; i++) if (columns[i] == wanted) field = i
            next
        }
        $0 == "\\." { field = 0 }
        field && $field != "\\N" {
            if (length($field) != 64 || $field ~ /[^0-9a-f]/) exit 1
            print $field
        }
    ' <"$archive"
}

require_evidence() {
    printf '%s\n' "$1" | python3 -c '
import sys
import tarfile

required = set(sys.stdin.read().split())
try:
    with tarfile.open(sys.argv[1], "r|") as archive:
        for member in archive:
            if member.isreg():
                required.discard(member.name)
except (OSError, tarfile.TarError):
    sys.exit("Invalid private evidence archive.")

if required:
    sys.exit("Private evidence archive is missing a database-referenced object.")
' "$evidence"
}

empty_query="SELECT NOT (
    EXISTS (SELECT FROM pg_catalog.pg_namespace
        WHERE nspname NOT IN ('public', 'information_schema') AND nspname !~ '^pg_') OR
    EXISTS (SELECT FROM pg_catalog.pg_class WHERE relnamespace = 'public'::regnamespace) OR
    EXISTS (SELECT FROM pg_catalog.pg_proc WHERE pronamespace = 'public'::regnamespace) OR
    EXISTS (SELECT FROM pg_catalog.pg_type WHERE typnamespace = 'public'::regnamespace) OR
    EXISTS (SELECT FROM pg_catalog.pg_extension WHERE extname <> 'plpgsql') OR
    EXISTS (SELECT FROM pg_catalog.pg_largeobject_metadata)
)"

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
        trap 'rm -f "$manifest" "$archive" "$evidence"; rmdir "$directory"' EXIT
        trap 'exit 129' HUP
        trap 'exit 130' INT
        trap 'exit 143' TERM

        docker exec --user postgres "$database_container" sh -ec '
            exec pg_dump --format=custom --no-password --host=/var/run/postgresql \
                --username="$POSTGRES_USER" --dbname="$POSTGRES_DB" \
                --exclude-table-data=public.access_codes --exclude-table-data=public.sessions \
                --exclude-table-data=public.oidc_login_attempts
        ' >"$archive"

        digest=$(sha256 "$archive")
        refs=$(capture_digests)
        if [ "$storage_mode" = external ]; then
            docker compose "$@" run --rm --no-deps --pull never -T app archive-evidence >"$evidence"
            require_evidence "$refs"
            evidence_digest=$(sha256 "$evidence")
            printf '%s %s %s\n' "$format_split" "$digest" "$evidence_digest" >"$manifest"
        else
            [ -z "$refs" ] || fail 'The database refers to private evidence. Use the evidence-store Compose overlay.'
            printf '%s %s\n' "$format_inline" "$digest" >"$manifest"
        fi
        trap - EXIT HUP INT TERM
        printf 'Backup written to %s\n' "$directory"
        ;;
    restore)
        [ -f "$archive" ] && [ -f "$manifest" ] || fail 'The backup is missing database.dump or manifest.'
        size=$(wc -c <"$manifest")
        [ "$size" -le 192 ] || fail 'Invalid backup manifest.'
        IFS= read -r header <"$manifest" || fail 'Invalid backup manifest.'
        [ "$size" -eq "$((${#header} + 1))" ] || fail 'Invalid backup manifest.'
        format=${header%% *}
        digests=${header#* }
        digest=${digests%% *}
        case "$format" in
            "$format_inline") [ "$digests" = "$digest" ] || fail 'Invalid backup manifest.' ;;
            "$format_split")
                [ "$digests" != "$digest" ] || fail 'Invalid backup manifest.'
                evidence_digest=${digests#* }
                check_digest "$evidence_digest"
                [ "$storage_mode" = external ] || fail 'Use the evidence-store Compose overlay to restore this backup.'
                [ -f "$evidence" ] || fail 'The backup is missing evidence.tar.'
                ;;
            *) fail 'Unsupported backup format.' ;;
        esac
        check_digest "$digest"

        active_app=$(docker compose "$@" ps -aq --status running --status restarting --status paused app)
        [ -z "$active_app" ] || fail 'Stop the app service before restoring into the bundled Compose database.'

        [ "$(sha256 "$archive")" = "$digest" ] || fail 'Backup checksum does not match database.dump.'
        refs=$(capture_digests)
        if [ "$format" = "$format_split" ]; then
            [ "$(sha256 "$evidence")" = "$evidence_digest" ] || fail 'Backup checksum does not match evidence.tar.'
            require_evidence "$refs"
            empty=$(docker exec --user postgres "$database_container" sh -ec '
                psql -X -qAt --no-password --host=/var/run/postgresql --username="$POSTGRES_USER" \
                    --dbname="$POSTGRES_DB" --set=ON_ERROR_STOP=1 --command="$1"
            ' sh "$empty_query")
            [ "$empty" = t ] || fail 'Restore requires an empty database. Use a new Compose project and volume.'
            docker compose "$@" run --rm --no-deps --pull never -T app restore-evidence "$evidence_digest" <"$evidence"
        else
            [ -z "$refs" ] || fail 'The backup refers to private evidence but has no evidence.tar.'
        fi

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

            query=$2
            set -- --no-password --host=/var/run/postgresql --username="$POSTGRES_USER" --dbname="$POSTGRES_DB"
            empty=$(psql "$@" -X -qAt --set=ON_ERROR_STOP=1 --command="$query")
            if [ "$empty" != t ]; then
                printf "%s\n" "Restore requires an empty database. Use a new Compose project and volume." >&2
                exit 1
            fi

            pg_restore "$@" --format=custom --single-transaction --no-owner --no-privileges "$scratch/database.dump"
        ' sh "$digest" "$empty_query" <"$archive"
        printf 'Database restored from %s\n' "$directory"
        ;;
esac
