#!/usr/bin/env sh
set +x
set -eu
umask 077

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

if [ "$#" -lt 2 ] || [ -z "$2" ]; then
    fail 'Usage: scripts/workspace-recovery.sh backup|restore DIRECTORY [--database-url-file PATH [--evidence-dir PATH] [--secret-ref NAME]...] | [Compose global options...]'
fi
operation=$1
case "$2" in /*) directory=$2 ;; *) directory="./$2" ;; esac
shift 2
case "$operation" in backup|restore) ;; *) fail 'Choose backup or restore.' ;; esac
command -v python3 >/dev/null 2>&1 || fail 'Install Python 3 to run workspace recovery.'

direct_mode=0
database_url_file=""
direct_evidence_dir=""
extra_secret_refs=""

# Parse direct external-PostgreSQL flags when present; otherwise pass remaining args to Compose.
if [ "$#" -gt 0 ]; then
    case "$1" in
        --database-url-file|--evidence-dir|--secret-ref)
            direct_mode=1
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    --database-url-file)
                        [ "$#" -ge 2 ] && [ -n "$2" ] || fail 'Pass a readable file path to --database-url-file.'
                        database_url_file=$2
                        shift 2
                        ;;
                    --evidence-dir)
                        [ "$#" -ge 2 ] && [ -n "$2" ] || fail 'Pass a directory path to --evidence-dir.'
                        direct_evidence_dir=$2
                        shift 2
                        ;;
                    --secret-ref)
                        [ "$#" -ge 2 ] && [ -n "$2" ] || fail 'Pass a secret reference name to --secret-ref.'
                        if [ -n "$extra_secret_refs" ]; then
                            extra_secret_refs="${extra_secret_refs}
$2"
                        else
                            extra_secret_refs=$2
                        fi
                        shift 2
                        ;;
                    *)
                        fail "Unsupported option in direct mode: $1"
                        ;;
                esac
            done
            [ -n "$database_url_file" ] || fail 'Direct external PostgreSQL mode requires --database-url-file PATH.'
            [ -f "$database_url_file" ] && [ -r "$database_url_file" ] || fail 'The --database-url-file path must be a readable file.'
            ;;
    esac
fi

work_dir=$(mktemp -d)
pg_service_file="$work_dir/pg_service.conf"
target_meta_file="$work_dir/target_meta.json"
backup_tmp_created=0

cleanup() {
    if [ "$backup_tmp_created" -eq 1 ]; then
        rm -f "$manifest" "$archive" "$evidence"
        rmdir "$directory" 2>/dev/null || true
    fi
    rm -rf "$work_dir"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

archive="$directory/database.dump"
evidence="$directory/evidence.tar"
manifest="$directory/manifest"
format_v1=open-compliance-postgres-v1
format_v2=open-compliance-postgres-evidence-v2
format_v3=open-compliance-postgres-v3

# Inspect deployment target (direct external PG, bundled Compose PG, or external Compose PG).
# Sensitive URLs and credentials are written ONLY to the mode-0600 pg_service_file, never stdout/argv.
if [ "$direct_mode" -eq 1 ]; then
    command -v psql >/dev/null 2>&1 || fail 'Install psql for external PostgreSQL recovery.'
    command -v pg_dump >/dev/null 2>&1 || fail 'Install pg_dump for external PostgreSQL recovery.'
    command -v pg_restore >/dev/null 2>&1 || fail 'Install pg_restore for external PostgreSQL recovery.'

    python3 - "$database_url_file" "$direct_evidence_dir" "$pg_service_file" "$target_meta_file" "$extra_secret_refs" <<'PY'
import json
import os
import re
import sys
from urllib.parse import parse_qsl, unquote, urlsplit

url_file, evidence_dir, service_file, meta_file, extra_refs_raw = sys.argv[1:6]

SECRET_ENV_NAMES = {
    "DATABASE_URL_FILE",
    "OPEN_COMPLIANCE_ENCRYPTION_SECRET",
    "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
    "OPEN_COMPLIANCE_OIDC_CLIENT_SECRET",
    "OPEN_COMPLIANCE_OIDC_CLIENT_SECRET_FILE",
    "GITHUB_APP_PRIVATE_KEY",
    "GITHUB_APP_PRIVATE_KEY_FILE",
    "OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET",
    "OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_GOOGLE_CLOUD_CREDENTIALS_FILE",
    "OPEN_COMPLIANCE_AZURE_CLIENT_SECRET",
    "OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET",
    "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_ENTRA_CERTIFICATE_FILE",
    "OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE",
    "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE",
    "OPEN_COMPLIANCE_RIPPLING_API_TOKEN_FILE",
    "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_SLACK_SIGNING_SECRET_FILE",
    "OPEN_COMPLIANCE_SMTP_PASSWORD_FILE",
    "OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE",
    "OPEN_COMPLIANCE_METRICS_TOKEN",
    "OPEN_COMPLIANCE_METRICS_TOKEN_FILE",
    "OPEN_COMPLIANCE_CHECK_DRAFT_API_KEY_FILE",
    "OPEN_COMPLIANCE_HANDOFF_SIGNING_KEY_FILE",
}
SECRET_PATTERN = re.compile(
    r"(SECRET|PASSWORD|PRIVATE_KEY|API_KEY|API_TOKEN|METRICS_TOKEN|CREDENTIALS|TLS_KEY|TLS_CERT)(_FILE)?$"
)
APP_ENV_PREFIXES = ("OPEN_COMPLIANCE_", "GITHUB_APP_", "DATABASE_URL")

def pg_escape(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"

def write_pg_service(url_value: str, path: str) -> None:
    parsed = urlsplit(url_value.strip())
    if parsed.scheme not in ("postgres", "postgresql") or not parsed.hostname:
        sys.exit("Invalid PostgreSQL URL in --database-url-file.")
    dbname = unquote(parsed.path.lstrip("/"))
    if not dbname:
        sys.exit("PostgreSQL URL in --database-url-file must include a database name.")
    params = [("host", parsed.hostname), ("dbname", dbname)]
    if parsed.port is not None:
        params.append(("port", str(parsed.port)))
    if parsed.username is not None:
        params.append(("user", unquote(parsed.username)))
    if parsed.password is not None:
        params.append(("password", unquote(parsed.password)))
    for key, value in parse_qsl(parsed.query, keep_blank_values=False):
        if re.fullmatch(r"[a-z_]+", key):
            params.append((key, value))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write("[oc_recovery]\n")
        for key, value in params:
            if "\n" in value or "\r" in value or "\0" in value:
                sys.exit("Invalid control character in PostgreSQL connection parameter.")
            handle.write(f"{key}={pg_escape(value)}\n")

with open(url_file, "r", encoding="utf-8") as handle:
    raw_url = handle.read().strip()
if not raw_url:
    sys.exit("The --database-url-file is empty.")
write_pg_service(raw_url, service_file)

secret_refs = []
seen = set()

def add_ref(kind: str, name: str, extra: dict | None = None) -> None:
    entry = {"kind": kind, "name": name}
    if extra:
        entry.update(extra)
    key = json.dumps(entry, sort_keys=True)
    if key not in seen:
        seen.add(key)
        secret_refs.append(entry)

add_ref("env", "DATABASE_URL_FILE")
for env_name, env_value in sorted(os.environ.items()):
    if not env_value:
        continue
    if env_name in SECRET_ENV_NAMES or (
        env_name.startswith(APP_ENV_PREFIXES) and SECRET_PATTERN.search(env_name)
    ):
        add_ref("env", env_name)

for extra_name in extra_refs_raw.splitlines():
    cleaned = extra_name.strip()
    if cleaned:
        add_ref("env", cleaned)

target_env_presence = {}
for env_name, env_value in os.environ.items():
    if env_value:
        if env_name.endswith("_FILE") or env_name == "GOOGLE_APPLICATION_CREDENTIALS":
            target_env_presence[env_name] = os.path.isfile(env_value) and os.path.getsize(env_value) > 0
        else:
            target_env_presence[env_name] = True
target_env_presence["DATABASE_URL_FILE"] = os.path.isfile(url_file) and os.path.getsize(url_file) > 0

meta = {
    "dbMode": "direct_external",
    "databaseContainer": "",
    "storageMode": "external" if evidence_dir else "inline",
    "evidenceDir": evidence_dir,
    "composeNetwork": "",
    "pgClient": "host",
    "secretReferences": secret_refs,
    "targetEnvPresence": target_env_presence,
    "targetComposeSecrets": {},
}
with open(meta_file, "w", encoding="utf-8") as handle:
    json.dump(meta, handle)
PY
else
    python3 - "$operation" "$pg_service_file" "$target_meta_file" "$@" <<'PY'
import json
import os
import re
import shutil
import subprocess
import sys
from urllib.parse import parse_qsl, unquote, urlsplit

operation, service_file, meta_file, *options = sys.argv[1:]

SECRET_ENV_NAMES = {
    "DATABASE_URL_FILE",
    "OPEN_COMPLIANCE_ENCRYPTION_SECRET",
    "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
    "OPEN_COMPLIANCE_OIDC_CLIENT_SECRET",
    "OPEN_COMPLIANCE_OIDC_CLIENT_SECRET_FILE",
    "GITHUB_APP_PRIVATE_KEY",
    "GITHUB_APP_PRIVATE_KEY_FILE",
    "OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET",
    "OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_GOOGLE_CLOUD_CREDENTIALS_FILE",
    "OPEN_COMPLIANCE_AZURE_CLIENT_SECRET",
    "OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET",
    "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_ENTRA_CERTIFICATE_FILE",
    "OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE",
    "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE",
    "OPEN_COMPLIANCE_RIPPLING_API_TOKEN_FILE",
    "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE",
    "OPEN_COMPLIANCE_SLACK_SIGNING_SECRET_FILE",
    "OPEN_COMPLIANCE_SMTP_PASSWORD_FILE",
    "OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE",
    "OPEN_COMPLIANCE_METRICS_TOKEN",
    "OPEN_COMPLIANCE_METRICS_TOKEN_FILE",
    "OPEN_COMPLIANCE_CHECK_DRAFT_API_KEY_FILE",
    "OPEN_COMPLIANCE_HANDOFF_SIGNING_KEY_FILE",
}
SECRET_PATTERN = re.compile(
    r"(SECRET|PASSWORD|PRIVATE_KEY|API_KEY|API_TOKEN|METRICS_TOKEN|CREDENTIALS|TLS_KEY|TLS_CERT)(_FILE)?$"
)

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

def pg_escape(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"

def write_pg_service(url_value: str, path: str) -> str:
    parsed = urlsplit(url_value.strip())
    if parsed.scheme not in ("postgres", "postgresql") or not parsed.hostname:
        sys.exit("Invalid external PostgreSQL URL configured for app.")
    dbname = unquote(parsed.path.lstrip("/"))
    if not dbname:
        sys.exit("External PostgreSQL URL must include a database name.")
    params = [("host", parsed.hostname), ("dbname", dbname)]
    if parsed.port is not None:
        params.append(("port", str(parsed.port)))
    if parsed.username is not None:
        params.append(("user", unquote(parsed.username)))
    if parsed.password is not None:
        params.append(("password", unquote(parsed.password)))
    for key, value in parse_qsl(parsed.query, keep_blank_values=False):
        if re.fullmatch(r"[a-z_]+", key):
            params.append((key, value))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write("[oc_recovery]\n")
        for key, value in params:
            if "\n" in value or "\r" in value or "\0" in value:
                sys.exit("Invalid control character in PostgreSQL connection parameter.")
            handle.write(f"{key}={pg_escape(value)}\n")
    return parsed.hostname

def resolve_container_file_path(model, service, container_path):
    top_secrets = model.get("secrets") or {}
    for entry in service.get("secrets") or []:
        if isinstance(entry, str):
            source = entry
            target = f"/run/secrets/{entry}"
        else:
            source = entry.get("source")
            target = entry.get("target") or (f"/run/secrets/{source}" if source else None)
        if target == container_path and source in top_secrets:
            host_file = top_secrets[source].get("file")
            if host_file:
                return host_file
    for mount in service.get("volumes") or []:
        if mount.get("type") == "bind" and mount.get("target") == container_path and mount.get("source"):
            return mount["source"]
    return None

def collect_secret_references(model, services, app_env):
    refs = []
    seen = set()

    def add_ref(entry):
        key = json.dumps(entry, sort_keys=True)
        if key not in seen:
            seen.add(key)
            refs.append(entry)

    for key, value in sorted(app_env.items()):
        if value is None or value == "":
            continue
        if key in SECRET_ENV_NAMES or SECRET_PATTERN.search(key):
            add_ref({"kind": "env", "name": key})

    top_secrets = model.get("secrets") or {}
    target_compose_secrets = {}
    for svc_name in ("app", "proxy"):
        svc = services.get(svc_name)
        if not svc:
            continue
        for entry in svc.get("secrets") or []:
            if isinstance(entry, str):
                source = entry
                target = f"/run/secrets/{entry}"
            else:
                source = entry.get("source") or ""
                target = entry.get("target") or (f"/run/secrets/{source}" if source else "")
            if not source:
                continue
            add_ref({
                "kind": "compose_secret",
                "service": svc_name,
                "name": source,
                "target": target,
            })
            host_file = (top_secrets.get(source) or {}).get("file")
            if host_file:
                present = os.path.isfile(host_file) and os.path.getsize(host_file) > 0
            else:
                # External or env-backed Compose secret declared in the Compose model.
                present = source in top_secrets
            target_compose_secrets[f"{svc_name}:{source}"] = present

    target_env_presence = {}
    for key, value in app_env.items():
        if value is None or value == "":
            continue
        if key.endswith("_FILE") or key == "GOOGLE_APPLICATION_CREDENTIALS":
            host_path = resolve_container_file_path(model, services["app"], value)
            if host_path is not None:
                target_env_presence[key] = os.path.isfile(host_path) and os.path.getsize(host_path) > 0
            else:
                target_env_presence[key] = True
        else:
            target_env_presence[key] = True
    return refs, target_env_presence, target_compose_secrets

try:
    model = json.loads(compose("config", "--format", "json"))
    services = model["services"]
    app = services["app"]
    environment = app.get("environment") or {}
    directory = environment.get("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY") or ""
    volume_name = None
    if directory:
        mounts = [mount for mount in app.get("volumes", []) if mount["target"] == directory]
        if len(mounts) != 1 or mounts[0]["type"] != "volume" or mounts[0].get("read_only"):
            sys.exit("Recovery requires a writable named volume for the private evidence directory.")
        volume_name = model["volumes"][mounts[0]["source"]]["name"]

    has_db_service = "db" in services
    configured_url_file = environment.get("DATABASE_URL_FILE")
    configured_url = environment.get("DATABASE_URL") or ""
    bundled_db_name = (
        (services["db"].get("environment") or {}).get("POSTGRES_DB")
        if has_db_service
        else None
    )
    is_bundled = (
        has_db_service
        and configured_url_file is None
        and bundled_db_name is not None
        and points_to_bundled_database(configured_url, bundled_db_name)
    )

    secret_refs, target_env_presence, target_compose_secrets = collect_secret_references(
        model, services, environment
    )

    if is_bundled:
        for container in compose("ps", "-aq", "app").split():
            deployed = container_env(container)
            if deployed.get("DATABASE_URL_FILE") is not None:
                sys.exit("The deployed app is not using the bundled Compose database.")
            if not points_to_bundled_database(deployed.get("DATABASE_URL", ""), bundled_db_name):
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
        if container_env(containers[0]).get("POSTGRES_DB") != bundled_db_name:
            sys.exit("The deployed db does not match the configured Compose database.")
        meta = {
            "dbMode": "bundled",
            "databaseContainer": containers[0],
            "storageMode": "external" if directory else "inline",
            "evidenceDir": "",
            "composeNetwork": "",
            "pgClient": "bundled_container",
            "secretReferences": secret_refs,
            "targetEnvPresence": target_env_presence,
            "targetComposeSecrets": target_compose_secrets,
        }
    else:
        # External PostgreSQL configured via Compose (DATABASE_URL_FILE secret or external DATABASE_URL).
        if configured_url_file is not None:
            host_url_file = resolve_container_file_path(model, app, configured_url_file)
            if not host_url_file or not os.path.isfile(host_url_file):
                sys.exit("Could not locate the host file for Compose DATABASE_URL_FILE.")
            with open(host_url_file, "r", encoding="utf-8") as handle:
                resolved_url = handle.read().strip()
            if not resolved_url:
                sys.exit("The configured Compose DATABASE_URL_FILE is empty.")
        elif configured_url:
            resolved_url = configured_url
        else:
            sys.exit("Configure DATABASE_URL or DATABASE_URL_FILE on app before backup or restore.")

        for container in compose("ps", "-aq", "app").split():
            deployed = container_env(container)
            if configured_url_file is not None:
                if deployed.get("DATABASE_URL_FILE") != configured_url_file:
                    sys.exit("The deployed app DATABASE_URL_FILE does not match the Compose configuration.")
            else:
                if deployed.get("DATABASE_URL_FILE") is not None or deployed.get("DATABASE_URL", "") != configured_url:
                    sys.exit("The deployed app DATABASE_URL does not match the Compose configuration.")
            if operation == "backup":
                if (deployed.get("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY") or "") != directory:
                    sys.exit("The deployed app evidence directory does not match the Compose configuration.")
                if directory:
                    actual = json.loads(docker("inspect", "--format", "{{json .Mounts}}", container))
                    if not any(m.get("Destination") == directory and m.get("Name") == volume_name for m in actual):
                        sys.exit("The deployed private evidence volume does not match the Compose configuration.")

        hostname = write_pg_service(resolved_url, service_file)
        has_host_pg = all(shutil.which(cmd) for cmd in ("psql", "pg_dump", "pg_restore"))
        compose_networks = model.get("networks") or {}
        app_networks = list((app.get("networks") or {}).keys())
        network_name = ""
        # Prefer an explicitly external network when app attaches to multiple networks (typical for external PG).
        for net_key in app_networks:
            net_cfg = compose_networks.get(net_key) or {}
            if net_cfg.get("external") and net_cfg.get("name"):
                network_name = net_cfg["name"]
                break
        if not network_name and app_networks and app_networks[0] in compose_networks:
            network_name = compose_networks[app_networks[0]].get("name") or ""
        elif not network_name and "default" in compose_networks:
            network_name = compose_networks["default"].get("name") or ""

        use_host_client = has_host_pg and hostname in ("127.0.0.1", "localhost", "::1")
        meta = {
            "dbMode": "compose_external",
            "databaseContainer": "",
            "storageMode": "external" if directory else "inline",
            "evidenceDir": "",
            "composeNetwork": network_name,
            "pgClient": "host" if use_host_client else "docker_postgres",
            "secretReferences": secret_refs,
            "targetEnvPresence": target_env_presence,
            "targetComposeSecrets": target_compose_secrets,
        }

    with open(meta_file, "w", encoding="utf-8") as handle:
        json.dump(meta, handle)
except (KeyError, TypeError, ValueError, subprocess.CalledProcessError):
    sys.exit("Could not verify the configured and deployed Compose database. Check the project and Compose files.")
PY
fi

meta_values=$(python3 - "$target_meta_file" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    meta = json.load(handle)

for key in ("dbMode", "databaseContainer", "storageMode", "pgClient", "composeNetwork"):
    print(meta.get(key) or "-")
PY
)
{
    IFS= read -r db_mode
    IFS= read -r database_container
    IFS= read -r storage_mode
    IFS= read -r pg_client
    IFS= read -r compose_network
} <<EOF
$meta_values
EOF
[ "$database_container" = "-" ] && database_container=""
[ "$compose_network" = "-" ] && compose_network=""

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        checksum=$(sha256sum <"$1")
    else
        checksum=$(shasum -a 256 <"$1")
    fi
    printf '%s' "${checksum%% *}"
}

POSTGRES_CLIENT_IMAGE="postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"

pg_docker_exec() {
    if [ -n "$compose_network" ]; then
        docker run --rm -i --network "$compose_network" \
            -v "$pg_service_file:/tmp/pg_service.conf:ro" \
            -e PGSERVICEFILE=/tmp/pg_service.conf \
            -e PGSERVICE=oc_recovery \
            "$POSTGRES_CLIENT_IMAGE" "$@"
    else
        docker run --rm -i \
            -v "$pg_service_file:/tmp/pg_service.conf:ro" \
            -e PGSERVICEFILE=/tmp/pg_service.conf \
            -e PGSERVICE=oc_recovery \
            "$POSTGRES_CLIENT_IMAGE" "$@"
    fi
}

run_psql_scalar() {
    sql_cmd=$1
    case "$pg_client" in
        bundled_container)
            docker exec --user postgres "$database_container" sh -ec '
                psql -X -qAt --no-password --host=/var/run/postgresql \
                    --username="$POSTGRES_USER" --dbname="$POSTGRES_DB" \
                    --set=ON_ERROR_STOP=1 --command="$1"
            ' sh "$sql_cmd"
            ;;
        host)
            PGSERVICEFILE="$pg_service_file" \
                psql -X -qAt --no-password --dbname="service=oc_recovery" --set=ON_ERROR_STOP=1 --command="$sql_cmd"
            ;;
        docker_postgres)
            pg_docker_exec psql -X -qAt --no-password --dbname="service=oc_recovery" --set=ON_ERROR_STOP=1 --command="$sql_cmd"
            ;;
    esac
}

run_pg_dump() {
    case "$pg_client" in
        bundled_container)
            docker exec --user postgres "$database_container" sh -ec '
                exec pg_dump --format=custom --no-password --host=/var/run/postgresql \
                    --username="$POSTGRES_USER" --dbname="$POSTGRES_DB" \
                    --exclude-table-data=public.access_codes --exclude-table-data=public.sessions \
                    --exclude-table-data=public.oidc_login_attempts
            '
            ;;
        host)
            PGSERVICEFILE="$pg_service_file" \
                pg_dump --format=custom --no-password --dbname="service=oc_recovery" \
                    --exclude-table-data=public.access_codes --exclude-table-data=public.sessions \
                    --exclude-table-data=public.oidc_login_attempts
            ;;
        docker_postgres)
            pg_docker_exec pg_dump --format=custom --no-password --dbname="service=oc_recovery" \
                --exclude-table-data=public.access_codes --exclude-table-data=public.sessions \
                --exclude-table-data=public.oidc_login_attempts
            ;;
    esac
}

capture_digests() {
    awk_prog='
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
    '
    case "$pg_client" in
        bundled_container)
            docker exec -i --user postgres "$database_container" sh -ec '
                set -o pipefail
                pg_restore --format=custom --data-only --table=github_change_captures \
                    --table=evidence_document_versions --table=external_finding_report_files \
                    --file=- | awk -F "\t" "$1"
            ' sh "$awk_prog" <"$archive"
            ;;
        host)
            data_sql="$work_dir/evidence_refs.sql"
            pg_restore --format=custom --data-only --table=github_change_captures \
                --table=evidence_document_versions --table=external_finding_report_files \
                --file="$data_sql" "$archive"
            awk -F "\t" "$awk_prog" <"$data_sql"
            rm -f "$data_sql"
            ;;
        docker_postgres)
            pg_docker_exec sh -ec '
                set -o pipefail
                pg_restore --format=custom --data-only --table=github_change_captures \
                    --table=evidence_document_versions --table=external_finding_report_files \
                    --file=- | awk -F "\t" "$1"
            ' sh "$awk_prog" <"$archive"
            ;;
    esac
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
                required.discard(member.name.removeprefix("./"))
except (OSError, tarfile.TarError):
    sys.exit("Invalid private evidence archive.")

if required:
    sys.exit("Private evidence archive is missing a database-referenced object.")
' "$evidence"
}

archive_direct_evidence() {
    python3 - "$direct_evidence_dir" "$evidence" <<'PY'
import hashlib
import io
import os
import re
import sys
import tarfile

root, out_tar = sys.argv[1:3]
objects_dir = os.path.join(root, "objects")
digest_re = re.compile(r"^[0-9a-f]{64}$")

if not os.path.isdir(root):
    sys.exit("Evidence directory does not exist.")

with tarfile.open(out_tar, "w", format=tarfile.USTAR_FORMAT) as archive:
    if os.path.isdir(objects_dir):
        for name in sorted(os.listdir(objects_dir)):
            if name.startswith("."):
                continue
            if not digest_re.match(name):
                sys.exit("Invalid evidence object name in evidence directory.")
            path = os.path.join(objects_dir, name)
            with open(path, "rb") as handle:
                data = handle.read()
            if hashlib.sha256(data).hexdigest() != name:
                sys.exit("Evidence object digest mismatch in evidence directory.")
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o600
            info.uid = 0
            info.gid = 0
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
PY
}

restore_direct_evidence() {
    expected_digest=$1
    python3 - "$direct_evidence_dir" "$evidence" "$expected_digest" <<'PY'
import hashlib
import os
import re
import sys
import tarfile

root, in_tar, expected_digest = sys.argv[1:4]
digest_re = re.compile(r"^[0-9a-f]{64}$")

with open(in_tar, "rb") as handle:
    actual = hashlib.sha256(handle.read()).hexdigest()
if actual != expected_digest:
    sys.exit("Backup checksum does not match evidence.tar.")

os.makedirs(root, mode=0o700, exist_ok=True)
objects_dir = os.path.join(root, "objects")
os.makedirs(objects_dir, mode=0o700, exist_ok=True)

with tarfile.open(in_tar, "r:") as archive:
    for member in archive:
        if not member.isreg():
            continue
        name = member.name.removeprefix("./")
        if not digest_re.match(name):
            sys.exit("Invalid private evidence archive.")
        stream = archive.extractfile(member)
        if stream is None:
            sys.exit("Invalid private evidence archive.")
        data = stream.read()
        if hashlib.sha256(data).hexdigest() != name:
            sys.exit("Invalid private evidence archive.")
        dest = os.path.join(objects_dir, name)
        if os.path.exists(dest):
            with open(dest, "rb") as existing:
                if existing.read() != data:
                    sys.exit("Target evidence directory already contains conflicting data.")
        else:
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
PY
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

mark_restored_pause() {
    taken_at=$1
    source_digest=$2
    pause_sql="BEGIN;
SELECT set_config('oc.backup_taken_at', :'backup_taken_at', true);
SELECT set_config('oc.source_backup_digest', :'source_backup_digest', true);
DO \$\$
BEGIN
    IF to_regclass('public.installation_identity') IS NOT NULL THEN
        INSERT INTO public.installation_identity (
            id, mode, restored_from_backup_at, source_backup_digest, restored_at,
            confirmed_at, confirmed_by_member_id, updated_at
        )
        VALUES (
            true,
            'unconfirmed',
            COALESCE(NULLIF(current_setting('oc.backup_taken_at', true), '')::timestamptz, statement_timestamp()),
            NULLIF(current_setting('oc.source_backup_digest', true), ''),
            statement_timestamp(),
            NULL,
            NULL,
            statement_timestamp()
        )
        ON CONFLICT (id) DO UPDATE SET
            mode = 'unconfirmed',
            restored_from_backup_at = EXCLUDED.restored_from_backup_at,
            source_backup_digest = EXCLUDED.source_backup_digest,
            restored_at = statement_timestamp(),
            confirmed_at = NULL,
            confirmed_by_member_id = NULL,
            updated_at = statement_timestamp();
    ELSE
        CREATE TABLE IF NOT EXISTS public._open_compliance_pending_restore (
            backup_taken_at timestamptz,
            source_backup_digest text,
            recorded_at timestamptz NOT NULL DEFAULT statement_timestamp()
        );
        DELETE FROM public._open_compliance_pending_restore;
        INSERT INTO public._open_compliance_pending_restore (backup_taken_at, source_backup_digest)
        VALUES (
            COALESCE(NULLIF(current_setting('oc.backup_taken_at', true), '')::timestamptz, statement_timestamp()),
            NULLIF(current_setting('oc.source_backup_digest', true), '')
        );
    END IF;
END \$\$;
COMMIT;"

    case "$pg_client" in
        bundled_container)
            printf '%s\n' "$pause_sql" | docker exec -i --user postgres "$database_container" sh -ec '
                psql -X -q --no-password --host=/var/run/postgresql \
                    --username="$POSTGRES_USER" --dbname="$POSTGRES_DB" \
                    --set=ON_ERROR_STOP=1 \
                    --set="backup_taken_at=$1" \
                    --set="source_backup_digest=$2" >/dev/null
            ' sh "$taken_at" "$source_digest"
            ;;
        host)
            printf '%s\n' "$pause_sql" | PGSERVICEFILE="$pg_service_file" \
                psql -X -q --no-password --dbname="service=oc_recovery" --set=ON_ERROR_STOP=1 \
                    --set="backup_taken_at=$taken_at" \
                    --set="source_backup_digest=$source_digest" >/dev/null
            ;;
        docker_postgres)
            printf '%s\n' "$pause_sql" | pg_docker_exec psql -X -q --no-password --dbname="service=oc_recovery" --set=ON_ERROR_STOP=1 \
                --set="backup_taken_at=$taken_at" \
                --set="source_backup_digest=$source_digest" >/dev/null
            ;;
    esac
}

case "$operation" in
    backup)
        initialized=$(run_psql_scalar \
            "SELECT COALESCE(bool_and(success), false) FROM public._sqlx_migrations") \
            || fail 'The PostgreSQL database has no valid Open Compliance migration history.'
        [ "$initialized" = t ] || fail 'The PostgreSQL database has no valid Open Compliance migration history.'

        backup_taken_at=$(run_psql_scalar \
            "SELECT to_char(statement_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')") \
            || fail 'Could not read PostgreSQL timestamp for backup manifest.'

        db_secret_refs=$(run_psql_scalar \
            "SELECT CASE WHEN to_regclass('public.connector_inventory') IS NOT NULL THEN COALESCE((
                SELECT string_agg(provider || '|' || secret_reference, E'\n' ORDER BY provider, secret_reference)
                FROM (
                    SELECT DISTINCT provider, secret_reference
                    FROM public.connector_inventory
                    WHERE secret_reference IS NOT NULL AND btrim(secret_reference) <> ''
                ) refs
            ), '') ELSE '' END") || db_secret_refs=""

        mkdir -p "$(dirname "$directory")"
        mkdir "$directory" || fail 'Choose a backup directory that does not exist.'
        backup_tmp_created=1

        run_pg_dump >"$archive"

        digest=$(sha256 "$archive")
        refs=$(capture_digests)
        evidence_digest=""
        if [ "$storage_mode" = external ]; then
            if [ "$direct_mode" -eq 1 ]; then
                archive_direct_evidence
            else
                docker compose "$@" run --rm --no-deps --pull never -T app archive-evidence >"$evidence"
            fi
            require_evidence "$refs"
            evidence_digest=$(sha256 "$evidence")
        else
            [ -z "$refs" ] || fail 'The database refers to private evidence. Use the evidence-store Compose overlay or --evidence-dir.'
        fi

        python3 - "$target_meta_file" "$manifest" "$format_v3" "$storage_mode" "$digest" "$evidence_digest" "$backup_taken_at" "$db_secret_refs" <<'PY'
import json
import sys

meta_file, out_manifest, fmt, storage_mode, db_digest, ev_digest, taken_at, db_refs_raw = sys.argv[1:9]
with open(meta_file, "r", encoding="utf-8") as handle:
    meta = json.load(handle)

secret_refs = list(meta.get("secretReferences") or [])
seen = {json.dumps(item, sort_keys=True) for item in secret_refs}

for line in db_refs_raw.splitlines():
    if "|" not in line:
        continue
    provider, ref_name = line.split("|", 1)
    provider = provider.strip()
    ref_name = ref_name.strip()
    if not provider or not ref_name:
        continue
    entry = {"kind": "connector_inventory", "provider": provider, "name": ref_name}
    key = json.dumps(entry, sort_keys=True)
    if key not in seen:
        seen.add(key)
        secret_refs.append(entry)

secret_refs.sort(key=lambda item: (item.get("kind", ""), item.get("service", ""), item.get("provider", ""), item.get("name", "")))

payload = {
    "format": fmt,
    "storageMode": storage_mode,
    "databaseDigest": db_digest,
    "backupTakenAt": taken_at,
    "secretReferences": secret_refs,
}
if storage_mode == "external":
    payload["evidenceDigest"] = ev_digest

with open(out_manifest, "w", encoding="utf-8") as handle:
    json.dump(payload, handle, indent=2)
    handle.write("\n")
PY
        backup_tmp_created=0
        printf 'Backup written to %s\n' "$directory"
        ;;
    restore)
        [ -f "$archive" ] && [ -f "$manifest" ] || fail 'The backup is missing database.dump or manifest.'

        parsed_manifest_file="$work_dir/parsed_manifest.json"
        python3 - "$manifest" "$parsed_manifest_file" "$storage_mode" "$format_v1" "$format_v2" "$format_v3" <<'PY'
import json
import os
import re
import sys

manifest_path, out_path, target_storage, fmt_v1, fmt_v2, fmt_v3 = sys.argv[1:7]
digest_re = re.compile(r"^[0-9a-f]{64}$")
iso_re = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")

raw_bytes = open(manifest_path, "rb").read()
if len(raw_bytes) == 0 or len(raw_bytes) > 65536:
    sys.exit("Invalid backup manifest.")
try:
    text = raw_bytes.decode("utf-8")
except UnicodeDecodeError:
    sys.exit("Invalid backup manifest.")

stripped = text.lstrip()
if stripped.startswith("{"):
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        sys.exit("Invalid backup manifest.")
    if not isinstance(doc, dict):
        sys.exit("Invalid backup manifest.")
    fmt = doc.get("format")
    if fmt != fmt_v3:
        sys.exit("Unsupported backup format.")
    backup_storage = doc.get("storageMode")
    if backup_storage not in ("inline", "external"):
        sys.exit("Invalid backup manifest.")
    db_digest = doc.get("databaseDigest")
    if not isinstance(db_digest, str) or not digest_re.match(db_digest):
        sys.exit("Invalid backup checksum.")
    ev_digest = ""
    if backup_storage == "external":
        ev_val = doc.get("evidenceDigest")
        if not isinstance(ev_val, str) or not digest_re.match(ev_val):
            sys.exit("Invalid backup checksum.")
        ev_digest = ev_val
    elif "evidenceDigest" in doc and doc["evidenceDigest"] is not None:
        sys.exit("Invalid backup manifest.")
    taken_at = doc.get("backupTakenAt") or ""
    if not isinstance(taken_at, str) or not iso_re.match(taken_at):
        sys.exit("Invalid backup manifest.")
    secret_refs = doc.get("secretReferences")
    if not isinstance(secret_refs, list):
        sys.exit("Invalid backup manifest.")
    for item in secret_refs:
        if not isinstance(item, dict) or not isinstance(item.get("kind"), str) or not isinstance(item.get("name"), str):
            sys.exit("Invalid backup manifest.")
else:
    # Legacy v1/v2 single-line manifest format.
    if len(raw_bytes) > 192 or not text.endswith("\n") or text.count("\n") != 1:
        sys.exit("Invalid backup manifest.")
    parts = text[:-1].split(" ")
    if len(parts) < 2:
        sys.exit("Invalid backup manifest.")
    fmt = parts[0]
    if fmt == fmt_v1:
        if len(parts) != 2:
            sys.exit("Invalid backup manifest.")
        backup_storage = "inline"
        db_digest = parts[1]
        ev_digest = ""
    elif fmt == fmt_v2:
        if len(parts) != 3:
            sys.exit("Invalid backup manifest.")
        backup_storage = "external"
        db_digest = parts[1]
        ev_digest = parts[2]
    else:
        sys.exit("Unsupported backup format.")
    if not digest_re.match(db_digest):
        sys.exit("Invalid backup checksum.")
    if backup_storage == "external" and not digest_re.match(ev_digest):
        sys.exit("Invalid backup checksum.")
    taken_at = ""
    secret_refs = []

if backup_storage == "external" and target_storage != "external":
    sys.exit("Use the evidence-store Compose overlay or --evidence-dir to restore this backup.")

with open(out_path, "w", encoding="utf-8") as handle:
    json.dump({
        "storageMode": backup_storage,
        "databaseDigest": db_digest,
        "evidenceDigest": ev_digest,
        "backupTakenAt": taken_at,
        "secretReferences": secret_refs,
    }, handle)
PY

        manifest_values=$(python3 - "$parsed_manifest_file" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    doc = json.load(handle)

for key in ("storageMode", "databaseDigest", "evidenceDigest", "backupTakenAt"):
    print(doc.get(key) or "-")
PY
)
        {
            IFS= read -r backup_storage_mode
            IFS= read -r digest
            IFS= read -r evidence_digest
            IFS= read -r backup_taken_at
        } <<EOF
$manifest_values
EOF
        [ "$evidence_digest" = "-" ] && evidence_digest=""
        [ "$backup_taken_at" = "-" ] && backup_taken_at=""

        if [ "$backup_storage_mode" = external ]; then
            [ -f "$evidence" ] || fail 'The backup is missing evidence.tar.'
        fi

        if [ "$direct_mode" -eq 0 ]; then
            active_app=$(docker compose "$@" ps -aq --status running --status restarting --status paused app)
            [ -z "$active_app" ] || fail 'Stop the app service before restoring into the PostgreSQL database.'
        fi

        [ "$(sha256 "$archive")" = "$digest" ] || fail 'Backup checksum does not match database.dump.'
        refs=$(capture_digests)
        if [ "$backup_storage_mode" = external ]; then
            [ "$(sha256 "$evidence")" = "$evidence_digest" ] || fail 'Backup checksum does not match evidence.tar.'
            require_evidence "$refs"
            empty=$(run_psql_scalar "$empty_query")
            [ "$empty" = t ] || fail 'Restore requires an empty database. Use a new Compose project and volume or an empty PostgreSQL database.'
            if [ "$direct_mode" -eq 1 ]; then
                restore_direct_evidence "$evidence_digest"
            else
                docker compose "$@" run --rm --no-deps --pull never -T app restore-evidence "$evidence_digest" <"$evidence"
            fi
        else
            [ -z "$refs" ] || fail 'The backup refers to private evidence but has no evidence.tar.'
        fi

        case "$pg_client" in
            bundled_container)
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
                ;;
            host)
                staged_dump="$work_dir/database.dump"
                cp "$archive" "$staged_dump"
                [ "$(sha256 "$staged_dump")" = "$digest" ] || fail 'Backup checksum does not match database.dump.'
                contents=$(pg_restore --format=custom --list "$staged_dump")
                if printf '%s\n' "$contents" | grep -Eq '^[0-9]+; +[0-9]+ +[0-9]+ +TABLE DATA public (access_codes|sessions|oidc_login_attempts) '; then
                    fail 'Backup contains transient sign-in data.'
                fi
                if ! printf '%s\n' "$contents" | grep -Eq '^[0-9]+; +[0-9]+ +[0-9]+ +TABLE DATA public _sqlx_migrations '; then
                    fail 'Backup does not contain Open Compliance migration history.'
                fi
                empty=$(run_psql_scalar "$empty_query")
                [ "$empty" = t ] || fail 'Restore requires an empty database. Use an empty PostgreSQL database.'
                PGSERVICEFILE="$pg_service_file" \
                    pg_restore --no-password --dbname="service=oc_recovery" --format=custom --single-transaction --no-owner --no-privileges "$staged_dump"
                rm -f "$staged_dump"
                ;;
            docker_postgres)
                pg_docker_exec sh -ec '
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
                    empty=$(psql -X -qAt --no-password --dbname="service=oc_recovery" --set=ON_ERROR_STOP=1 --command="$2")
                    if [ "$empty" != t ]; then
                        printf "%s\n" "Restore requires an empty database. Use an empty PostgreSQL database." >&2
                        exit 1
                    fi
                    pg_restore --no-password --dbname="service=oc_recovery" --format=custom --single-transaction --no-owner --no-privileges "$scratch/database.dump"
                ' sh "$digest" "$empty_query" <"$archive"
                ;;
        esac

        # Mark the restored database paused until an administrator confirms production or drill.
        mark_restored_pause "$backup_taken_at" "$digest"

        # Report any secret references listed in the backup manifest that are missing on the target.
        # Secret values are never printed.
        python3 - "$parsed_manifest_file" "$target_meta_file" <<'PY'
import json
import os
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    manifest = json.load(handle)
with open(sys.argv[2], "r", encoding="utf-8") as handle:
    meta = json.load(handle)

target_env = meta.get("targetEnvPresence") or {}
target_secrets = meta.get("targetComposeSecrets") or {}
missing = []

for ref in manifest.get("secretReferences") or []:
    kind = ref.get("kind")
    name = ref.get("name", "")
    if kind == "env":
        if not target_env.get(name, False):
            missing.append(f"env:{name}")
    elif kind == "compose_secret":
        service = ref.get("service", "")
        if not target_secrets.get(f"{service}:{name}", False):
            missing.append(f"compose_secret:{service}:{name}")
    elif kind == "connector_inventory":
        provider = ref.get("provider", "")
        present = False
        if name.startswith("env:"):
            env_name = name[4:]
            present = bool(target_env.get(env_name, False))
        elif name.startswith("/run/secrets/"):
            sec_name = name[len("/run/secrets/"):]
            present = bool(target_secrets.get(f"app:{sec_name}", False)) or (
                os.path.isfile(name) and os.path.getsize(name) > 0
            )
        elif name.startswith("/"):
            present = os.path.isfile(name) and os.path.getsize(name) > 0
        else:
            present = bool(target_env.get(name, False))
        if not present:
            missing.append(f"connector_inventory:{provider}:{name}")

for item in missing:
    print(f"Missing secret reference: {item}")
PY

        printf 'Database restored from %s (collection paused until confirmed as production or drill)\n' "$directory"
        ;;
esac
