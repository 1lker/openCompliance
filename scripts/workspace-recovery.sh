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
pg_host_service_file="$work_dir/pg_host_service.conf"
pg_mounts_file="$work_dir/pg_client_mounts.json"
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

# Authoritative manifest of every secret environment variable read by the API server and its SDK
# credential chains, derived directly from code (verified by `apps/api/tests/cli/recovery_script_fixes.rs`).
# Names only; secret values are never written to backup manifests or printed.
# BEGIN_SECRET_ENV_MANIFEST
SECRET_ENV_MANIFEST='
AWS_CONTAINER_AUTHORIZATION_TOKEN
AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE
AWS_SECRET_ACCESS_KEY
AWS_SESSION_TOKEN
AWS_SHARED_CREDENTIALS_FILE
AWS_WEB_IDENTITY_TOKEN_FILE
DATABASE_URL
DATABASE_URL_FILE
DRATA_API_TOKEN
GOOGLE_APPLICATION_CREDENTIALS
OPEN_COMPLIANCE_ANTHROPIC_ADMIN_KEY_FILE
OPEN_COMPLIANCE_AUTH0_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID
OPEN_COMPLIANCE_AWS_EXTERNAL_ID
OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE
OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE
OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_CERTIFICATE_FILE
OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_AZURE_DEVOPS_DELEGATED_TOKEN_FILE
OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE
OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE
OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE
OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE
OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE
OPEN_COMPLIANCE_CONFLUENCE_API_TOKEN_FILE
OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY
OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_DATADOG_API_KEY_FILE
OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE
OPEN_COMPLIANCE_DEEL_TOKEN_FILE
OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE
OPEN_COMPLIANCE_DRAFT_MODEL_TOKEN
OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE
OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE
OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_FLEET_API_TOKEN_FILE
OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE
OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY
OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE
OPEN_COMPLIANCE_GITHUB_CA_FILE
OPEN_COMPLIANCE_GITLAB_TOKEN_FILE
OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE
OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE
OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_JIRA_TOKEN_FILE
OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE
OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE
OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE
OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_LINEAR_TOKEN_FILE
OPEN_COMPLIANCE_METRICS_TOKEN_FILE
OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE
OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE
OPEN_COMPLIANCE_NOTION_TOKEN_FILE
OPEN_COMPLIANCE_OIDC_CLIENT_SECRET
OPEN_COMPLIANCE_OIDC_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE
OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID
OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL
OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID
OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE
OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE
OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_PERSONIO_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_HIBOB_TOKEN_FILE
OPEN_COMPLIANCE_PLATFORM_KEY_FILE
OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE
OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE
OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE
OPEN_COMPLIANCE_RENDER_TOKEN_FILE
OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE
OPEN_COMPLIANCE_OCI_PRIVATE_KEY_FILE
OPEN_COMPLIANCE_OPENAI_ADMIN_KEY_FILE
OPEN_COMPLIANCE_CLERK_SECRET_KEY_FILE
OPEN_COMPLIANCE_DOPPLER_AUDIT_TOKEN_FILE
OPEN_COMPLIANCE_DOPPLER_SERVICE_ACCOUNT_TOKEN_FILE
OPEN_COMPLIANCE_HETZNER_TOKEN_FILE
OPEN_COMPLIANCE_HETZNER_TOKEN_2_FILE
OPEN_COMPLIANCE_HETZNER_TOKEN_3_FILE
OPEN_COMPLIANCE_HETZNER_TOKEN_4_FILE
OPEN_COMPLIANCE_HETZNER_TOKEN_5_FILE
OPEN_COMPLIANCE_KUBERNETES_CA_FILE
OPEN_COMPLIANCE_KUBERNETES_AUTH_TOKEN_FILE
OPEN_COMPLIANCE_SENTRY_AUTH_TOKEN_FILE
OPEN_COMPLIANCE_TERRAFORM_TOKEN_FILE
OPEN_COMPLIANCE_TERRAFORM_CA_FILE
OPEN_COMPLIANCE_POSTHOG_AUTH_TOKEN_FILE
OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_SLACK_TOKEN_FILE
OPEN_COMPLIANCE_SMTP_PASSWORD_FILE
OPEN_COMPLIANCE_SENTINELONE_API_TOKEN_FILE
OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE
OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE
OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE
OPEN_COMPLIANCE_TAILSCALE_CLIENT_SECRET_FILE
OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE
OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE
OPEN_COMPLIANCE_VERCEL_TOKEN_FILE
OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE
OPEN_COMPLIANCE_ZENDESK_API_TOKEN_FILE
OPEN_COMPLIANCE_ZENDESK_CLIENT_SECRET_FILE
'
# END_SECRET_ENV_MANIFEST

# Inspect deployment target (direct external PG, bundled Compose PG, or external Compose PG).
# Sensitive URLs and credentials are written ONLY to mode-0600 pg_service files, never stdout/argv.
if [ "$direct_mode" -eq 1 ]; then
    command -v psql >/dev/null 2>&1 || fail 'Install psql for external PostgreSQL recovery.'
    command -v pg_dump >/dev/null 2>&1 || fail 'Install pg_dump for external PostgreSQL recovery.'
    command -v pg_restore >/dev/null 2>&1 || fail 'Install pg_restore for external PostgreSQL recovery.'

    python3 - "$database_url_file" "$direct_evidence_dir" "$pg_service_file" "$pg_host_service_file" "$pg_mounts_file" "$target_meta_file" "$extra_secret_refs" "$SECRET_ENV_MANIFEST" <<'PY'
import json
import os
import re
import sys
from urllib.parse import parse_qsl, unquote, urlsplit

(
    url_file,
    evidence_dir,
    service_file,
    host_service_file,
    mounts_file,
    meta_file,
    extra_refs_raw,
    manifest_raw,
) = sys.argv[1:9]

SECRET_ENV_NAMES = {line.strip() for line in manifest_raw.splitlines() if line.strip()}
SECRET_DIR_ENV_NAMES = {"OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY"}
SECRET_FILE_ENV_NAMES = {
    name
    for name in SECRET_ENV_NAMES
    if name.endswith("_FILE") or name == "GOOGLE_APPLICATION_CREDENTIALS"
}
SECRET_PATTERN = re.compile(
    r"(SECRET|PASSWORD|PRIVATE_KEY|SIGNING_KEY|API_KEY|API_TOKEN|METRICS_TOKEN|MODEL_TOKEN|SESSION_TOKEN|CREDENTIALS|CLIENT_CERTIFICATE|EXTERNAL_ID|TLS_KEY|TLS_CERT)(_FILE)?$"
)
APP_ENV_PREFIXES = (
    "OPEN_COMPLIANCE_",
    "DATABASE_URL",
    "AWS_",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "DRATA_",
)

# PostgreSQL libpq connection URI & connection service file format:
# - https://www.postgresql.org/docs/current/libpq-connect.html#LIBPQ-CONNSTRING-URIS
# - https://www.postgresql.org/docs/current/libpq-pgservice.html
def write_pg_service(url_value: str, path: str) -> None:
    invalid_msg = "Invalid PostgreSQL URL in --database-url-file."
    try:
        parsed = urlsplit(url_value.strip())
        scheme = parsed.scheme
        hostname = parsed.hostname
        port = parsed.port
        username = parsed.username
        password = parsed.password
        url_path = parsed.path
        query = parsed.query
        fragment = parsed.fragment
    except ValueError:
        sys.exit(invalid_msg)
    if scheme not in ("postgres", "postgresql") or not hostname or fragment:
        sys.exit(invalid_msg)
    dbname = unquote(url_path.lstrip("/"))
    if not dbname:
        sys.exit("PostgreSQL URL in --database-url-file must include a database name.")
    params = [("host", hostname), ("dbname", dbname)]
    if port is not None:
        params.append(("port", str(port)))
    if username is not None:
        params.append(("user", unquote(username)))
    if password is not None:
        params.append(("password", unquote(password)))
    for key, value in parse_qsl(query, keep_blank_values=False):
        if re.fullmatch(r"[a-z_]+", key):
            params.append((key, value))
    for _, value in params:
        if "\n" in value or "\r" in value or "\0" in value:
            sys.exit("Invalid control character in PostgreSQL connection parameter.")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write("[oc_recovery]\n")
        for key, value in params:
            handle.write(f"{key}={value}\n")

try:
    with open(url_file, "r", encoding="utf-8") as handle:
        raw_url = handle.read().strip()
except (OSError, UnicodeError):
    sys.exit("Could not read --database-url-file.")
if not raw_url:
    sys.exit("The --database-url-file is empty.")
write_pg_service(raw_url, service_file)
write_pg_service(raw_url, host_service_file)
with open(mounts_file, "w", encoding="utf-8") as handle:
    json.dump([], handle)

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
    if not env_value:
        continue
    if env_name in SECRET_DIR_ENV_NAMES:
        target_env_presence[env_name] = os.path.isdir(env_value)
    elif env_name in SECRET_FILE_ENV_NAMES or env_name.endswith("_FILE"):
        target_env_presence[env_name] = os.path.isfile(env_value) and os.path.getsize(env_value) > 0
    else:
        target_env_presence[env_name] = True
target_env_presence["DATABASE_URL_FILE"] = os.path.isfile(url_file) and os.path.getsize(url_file) > 0

secret_dir = os.environ.get("OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY") or ""
if not os.path.isdir(secret_dir):
    secret_dir = ""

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
    "targetSecretDir": secret_dir,
    "targetAppBindMounts": [],
    "targetAppSecrets": {},
}
with open(meta_file, "w", encoding="utf-8") as handle:
    json.dump(meta, handle)
PY
else
    python3 - "$operation" "$pg_service_file" "$pg_host_service_file" "$pg_mounts_file" "$target_meta_file" "$SECRET_ENV_MANIFEST" "$@" <<'PY'
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
from urllib.parse import parse_qsl, unquote, urlsplit

(
    operation,
    service_file,
    host_service_file,
    mounts_file,
    meta_file,
    manifest_raw,
    *options,
) = sys.argv[1:]

SECRET_ENV_NAMES = {line.strip() for line in manifest_raw.splitlines() if line.strip()}
SECRET_DIR_ENV_NAMES = {"OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY"}
SECRET_FILE_ENV_NAMES = {
    name
    for name in SECRET_ENV_NAMES
    if name.endswith("_FILE") or name == "GOOGLE_APPLICATION_CREDENTIALS"
}
SECRET_PATTERN = re.compile(
    r"(SECRET|PASSWORD|PRIVATE_KEY|SIGNING_KEY|API_KEY|API_TOKEN|METRICS_TOKEN|MODEL_TOKEN|SESSION_TOKEN|CREDENTIALS|CLIENT_CERTIFICATE|EXTERNAL_ID|TLS_KEY|TLS_CERT)(_FILE)?$"
)
# PostgreSQL libpq TLS file parameters:
# - https://www.postgresql.org/docs/current/libpq-ssl.html
# - https://www.postgresql.org/docs/current/libpq-connect.html#LIBPQ-PARAMKEYWORDS
TLS_FILE_PARAMS = ("sslrootcert", "sslcert", "sslkey", "sslcrl")

def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=True).stdout

def compose(*args):
    return docker("compose", *options, *args)

def container_env(container):
    values = json.loads(docker("inspect", "--format", "{{json .Config.Env}}", container))
    return dict(value.split("=", 1) for value in values if "=" in value)

def docker_network_exists(name: str) -> bool:
    if not name:
        return False
    # Docker Compose creates the default `<project>_default` network only when services start.
    # On a fresh external-PostgreSQL project (`deploy/compose/external-postgres.yaml`), `db` is disabled
    # and `app` is stopped, so `<project>_default` does not exist yet. Verify network existence
    # with `docker network inspect` before passing `--network` to `docker run`; omitting `--network`
    # attaches the ephemeral client container to Docker's default bridge network.
    # Docs:
    # - https://docs.docker.com/compose/networking/
    # - https://docs.docker.com/reference/cli/docker/network/inspect/
    # - https://docs.docker.com/reference/cli/docker/container/run/#network
    return (
        subprocess.run(
            ["docker", "network", "inspect", name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
        == 0
    )

def points_to_bundled_database(value, database):
    try:
        url = urlsplit(value)
        port = url.port
    except ValueError:
        return False
    return (
        url.scheme in ("postgres", "postgresql")
        and url.hostname == "db"
        and port in (None, 5432)
        and unquote(url.path) == "/" + database
        and not (url.query or url.fragment)
    )

def extract_app_mounts(model, service):
    top_secrets = model.get("secrets") or {}
    secret_targets = {}
    for entry in service.get("secrets") or []:
        if isinstance(entry, str):
            source = entry
            target = f"/run/secrets/{entry}"
        else:
            source = entry.get("source")
            target = entry.get("target") or (f"/run/secrets/{source}" if source else None)
        if target and source in top_secrets:
            host_file = top_secrets[source].get("file")
            if host_file:
                secret_targets[posixpath.normpath(target)] = host_file
    bind_mounts = []
    for mount in service.get("volumes") or []:
        if mount.get("type") == "bind" and mount.get("source") and mount.get("target"):
            bind_mounts.append(
                {"source": mount["source"], "target": posixpath.normpath(mount["target"])}
            )
    return secret_targets, bind_mounts

def resolve_container_file_path(model, service, container_path):
    if not container_path or not container_path.startswith("/"):
        return None
    norm_path = posixpath.normpath(container_path)
    secret_targets, bind_mounts = extract_app_mounts(model, service)
    if norm_path in secret_targets:
        return secret_targets[norm_path]
    best_match = None
    best_len = -1
    for mount in bind_mounts:
        target = mount["target"]
        if norm_path == target:
            return mount["source"]
        if target == "/" or norm_path.startswith(target + "/"):
            if len(target) > best_len:
                rel = norm_path[len(target):].lstrip("/")
                best_len = len(target)
                best_match = os.path.join(mount["source"], rel)
    return best_match

def is_env_backed_compose_secret(model, service, container_path):
    if not container_path or not container_path.startswith("/"):
        return False
    norm_path = posixpath.normpath(container_path)
    top_secrets = model.get("secrets") or {}
    for entry in service.get("secrets") or []:
        if isinstance(entry, str):
            source = entry
            target = f"/run/secrets/{entry}"
        else:
            source = entry.get("source")
            target = entry.get("target") or (f"/run/secrets/{source}" if source else None)
        if target and posixpath.normpath(target) == norm_path and source in top_secrets:
            sec_cfg = top_secrets[source] or {}
            if sec_cfg.get("environment"):
                return bool(os.environ.get(sec_cfg["environment"]))
    return False

# PostgreSQL libpq connection URI, service file, and TLS client parameters:
# - https://www.postgresql.org/docs/current/libpq-connect.html#LIBPQ-CONNSTRING-URIS
# - https://www.postgresql.org/docs/current/libpq-pgservice.html
# - https://www.postgresql.org/docs/current/libpq-ssl.html
def parse_pg_url(url_value: str):
    invalid_msg = "Invalid external PostgreSQL URL configured for app."
    try:
        parsed = urlsplit(url_value.strip())
        scheme = parsed.scheme
        hostname = parsed.hostname
        port = parsed.port
        username = parsed.username
        password = parsed.password
        url_path = parsed.path
        query = parsed.query
        fragment = parsed.fragment
    except ValueError:
        sys.exit(invalid_msg)
    if scheme not in ("postgres", "postgresql") or not hostname or fragment:
        sys.exit(invalid_msg)
    dbname = unquote(url_path.lstrip("/"))
    if not dbname:
        sys.exit("External PostgreSQL URL must include a database name.")
    params = [("host", hostname), ("dbname", dbname)]
    if port is not None:
        params.append(("port", str(port)))
    if username is not None:
        params.append(("user", unquote(username)))
    if password is not None:
        params.append(("password", unquote(password)))
    for key, value in parse_qsl(query, keep_blank_values=False):
        if re.fullmatch(r"[a-z_]+", key):
            params.append((key, value))
    for _, value in params:
        if "\n" in value or "\r" in value or "\0" in value:
            sys.exit("Invalid control character in PostgreSQL connection parameter.")
    return hostname, params

def write_service_file(params, path: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write("[oc_recovery]\n")
        for key, value in params:
            if "\n" in value or "\r" in value or "\0" in value:
                sys.exit("Invalid control character in PostgreSQL connection parameter.")
            handle.write(f"{key}={value}\n")

def resolve_tls_params(model, app, params):
    container_params = []
    host_params = []
    docker_mounts = []
    seen_targets = set()
    for key, value in params:
        if key in TLS_FILE_PARAMS and value.startswith("/") and not (key == "sslrootcert" and value == "system"):
            host_path = resolve_container_file_path(model, app, value)
            if host_path is not None:
                if not os.path.isfile(host_path):
                    sys.exit("Configured PostgreSQL TLS file does not exist on the host.")
                norm_target = posixpath.normpath(value)
                container_params.append((key, norm_target))
                host_params.append((key, host_path))
                if norm_target not in seen_targets:
                    seen_targets.add(norm_target)
                    docker_mounts.append({"source": host_path, "target": norm_target})
                continue
        container_params.append((key, value))
        host_params.append((key, value))
    return container_params, host_params, docker_mounts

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
            sec_cfg = top_secrets.get(source) or {}
            host_file = sec_cfg.get("file")
            if host_file:
                present = os.path.isfile(host_file) and os.path.getsize(host_file) > 0
            elif sec_cfg.get("environment"):
                present = bool(os.environ.get(sec_cfg["environment"]))
            else:
                present = bool(sec_cfg.get("external"))
            target_compose_secrets[f"{svc_name}:{source}"] = present

    target_env_presence = {}
    for key, value in app_env.items():
        if value is None or value == "":
            continue
        if key in SECRET_DIR_ENV_NAMES:
            host_path = resolve_container_file_path(model, services["app"], value)
            target_env_presence[key] = bool(host_path and os.path.isdir(host_path))
        elif key in SECRET_FILE_ENV_NAMES or key.endswith("_FILE"):
            host_path = resolve_container_file_path(model, services["app"], value)
            if host_path is not None:
                target_env_presence[key] = os.path.isfile(host_path) and os.path.getsize(host_path) > 0
            else:
                # Fail safe: an unmounted container path cannot be verified on disk, so report missing.
                target_env_presence[key] = is_env_backed_compose_secret(model, services["app"], value)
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
    app_secret_targets, app_bind_mounts = extract_app_mounts(model, app)
    configured_secret_dir = environment.get("OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY") or ""
    resolved_secret_dir = (
        resolve_container_file_path(model, app, configured_secret_dir)
        if configured_secret_dir
        else ""
    ) or ""
    if resolved_secret_dir and not os.path.isdir(resolved_secret_dir):
        resolved_secret_dir = ""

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
        with open(mounts_file, "w", encoding="utf-8") as handle:
            json.dump([], handle)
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
            "targetSecretDir": resolved_secret_dir,
            "targetAppBindMounts": app_bind_mounts,
            "targetAppSecrets": app_secret_targets,
        }
    else:
        # External PostgreSQL configured via Compose (DATABASE_URL_FILE secret or external DATABASE_URL).
        if configured_url_file is not None:
            host_url_file = resolve_container_file_path(model, app, configured_url_file)
            if not host_url_file or not os.path.isfile(host_url_file):
                sys.exit("Could not locate the host file for Compose DATABASE_URL_FILE.")
            try:
                with open(host_url_file, "r", encoding="utf-8") as handle:
                    resolved_url = handle.read().strip()
            except (OSError, UnicodeError):
                sys.exit("Could not read the host file for Compose DATABASE_URL_FILE.")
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

        hostname, url_params = parse_pg_url(resolved_url)
        container_params, host_params, docker_mounts = resolve_tls_params(model, app, url_params)
        write_service_file(container_params, service_file)
        write_service_file(host_params, host_service_file)
        with open(mounts_file, "w", encoding="utf-8") as handle:
            json.dump(docker_mounts, handle)

        has_host_pg = all(shutil.which(cmd) for cmd in ("psql", "pg_dump", "pg_restore"))
        compose_networks = model.get("networks") or {}
        app_networks = list((app.get("networks") or {}).keys())
        candidate_networks = []
        # Prefer explicitly external networks attached to app, then non-internal app networks, then Compose default.
        for net_key in app_networks:
            net_cfg = compose_networks.get(net_key) or {}
            if net_cfg.get("external") and net_cfg.get("name"):
                candidate_networks.append(net_cfg["name"])
        for net_key in app_networks:
            net_cfg = compose_networks.get(net_key) or {}
            if not net_cfg.get("internal") and net_cfg.get("name") and net_cfg["name"] not in candidate_networks:
                candidate_networks.append(net_cfg["name"])
        default_net_name = (compose_networks.get("default") or {}).get("name")
        if default_net_name and default_net_name not in candidate_networks:
            candidate_networks.append(default_net_name)

        network_name = ""
        for candidate in candidate_networks:
            if docker_network_exists(candidate):
                network_name = candidate
                break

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
            "targetSecretDir": resolved_secret_dir,
            "targetAppBindMounts": app_bind_mounts,
            "targetAppSecrets": app_secret_targets,
        }

    with open(meta_file, "w", encoding="utf-8") as handle:
        json.dump(meta, handle)
except (KeyError, TypeError, ValueError, OSError, UnicodeError, subprocess.CalledProcessError):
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

# Supported PostgreSQL major versions per PostgreSQL's versioning policy (15, 16, 17, 18):
# - https://www.postgresql.org/support/versioning/
# - https://www.postgresql.org/docs/current/app-pgdump.html (pg_dump requires same or newer major version than server)
# - https://www.postgresql.org/docs/current/app-pgrestore.html
# - https://www.postgresql.org/docs/current/runtime-config-preset.html (server_version_num = major * 10000 + minor)
POSTGRES_IMAGE_15="postgres:15-alpine"
POSTGRES_IMAGE_16="postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
POSTGRES_IMAGE_17="postgres:17-alpine"
POSTGRES_IMAGE_18="postgres:18-alpine"
POSTGRES_CLIENT_IMAGE="$POSTGRES_IMAGE_16"

pg_docker_exec() {
    # Invoke docker run via Python execvp without consuming stdin so redirected dump/SQL streams work.
    # Mounts pg_service.conf and any resolved TLS certificate/key files from services.app read-only.
    # Docs:
    # - https://docs.docker.com/reference/cli/docker/container/run/#network
    # - https://www.postgresql.org/docs/current/libpq-ssl.html
    python3 -c '
import json, os, sys
network, service_file, mounts_file, image = sys.argv[1:5]
cmd = sys.argv[5:]
argv = ["docker", "run", "--rm", "-i"]
if network:
    argv.extend(["--network", network])
argv.extend(["-v", f"{service_file}:/tmp/pg_service.conf:ro"])
if mounts_file and os.path.isfile(mounts_file):
    with open(mounts_file, "r", encoding="utf-8") as handle:
        mounts = json.load(handle)
    for item in mounts:
        src = item["source"]
        dst = item["target"]
        argv.extend(["-v", src + ":" + dst + ":ro"])
argv.extend([
    "-e", "PGSERVICEFILE=/tmp/pg_service.conf",
    "-e", "PGSERVICE=oc_recovery",
    image,
    *cmd,
])
os.execvp("docker", argv)
' "$compose_network" "$pg_service_file" "$pg_mounts_file" "$POSTGRES_CLIENT_IMAGE" "$@"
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
            PGSERVICEFILE="$pg_host_service_file" \
                psql -X -qAt --no-password --dbname="service=oc_recovery" --set=ON_ERROR_STOP=1 --command="$sql_cmd"
            ;;
        docker_postgres)
            pg_docker_exec psql -X -qAt --no-password --dbname="service=oc_recovery" --set=ON_ERROR_STOP=1 --command="$sql_cmd"
            ;;
    esac
}

host_tool_major() {
    tool_name=$1
    command -v "$tool_name" >/dev/null 2>&1 || return 1
    version_out=$("$tool_name" --version 2>/dev/null) || return 1
    python3 -c '
import re, sys
text = sys.argv[1]
match = re.search(r"\(PostgreSQL\)\s+(\d+)", text) or re.search(r"\b(\d+)\.\d+", text)
if not match:
    sys.exit(1)
print(int(match.group(1)))
' "$version_out"
}

select_external_pg_client() {
    # Bundled Compose runs pg_dump/pg_restore inside the bundled db container itself.
    [ "$db_mode" != "bundled" ] || return 0

    # Read server_version_num first (before writing any files or modifying the target) and select
    # a matching or newer major-version client per PostgreSQL pg_dump documentation:
    # - https://www.postgresql.org/docs/current/runtime-config-preset.html
    # - https://www.postgresql.org/docs/current/app-pgdump.html
    # - https://www.postgresql.org/support/versioning/
    server_version_num=$(run_psql_scalar "SHOW server_version_num") \
        || fail 'Could not read external PostgreSQL server version.'
    case "$server_version_num" in
        ''|*[!0-9]*)
            fail 'Could not parse external PostgreSQL server_version_num.'
            ;;
    esac
    server_major=$((server_version_num / 10000))
    [ "$server_major" -gt 0 ] || fail 'Could not determine external PostgreSQL server major version.'

    if [ "$pg_client" = "host" ]; then
        if [ "$operation" = "backup" ]; then
            dump_major=$(host_tool_major pg_dump) \
                || fail 'Could not determine installed host pg_dump major version.'
            if [ "$dump_major" -lt "$server_major" ]; then
                fail "External PostgreSQL server is major version ${server_major}, which requires pg_dump major version ${server_major} or newer (installed host pg_dump is major version ${dump_major}). Supported Docker client major versions are 15, 16, 17, and 18."
            fi
        fi
        restore_major=$(host_tool_major pg_restore) \
            || fail 'Could not determine installed host pg_restore major version.'
        if [ "$restore_major" -lt "$server_major" ]; then
            fail "External PostgreSQL server is major version ${server_major}, which requires pg_restore major version ${server_major} or newer (installed host pg_restore is major version ${restore_major}). Supported Docker client major versions are 15, 16, 17, and 18."
        fi
        return 0
    fi

    # Compose external PostgreSQL mode using docker_postgres: select exact supported major image,
    # or fall back to compatible host utilities when no Docker-only network is required.
    case "$server_major" in
        15) POSTGRES_CLIENT_IMAGE="$POSTGRES_IMAGE_15"; return 0 ;;
        16) POSTGRES_CLIENT_IMAGE="$POSTGRES_IMAGE_16"; return 0 ;;
        17) POSTGRES_CLIENT_IMAGE="$POSTGRES_IMAGE_17"; return 0 ;;
        18) POSTGRES_CLIENT_IMAGE="$POSTGRES_IMAGE_18"; return 0 ;;
    esac

    if [ -z "$compose_network" ] && command -v psql >/dev/null 2>&1 && command -v pg_dump >/dev/null 2>&1 && command -v pg_restore >/dev/null 2>&1; then
        host_dump_major=$(host_tool_major pg_dump || printf '0')
        host_restore_major=$(host_tool_major pg_restore || printf '0')
        if [ "$host_restore_major" -ge "$server_major" ] && { [ "$operation" != "backup" ] || [ "$host_dump_major" -ge "$server_major" ]; }; then
            pg_client="host"
            return 0
        fi
    fi

    fail "Unsupported external PostgreSQL major version ${server_major}: no matching client is available. Supported external PostgreSQL major versions are 15, 16, 17, and 18 (or install host PostgreSQL ${server_major} or newer client utilities)."
}

# The sign-in tables left out below are also emptied in the copy the app takes before migrating:
# keep this list and SIGN_IN_TABLES in apps/api/src/cli/database_copy.rs the same.
run_pg_dump() {
    case "$pg_client" in
        bundled_container)
            docker exec --user postgres "$database_container" sh -ec '
                exec pg_dump --format=custom --no-password --host=/var/run/postgresql \
                    --username="$POSTGRES_USER" --dbname="$POSTGRES_DB" \
                    --exclude-table-data=public.access_codes --exclude-table-data=public.sign_in_challenges --exclude-table-data=public.passkey_registrations --exclude-table-data=public.passkey_sign_ins --exclude-table-data=public.password_resets --exclude-table-data=public.provider_sign_ins --exclude-table-data=public.sessions --exclude-table-data=public.embed_links \
                    --exclude-table-data=public.oidc_login_attempts \
                    --exclude-table-data=public.identity_invitations \
                    --exclude-table-data=public.first_setup_token
            '
            ;;
        host)
            PGSERVICEFILE="$pg_host_service_file" \
                pg_dump --format=custom --no-password --dbname="service=oc_recovery" \
                    --exclude-table-data=public.access_codes --exclude-table-data=public.sign_in_challenges --exclude-table-data=public.passkey_registrations --exclude-table-data=public.passkey_sign_ins --exclude-table-data=public.password_resets --exclude-table-data=public.provider_sign_ins --exclude-table-data=public.sessions --exclude-table-data=public.embed_links \
                    --exclude-table-data=public.oidc_login_attempts \
                    --exclude-table-data=public.identity_invitations \
                    --exclude-table-data=public.first_setup_token
            ;;
        docker_postgres)
            pg_docker_exec pg_dump --format=custom --no-password --dbname="service=oc_recovery" \
                --exclude-table-data=public.access_codes --exclude-table-data=public.sign_in_challenges --exclude-table-data=public.passkey_registrations --exclude-table-data=public.passkey_sign_ins --exclude-table-data=public.password_resets --exclude-table-data=public.provider_sign_ins --exclude-table-data=public.sessions --exclude-table-data=public.embed_links \
                --exclude-table-data=public.oidc_login_attempts \
                --exclude-table-data=public.identity_invitations \
                --exclude-table-data=public.first_setup_token
            ;;
    esac
}

# The tables that name a file in the evidence store: the tables of the view
# evidence_object_references. A dump from an older version may lack some of them.
evidence_tables='--table=github_change_captures --table=evidence_document_versions
    --table=external_finding_report_files --table=training_material_files
    --table=record_comment_files --table=prowler_scan_imports --table=evidence_redactions
    --table=signing_requests --table=signing_outcomes --table=security_questionnaires'

# Prints the digest of every file the dump still needs. A row with tombstoned_at set
# keeps its digest, but retention or an erasure has deleted its file.
capture_digests() {
    awk_prog='
        BEGIN {
            wanted["github_change_captures"] = "artifact_digest"
            wanted["evidence_document_versions"] = "content_digest"
            wanted["external_finding_report_files"] = "content_digest"
            wanted["training_material_files"] = "content_digest"
            wanted["record_comment_files"] = "content_digest"
            wanted["prowler_scan_imports"] = "source_sha256"
            wanted["evidence_redactions"] = "redacted_content_digest"
            wanted["signing_requests"] = "source_hash"
            wanted["signing_outcomes"] = "file_hash"
            wanted["security_questionnaires"] = "original_digest"
        }
        !in_copy && /^COPY public\.[a-z_]+ \(/ {
            table = $0
            sub(/^COPY public\./, "", table)
            sub(/ .*$/, "", table)
            column_list = $0
            sub(/^[^(]*\(/, "", column_list)
            sub(/\).*$/, "", column_list)
            count = split(column_list, columns, ", ")
            in_copy = 1
            field = 0
            deleted = 0
            for (i = 1; i <= count; i++) {
                if (columns[i] == wanted[table]) field = i
                if (columns[i] == "tombstoned_at") deleted = i
            }
            next
        }
        $0 == "\\." { in_copy = 0; field = 0 }
        field && $field != "\\N" && (!deleted || $deleted == "\\N") {
            if (length($field) != 64 || $field ~ /[^0-9a-f]/) exit 1
            print $field
        }
    '
    # The table options are split into words on purpose.
    # shellcheck disable=SC2086
    case "$pg_client" in
        bundled_container)
            docker exec -i --user postgres "$database_container" sh -ec '
                set -o pipefail
                pg_restore --format=custom --data-only $2 --file=- | awk -F "\t" "$1"
            ' sh "$awk_prog" "$evidence_tables" <"$archive"
            ;;
        host)
            data_sql="$work_dir/evidence_refs.sql"
            pg_restore --format=custom --data-only $evidence_tables --file="$data_sql" "$archive"
            awk -F "\t" "$awk_prog" <"$data_sql"
            rm -f "$data_sql"
            ;;
        docker_postgres)
            pg_docker_exec sh -ec '
                set -o pipefail
                pg_restore --format=custom --data-only $2 --file=- | awk -F "\t" "$1"
            ' sh "$awk_prog" "$evidence_tables" <"$archive"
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
import stat
import sys
import tarfile

# Matches MAX_OBJECT_BYTES in apps/api/crates/core/src/evidence_store.rs.
MAX_OBJECT_BYTES = 8 * 1024 * 1024

root, out_tar = sys.argv[1:3]
objects_dir = os.path.join(root, "objects")
digest_re = re.compile(r"^[0-9a-f]{64}$")

if os.path.islink(root) or not os.path.isdir(root):
    sys.exit("Evidence directory does not exist.")

with tarfile.open(out_tar, "w", format=tarfile.USTAR_FORMAT) as archive:
    if os.path.lexists(objects_dir):
        if os.path.islink(objects_dir) or not os.path.isdir(objects_dir):
            sys.exit("Invalid evidence objects directory.")
        for name in sorted(os.listdir(objects_dir)):
            if name.startswith("."):
                continue
            if not digest_re.fullmatch(name):
                sys.exit("Invalid evidence object name in evidence directory.")
            path = os.path.join(objects_dir, name)
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_OBJECT_BYTES:
                sys.exit("Invalid evidence object in evidence directory.")
            with open(path, "rb") as handle:
                data = handle.read(MAX_OBJECT_BYTES + 1)
            if len(data) > MAX_OBJECT_BYTES or hashlib.sha256(data).hexdigest() != name:
                sys.exit("Evidence object digest mismatch in evidence directory.")
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o600
            info.uid = 0
            info.gid = 0
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    end_of_files = archive.fileobj.tell()
# Python fills the file up to a full tape record. The app, which restores the documents of a Compose
# install, accepts only the two empty blocks that end an archive.
os.truncate(out_tar, end_of_files + 2 * tarfile.BLOCKSIZE)
PY
}

# Prints how many bytes of evidence.tar the app gets, and their SHA-256. An archive that releases up to
# 0.3.1 wrote with --evidence-dir has more empty blocks at its end than the app accepts: those are left
# out. Any other archive is passed on whole, for the app to judge.
evidence_for_app() {
    python3 - "$evidence" "$1" <<'PY'
import hashlib
import os
import sys
import tarfile

path, expected = sys.argv[1:3]
CHUNK_BYTES = 1024 * 1024

size = os.path.getsize(path)
end = size
try:
    with tarfile.open(path, "r:") as archive:
        files_end = 0
        for member in archive:
            blocks = -(-member.size // tarfile.BLOCKSIZE)
            files_end = member.offset_data + blocks * tarfile.BLOCKSIZE
    end = min(size, files_end + 2 * tarfile.BLOCKSIZE)
except (OSError, tarfile.TarError):
    pass

whole = hashlib.sha256()
kept = hashlib.sha256()
only_empty = True
with open(path, "rb") as handle:
    left = end
    while left and (chunk := handle.read(min(left, CHUNK_BYTES))):
        whole.update(chunk)
        kept.update(chunk)
        left -= len(chunk)
    while chunk := handle.read(CHUNK_BYTES):
        whole.update(chunk)
        only_empty = only_empty and not any(chunk)
if whole.hexdigest() != expected:
    sys.exit("Backup checksum does not match evidence.tar.")
print(f"{end} {kept.hexdigest()}" if only_empty else f"{size} {expected}")
PY
}

restore_direct_evidence() {
    expected_digest=$1
    python3 - "$direct_evidence_dir" "$evidence" "$expected_digest" <<'PY'
import hashlib
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile

# Aligned with EvidenceStore::restore in apps/api/crates/core/src/evidence_store.rs:
# - MAX_OBJECT_BYTES = 8 MiB
# - enforce private 0o700 permissions on --evidence-dir and objects/
# - reject non-regular, duplicate, invalid-name, or oversized tar entries
# - stage atomically inside --evidence-dir before committing into objects/
MAX_OBJECT_BYTES = 8 * 1024 * 1024

root, in_tar, expected_digest = sys.argv[1:4]
digest_re = re.compile(r"^[0-9a-f]{64}$")

if not digest_re.fullmatch(expected_digest):
    sys.exit("Invalid backup checksum.")

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

try:
    actual = sha256_file(in_tar)
except OSError:
    sys.exit("Could not read evidence.tar.")
if actual != expected_digest:
    sys.exit("Backup checksum does not match evidence.tar.")

if os.path.lexists(root):
    if os.path.islink(root) or not os.path.isdir(root):
        sys.exit("Target --evidence-dir must be a directory.")
    os.chmod(root, 0o700)
else:
    os.makedirs(root, mode=0o700, exist_ok=True)
    os.chmod(root, 0o700)

if (os.lstat(root).st_mode & 0o077) != 0:
    sys.exit("Target --evidence-dir must have private 0700 permissions.")

objects_dir = os.path.join(root, "objects")
if os.path.lexists(objects_dir):
    if os.path.islink(objects_dir) or not os.path.isdir(objects_dir):
        sys.exit("Target evidence objects path must be a directory.")
    os.chmod(objects_dir, 0o700)
    if (os.lstat(objects_dir).st_mode & 0o077) != 0:
        sys.exit("Target evidence objects directory must have private 0700 permissions.")

def iter_validated_members(tar_path: str):
    seen = set()
    try:
        with tarfile.open(tar_path, "r:") as archive:
            for member in archive:
                if not member.isreg():
                    sys.exit("Private evidence archive must contain only regular files.")
                name = member.name
                if not digest_re.fullmatch(name):
                    sys.exit("Invalid private evidence archive.")
                if name in seen:
                    sys.exit("Duplicate entry in private evidence archive.")
                seen.add(name)
                if member.size < 0 or member.size > MAX_OBJECT_BYTES:
                    sys.exit("Private evidence archive object exceeds 8 MiB limit.")
                stream = archive.extractfile(member)
                if stream is None:
                    sys.exit("Invalid private evidence archive.")
                data = stream.read(MAX_OBJECT_BYTES + 1)
                if len(data) > MAX_OBJECT_BYTES or len(data) != member.size:
                    sys.exit("Private evidence archive object exceeds 8 MiB limit.")
                if hashlib.sha256(data).hexdigest() != name:
                    sys.exit("Invalid private evidence archive.")
                yield name, data
    except (OSError, tarfile.TarError):
        sys.exit("Invalid private evidence archive.")

existing_entries = os.listdir(objects_dir) if os.path.isdir(objects_dir) else []
if existing_entries:
    # Retry against an already-populated objects/ directory: verify exact match without writing.
    expected_names = set()
    for name, _ in iter_validated_members(in_tar):
        expected_names.add(name)
        dest = os.path.join(objects_dir, name)
        if not os.path.lexists(dest):
            sys.exit("Target evidence directory does not match the backup archive.")
        st = os.lstat(dest)
        if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o077) != 0 or st.st_size > MAX_OBJECT_BYTES:
            sys.exit("Target evidence directory contains an invalid object.")
        if sha256_file(dest) != name:
            sys.exit("Target evidence directory already contains conflicting data.")
    if set(existing_entries) != expected_names:
        sys.exit("Target evidence directory does not match the backup archive.")
    fsync_dir(objects_dir)
    fsync_dir(root)
    sys.exit(0)

work = tempfile.mkdtemp(prefix=".evidence-restore-", dir=root)
try:
    os.chmod(work, 0o700)
    stage = os.path.join(work, "objects")
    os.mkdir(stage, 0o700)
    os.chmod(stage, 0o700)

    for name, data in iter_validated_members(in_tar):
        dest = os.path.join(stage, name)
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            raise

    fsync_dir(stage)
    os.rename(stage, objects_dir)
    fsync_dir(root)
finally:
    shutil.rmtree(work, ignore_errors=True)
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

# Pause SQL executed inside the SAME psql --single-transaction as the pg_restore script so
# restored tables never become visible to concurrent readers in 'production' mode, and any
# pause failure rolls back the entire database restore cleanly.
# Official PostgreSQL documentation:
# - pg_restore --file / --no-owner / --no-privileges: https://www.postgresql.org/docs/current/app-pgrestore.html
# - psql --single-transaction (-1) across multiple -f files & ON_ERROR_STOP: https://www.postgresql.org/docs/current/app-psql.html
# - PostgreSQL MVCC transaction isolation: https://www.postgresql.org/docs/current/mvcc-intro.html
# All catalog/schema references are explicitly qualified because pg_restore sets search_path = ''.
pause_sql="SELECT pg_catalog.set_config('oc.backup_taken_at', :'backup_taken_at', true);
SELECT pg_catalog.set_config('oc.source_backup_digest', :'source_backup_digest', true);
DO \$\$
BEGIN
    IF pg_catalog.to_regclass('public.installation_identity') IS NOT NULL THEN
        INSERT INTO public.installation_identity (
            id, mode, restored_from_backup_at, source_backup_digest, restored_at,
            confirmed_at, confirmed_by_member_id, updated_at
        )
        VALUES (
            true,
            'unconfirmed',
            COALESCE(NULLIF(pg_catalog.current_setting('oc.backup_taken_at', true), '')::timestamp with time zone, pg_catalog.statement_timestamp()),
            NULLIF(pg_catalog.current_setting('oc.source_backup_digest', true), ''),
            pg_catalog.statement_timestamp(),
            NULL,
            NULL,
            pg_catalog.statement_timestamp()
        )
        ON CONFLICT (id) DO UPDATE SET
            mode = 'unconfirmed',
            restored_from_backup_at = EXCLUDED.restored_from_backup_at,
            source_backup_digest = EXCLUDED.source_backup_digest,
            restored_at = pg_catalog.statement_timestamp(),
            confirmed_at = NULL,
            confirmed_by_member_id = NULL,
            updated_at = pg_catalog.statement_timestamp();
    ELSE
        CREATE TABLE IF NOT EXISTS public._open_compliance_pending_restore (
            backup_taken_at timestamp with time zone,
            source_backup_digest text,
            recorded_at timestamp with time zone NOT NULL DEFAULT pg_catalog.statement_timestamp()
        );
        DELETE FROM public._open_compliance_pending_restore;
        INSERT INTO public._open_compliance_pending_restore (backup_taken_at, source_backup_digest)
        VALUES (
            COALESCE(NULLIF(pg_catalog.current_setting('oc.backup_taken_at', true), '')::timestamp with time zone, pg_catalog.statement_timestamp()),
            NULLIF(pg_catalog.current_setting('oc.source_backup_digest', true), '')
        );
    END IF;
END \$\$;"

case "$operation" in
    backup)
        # Verify server major version and select matching client BEFORE creating any files.
        select_external_pg_client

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

        # Verify server major version and select matching client BEFORE reading archive refs or writing anything.
        select_external_pg_client

        refs=$(capture_digests)
        if [ "$backup_storage_mode" = external ]; then
            [ "$(sha256 "$evidence")" = "$evidence_digest" ] || fail 'Backup checksum does not match evidence.tar.'
            require_evidence "$refs"
            empty=$(run_psql_scalar "$empty_query")
            [ "$empty" = t ] || fail 'Restore requires an empty database. Use a new Compose project and volume or an empty PostgreSQL database.'
            if [ "$direct_mode" -eq 1 ]; then
                restore_direct_evidence "$evidence_digest"
            else
                app_evidence=$(evidence_for_app "$evidence_digest")
                head -c "${app_evidence% *}" "$evidence" \
                    | docker compose "$@" run --rm --no-deps --pull never -T app restore-evidence "${app_evidence#* }"
            fi
        else
            [ -z "$refs" ] || fail 'The backup refers to private evidence but has no evidence.tar.'
        fi

        # Restore database schema/data AND mark installation_identity paused (or stage
        # _open_compliance_pending_restore for pre-0157 backups) atomically in one transaction.
        case "$pg_client" in
            bundled_container)
                docker exec -i --user postgres "$database_container" sh -ec '
                    umask 077
                    scratch=$(mktemp -d)
                    trap '\''rm -f "$scratch/database.dump" "$scratch/restore.sql" "$scratch/pause.sql"; rmdir "$scratch"'\'' EXIT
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
                    if printf "%s\n" "$contents" | grep -Eq "^[0-9]+; +[0-9]+ +[0-9]+ +TABLE DATA public (access_codes|sessions|embed_links|oidc_login_attempts|identity_invitations|first_setup_token) "; then
                        printf "%s\n" "Backup contains transient sign-in data." >&2
                        exit 1
                    fi
                    if ! printf "%s\n" "$contents" | grep -Eq "^[0-9]+; +[0-9]+ +[0-9]+ +TABLE DATA public _sqlx_migrations "; then
                        printf "%s\n" "Backup does not contain Open Compliance migration history." >&2
                        exit 1
                    fi

                    query=$2
                    taken_at=$3
                    pause_script=$4
                    source_digest=$1
                    set -- --no-password --host=/var/run/postgresql --username="$POSTGRES_USER" --dbname="$POSTGRES_DB"
                    empty=$(psql "$@" -X -qAt --set=ON_ERROR_STOP=1 --command="$query")
                    if [ "$empty" != t ]; then
                        printf "%s\n" "Restore requires an empty database. Use a new Compose project and volume." >&2
                        exit 1
                    fi

                    pg_restore --format=custom --no-owner --no-privileges --file="$scratch/restore.sql" "$scratch/database.dump"
                    printf "%s\n" "$pause_script" >"$scratch/pause.sql"
                    psql "$@" -X -q --single-transaction --set=ON_ERROR_STOP=1 \
                        --set="backup_taken_at=$taken_at" \
                        --set="source_backup_digest=$source_digest" \
                        -f "$scratch/restore.sql" -f "$scratch/pause.sql" >/dev/null
                ' sh "$digest" "$empty_query" "$backup_taken_at" "$pause_sql" <"$archive"
                ;;
            host)
                staged_dump="$work_dir/database.dump"
                restore_sql_file="$work_dir/restore.sql"
                pause_sql_file="$work_dir/pause.sql"
                cp "$archive" "$staged_dump"
                [ "$(sha256 "$staged_dump")" = "$digest" ] || fail 'Backup checksum does not match database.dump.'
                contents=$(pg_restore --format=custom --list "$staged_dump")
                if printf '%s\n' "$contents" | grep -Eq '^[0-9]+; +[0-9]+ +[0-9]+ +TABLE DATA public (access_codes|sessions|embed_links|oidc_login_attempts|identity_invitations|first_setup_token) '; then
                    fail 'Backup contains transient sign-in data.'
                fi
                if ! printf '%s\n' "$contents" | grep -Eq '^[0-9]+; +[0-9]+ +[0-9]+ +TABLE DATA public _sqlx_migrations '; then
                    fail 'Backup does not contain Open Compliance migration history.'
                fi
                empty=$(run_psql_scalar "$empty_query")
                [ "$empty" = t ] || fail 'Restore requires an empty database. Use an empty PostgreSQL database.'
                pg_restore --format=custom --no-owner --no-privileges --file="$restore_sql_file" "$staged_dump"
                printf '%s\n' "$pause_sql" >"$pause_sql_file"
                PGSERVICEFILE="$pg_host_service_file" \
                    psql -X -q --no-password --dbname="service=oc_recovery" \
                        --single-transaction --set=ON_ERROR_STOP=1 \
                        --set="backup_taken_at=$backup_taken_at" \
                        --set="source_backup_digest=$digest" \
                        -f "$restore_sql_file" -f "$pause_sql_file" >/dev/null
                rm -f "$staged_dump" "$restore_sql_file" "$pause_sql_file"
                ;;
            docker_postgres)
                pg_docker_exec sh -ec '
                    umask 077
                    scratch=$(mktemp -d)
                    trap '\''rm -f "$scratch/database.dump" "$scratch/restore.sql" "$scratch/pause.sql"; rmdir "$scratch"'\'' EXIT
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
                    if printf "%s\n" "$contents" | grep -Eq "^[0-9]+; +[0-9]+ +[0-9]+ +TABLE DATA public (access_codes|sessions|embed_links|oidc_login_attempts|identity_invitations|first_setup_token) "; then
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
                    pg_restore --format=custom --no-owner --no-privileges --file="$scratch/restore.sql" "$scratch/database.dump"
                    printf "%s\n" "$4" >"$scratch/pause.sql"
                    psql -X -q --no-password --dbname="service=oc_recovery" \
                        --single-transaction --set=ON_ERROR_STOP=1 \
                        --set="backup_taken_at=$3" \
                        --set="source_backup_digest=$1" \
                        -f "$scratch/restore.sql" -f "$scratch/pause.sql" >/dev/null
                ' sh "$digest" "$empty_query" "$backup_taken_at" "$pause_sql" <"$archive"
                ;;
        esac

        # Report any secret references listed in the backup manifest that are missing on the target.
        # Secret values are never printed.
        python3 - "$parsed_manifest_file" "$target_meta_file" <<'PY'
import json
import os
import posixpath
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    manifest = json.load(handle)
with open(sys.argv[2], "r", encoding="utf-8") as handle:
    meta = json.load(handle)

db_mode = meta.get("dbMode") or ""
target_env = meta.get("targetEnvPresence") or {}
target_secrets = meta.get("targetComposeSecrets") or {}
target_secret_dir = meta.get("targetSecretDir") or ""
app_bind_mounts = meta.get("targetAppBindMounts") or []
app_secret_targets = meta.get("targetAppSecrets") or {}
missing = []

def resolve_compose_container_file(container_path: str):
    norm_path = posixpath.normpath(container_path)
    if norm_path in app_secret_targets:
        return app_secret_targets[norm_path]
    best_match = None
    best_len = -1
    for mount in app_bind_mounts:
        target = mount.get("target") or ""
        source = mount.get("source") or ""
        if not target or not source:
            continue
        if norm_path == target:
            return source
        if target == "/" or norm_path.startswith(target + "/"):
            if len(target) > best_len:
                rel = norm_path[len(target):].lstrip("/")
                best_len = len(target)
                best_match = os.path.join(source, rel)
    return best_match

def resolve_relative_in_secret_dir(rel_name: str):
    if not target_secret_dir or not rel_name or rel_name.startswith("/"):
        return None
    parts = rel_name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    return os.path.join(target_secret_dir, *parts)

for ref in manifest.get("secretReferences") or []:
    kind = ref.get("kind")
    name = ref.get("name", "")
    if kind == "env":
        # The bundled database has an address and a password of its own; the backup's old one is not needed.
        if db_mode == "bundled" and name in ("DATABASE_URL", "DATABASE_URL_FILE"):
            continue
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
        elif name in target_env:
            present = bool(target_env.get(name, False))
        elif db_mode != "direct_external":
            if name.startswith("/"):
                host_path = resolve_compose_container_file(name)
                present = bool(host_path and os.path.isfile(host_path) and os.path.getsize(host_path) > 0)
            else:
                host_path = resolve_relative_in_secret_dir(name)
                present = bool(host_path and os.path.isfile(host_path) and os.path.getsize(host_path) > 0)
        else:
            if name.startswith("/"):
                present = os.path.isfile(name) and os.path.getsize(name) > 0
            else:
                host_path = resolve_relative_in_secret_dir(name)
                present = bool(host_path and os.path.isfile(host_path) and os.path.getsize(host_path) > 0)
        if not present:
            missing.append(f"connector_inventory:{provider}:{name}")

for item in missing:
    print(f"Missing secret reference: {item}")
PY

        printf 'Database restored from %s (collection paused until confirmed as production or drill)\n' "$directory"
        ;;
esac
