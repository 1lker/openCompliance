#!/usr/bin/env sh
# Runs the end-to-end first-engagement Playwright suite against a real
# open-compliance-api server and a fresh, empty PostgreSQL database (no mocks,
# no Docker containers). Step 9 (Email domains on example.invalid) requires a
# working system DNS resolver that answers RFC 6761 .invalid queries.
#
# Usage: scripts/test-first-engagement.sh <admin-database-url> [database-name-prefix] [-- playwright-args...]
#   admin-database-url   a postgres:// or postgresql:// URI for a role that may
#                        create and drop databases, for example
#                        postgres://user:password@127.0.0.1:5432/postgres
#   database-name-prefix defaults to oc_first_engagement; must start with a-z or _
#                        and be at most 46 characters. Each run creates a unique
#                        <prefix>_<random> database (at most 63 bytes) and drops
#                        only the database it created.
#
# Optional environment variables:
#   BINARY                                  path to the built open-compliance-api binary
#   WEB_DIST                                path to the built apps/web dist directory
#   OPEN_COMPLIANCE_FIRST_ENGAGEMENT_PORT   loopback TCP port in 1024..65535 (defaults to an ephemeral free port)
#   PW_OUTPUT_DIR                           Playwright artifacts output directory
#   PSQL                                    psql command (defaults to psql)
#   PLAYWRIGHT                              Playwright CLI command or path override
set -eu

usage() {
    echo "usage: $0 <admin-database-url> [database-name-prefix] [-- playwright-args...]" >&2
    exit 64
}

[ "$#" -ge 1 ] || usage
admin_url=$1
shift

prefix=oc_first_engagement
if [ "$#" -gt 0 ] && [ "$1" != "--" ]; then
    prefix=$1
    shift
fi
if [ "$#" -gt 0 ]; then
    [ "$1" = "--" ] || usage
    shift
fi

case "$prefix" in
    "" | [!a-z_]* | *[!a-z0-9_]*)
        echo "database-name-prefix must start with a-z or _ and contain only a-z, 0-9 and _" >&2
        exit 64
        ;;
esac
if [ "${#prefix}" -gt 46 ]; then
    echo "database-name-prefix must be at most 46 characters so the database name fits in 63 bytes" >&2
    exit 64
fi

db_suffix=$(head -c 8 /dev/urandom | od -An -tx1 | tr 'A-F' 'a-f' | tr -dc '0-9a-f')
if [ "${#db_suffix}" -ne 16 ]; then
    echo "Failed to generate a random scratch database suffix" >&2
    exit 1
fi
db_name="${prefix}_${db_suffix}"
if [ "${#db_name}" -gt 63 ]; then
    echo "Generated scratch database name exceeds PostgreSQL's 63-byte identifier limit" >&2
    exit 64
fi

build_db_url() {
    if command -v python3 >/dev/null 2>&1; then
        printf '%s' "$1" | DB_NAME="$2" python3 -c '
import os
import sys
from urllib.parse import parse_qsl

def fail(reason):
    sys.stderr.write(f"Invalid admin-database-url: {reason}\n")
    raise SystemExit(64)


try:
    raw = sys.stdin.buffer.read().decode("utf-8")
except UnicodeDecodeError:
    fail("URL is not valid UTF-8")
db_name = os.environ["DB_NAME"]


if not raw:
    fail("URL is empty")
if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw):
    fail("URL contains whitespace or control characters")
if "#" in raw:
    fail("URL must not contain a fragment")

scheme, sep, rest = raw.partition("://")
if sep != "://" or scheme not in ("postgres", "postgresql"):
    fail("scheme must be postgres:// or postgresql://")

authority_and_path, _, query = rest.partition("?")
if query.startswith("?"):
    fail("query string must not start with ?")
if "/" in authority_and_path:
    netloc, _, path = authority_and_path.partition("/")
    if "/" in path:
        fail("database path must not contain extra slashes")
else:
    netloc = authority_and_path

if netloc.count("@") > 1:
    fail("authority contains multiple @ separators")
if "@" in netloc:
    _, _, hostport = netloc.rpartition("@")
else:
    hostport = netloc

params = parse_qsl(query, keep_blank_values=True) if query else []
for key, _ in params:
    if key == "dbname":
        fail("query string must not override dbname")

has_query_host = any(key == "host" and value != "" for key, value in params)


def valid_port(port_str):
    return (
        port_str.isascii()
        and port_str.isdigit()
        and len(port_str) <= 5
        and not port_str.startswith("0")
        and 1 <= int(port_str) <= 65535
    )


if not hostport:
    if not has_query_host:
        fail("URL must specify a host")
else:
    for entry in hostport.split(","):
        if not entry:
            fail("URL contains an empty host entry")
        if entry.startswith("["):
            host, bracket, tail = entry[1:].partition("]")
            if bracket != "]" or not host or "[" in host:
                fail("malformed IPv6 host")
            if tail:
                if not tail.startswith(":") or not valid_port(tail[1:]):
                    fail("invalid TCP port in URL")
        else:
            if "[" in entry or "]" in entry:
                fail("unexpected bracket in host")
            if ":" in entry:
                host, _, port_str = entry.partition(":")
                if ":" in port_str or not host or not valid_port(port_str):
                    fail("invalid TCP port in URL")

suffix = f"?{query}" if query else ""
sys.stdout.write(f"{scheme}://{netloc}/{db_name}{suffix}\n")
'
    elif command -v node >/dev/null 2>&1; then
        printf '%s' "$1" | DB_NAME="$2" node -e '
const fs = require("node:fs");
const dbName = process.env.DB_NAME;

function fail(reason) {
  process.stderr.write(`Invalid admin-database-url: ${reason}\n`);
  process.exit(64);
}

let raw;
try {
  raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(fs.readFileSync(0));
} catch {
  fail("URL is not valid UTF-8");
}

if (!raw) fail("URL is empty");
for (let i = 0; i < raw.length; i += 1) {
  const code = raw.charCodeAt(i);
  if (code <= 0x20 || code === 0x7f) fail("URL contains whitespace or control characters");
}
if (raw.includes("#")) fail("URL must not contain a fragment");

const sepIdx = raw.indexOf("://");
if (sepIdx === -1) fail("scheme must be postgres:// or postgresql://");
const scheme = raw.slice(0, sepIdx);
if (scheme !== "postgres" && scheme !== "postgresql") {
  fail("scheme must be postgres:// or postgresql://");
}
const rest = raw.slice(sepIdx + 3);
const qIdx = rest.indexOf("?");
const authorityAndPath = qIdx === -1 ? rest : rest.slice(0, qIdx);
const query = qIdx === -1 ? "" : rest.slice(qIdx + 1);
if (query.startsWith("?")) fail("query string must not start with ?");

let netloc = authorityAndPath;
const slashIdx = authorityAndPath.indexOf("/");
if (slashIdx !== -1) {
  netloc = authorityAndPath.slice(0, slashIdx);
  const path = authorityAndPath.slice(slashIdx + 1);
  if (path.includes("/")) fail("database path must not contain extra slashes");
}

const firstAt = netloc.indexOf("@");
const lastAt = netloc.lastIndexOf("@");
if (firstAt !== lastAt) fail("authority contains multiple @ separators");
const hostport = lastAt === -1 ? netloc : netloc.slice(lastAt + 1);

const params = query ? new URLSearchParams(query) : new URLSearchParams();
if (params.has("dbname")) fail("query string must not override dbname");
let hasQueryHost = false;
for (const [key, value] of params.entries()) {
  if (key === "host" && value !== "") hasQueryHost = true;
}

function validPort(portStr) {
  if (!/^[1-9][0-9]{0,4}$/.test(portStr)) return false;
  const n = Number(portStr);
  return Number.isInteger(n) && n >= 1 && n <= 65535;
}

if (!hostport) {
  if (!hasQueryHost) fail("URL must specify a host");
} else {
  for (const entry of hostport.split(",")) {
    if (!entry) fail("URL contains an empty host entry");
    if (entry.startsWith("[")) {
      const closeIdx = entry.indexOf("]");
      if (closeIdx === -1) fail("malformed IPv6 host");
      const host = entry.slice(1, closeIdx);
      const tail = entry.slice(closeIdx + 1);
      if (!host || host.includes("[")) fail("malformed IPv6 host");
      if (tail && (!tail.startsWith(":") || !validPort(tail.slice(1)))) {
        fail("invalid TCP port in URL");
      }
    } else {
      if (entry.includes("[") || entry.includes("]")) fail("unexpected bracket in host");
      const colonIdx = entry.indexOf(":");
      if (colonIdx !== -1) {
        const host = entry.slice(0, colonIdx);
        const portStr = entry.slice(colonIdx + 1);
        if (!host || portStr.includes(":") || !validPort(portStr)) {
          fail("invalid TCP port in URL");
        }
      }
    }
  }
}

const suffix = query ? `?${query}` : "";
process.stdout.write(`${scheme}://${netloc}/${dbName}${suffix}\n`);
'
    else
        echo "python3 or node is required to parse admin-database-url" >&2
        exit 2
    fi
}

db_url=$(build_db_url "$admin_url" "$db_name")

if [ -n "${OPEN_COMPLIANCE_FIRST_ENGAGEMENT_PORT:-}" ]; then
    port=$OPEN_COMPLIANCE_FIRST_ENGAGEMENT_PORT
elif command -v python3 >/dev/null 2>&1; then
    port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
elif command -v node >/dev/null 2>&1; then
    port=$(node -e 'const net=require("node:net"); const s=net.createServer(); s.listen(0,"127.0.0.1",()=>{console.log(s.address().port); s.close();});')
else
    echo "python3 or node is required when OPEN_COMPLIANCE_FIRST_ENGAGEMENT_PORT is unset" >&2
    exit 2
fi

case "$port" in
    *[!0-9]* | "" | 0*)
        echo "Invalid TCP port (expected 1024..65535): $port" >&2
        exit 64
        ;;
esac
if [ "${#port}" -gt 5 ] || [ "$port" -lt 1024 ] || [ "$port" -gt 65535 ]; then
    echo "Invalid TCP port (expected 1024..65535): $port" >&2
    exit 64
fi

if ! command -v curl >/dev/null 2>&1; then
    echo "curl is required on PATH for readiness probes" >&2
    exit 2
fi

caller_pwd=$(pwd)
repo_root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$repo_root"

resolve_from() {
    case "$2" in
        /*) printf '%s\n' "$2" ;;
        *) printf '%s/%s\n' "$1" "$2" ;;
    esac
}

psql_command=${PSQL:-psql}
case "$psql_command" in
    *" "* | *"	"*) ;;
    */*) psql_command=$(resolve_from "$caller_pwd" "$psql_command") ;;
esac

if [ -n "${BINARY:-}" ]; then
    binary=$(resolve_from "$caller_pwd" "$BINARY")
else
    binary=$(resolve_from "$repo_root" "${CARGO_TARGET_DIR:-target}/debug/open-compliance-api")
fi
if [ -n "${WEB_DIST:-}" ]; then
    web_dist=$(resolve_from "$caller_pwd" "$WEB_DIST")
else
    web_dist="$repo_root/apps/web/dist"
fi
pw_output_dir=
if [ -n "${PW_OUTPUT_DIR:-}" ]; then
    pw_output_dir=$(resolve_from "$caller_pwd" "$PW_OUTPUT_DIR")
fi
pw_override=
if [ -n "${PLAYWRIGHT:-}" ]; then
    case "$PLAYWRIGHT" in
        */*) pw_override=$(resolve_from "$caller_pwd" "$PLAYWRIGHT") ;;
        *) pw_override=$PLAYWRIGHT ;;
    esac
fi

if [ ! -x "$binary" ]; then
    echo "open-compliance-api binary not found or not executable: $binary" >&2
    echo "Build it first (cargo build --locked -p open-compliance-api) or set BINARY." >&2
    exit 2
fi
if [ ! -f "$web_dist/index.html" ]; then
    echo "Built web assets not found: $web_dist/index.html" >&2
    echo "Build apps/web first (pnpm --dir apps/web build) or set WEB_DIST." >&2
    exit 2
fi

origin="http://127.0.0.1:$port"

sql() {
    case "$psql_command" in
        *" "* | *"	"*)
            $psql_command -X -q -v ON_ERROR_STOP=1 "$admin_url" -c "$1" >/dev/null
            ;;
        *)
            "$psql_command" -X -q -v ON_ERROR_STOP=1 "$admin_url" -c "$1" >/dev/null
            ;;
    esac
}

drop_scratch_database() {
    attempt=0
    while [ "$attempt" -lt 10 ]; do
        if [ "$attempt" -lt 9 ]; then
            if sql "DROP DATABASE IF EXISTS \"$db_name\"" 2>/dev/null; then
                return 0
            fi
            sleep 0.2
        else
            if sql "DROP DATABASE IF EXISTS \"$db_name\""; then
                return 0
            fi
        fi
        attempt=$((attempt + 1))
    done
    return 1
}

pid_running() {
    pid=$1
    if ! kill -0 "$pid" 2>/dev/null; then
        return 1
    fi
    if command -v ps >/dev/null 2>&1; then
        state=$(ps -o stat= -p "$pid" 2>/dev/null | tr -d ' \t\r\n')
        case "$state" in
            "" | Z*) return 1 ;;
        esac
    fi
    return 0
}

stop_and_reap() {
    pid=$1
    if pid_running "$pid"; then
        kill -TERM "$pid" 2>/dev/null || true
        i=0
        while [ "$i" -lt 50 ] && pid_running "$pid"; do
            sleep 0.1
            i=$((i + 1))
        done
        if pid_running "$pid"; then
            kill -9 "$pid" 2>/dev/null || true
        fi
    fi
    wait "$pid" 2>/dev/null || true
}

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/oc-first-engagement.XXXXXX")
evidence_dir="$tmp_dir/evidence"
secret_file="$tmp_dir/encryption_secret"
server_log="$tmp_dir/server.log"
server_pid=
pw_pid=
db_created=0
server_log_dumped=0
exit_code=

finish() {
    exit_code=$1
    exit "$1"
}

on_signal() {
    sig=$1
    code=$2
    exit_code=$code
    if [ -n "$pw_pid" ] && pid_running "$pw_pid"; then
        kill "-$sig" "$pw_pid" 2>/dev/null || true
    fi
    exit "$code"
}

cleanup() {
    status=$?
    set +e
    trap - EXIT
    trap '' HUP INT TERM
    result=${exit_code:-$status}

    if [ -n "$pw_pid" ]; then
        stop_and_reap "$pw_pid"
        pw_pid=
    fi

    server_died=0
    if [ -n "$server_pid" ]; then
        if ! pid_running "$server_pid"; then
            server_died=1
        fi
        stop_and_reap "$server_pid"
        server_pid=
    fi

    if [ "$result" -ne 0 ] && [ -s "$server_log" ]; then
        if [ -n "$pw_output_dir" ] && [ -d "$pw_output_dir" ]; then
            cp "$server_log" "$pw_output_dir/server.log" 2>/dev/null || true
        fi
        if [ "$server_died" -eq 1 ] && [ "$server_log_dumped" -eq 0 ]; then
            echo "--- open-compliance-api exited unexpectedly (last 30 lines) ---" >&2
            tail -n 30 "$server_log" >&2 || true
        fi
    fi

    if [ -n "$tmp_dir" ] && [ -e "$tmp_dir" ]; then
        rm -rf "$tmp_dir" || echo "warning: failed to remove temporary directory: $tmp_dir" >&2
    fi

    if [ "$db_created" -eq 1 ]; then
        if ! drop_scratch_database; then
            if [ "$result" -eq 0 ]; then
                result=1
            fi
        fi
    fi

    exit "$result"
}
trap cleanup EXIT
trap 'on_signal HUP 129' HUP
trap 'on_signal INT 130' INT
trap 'on_signal TERM 143' TERM

mkdir -m 0700 "$evidence_dir"
head -c 32 /dev/urandom | base64 > "$secret_file"
chmod 0600 "$secret_file"

sql "CREATE DATABASE \"$db_name\""
db_created=1

(
    set -- \
        PATH="$PATH" \
        HOME="$tmp_dir" \
        TMPDIR="$tmp_dir" \
        APP_BIND="127.0.0.1:$port" \
        APP_ORIGIN="$origin" \
        WEB_DIST="$web_dist" \
        DATABASE_URL="$db_url" \
        OPEN_COMPLIANCE_EVIDENCE_DIRECTORY="$evidence_dir" \
        OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE="$secret_file" \
        DEMO_DATA=false \
        PUBLIC_DEMO=false \
        APPROVAL_EXAMPLE=false \
        OPEN_COMPLIANCE_AUTH_MODE=preview
    if [ -n "${SSL_CERT_FILE:-}" ]; then set -- "$@" "SSL_CERT_FILE=$SSL_CERT_FILE"; fi
    if [ -n "${SSL_CERT_DIR:-}" ]; then set -- "$@" "SSL_CERT_DIR=$SSL_CERT_DIR"; fi
    if [ -n "${RES_OPTIONS:-}" ]; then set -- "$@" "RES_OPTIONS=$RES_OPTIONS"; fi
    if [ -n "${RUST_LOG:-}" ]; then set -- "$@" "RUST_LOG=$RUST_LOG"; fi
    exec env -i "$@" "$binary"
) >"$server_log" 2>&1 &
server_pid=$!

ready=0
i=0
while [ "$i" -lt 60 ]; do
    if ! pid_running "$server_pid"; then
        echo "open-compliance-api exited before becoming healthy:" >&2
        server_log_dumped=1
        tail -n 30 "$server_log" >&2 || true
        finish 1
    fi
    if curl --disable --noproxy '*' -fsS --max-time 2 "$origin/api/health" >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.5
    i=$((i + 1))
done

if [ "$ready" -ne 1 ]; then
    echo "open-compliance-api did not become healthy on $origin:" >&2
    server_log_dumped=1
    tail -n 30 "$server_log" >&2 || true
    finish 1
fi

has_project=0
for arg in "$@"; do
    case "$arg" in
        --project|--project=*) has_project=1 ;;
    esac
done

cd "$repo_root/apps/web"
if [ "$has_project" -eq 0 ]; then
    set -- --project=chromium-1440 --project=chromium-360 "$@"
fi
if [ -n "$pw_output_dir" ]; then
    set -- --output="$pw_output_dir" "$@"
fi

if [ -n "$pw_override" ]; then
    OPEN_COMPLIANCE_BASE_URL="$origin" \
    OPEN_COMPLIANCE_FIRST_ENGAGEMENT_E2E=1 \
    OPEN_COMPLIANCE_FIRST_ENGAGEMENT_API_BIN="$binary" \
    OPEN_COMPLIANCE_FIRST_ENGAGEMENT_DATABASE_URL="$db_url" \
        "$pw_override" test tests/first-engagement-e2e.spec.ts --workers=1 --reporter=line "$@" &
elif [ -x ./node_modules/.bin/playwright ]; then
    OPEN_COMPLIANCE_BASE_URL="$origin" \
    OPEN_COMPLIANCE_FIRST_ENGAGEMENT_E2E=1 \
    OPEN_COMPLIANCE_FIRST_ENGAGEMENT_API_BIN="$binary" \
    OPEN_COMPLIANCE_FIRST_ENGAGEMENT_DATABASE_URL="$db_url" \
        ./node_modules/.bin/playwright test tests/first-engagement-e2e.spec.ts --workers=1 --reporter=line "$@" &
else
    OPEN_COMPLIANCE_BASE_URL="$origin" \
    OPEN_COMPLIANCE_FIRST_ENGAGEMENT_E2E=1 \
    OPEN_COMPLIANCE_FIRST_ENGAGEMENT_API_BIN="$binary" \
    OPEN_COMPLIANCE_FIRST_ENGAGEMENT_DATABASE_URL="$db_url" \
        pnpm exec playwright test tests/first-engagement-e2e.spec.ts --workers=1 --reporter=line "$@" &
fi
pw_pid=$!

pw_status=0
wait "$pw_pid" || pw_status=$?
pw_pid=
finish "$pw_status"
