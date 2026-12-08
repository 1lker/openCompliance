#!/usr/bin/env sh
# Runs the end-to-end first-engagement Playwright suite against a real
# open-compliance-api server and a fresh, empty PostgreSQL database (no mocks,
# no Docker containers).
#
# Usage: scripts/test-first-engagement.sh <admin-database-url> [database-name-prefix] [-- playwright-args...]
#   admin-database-url   a role that may create and drop databases, for example
#                        postgres://user:password@127.0.0.1:5432/postgres
#   database-name-prefix defaults to oc_first_engagement; the script creates
#                        and drops <prefix>_first_engagement on every run.
#
# Optional environment variables:
#   BINARY                                  path to the built open-compliance-api binary
#   WEB_DIST                                path to the built apps/web dist directory
#   OPEN_COMPLIANCE_FIRST_ENGAGEMENT_PORT   loopback TCP port (defaults to an ephemeral free port)
#   PW_OUTPUT_DIR                           Playwright artifacts output directory
#   PSQL                                    psql command (defaults to psql)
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
    *[!a-z0-9_]* | "")
        echo "database-name-prefix may contain only a-z, 0-9 and _" >&2
        exit 64
        ;;
esac

psql_command=${PSQL:-psql}
caller_pwd=$(pwd)
repo_root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$repo_root"

resolve_from() {
    case "$2" in
        /*) printf '%s\n' "$2" ;;
        *) printf '%s/%s\n' "$1" "$2" ;;
    esac
}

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

if [ -n "${OPEN_COMPLIANCE_FIRST_ENGAGEMENT_PORT:-}" ]; then
    port=$OPEN_COMPLIANCE_FIRST_ENGAGEMENT_PORT
elif command -v python3 >/dev/null 2>&1; then
    port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
else
    port=$(node -e 'const net=require("node:net"); const s=net.createServer(); s.listen(0,"127.0.0.1",()=>{console.log(s.address().port); s.close();});')
fi

case "$port" in
    *[!0-9]* | "")
        echo "Invalid TCP port: $port" >&2
        exit 64
        ;;
esac

case "$admin_url" in
    *\?*)
        admin_base=${admin_url%%\?*}
        admin_query="?${admin_url#*\?}"
        ;;
    *)
        admin_base=$admin_url
        admin_query=""
        ;;
esac
server_url=${admin_base%/*}
db_name="${prefix}_first_engagement"
db_url="$server_url/$db_name$admin_query"
origin="http://127.0.0.1:$port"

sql() {
    $psql_command -X -q -v ON_ERROR_STOP=1 "$admin_url" -c "$1" >/dev/null
}

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/oc-first-engagement.XXXXXX")
evidence_dir="$tmp_dir/evidence"
secret_file="$tmp_dir/encryption_secret"
server_log="$tmp_dir/server.log"
server_pid=
db_created=0
server_log_dumped=0

cleanup() {
    result=$?
    trap - EXIT
    server_died=0
    if [ -n "$server_pid" ]; then
        if kill -0 "$server_pid" 2>/dev/null; then
            kill "$server_pid" 2>/dev/null || true
            i=0
            while [ "$i" -lt 30 ] && kill -0 "$server_pid" 2>/dev/null; do
                sleep 0.1
                i=$((i + 1))
            done
            kill -9 "$server_pid" 2>/dev/null || true
        else
            server_died=1
        fi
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
    rm -rf "$tmp_dir"
    if [ "$db_created" -eq 1 ]; then
        sql "DROP DATABASE IF EXISTS $db_name WITH (FORCE)" || result=1
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -m 0700 "$evidence_dir"
head -c 32 /dev/urandom | base64 > "$secret_file"
chmod 0600 "$secret_file"

sql "DROP DATABASE IF EXISTS $db_name WITH (FORCE)"
sql "CREATE DATABASE $db_name"
db_created=1

(
    set -- \
        PATH="$PATH" \
        HOME="${HOME:-/tmp}" \
        TMPDIR="${TMPDIR:-/tmp}" \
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
    [ -n "${SSL_CERT_FILE:-}" ] && set -- "$@" "SSL_CERT_FILE=$SSL_CERT_FILE"
    [ -n "${SSL_CERT_DIR:-}" ] && set -- "$@" "SSL_CERT_DIR=$SSL_CERT_DIR"
    [ -n "${RES_OPTIONS:-}" ] && set -- "$@" "RES_OPTIONS=$RES_OPTIONS"
    [ -n "${RUST_LOG:-}" ] && set -- "$@" "RUST_LOG=$RUST_LOG"
    exec env -i "$@" "$binary"
) >"$server_log" 2>&1 &
server_pid=$!

ready=0
i=0
while [ "$i" -lt 60 ]; do
    if ! kill -0 "$server_pid" 2>/dev/null; then
        echo "open-compliance-api exited before becoming healthy:" >&2
        server_log_dumped=1
        tail -n 30 "$server_log" >&2 || true
        exit 1
    fi
    if curl -fsS --max-time 2 "$origin/api/health" >/dev/null 2>&1; then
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
    exit 1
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

if [ -x ./node_modules/.bin/playwright ]; then
    pw_cmd="./node_modules/.bin/playwright"
else
    pw_cmd="pnpm exec playwright"
fi

OPEN_COMPLIANCE_BASE_URL="$origin" \
OPEN_COMPLIANCE_FIRST_ENGAGEMENT_E2E=1 \
OPEN_COMPLIANCE_FIRST_ENGAGEMENT_API_BIN="$binary" \
OPEN_COMPLIANCE_FIRST_ENGAGEMENT_DATABASE_URL="$db_url" \
    $pw_cmd test tests/first-engagement-e2e.spec.ts --workers=1 --reporter=line "$@"
