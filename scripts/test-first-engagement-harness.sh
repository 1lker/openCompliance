#!/usr/bin/env sh
# Self-check for scripts/test-first-engagement.sh without a browser or PostgreSQL server.
#
#   scripts/test-first-engagement-harness.sh
#
# Runs the real harness script against lightweight stub psql, API binary and Playwright
# executables inside a temporary directory and checks URL parsing, prefix/port validation,
# environment isolation, proxy/.curlrc bypass, relative PW_OUTPUT_DIR resolution, and
# cleanup ownership, ordering, signal handling and exit-code preservation.
set -eu

repo_root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
harness="$repo_root/scripts/test-first-engagement.sh"
python3_bin=$(command -v python3)

tmp_root=$(mktemp -d "${TMPDIR:-/tmp}/oc-fe-harness-test.XXXXXX")
cleanup_test() {
    /bin/rm -rf "$tmp_root"
}
trap cleanup_test EXIT

dist_dir="$tmp_root/dist"
mkdir -p "$dist_dir"
printf '<!doctype html><html></html>\n' > "$dist_dir/index.html"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

assert_eq() {
    if [ "$1" != "$2" ]; then
        fail "$3 (expected: '$2', got: '$1')"
    fi
}

assert_contains() {
    case "$1" in
        *"$2"*) ;;
        *) fail "$3 (missing '$2' in: $1)" ;;
    esac
}

assert_not_contains() {
    case "$1" in
        *"$2"*) fail "$3 (unexpected '$2' in: $1)" ;;
        *) ;;
    esac
}

make_case_dir() {
    dir="$tmp_root/case_$1"
    mkdir -p "$dir"
    printf '%s\n' "$dir"
}

write_stubs() {
    case_dir=$1
    api_stop_delay=${2:-0}
    pw_exit=${3:-0}
    pw_sleep=${4:-0}
    psql_fail_create=${5:-0}

    cat > "$case_dir/fake-api" <<PY
#!$python3_bin
import http.server
import os
import signal
import sys
import threading
import time

state_dir = r"""$case_dir"""
stop_delay = float("$api_stop_delay")

with open(os.path.join(state_dir, "api.pid"), "w", encoding="utf-8") as fh:
    fh.write(f"{os.getpid()}\n")

with open(os.path.join(state_dir, "api.env"), "w", encoding="utf-8") as fh:
    for key in sorted(os.environ):
        fh.write(f"{key}={os.environ[key]}\n")

secret_file = os.environ.get("OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE", "")
evidence_dir = os.environ.get("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY", "")
with open(os.path.join(state_dir, "api.modes"), "w", encoding="utf-8") as fh:
    fh.write(f"secret={oct(os.stat(secret_file).st_mode & 0o777)}\n")
    fh.write(f"evidence={oct(os.stat(evidence_dir).st_mode & 0o777)}\n")
    fh.write(f"tmp_dir={os.path.dirname(evidence_dir)}\n")

host, port_str = os.environ["APP_BIND"].rsplit(":", 1)

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}\n')
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass

httpd = http.server.ThreadingHTTPServer((host, int(port_str)), Handler)
stopped = threading.Event()

def on_term(signum, frame):
    def shutdown():
        if stop_delay > 0:
            time.sleep(stop_delay)
        httpd.shutdown()
    threading.Thread(target=shutdown, daemon=True).start()

signal.signal(signal.SIGTERM, on_term)
signal.signal(signal.SIGINT, on_term)

try:
    httpd.serve_forever(poll_interval=0.05)
finally:
    httpd.server_close()
    with open(os.path.join(state_dir, "api.stopped"), "w", encoding="utf-8") as fh:
        fh.write("stopped\n")
PY
    chmod 0755 "$case_dir/fake-api"

    cat > "$case_dir/fake-psql" <<SH
#!/usr/bin/env sh
set -eu
state_dir="$case_dir"
fail_create="$psql_fail_create"
sql_text=
while [ "\$#" -gt 0 ]; do
    if [ "\$1" = "-c" ] && [ "\$#" -ge 2 ]; then
        sql_text=\$2
        shift 2
    else
        shift
    fi
done
printf '%s\n' "\$sql_text" >> "\$state_dir/psql.log"
case "\$sql_text" in
    "CREATE DATABASE"*)
        if [ "\$fail_create" = "1" ]; then
            echo "ERROR: simulated CREATE DATABASE failure" >&2
            exit 1
        fi
        ;;
    "DROP DATABASE"*)
        if [ -f "\$state_dir/api.pid" ]; then
            if [ ! -f "\$state_dir/api.stopped" ]; then
                echo "api_still_running_on_drop" > "\$state_dir/drop_order_error"
            fi
            api_pid=\$(cat "\$state_dir/api.pid")
            if kill -0 "\$api_pid" 2>/dev/null; then
                state=\$(ps -o stat= -p "\$api_pid" 2>/dev/null | tr -d ' \t\r\n' || true)
                case "\$state" in
                    "" | Z*) ;;
                    *) echo "api_pid_alive_on_drop" > "\$state_dir/drop_order_error" ;;
                esac
            fi
        fi
        ;;
esac
SH
    chmod 0755 "$case_dir/fake-psql"

    cat > "$case_dir/fake-playwright" <<SH
#!/usr/bin/env sh
set -eu
state_dir="$case_dir"
printf '%s\n' "\$@" > "\$state_dir/pw.args"
printf 'OPEN_COMPLIANCE_FIRST_ENGAGEMENT_DATABASE_URL=%s\n' "\${OPEN_COMPLIANCE_FIRST_ENGAGEMENT_DATABASE_URL:-}" > "\$state_dir/pw.env"
printf 'OPEN_COMPLIANCE_BASE_URL=%s\n' "\${OPEN_COMPLIANCE_BASE_URL:-}" >> "\$state_dir/pw.env"
if [ "$pw_sleep" -gt 0 ]; then
    printf '%s\n' "\$\$" > "\$state_dir/pw.ready"
    trap 'printf "terminated\n" > "\$state_dir/pw.terminated"; exit 143' TERM INT HUP
    sleep "$pw_sleep" &
    sleep_pid=\$!
    wait "\$sleep_pid" || true
fi
exit "$pw_exit"
SH
    chmod 0755 "$case_dir/fake-playwright"
}

run_harness() {
    case_dir=$1
    shift
    PSQL="$case_dir/fake-psql" \
    BINARY="$case_dir/fake-api" \
    WEB_DIST="$dist_dir" \
    PLAYWRIGHT="$case_dir/fake-playwright" \
        sh "$harness" "$@"
}

# 1. URL parsing with '/' in query string, SSL params, pathless URI, Unix socket URI, IPv6 URI (339-1)
c=$(make_case_dir url_query_slash)
write_stubs "$c"
run_harness "$c" "postgres://user:topsecret@127.0.0.1:5432/postgres?application_name=ci/run1&sslmode=require"
sql_log=$(cat "$c/psql.log")
create_line=$(sed -n '1p' "$c/psql.log")
drop_line=$(sed -n '2p' "$c/psql.log")
line_count=$(wc -l < "$c/psql.log" | tr -d ' ')
assert_eq "$line_count" "2" "normal run should issue exactly CREATE then DROP"
db1=$(printf '%s\n' "$create_line" | sed -n 's/^CREATE DATABASE "\([a-z_][a-z0-9_]*\)"$/\1/p')
[ -n "$db1" ] || fail "CREATE DATABASE should quote identifier: $create_line"
assert_eq "$drop_line" "DROP DATABASE IF EXISTS \"$db1\"" "DROP DATABASE should quote identifier without WITH (FORCE)"
assert_not_contains "$sql_log" "FORCE" "DROP DATABASE must not use WITH (FORCE)"
assert_not_contains "$db1" "_first_engagement_first_engagement" "default DB name must not stutter _first_engagement"
[ "${#db1}" -le 63 ] || fail "DB name exceeded 63 bytes: $db1"
api_db_url=$(sed -n 's/^DATABASE_URL=//p' "$c/api.env")
assert_eq "$api_db_url" "postgres://user:topsecret@127.0.0.1:5432/$db1?application_name=ci/run1&sslmode=require" \
    "server must connect to scratch DB and preserve query string containing /"
assert_not_contains "$api_db_url" "/postgres" "server DATABASE_URL must never point to admin /postgres database"
echo "ok: url with query slash & default unique db name ($db1)"

# Second run produces a different unique database name (339-3)
c2=$(make_case_dir url_second_run)
write_stubs "$c2"
run_harness "$c2" "postgresql://user:p%40ss@db.internal:5432/admin_db?sslrootcert=/etc/ssl/ca.pem"
db2=$(sed -n '1p' "$c2/psql.log" | sed -n 's/^CREATE DATABASE "\([a-z_][a-z0-9_]*\)"$/\1/p')
[ -n "$db2" ] || fail "second run failed to create quoted DB"
[ "$db1" != "$db2" ] || fail "two runs reused the same database name: $db1"
api_db_url2=$(sed -n 's/^DATABASE_URL=//p' "$c2/api.env")
assert_eq "$api_db_url2" "postgresql://user:p%40ss@db.internal:5432/$db2?sslrootcert=/etc/ssl/ca.pem" \
    "postgresql:// scheme, userinfo and sslrootcert must be preserved"
echo "ok: unique per-run db name & postgresql:// preservation ($db2)"

# Pathless URI, Unix-socket URI, IPv6 URI (339-1)
for pair in \
    "pathless|postgres://u:p@127.0.0.1:5432|postgres://u:p@127.0.0.1:5432/__DB__" \
    "pathless_q|postgres://u:p@127.0.0.1:5432?sslmode=disable|postgres://u:p@127.0.0.1:5432/__DB__?sslmode=disable" \
    "unix_sock|postgres:///postgres?host=/var/run/postgresql|postgres:///__DB__?host=/var/run/postgresql" \
    "ipv6|postgres://u:p@[::1]:5432/postgres?sslmode=disable|postgres://u:p@[::1]:5432/__DB__?sslmode=disable"
do
    name=${pair%%|*}
    rest=${pair#*|}
    input_url=${rest%%|*}
    expected_tpl=${rest#*|}
    c=$(make_case_dir "url_$name")
    write_stubs "$c"
    run_harness "$c" "$input_url"
    created_db=$(sed -n '1p' "$c/psql.log" | sed -n 's/^CREATE DATABASE "\([a-z_][a-z0-9_]*\)"$/\1/p')
    expected_url=$(printf '%s' "$expected_tpl" | sed "s/__DB__/$created_db/")
    actual_url=$(sed -n 's/^DATABASE_URL=//p' "$c/api.env")
    assert_eq "$actual_url" "$expected_url" "URI rewrite failed for $name"
done
echo "ok: pathless, unix-socket and IPv6 PostgreSQL URIs"

# Invalid URLs rejected without invoking psql or leaking credentials (339-1)
c=$(make_case_dir invalid_urls)
write_stubs "$c"
for bad_url in \
    "http://127.0.0.1:5432/postgres" \
    "postgres:127.0.0.1/postgres" \
    "postgres://" \
    "postgres:///postgres" \
    "postgres://u:my_secret_pw@/postgres" \
    "postgres://:5432/postgres" \
    "postgres://u:my_secret_pw@127.0.0.1:5432/postgres?dbname=postgres" \
    "postgres://u:my_secret_pw@127.0.0.1:5432/postgres/extra" \
    "postgres://u:my_secret_pw@127.0.0.1:5432/postgres#frag" \
    "postgres://u:my_secret_pw@127.0.0.1:0/postgres"
do
    set +e
    err=$(run_harness "$c" "$bad_url" 2>&1)
    rc=$?
    set -e
    assert_eq "$rc" "64" "invalid URL should exit 64: $bad_url"
    assert_not_contains "$err" "my_secret_pw" "error message must not echo database password"
    [ ! -e "$c/psql.log" ] || fail "invalid URL must not invoke psql: $bad_url"
done
echo "ok: invalid PostgreSQL URIs rejected safely"

# 2. Prefix validation and 63-byte cap (339-6)
c=$(make_case_dir invalid_prefixes)
write_stubs "$c"
long_47="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
for bad_prefix in "427" "BAD" "bad-name" "" "$long_47"; do
    set +e
    run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres" "$bad_prefix" >/dev/null 2>&1
    rc=$?
    set -e
    assert_eq "$rc" "64" "invalid prefix should exit 64: '$bad_prefix'"
    [ ! -e "$c/psql.log" ] || fail "invalid prefix must not invoke psql: '$bad_prefix'"
done

long_46="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
c=$(make_case_dir boundary_prefix)
write_stubs "$c"
run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres" "$long_46"
db_46=$(sed -n '1p' "$c/psql.log" | sed -n 's/^CREATE DATABASE "\([a-z_][a-z0-9_]*\)"$/\1/p')
assert_eq "${#db_46}" "63" "46-char prefix should produce a 63-byte DB name"

c=$(make_case_dir underscore_prefix)
write_stubs "$c"
run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres" "_leading_ok"
db_u=$(sed -n '1p' "$c/psql.log" | sed -n 's/^CREATE DATABASE "\([a-z_][a-z0-9_]*\)"$/\1/p')
case "$db_u" in
    _leading_ok_*) ;;
    *) fail "underscore prefix should be accepted: $db_u" ;;
esac
echo "ok: prefix validation and 63-byte identifier limit"

# 3. Port validation (339-14)
c=$(make_case_dir invalid_ports)
write_stubs "$c"
for bad_port in "0" "80" "1023" "65536" "01024" "999999999999999999999" "abc"; do
    set +e
    OPEN_COMPLIANCE_FIRST_ENGAGEMENT_PORT="$bad_port" \
        run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres" >/dev/null 2>&1
    rc=$?
    set -e
    assert_eq "$rc" "64" "invalid port should exit 64: '$bad_port'"
    [ ! -e "$c/psql.log" ] || fail "invalid port must not invoke psql: '$bad_port'"
done

free_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
c=$(make_case_dir valid_port)
write_stubs "$c"
OPEN_COMPLIANCE_FIRST_ENGAGEMENT_PORT="$free_port" \
    run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres"
api_bind=$(sed -n 's/^APP_BIND=//p' "$c/api.env")
assert_eq "$api_bind" "127.0.0.1:$free_port" "valid port override should bind requested loopback port"
echo "ok: port validation (1024..65535)"

# 4. Environment isolation (339-2) and proxy/.curlrc bypass (339-7)
c=$(make_case_dir env_and_proxy)
write_stubs "$c"
poison_home="$c/poison_home"
mkdir -p "$poison_home"
printf '%s\n' '--proxy http://127.0.0.1:1' > "$poison_home/.curlrc"
HOME="$poison_home" \
OPEN_COMPLIANCE_OIDC_ISSUER="https://poison.invalid" \
OPEN_COMPLIANCE_SMTP_HOST="127.0.0.1" \
OPEN_COMPLIANCE_METRICS_BIND="127.0.0.1:9999" \
APPROVAL_EXAMPLE="true" \
DATABASE_URL_FILE="/tmp/poison-db-url" \
AWS_ACCESS_KEY_ID="poison-aws" \
GOOGLE_APPLICATION_CREDENTIALS="/tmp/poison-gcp.json" \
HTTP_PROXY="http://127.0.0.1:1" \
HTTPS_PROXY="http://127.0.0.1:1" \
ALL_PROXY="http://127.0.0.1:1" \
http_proxy="http://127.0.0.1:1" \
    run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres"
api_env=$(cat "$c/api.env")
for forbidden in \
    "OPEN_COMPLIANCE_OIDC_ISSUER=" \
    "OPEN_COMPLIANCE_SMTP_HOST=" \
    "OPEN_COMPLIANCE_METRICS_BIND=" \
    "DATABASE_URL_FILE=" \
    "AWS_ACCESS_KEY_ID=" \
    "GOOGLE_APPLICATION_CREDENTIALS=" \
    "HTTP_PROXY=" \
    "HTTPS_PROXY=" \
    "ALL_PROXY=" \
    "http_proxy="
do
    assert_not_contains "$api_env" "$forbidden" "caller env leaked into API"
done
assert_contains "$api_env" "DEMO_DATA=false" "DEMO_DATA must be false"
assert_contains "$api_env" "PUBLIC_DEMO=false" "PUBLIC_DEMO must be false"
assert_contains "$api_env" "APPROVAL_EXAMPLE=false" "APPROVAL_EXAMPLE must be false"
assert_contains "$api_env" "OPEN_COMPLIANCE_AUTH_MODE=preview" "OPEN_COMPLIANCE_AUTH_MODE must be preview"
api_home=$(sed -n 's/^HOME=//p' "$c/api.env")
[ "$api_home" != "$poison_home" ] || fail "API HOME must be isolated from caller HOME"
assert_contains "$(cat "$c/api.modes")" "secret=0o600" "secret file must be 0600"
assert_contains "$(cat "$c/api.modes")" "evidence=0o700" "evidence dir must be 0700"
echo "ok: clean API environment & proxy/.curlrc bypass"

# Missing curl fails upfront (339-7)
c=$(make_case_dir missing_curl)
write_stubs "$c"
no_curl_bin="$c/no_curl_bin"
mkdir -p "$no_curl_bin"
for tool in sh head od tr python3 node; do
    if tool_path=$(command -v "$tool" 2>/dev/null); then
        ln -sf "$tool_path" "$no_curl_bin/$tool"
    fi
done
set +e
PATH="$no_curl_bin" run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres" >/dev/null 2>&1
rc=$?
set -e
assert_eq "$rc" "2" "missing curl should fail upfront with exit 2"
[ ! -e "$c/psql.log" ] || fail "missing curl must fail before creating DB"
echo "ok: upfront curl check"

# 5. Cleanup only drops what this run created (339-3)
c=$(make_case_dir create_fails)
write_stubs "$c" 0 0 0 1
set +e
run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres" >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -ne 0 ] || fail "failed CREATE DATABASE must exit non-zero"
assert_eq "$(wc -l < "$c/psql.log" | tr -d ' ')" "1" "failed CREATE must not run DROP DATABASE"
assert_not_contains "$(cat "$c/psql.log")" "DROP DATABASE" "cleanup must never drop a DB this run did not create"
echo "ok: cleanup never drops a DB this run did not create"

# 6. Stop & reap API before plain DROP DATABASE and preserve Playwright exit code (339-4, 339-5)
c=$(make_case_dir stop_before_drop)
write_stubs "$c" 0.2 7 0 0
set +e
run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres"
rc=$?
set -e
assert_eq "$rc" "7" "harness must preserve Playwright exit code"
[ ! -e "$c/drop_order_error" ] || fail "DROP DATABASE ran before API stopped: $(cat "$c/drop_order_error")"
[ -f "$c/api.stopped" ] || fail "API should have stopped gracefully"
recorded_tmp=$(sed -n 's/^tmp_dir=//p' "$c/api.modes")
[ ! -e "$recorded_tmp" ] || fail "temporary directory was not removed: $recorded_tmp"
echo "ok: API stopped and reaped before plain DROP DATABASE & exit code preserved"

# 7. SIGTERM sent while Playwright runs reaches cleanup promptly and exits 143 (339-5)
c=$(make_case_dir sigterm_during_pw)
write_stubs "$c" 0.1 0 30 0
PSQL="$c/fake-psql" \
BINARY="$c/fake-api" \
WEB_DIST="$dist_dir" \
PLAYWRIGHT="$c/fake-playwright" \
    sh "$harness" "postgres://u:p@127.0.0.1:5432/postgres" &
harness_pid=$!
waited=0
while [ ! -f "$c/pw.ready" ] && [ "$waited" -lt 100 ]; do
    sleep 0.1
    waited=$((waited + 1))
done
[ -f "$c/pw.ready" ] || fail "stub Playwright never reached ready state"
start_sec=$(date +%s)
kill -TERM "$harness_pid"
set +e
wait "$harness_pid"
rc=$?
set -e
elapsed=$(( $(date +%s) - start_sec ))
assert_eq "$rc" "143" "SIGTERM during Playwright should exit 143"
[ "$elapsed" -lt 15 ] || fail "SIGTERM during Playwright took too long (${elapsed}s), cleanup did not run promptly"
[ -f "$c/api.stopped" ] || fail "API was not stopped on SIGTERM"
assert_contains "$(cat "$c/psql.log")" "DROP DATABASE IF EXISTS" "DB was not dropped on SIGTERM"
recorded_tmp=$(sed -n 's/^tmp_dir=//p' "$c/api.modes")
[ ! -e "$recorded_tmp" ] || fail "temp dir was not removed on SIGTERM"
echo "ok: SIGTERM during Playwright interrupts wait and runs full cleanup (exit 143 in ${elapsed}s)"

# 8. Failed rm -rf cannot skip DB drop and preserves original exit code (339-5)
c=$(make_case_dir rm_failure)
write_stubs "$c" 0 9 0 0
wrap_bin="$c/wrap_bin"
mkdir -p "$wrap_bin"
cat > "$wrap_bin/rm" <<'SH'
#!/usr/bin/env sh
echo "simulated rm failure" >&2
exit 1
SH
chmod 0755 "$wrap_bin/rm"
set +e
PATH="$wrap_bin:$PATH" run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres" 2>/dev/null
rc=$?
set -e
assert_eq "$rc" "9" "failed rm -rf must preserve original exit code"
assert_contains "$(cat "$c/psql.log")" "DROP DATABASE IF EXISTS" "failed rm -rf must not skip DROP DATABASE"
recorded_tmp=$(sed -n 's/^tmp_dir=//p' "$c/api.modes")
[ -n "$recorded_tmp" ] && /bin/rm -rf "$recorded_tmp"
echo "ok: failed rm -rf does not skip DB drop and preserves exit code"

# 9. Relative PW_OUTPUT_DIR resolves against caller's working directory (339-13)
c=$(make_case_dir rel_pw_output)
write_stubs "$c"
caller_dir="$c/caller_subdir"
mkdir -p "$caller_dir"
(
    cd "$caller_dir"
    PW_OUTPUT_DIR="artifacts/e2e" run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres"
)
pw_args=$(cat "$c/pw.args")
assert_contains "$pw_args" "--output=$caller_dir/artifacts/e2e" \
    "relative PW_OUTPUT_DIR must resolve against caller working directory"
echo "ok: relative PW_OUTPUT_DIR resolved against caller cwd"

# 10. Node fallback for URI parsing and ephemeral port allocation when python3 is absent (339-1)
if command -v node >/dev/null 2>&1; then
    c=$(make_case_dir node_fallback)
    write_stubs "$c"
    no_py_bin="$c/no_py_bin"
    mkdir -p "$no_py_bin"
    for tool in sh dirname head od tr node curl mktemp mkdir base64 chmod env sleep tail rm cp ps cat sed wc; do
        if tool_path=$(command -v "$tool" 2>/dev/null); then
            ln -sf "$tool_path" "$no_py_bin/$tool"
        fi
    done
    PATH="$no_py_bin" run_harness "$c" "postgres://u:secret@127.0.0.1:5432/postgres?application_name=ci/node&sslmode=disable"
    db_node=$(sed -n '1p' "$c/psql.log" | sed -n 's/^CREATE DATABASE "\([a-z_][a-z0-9_]*\)"$/\1/p')
    actual_node_url=$(sed -n 's/^DATABASE_URL=//p' "$c/api.env")
    assert_eq "$actual_node_url" "postgres://u:secret@127.0.0.1:5432/$db_node?application_name=ci/node&sslmode=disable" \
        "node fallback must replace only database path and preserve query params"
    set +e
    PATH="$no_py_bin" run_harness "$c" "postgres:///postgres" >/dev/null 2>&1
    rc=$?
    set -e
    assert_eq "$rc" "64" "node fallback must reject URL with no host"
    echo "ok: node fallback URI parsing and port allocation"
fi

echo "ALL_HARNESS_TESTS_OK"
