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

tmp_base=${TMPDIR:-/tmp}
tmp_root=$(mktemp -d "${tmp_base%/}/oc-fe-harness-test.XXXXXX")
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
    api_mode=${6:-normal}
    expect_api_stopped=1
    if [ "$api_mode" = "ignore_term" ]; then
        expect_api_stopped=0
    fi

    cat > "$case_dir/fake-api" <<PY
#!$python3_bin
import ctypes
import http.server
import os
import signal
import sys
import threading
import time

state_dir = r"""$case_dir"""
stop_delay = float("$api_stop_delay")
api_mode = "$api_mode"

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

if api_mode == "ignore_term":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    httpd.serve_forever(poll_interval=0.05)
elif api_mode == "zombie_leader":
    term_seen = threading.Event()

    def on_term_zombie(signum, frame):
        term_seen.set()

    signal.signal(signal.SIGTERM, on_term_zombie)
    signal.signal(signal.SIGINT, on_term_zombie)

    server_thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    server_thread.start()

    def finish_after_leader_exit():
        term_seen.wait()
        deadline = time.monotonic() + stop_delay
        drop_seen = os.path.join(state_dir, "psql.drop_seen")
        while time.monotonic() < deadline and not os.path.exists(drop_seen):
            time.sleep(0.05)
        httpd.server_close()
        os._exit(0)

    finisher = threading.Thread(target=finish_after_leader_exit)
    finisher.start()

    term_seen.wait()
    with open(os.path.join(state_dir, "api.stopped"), "w", encoding="utf-8") as fh:
        fh.write("stopped\n")
    lib = ctypes.CDLL(None)
    pthread_exit = getattr(lib, "pthread_exit", None)
    if pthread_exit is None:
        pthread_exit = ctypes.CDLL("libpthread.so.0").pthread_exit
    pthread_exit.argtypes = [ctypes.c_void_p]
    pthread_exit(None)
else:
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
expect_api_stopped="$expect_api_stopped"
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
            if [ "\$expect_api_stopped" = "1" ] && [ ! -f "\$state_dir/api.stopped" ]; then
                echo "api_still_running_on_drop" >> "\$state_dir/drop_order_error"
            fi
            api_pid=\$(cat "\$state_dir/api.pid")
            if kill -0 "\$api_pid" 2>/dev/null; then
                state=\$(ps -o stat= -p "\$api_pid" 2>/dev/null | tr -d ' \t\r\n' || true)
                case "\$state" in
                    "") ;;
                    Z*) echo "api_zombie_unreaped_on_drop:\$state" >> "\$state_dir/drop_order_error" ;;
                    *) echo "api_pid_alive_on_drop:\$state" >> "\$state_dir/drop_order_error" ;;
                esac
            fi
        fi
        printf '1\n' > "\$state_dir/psql.drop_seen"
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
printf 'OPEN_COMPLIANCE_FIRST_ENGAGEMENT_E2E=%s\n' "\${OPEN_COMPLIANCE_FIRST_ENGAGEMENT_E2E:-}" >> "\$state_dir/pw.env"
printf 'OPEN_COMPLIANCE_FIRST_ENGAGEMENT_API_BIN=%s\n' "\${OPEN_COMPLIANCE_FIRST_ENGAGEMENT_API_BIN:-}" >> "\$state_dir/pw.env"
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
    (
        unset OPEN_COMPLIANCE_FIRST_ENGAGEMENT_E2E \
              OPEN_COMPLIANCE_FIRST_ENGAGEMENT_DATABASE_URL \
              OPEN_COMPLIANCE_BASE_URL \
              OPEN_COMPLIANCE_FIRST_ENGAGEMENT_API_BIN
        PSQL="$case_dir/fake-psql" \
        BINARY="$case_dir/fake-api" \
        WEB_DIST="$dist_dir" \
        PLAYWRIGHT="$case_dir/fake-playwright" \
            sh "$harness" "$@"
    )
}

run_harness_with_path() {
    path_override=$1
    case_dir=$2
    shift 2
    if [ -n "$path_override" ]; then
        ( PATH="$path_override" run_harness "$case_dir" "$@" )
    else
        run_harness "$case_dir" "$@"
    fi
}

assert_pw_env() {
    case_dir=$1
    expected_db_url=$2
    admin_url=$3
    expected_origin=${4:-}
    api_origin=$(sed -n 's/^APP_ORIGIN=//p' "$case_dir/api.env")
    if [ -z "$expected_origin" ]; then
        [ -n "$api_origin" ] || fail "API APP_ORIGIN must be recorded"
        expected_origin=$api_origin
    fi
    pw_db_url=$(sed -n 's/^OPEN_COMPLIANCE_FIRST_ENGAGEMENT_DATABASE_URL=//p' "$case_dir/pw.env")
    pw_base_url=$(sed -n 's/^OPEN_COMPLIANCE_BASE_URL=//p' "$case_dir/pw.env")
    pw_e2e=$(sed -n 's/^OPEN_COMPLIANCE_FIRST_ENGAGEMENT_E2E=//p' "$case_dir/pw.env")
    pw_api_bin=$(sed -n 's/^OPEN_COMPLIANCE_FIRST_ENGAGEMENT_API_BIN=//p' "$case_dir/pw.env")
    assert_eq "$pw_db_url" "$expected_db_url" "Playwright must receive scratch database URL"
    [ "$pw_db_url" != "$admin_url" ] || fail "Playwright must never receive admin database URL"
    assert_eq "$pw_base_url" "$expected_origin" "Playwright OPEN_COMPLIANCE_BASE_URL must match API origin"
    assert_eq "$pw_e2e" "1" "Playwright must receive OPEN_COMPLIANCE_FIRST_ENGAGEMENT_E2E=1"
    assert_eq "$pw_api_bin" "$case_dir/fake-api" "Playwright must receive OPEN_COMPLIANCE_FIRST_ENGAGEMENT_API_BIN"
}

superscript_two=$(printf '\302\262')
non_utf8_byte=$(printf '\377')
utf8_bom=$(printf '\357\273\277')
non_ascii_port_user_url=$(printf 'postgres://user:\302\262\302\263/postgres')
non_ascii_port_host_url=$(printf 'postgres://u:my_secret_pw@127.0.0.1:\302\262\302\263/postgres')
non_utf8_url=$(printf 'postgres://u:my_secret_pw@127.0.0.1:5432/postgres?application_name=\377')
bom_url=$(printf '\357\273\277postgres://u:my_secret_pw@127.0.0.1:5432/postgres')
long_port_url="postgres://u:my_secret_pw@127.0.0.1:$("$python3_bin" -c 'print("9" * 4400)')/postgres"

check_uri_matrix() {
    parser_label=$1
    path_override=$2

    c=$(make_case_dir "${parser_label}_url_query_slash")
    write_stubs "$c"
    admin_slash="postgres://user:topsecret@127.0.0.1:5432/postgres?application_name=ci/run1&sslmode=require"
    run_harness_with_path "$path_override" "$c" "$admin_slash"
    sql_log=$(cat "$c/psql.log")
    create_line=$(sed -n '1p' "$c/psql.log")
    drop_line=$(sed -n '2p' "$c/psql.log")
    line_count=$(wc -l < "$c/psql.log" | tr -d ' ')
    assert_eq "$line_count" "2" "[$parser_label] normal run should issue exactly CREATE then DROP"
    db1=$(printf '%s\n' "$create_line" | sed -n 's/^CREATE DATABASE "\([a-z_][a-z0-9_]*\)"$/\1/p')
    [ -n "$db1" ] || fail "[$parser_label] CREATE DATABASE should quote identifier: $create_line"
    assert_eq "$drop_line" "DROP DATABASE IF EXISTS \"$db1\"" "[$parser_label] DROP DATABASE should quote identifier without WITH (FORCE)"
    assert_not_contains "$sql_log" "FORCE" "[$parser_label] DROP DATABASE must not use WITH (FORCE)"
    assert_not_contains "$db1" "_first_engagement_first_engagement" "[$parser_label] default DB name must not stutter _first_engagement"
    [ "${#db1}" -le 63 ] || fail "[$parser_label] DB name exceeded 63 bytes: $db1"
    expected_db1_url="postgres://user:topsecret@127.0.0.1:5432/$db1?application_name=ci/run1&sslmode=require"
    api_db_url=$(sed -n 's/^DATABASE_URL=//p' "$c/api.env")
    assert_eq "$api_db_url" "$expected_db1_url" \
        "[$parser_label] server must connect to scratch DB and preserve query string containing /"
    assert_not_contains "$api_db_url" "/postgres" "[$parser_label] server DATABASE_URL must never point to admin /postgres database"
    assert_pw_env "$c" "$expected_db1_url" "$admin_slash"
    [ ! -e "$c/drop_order_error" ] || fail "[$parser_label] drop ordering error: $(cat "$c/drop_order_error")"

    c2=$(make_case_dir "${parser_label}_url_second_run")
    write_stubs "$c2"
    admin_pg="postgresql://user:p%40ss@db.internal:5432/admin_db?sslrootcert=/etc/ssl/ca.pem"
    run_harness_with_path "$path_override" "$c2" "$admin_pg"
    db2=$(sed -n '1p' "$c2/psql.log" | sed -n 's/^CREATE DATABASE "\([a-z_][a-z0-9_]*\)"$/\1/p')
    [ -n "$db2" ] || fail "[$parser_label] second run failed to create quoted DB"
    [ "$db1" != "$db2" ] || fail "[$parser_label] two runs reused the same database name: $db1"
    expected_db2_url="postgresql://user:p%40ss@db.internal:5432/$db2?sslrootcert=/etc/ssl/ca.pem"
    api_db_url2=$(sed -n 's/^DATABASE_URL=//p' "$c2/api.env")
    assert_eq "$api_db_url2" "$expected_db2_url" \
        "[$parser_label] postgresql:// scheme, userinfo and sslrootcert must be preserved"
    assert_pw_env "$c2" "$expected_db2_url" "$admin_pg"

    for pair in \
        "pathless|postgres://u:p@127.0.0.1:5432|postgres://u:p@127.0.0.1:5432/__DB__" \
        "pathless_q|postgres://u:p@127.0.0.1:5432?sslmode=disable|postgres://u:p@127.0.0.1:5432/__DB__?sslmode=disable" \
        "unix_sock|postgres:///postgres?host=/var/run/postgresql|postgres:///__DB__?host=/var/run/postgresql" \
        "unix_sock_auth|postgres://u:p%40ss@/postgres?host=/var/run/postgresql|postgres://u:p%40ss@/__DB__?host=/var/run/postgresql" \
        "unix_sock_pct|postgres://%2Fvar%2Frun%2Fpostgresql/postgres|postgres://%2Fvar%2Frun%2Fpostgresql/__DB__" \
        "ipv6|postgres://u:p@[::1]:5432/postgres?sslmode=disable|postgres://u:p@[::1]:5432/__DB__?sslmode=disable" \
        "multi_host|postgres://u:p@db1.internal:5432,db2.internal:5433/postgres?target_session_attrs=read-write|postgres://u:p@db1.internal:5432,db2.internal:5433/__DB__?target_session_attrs=read-write" \
        "query_val_qmark|postgres://u:p@127.0.0.1:5432/postgres?application_name=a?b|postgres://u:p@127.0.0.1:5432/__DB__?application_name=a?b"
    do
        name=${pair%%|*}
        rest=${pair#*|}
        input_url=${rest%%|*}
        expected_tpl=${rest#*|}
        c=$(make_case_dir "${parser_label}_url_$name")
        write_stubs "$c"
        run_harness_with_path "$path_override" "$c" "$input_url"
        created_db=$(sed -n '1p' "$c/psql.log" | sed -n 's/^CREATE DATABASE "\([a-z_][a-z0-9_]*\)"$/\1/p')
        expected_url=$(printf '%s' "$expected_tpl" | sed "s/__DB__/$created_db/")
        actual_url=$(sed -n 's/^DATABASE_URL=//p' "$c/api.env")
        assert_eq "$actual_url" "$expected_url" "[$parser_label] URI rewrite failed for $name"
        assert_pw_env "$c" "$expected_url" "$input_url"
    done

    c=$(make_case_dir "${parser_label}_invalid_urls")
    write_stubs "$c"
    for bad_url in \
        "http://127.0.0.1:5432/postgres" \
        "postgres:127.0.0.1/postgres" \
        "postgres://" \
        "postgres:///postgres" \
        "postgres://u:my_secret_pw@/postgres" \
        "postgres://:5432/postgres" \
        "postgres://u:my_secret_pw@127.0.0.1:5432/postgres?dbname=postgres" \
        "postgres://u:my_secret_pw@127.0.0.1:5432/postgres?db%6eame=postgres" \
        "postgres://u:my_secret_pw@127.0.0.1:5432/postgres/extra" \
        "postgres://u:my_secret_pw@127.0.0.1:5432/postgres#frag" \
        "postgres://u:my_secret_pw@127.0.0.1:0/postgres" \
        "postgres://u:my_secret_pw@127.0.0.1:65536/postgres" \
        "postgres://u:my_secret_pw@127.0.0.1:05432/postgres" \
        "postgres:///postgres??host=/var/run/postgresql" \
        "postgres://u:my_secret_pw@127.0.0.1:5432/postgres??dbname=postgres" \
        "$non_ascii_port_user_url" \
        "$non_ascii_port_host_url" \
        "$non_utf8_url" \
        "$bom_url" \
        "$long_port_url"
    do
        set +e
        err=$(run_harness_with_path "$path_override" "$c" "$bad_url" 2>&1)
        rc=$?
        set -e
        assert_eq "$rc" "64" "[$parser_label] invalid URL should exit 64: $bad_url"
        assert_not_contains "$err" "my_secret_pw" "[$parser_label] error message must not echo database password"
        assert_not_contains "$err" "Traceback" "[$parser_label] invalid URL must not print a traceback"
        assert_not_contains "$err" "$superscript_two" "[$parser_label] error message must not echo non-ASCII port/password bytes"
        assert_not_contains "$err" "$non_utf8_byte" "[$parser_label] error message must not echo raw non-UTF-8 bytes"
        assert_not_contains "$err" "$utf8_bom" "[$parser_label] error message must not echo UTF-8 BOM"
        [ ! -e "$c/psql.log" ] || fail "[$parser_label] invalid URL must not invoke psql: $bad_url"
    done
}

# 1. URL parsing with '/' in query string, SSL params, pathless/Unix-socket/IPv6/multi-host URIs,
#    invalid rejections (including ??, non-ASCII ports, non-UTF-8 bytes and leading UTF-8 BOM), and pw.env assertions
check_uri_matrix "python3" ""
echo "ok: python3 URI matrix, pw.env assertions, unique DB names and safe rejections"

# 2. Prefix validation and 63-byte cap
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

# 3. Port validation
c=$(make_case_dir invalid_ports)
write_stubs "$c"
for bad_port in "0" "80" "1023" "65536" "01024" "999999999999999999999" "abc"; do
    set +e
    (
        OPEN_COMPLIANCE_FIRST_ENGAGEMENT_PORT="$bad_port" \
            run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres"
    ) >/dev/null 2>&1
    rc=$?
    set -e
    assert_eq "$rc" "64" "invalid port should exit 64: '$bad_port'"
    [ ! -e "$c/psql.log" ] || fail "invalid port must not invoke psql: '$bad_port'"
done

free_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
c=$(make_case_dir valid_port)
write_stubs "$c"
valid_port_admin="postgres://u:p@127.0.0.1:5432/postgres"
(
    OPEN_COMPLIANCE_FIRST_ENGAGEMENT_PORT="$free_port" \
        run_harness "$c" "$valid_port_admin"
)
api_bind=$(sed -n 's/^APP_BIND=//p' "$c/api.env")
assert_eq "$api_bind" "127.0.0.1:$free_port" "valid port override should bind requested loopback port"
valid_port_db=$(sed -n '1p' "$c/psql.log" | sed -n 's/^CREATE DATABASE "\([a-z_][a-z0-9_]*\)"$/\1/p')
assert_pw_env "$c" "postgres://u:p@127.0.0.1:5432/$valid_port_db" "$valid_port_admin" "http://127.0.0.1:$free_port"
echo "ok: port validation (1024..65535) and Playwright origin"

# 4. Environment isolation and proxy/.curlrc bypass (both $HOME/.curlrc and $XDG_CONFIG_HOME/curlrc)
c=$(make_case_dir env_and_proxy)
write_stubs "$c"
poison_home="$c/poison_home"
mkdir -p "$poison_home"
printf '%s\n' '--proxy http://127.0.0.1:1' '--request POST' > "$poison_home/.curlrc"
(
    unset NO_PROXY no_proxy CURL_HOME XDG_CONFIG_HOME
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
    https_proxy="http://127.0.0.1:1" \
    all_proxy="http://127.0.0.1:1" \
        run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres"
)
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
    "http_proxy=" \
    "https_proxy=" \
    "all_proxy="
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

c_xdg=$(make_case_dir env_and_proxy_xdg)
write_stubs "$c_xdg"
poison_xdg_home="$c_xdg/poison_home"
poison_xdg="$c_xdg/poison_xdg"
mkdir -p "$poison_xdg_home" "$poison_xdg"
printf '%s\n' '--proxy http://127.0.0.1:1' '--request POST' > "$poison_xdg_home/.curlrc"
printf '%s\n' '--proxy http://127.0.0.1:1' '--request POST' > "$poison_xdg/curlrc"
printf '%s\n' '--proxy http://127.0.0.1:1' '--request POST' > "$poison_xdg/.curlrc"
(
    unset NO_PROXY no_proxy CURL_HOME XDG_CONFIG_HOME
    HOME="$poison_xdg_home" \
    XDG_CONFIG_HOME="$poison_xdg" \
        run_harness "$c_xdg" "postgres://u:p@127.0.0.1:5432/postgres"
)
assert_not_contains "$(cat "$c_xdg/api.env")" "XDG_CONFIG_HOME=" "XDG_CONFIG_HOME leaked into API"
echo "ok: clean API environment & proxy/.curlrc bypass"

# Missing curl fails upfront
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
( PATH="$no_curl_bin" run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres" ) >/dev/null 2>&1
rc=$?
set -e
assert_eq "$rc" "2" "missing curl should fail upfront with exit 2"
[ ! -e "$c/psql.log" ] || fail "missing curl must fail before creating DB"
echo "ok: upfront curl check"

# 5. Cleanup only drops what this run created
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

# 6. Stop & reap API before plain DROP DATABASE and preserve Playwright exit code
c=$(make_case_dir stop_before_drop)
write_stubs "$c" 0.2 7 0 0 normal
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

# 6b. Zombie-leader API must be waited on and reaped before DROP DATABASE
c=$(make_case_dir reap_zombie_leader)
write_stubs "$c" 4.0 0 0 0 zombie_leader
run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres"
[ ! -e "$c/drop_order_error" ] || fail "DROP DATABASE ran while API remained unreaped/zombie: $(cat "$c/drop_order_error")"
[ -f "$c/api.stopped" ] || fail "zombie-leader API should have recorded stop marker before leader exit"
assert_contains "$(cat "$c/psql.log")" "DROP DATABASE IF EXISTS" "DB was not dropped after reaping zombie-leader API"
echo "ok: zombie-leader API waited and reaped before DROP DATABASE"

# 6c. SIGTERM-ignoring API is killed with kill -9 and reaped before DROP DATABASE
c=$(make_case_dir ignore_term_kill9)
write_stubs "$c" 0 0 0 0 ignore_term
run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres"
[ ! -e "$c/api.stopped" ] || fail "SIGTERM-ignoring API should have been killed by SIGKILL, not graceful stop"
[ ! -e "$c/drop_order_error" ] || fail "DROP DATABASE ran while SIGTERM-ignoring API was still alive/zombie: $(cat "$c/drop_order_error")"
assert_contains "$(cat "$c/psql.log")" "DROP DATABASE IF EXISTS" "DB was not dropped after kill -9 + wait"
recorded_tmp=$(sed -n 's/^tmp_dir=//p' "$c/api.modes")
[ ! -e "$recorded_tmp" ] || fail "temporary directory was not removed after kill -9: $recorded_tmp"
echo "ok: SIGTERM-ignoring API killed with kill -9 and reaped before DROP DATABASE"

# 7. SIGTERM sent while Playwright runs reaches cleanup promptly and exits 143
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

# 8. Failed rm -rf cannot skip DB drop and preserves original exit code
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
( PATH="$wrap_bin:$PATH" run_harness "$c" "postgres://u:p@127.0.0.1:5432/postgres" ) 2>/dev/null
rc=$?
set -e
assert_eq "$rc" "9" "failed rm -rf must preserve original exit code"
assert_contains "$(cat "$c/psql.log")" "DROP DATABASE IF EXISTS" "failed rm -rf must not skip DROP DATABASE"
recorded_tmp=$(sed -n 's/^tmp_dir=//p' "$c/api.modes")
[ -n "$recorded_tmp" ] && /bin/rm -rf "$recorded_tmp"
echo "ok: failed rm -rf does not skip DB drop and preserves exit code"

# 9. Relative PW_OUTPUT_DIR resolves against caller's working directory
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

# 10. Node fallback for full URI/credential-leak matrix and ephemeral port allocation when python3 is absent
if command -v node >/dev/null 2>&1; then
    no_py_bin="$tmp_root/no_py_bin"
    mkdir -p "$no_py_bin"
    for tool in sh dirname head od tr node curl mktemp mkdir base64 chmod env sleep tail rm cp ps cat sed wc; do
        if tool_path=$(command -v "$tool" 2>/dev/null); then
            ln -sf "$tool_path" "$no_py_bin/$tool"
        fi
    done
    check_uri_matrix "node" "$no_py_bin"
    echo "ok: node fallback full URI matrix, pw.env assertions, credential checks and port allocation"
fi

echo "ALL_HARNESS_TESTS_OK"
