#!/usr/bin/env sh
# Runs every Rust test, the database-backed ones (the #[ignore] tests) included, against
# scratch databases on a PostgreSQL server you already run. It never starts containers.
#
# Usage: scripts/test-database.sh <admin-database-url> [database-name-prefix]
#   admin-database-url   a role that may create and drop databases, for example
#                        postgres://user:password@127.0.0.1:5432/postgres
#   database-name-prefix defaults to oc_test; the script owns <prefix>_main,
#                        <prefix>_deploy, <prefix>_oidc, <prefix>_google,
#                        <prefix>_policy, <prefix>_capture_policy, <prefix>_verify_policy,
#                        <prefix>_writer_policy, <prefix>_purge_policy and <prefix>_example.
#
# <prefix>_main is created once and reused, so a second run proves the tests
# do not depend on an empty database. The other nine tests change the
# deployment-wide sign-in policy, seed the fixed bundled example or demand a blank database, so each gets its own
# freshly created database on every run. Those nine are dropped when the script
# exits, pass or fail, with the migrated template databases (<database>_tpl_<digest>) that
# scratch databases are copied from; <prefix>_main stays until you drop it:
#   psql <admin-database-url> -c "DROP DATABASE <prefix>_main"
#
# Databases are dropped with a plain DROP DATABASE, never WITH (FORCE), so the
# script never ends a session it does not own. FORCE first terminates every
# other session on the database, and a role that is not a superuser and lacks
# pg_signal_backend is refused (SQLSTATE 42501) whenever an autovacuum worker is
# attached. A plain DROP DATABASE stops autovacuum workers itself, waits a few
# seconds for other sessions to end and then refuses (SQLSTATE 55006) while any
# remain. See https://www.postgresql.org/docs/16/sql-dropdatabase.html and
# apps/api/crates/core/src/scratch_database.rs, which drops the same way.
#
# Set PSQL when psql is not on the PATH: either to the client's path, which may
# contain spaces (for example C:/Program Files/PostgreSQL/16/bin/psql.exe), or
# to a command with arguments, such as docker exec -i <container> psql.
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "usage: $0 <admin-database-url> [database-name-prefix]" >&2
    exit 64
fi
admin_url=$1
prefix=${2:-oc_test}
case "$prefix" in
    *[!a-z0-9_]* | "")
        echo "database-name-prefix may contain only a-z, 0-9 and _" >&2
        exit 64
        ;;
esac
psql_command=${PSQL:-psql}

cd "$(dirname "$0")/.."
server_url=${admin_url%/*}

run_psql() {
    if [ -f "$psql_command" ]; then
        # A path to the client, kept whole even when it contains spaces.
        "$psql_command" "$@"
    else
        # A command name, or a command with arguments split into words.
        $psql_command "$@"
    fi
}
sql() {
    run_psql -X -q -v ON_ERROR_STOP=1 "$admin_url" -c "$1" >/dev/null
}
database_exists() {
    # Native Windows psql ends its output lines with \r\n, and $(...) removes
    # only the \n, so drop the \r before comparing.
    test "$(run_psql -X -At "$admin_url" -c "SELECT 1 FROM pg_database WHERE datname = '$1'" | tr -d '\r')" = 1
}
recreate() {
    sql "DROP DATABASE IF EXISTS $1"
    sql "CREATE DATABASE $1"
}

# Drops the templates apps/api/crates/core/src/scratch_database.rs made for this prefix's databases.
drop_templates() {
    templates=$(run_psql -X -At "$admin_url" \
        -c "SELECT datname FROM pg_database WHERE datname ~ '^${prefix}_[a-z_]+_tpl_[0-9a-f]{12}\$'" | tr -d '\r') || return 1
    dropped=0
    for template in $templates; do
        sql "DROP DATABASE IF EXISTS $template" || dropped=1
    done
    return "$dropped"
}

per_run="deploy oidc google policy capture_policy verify_policy writer_policy purge_policy example"
cleanup() {
    result=$?
    trap - EXIT
    for name in $per_run; do
        sql "DROP DATABASE IF EXISTS ${prefix}_$name" || result=1
    done
    drop_templates || result=1
    exit "$result"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# The live preflight test migrates and seeds a blank database of its own: <prefix>_preflight.
per_run="$per_run preflight"
# The scheduled collection catch-up tests activate a sign-in policy of their own: <prefix>_collection_policy.
per_run="$per_run collection_policy"

# cargo-nextest, when installed, runs every test in its own process and many test binaries at
# once (configured in .config/nextest.toml); plain `cargo test` runs one binary at a time.
# NEXTEST_PROFILE picks a nextest profile (the checks workflow uses ci).
if cargo nextest --version >/dev/null 2>&1; then
    run_tests='cargo nextest run --locked --workspace --no-fail-fast --run-ignored all'
else
    run_tests='cargo test --locked --workspace --no-fail-fast -- --include-ignored'
fi

main="${prefix}_main"
if ! database_exists "$main"; then
    sql "CREATE DATABASE $main"
fi
# Bound lock waits on every test database (matching DEFAULT_TEST_LOCK_TIMEOUT in
# apps/api/crates/core/src/scratch_database.rs) so a blocked DDL or lock-queue cycle fails fast
# with SQLSTATE 55P03 instead of hanging the suite. Intentional serialization locks and cold-start
# migrations clear lock_timeout strictly on their dedicated connections.
LOCK_TIMEOUT='30s'
sql "ALTER DATABASE $main SET lock_timeout = '$LOCK_TIMEOUT'"
for name in $per_run; do
    recreate "${prefix}_$name"
    sql "ALTER DATABASE ${prefix}_$name SET lock_timeout = '$LOCK_TIMEOUT'"
done

# Every test is a new process with new connections, so PostgreSQL plans most queries anew, which can
# take longer than running them. These options reach only the test command and what it starts. A
# generic plan is made once for each connection and answers the same. The server turns just-in-time
# compilation off as well (database_pool in apps/api/src/runtime_config.rs).
test_options='-c plan_cache_mode=force_generic_plan -c jit=off'

# shellcheck disable=SC2086 # run_tests is a command and its arguments
PGOPTIONS="${PGOPTIONS:+$PGOPTIONS }$test_options" \
OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL="$server_url/$main" \
OPEN_COMPLIANCE_DEPLOYMENT_TEST_DATABASE_URL="$server_url/${prefix}_deploy" \
OPEN_COMPLIANCE_OIDC_TEST_DATABASE_URL="$server_url/${prefix}_oidc" \
OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL="$server_url/${prefix}_google" \
OPEN_COMPLIANCE_SIGNED_POLICY_TEST_DATABASE_URL="$server_url/${prefix}_policy" \
OPEN_COMPLIANCE_CAPTURE_POLICY_TEST_DATABASE_URL="$server_url/${prefix}_capture_policy" \
OPEN_COMPLIANCE_VERIFY_POLICY_TEST_DATABASE_URL="$server_url/${prefix}_verify_policy" \
OPEN_COMPLIANCE_WRITER_POLICY_TEST_DATABASE_URL="$server_url/${prefix}_writer_policy" \
OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL="$server_url/${prefix}_purge_policy" \
OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL="$server_url/${prefix}_collection_policy" \
OPEN_COMPLIANCE_EXAMPLE_TEST_DATABASE_URL="$server_url/${prefix}_example" \
OPEN_COMPLIANCE_PREFLIGHT_TEST_DATABASE_URL="$server_url/${prefix}_preflight" \
AWS_CONFIG_FILE=/nonexistent AWS_SHARED_CREDENTIALS_FILE=/nonexistent AWS_EC2_METADATA_DISABLED=true \
    env -u AWS_REGION -u AWS_DEFAULT_REGION -u AWS_PROFILE \
    $run_tests
