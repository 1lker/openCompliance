#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")/.."
override=$(mktemp /tmp/open-compliance-schedule-test.XXXXXX)
project="open-compliance-schedule-test-$(printf '%s' "${override##*.}" | tr '[:upper:]' '[:lower:]')"
owned=false

compose() {
    docker compose --env-file /dev/null -p "$project" -f compose.yaml -f "$override" "$@"
}

cleanup() {
    result=$?
    trap - EXIT
    if [ "$owned" = true ]; then
        compose down --volumes >/dev/null || result=1
    fi
    rm "$override"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

pg_password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
export OPEN_COMPLIANCE_POSTGRES_PASSWORD="$pg_password"

cat >"$override" <<'YAML'
networks:
  backend:
    internal: true
YAML

test -z "$(compose ps -aq)"
test -z "$(docker volume ls -q --filter "label=com.docker.compose.project=$project")"
test -z "$(docker network ls -q --filter "name=^${project}_backend$")"
owned=true
compose up -d --wait db
image=${OPEN_COMPLIANCE_SCHEDULE_TEST_IMAGE:-}
if [ -z "$image" ]; then
    image=$(docker build --quiet --target api .)
fi
docker run --rm --pull never --network "${project}_backend" \
    -e "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL=postgres://portable:${pg_password}@db:5432/portable" \
    -e "OPEN_COMPLIANCE_CAPTURE_POLICY_TEST_DATABASE_URL=postgres://portable:${pg_password}@db:5432/portable" \
    -e "OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL=postgres://portable:${pg_password}@db:5432/portable" \
    "$image" cargo test --offline --locked --release -- --ignored --test-threads=1 \
    github_schedule_store::tests operator_captures_scoped_evidence_and_advances_only_complete_contiguous_windows \
    postgres_partial_attempts_contiguous_windows_and_replays \
    github_schedule::catch_up_tests
