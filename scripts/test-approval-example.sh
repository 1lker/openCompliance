#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")/.."
project="open-compliance-example-test-$$"
export OPEN_COMPLIANCE_PORT="${OPEN_COMPLIANCE_EXAMPLE_TEST_PORT:-4347}"
origin="http://127.0.0.1:$OPEN_COMPLIANCE_PORT"

compose() {
    docker compose -p "$project" -f compose.yaml -f deploy/compose/approval-example.yaml "$@"
}

test -z "$(compose ps -aq)"
trap 'compose down --volumes >/dev/null' EXIT

compose up --build -d
curl -fsS --retry 15 --retry-all-errors --retry-delay 1 "$origin/api/health" >/dev/null

OPEN_COMPLIANCE_EXAMPLE_TEST_PROJECT="$project" OPEN_COMPLIANCE_BASE_URL="$origin" \
    pnpm --dir apps/web test:matrix tests/approval-example.spec.ts "$@"
