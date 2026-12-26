#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")/.."
# CI loads a prebuilt image: it sets the project name, tags the image <project>-app and sets
# OPEN_COMPLIANCE_ACCESS_TEST_BUILD to an empty value so Compose reuses that image.
project="${OPEN_COMPLIANCE_ACCESS_TEST_NAME:-open-compliance-access-test-$$}"
port="${OPEN_COMPLIANCE_ACCESS_TEST_PORT:-4341}"
origin="http://127.0.0.1:$port"

export OPEN_COMPLIANCE_PORT="$port"
export OPEN_COMPLIANCE_ORIGIN="$origin"
pg_password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
export OPEN_COMPLIANCE_POSTGRES_PASSWORD="$pg_password"
export OPEN_COMPLIANCE_DATABASE_URL="postgres://portable:${pg_password}@db:5432/portable"

test -z "$(docker compose -p "$project" ps -aq)"
cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        docker compose -p "$project" logs >&2 || true
    fi
    docker compose -p "$project" down --volumes >/dev/null
    exit "$status"
}
trap cleanup EXIT

# shellcheck disable=SC2086 # the flag is empty or one word
docker compose -p "$project" up ${OPEN_COMPLIANCE_ACCESS_TEST_BUILD---build} -d
# The first start runs every migration on an empty database, so it takes longer than a later one.
start_retries="${START_RETRIES:-60}"
curl -fsS --retry "$start_retries" --max-time 5 --retry-all-errors --retry-delay 1 "$origin/api/health" >/dev/null

docker compose -p "$project" exec -T db psql -X -U portable -v ON_ERROR_STOP=1 <<'SQL'
-- Both workspaces are past their first sign-in (they name a website), so Home shows the workspace, not the setup flow.
INSERT INTO workspaces (id, website) VALUES ('alpha', 'https://alpha.example'), ('beta', 'https://beta.example');

INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
VALUES
    ('alpha', 'shared', 'Alpha shared check', 'Fictional evidence', 'sample/alpha', '2026-01-01T00:00:00Z', 'passed', 'Review required'),
    ('alpha', 'private', 'Alpha internal check', 'Fictional evidence', 'sample/alpha', '2026-01-02T00:00:00Z', 'passed', 'Review required'),
    ('beta', 'shared', 'Beta shared check', 'Fictional evidence', 'sample/beta', '2026-01-01T00:00:00Z', 'failed', 'Review required'),
    ('beta', 'beta-only', 'Beta private check', 'Fictional evidence', 'sample/beta', '2026-01-03T00:00:00Z', 'failed', 'Review required');

INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
VALUES
    ('alpha', 'observation', 'shared', 'Alpha observation', 'Alpha observation detail', '2026-01-01T00:00:00Z', 'Fixture'),
    ('beta', 'observation', 'shared', 'Beta observation', 'Beta observation detail', '2026-01-01T00:00:00Z', 'Fixture');
SQL

OPEN_COMPLIANCE_ACCESS_TEST_PROJECT="$project" OPEN_COMPLIANCE_BASE_URL="$origin" \
    pnpm --dir apps/web test:matrix tests/evidence-access.spec.ts "$@"

fixture_code=$(docker compose -p "$project" exec -T app open-compliance-api issue-access alpha demo-boundary operator)
session_headers=$(curl -fsS -o /dev/null -D - -H "Origin: $origin" -H 'Content-Type: application/json' \
    --data "{\"code\":\"$fixture_code\"}" "$origin/api/session")
fixture_cookie=$(printf '%s\n' "$session_headers" | awk 'tolower($1) == "set-cookie:" && $2 ~ /^oc_loopback_session=/ { sub(/;.*/, "", $2); print $2 }')
case "$fixture_cookie" in oc_loopback_session=?*) ;; *) exit 1 ;; esac
curl -fsS -H "Cookie: $fixture_cookie" "$origin/api/check-summaries" | jq -e '.access.workspaceId == "alpha"' >/dev/null
pending_code=$(docker compose -p "$project" exec -T app open-compliance-api issue-access alpha demo-boundary operator)

docker compose -p "$project" -f compose.yaml -f - up --no-deps --no-build -d app <<'YAML'
services:
  app:
    environment:
      DEMO_DATA: "true"
      PUBLIC_DEMO: "true"
YAML
curl -fsS --retry 15 --retry-all-errors --retry-delay 1 -H "Cookie: $fixture_cookie" "$origin/api/check-summaries" | jq -e '
    .access == null and (.checks | map(.id) | sort) == ["demo-change-532", "demo-change-712", "demo-change-720"]
' >/dev/null
test "$(curl -sS -o /dev/null -w '%{http_code}' -H "Origin: $origin" -H "Cookie: $fixture_cookie" \
    -H 'Content-Type: application/json' --data '{"workspaceId":"alpha"}' "$origin/api/checks/shared/export")" = 404
test "$(curl -sS -o /dev/null -w '%{http_code}' -H "Origin: $origin" -H 'Content-Type: application/json' \
    --data "{\"code\":\"$pending_code\"}" "$origin/api/session")" = 404
test "$(curl -sS -o /dev/null -w '%{http_code}' -X DELETE -H "Origin: $origin" -H "Cookie: $fixture_cookie" "$origin/api/session")" = 404
