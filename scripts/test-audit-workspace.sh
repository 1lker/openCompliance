#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")/.."
project="${OPEN_COMPLIANCE_AUDIT_TEST_PROJECT:-open-compliance-audit-test-$$}"
port="${OPEN_COMPLIANCE_AUDIT_TEST_PORT:-4531}"
origin="http://127.0.0.1:$port"

case "$project" in
    *[!a-zA-Z0-9_-]*|"")
        echo "Invalid Compose project name: $project" >&2
        exit 1
        ;;
esac

export OPEN_COMPLIANCE_PORT="$port"
export COMPOSE_FILE=compose.yaml
export COMPOSE_ENV_FILES=/dev/null

compose() {
    docker compose -p "$project" "$@"
}

existing_containers=$(compose ps -aq)
existing_volumes=$(docker volume ls -q --filter "label=com.docker.compose.project=$project")
named_volume=$(docker volume ls -q --filter "name=^${project}_db-data$")
if [ -n "$existing_containers" ] || [ -n "$existing_volumes" ] || [ -n "$named_volume" ]; then
    echo "Choose a fresh audit test project without existing containers or volumes." >&2
    exit 1
fi

image="${OPEN_COMPLIANCE_AUDIT_TEST_IMAGE:-}"
if [ -n "$image" ]; then
    case "$image" in
        *[!a-zA-Z0-9._:/@-]*) echo "Invalid audit test image reference." >&2; exit 1 ;;
    esac
    docker image inspect "$image" >/dev/null
fi

override=$(mktemp)
# A throwaway server encryption secret: 32 random bytes encoded as text.
encryption_secret=$(mktemp)
head -c 32 /dev/urandom | base64 > "$encryption_secret"
chmod 0644 "$encryption_secret"
pg_password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
export OPEN_COMPLIANCE_POSTGRES_PASSWORD="$pg_password"
export COMPOSE_FILE="compose.yaml:$override"
cleanup() {
    compose down --volumes >/dev/null && rm "$override" "$encryption_secret"
}
trap cleanup EXIT

cat > "$override" <<YAML
services:
  app:
    environment: !override
      APP_ORIGIN: "$origin"
      DATABASE_URL: "postgres://portable:${pg_password}@db:5432/portable"
      OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE: /run/secrets/encryption_secret
    secrets:
      - encryption_secret
YAML
if [ -n "$image" ]; then
    cat >> "$override" <<YAML
    image: "$image"
    build: !reset null
    pull_policy: never
YAML
fi
cat >> "$override" <<YAML
secrets:
  encryption_secret:
    file: "$encryption_secret"
YAML

compose up --build -d
curl -fsS --retry 20 --retry-all-errors --retry-delay 1 "$origin/api/health" >/dev/null

# Provision isolated workspace roles before seeding findings/assignments FK rows.
compose exec -T app sh -eu <<'SH'
open-compliance-api issue-access alpha alpha-operator operator >/dev/null
open-compliance-api issue-access alpha alpha-auditor reviewer >/dev/null
open-compliance-api issue-access alpha alpha-reviewer-unassigned reviewer >/dev/null
open-compliance-api issue-access alpha alpha-tester tester >/dev/null
open-compliance-api issue-access alpha alpha-tester-unassigned tester >/dev/null
open-compliance-api issue-access beta beta-operator operator >/dev/null
open-compliance-api issue-access beta beta-reviewer reviewer >/dev/null
open-compliance-api issue-access beta beta-tester tester >/dev/null
SH

compose exec -T db psql -X -U portable -v ON_ERROR_STOP=1 <<'SQL'
INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
VALUES
    ('alpha', 'check-in-window-1', 'Alpha in-window passed check', 'Synthetic check inside observation period', 'sample/alpha-core', '2026-01-12T10:00:00Z', 'passed', 'Independent review required before merge.'),
    ('alpha', 'check-in-window-2', 'Alpha in-window failed check', 'Synthetic failed check inside observation period', 'sample/alpha-web', '2026-01-15T14:30:00Z', 'failed', 'Independent review required before merge.'),
    ('alpha', 'check-outside-window', 'Alpha outside-window check', 'Synthetic check outside observation period', 'sample/alpha-infra', '2026-01-22T09:00:00Z', 'insufficient_evidence', 'Independent review required before merge.'),
    ('beta', 'beta-check', 'Beta workspace check', 'Foreign workspace synthetic check', 'sample/beta-core', '2026-01-12T10:00:00Z', 'failed', 'Foreign workspace rule.');

INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
VALUES
    ('alpha', 'obs-alpha-1', 'check-in-window-1', 'Approval verified', 'Pull request #42 approved on head commit.', '2026-01-12T10:00:00Z', 'Synthetic fixture'),
    ('alpha', 'obs-alpha-2', 'check-in-window-2', 'Missing approval', 'Pull request #43 merged without final head approval.', '2026-01-15T14:30:00Z', 'Synthetic fixture'),
    ('alpha', 'obs-alpha-3', 'check-outside-window', 'Incomplete logs', 'Audit trail missing for post-period commit.', '2026-01-22T09:00:00Z', 'Synthetic fixture'),
    ('beta', 'obs-beta-1', 'beta-check', 'Beta observation', 'Foreign workspace observation detail.', '2026-01-12T10:00:00Z', 'Synthetic fixture');

INSERT INTO external_findings (
    workspace_id, id, created_by_member_id, request_id, title, scope, tester_member_id, remediation_owner_member_id, created_at
)
VALUES
    (
        'alpha', 'finding-alpha-in-window', 'alpha-operator', 'seed-finding-alpha-1',
        'Synthetic external finding: TLS configuration',
        'External assessment of TLS cipher suites and certificate renewal.',
        'alpha-tester', 'alpha-operator', '2026-01-11T09:00:00Z'
    ),
    (
        'alpha', 'finding-alpha-pending', 'alpha-operator', 'seed-finding-alpha-2',
        'Synthetic external finding: Session timeout review',
        'Verify idle session expiration across administrative endpoints.',
        'alpha-tester', 'alpha-operator', '2026-01-13T09:00:00Z'
    ),
    (
        'beta', 'finding-beta-1', 'beta-operator', 'seed-finding-beta-1',
        'Synthetic beta finding: Access control matrix',
        'Foreign workspace external assessment fixture.',
        'beta-tester', 'beta-operator', '2026-01-11T09:00:00Z'
    );

INSERT INTO external_finding_assignments (workspace_id, finding_id, member_id)
VALUES
    ('alpha', 'finding-alpha-in-window', 'alpha-tester'),
    ('alpha', 'finding-alpha-pending', 'alpha-tester'),
    ('beta', 'finding-beta-1', 'beta-tester');

INSERT INTO external_finding_reports (
    workspace_id, finding_id, id, revision_number, recorded_by_member_id, request_id,
    assessed_on, recorded_at, document_reference, document_digest, summary, outcome
)
VALUES
    (
        'alpha', 'finding-alpha-in-window', 'report-alpha-1-r1', 1, 'alpha-tester', 'seed-report-alpha-1-r1',
        DATE '2026-01-12', '2026-01-12T12:00:00Z', 'ext-tls-2026-01-12.pdf',
        'sha256:1111111111111111111111111111111111111111111111111111111111111111',
        'Original assessment confirmed legacy TLS 1.1 cipher suite enabled.',
        'finding_confirmed'
    ),
    (
        'alpha', 'finding-alpha-in-window', 'report-alpha-1-r2', 2, 'alpha-tester', 'seed-report-alpha-1-r2',
        DATE '2026-01-18', '2026-01-18T15:00:00Z', 'ext-tls-retest-2026-01-18.pdf',
        'sha256:2222222222222222222222222222222222222222222222222222222222222222',
        'Retest confirmed ingress updated, fallback endpoint still open.',
        'still_open'
    ),
    (
        'alpha', 'finding-alpha-in-window', 'report-alpha-1-r3', 3, 'alpha-tester', 'seed-report-alpha-1-r3',
        DATE '2026-01-25', '2026-01-25T16:00:00Z', 'ext-tls-retest-2026-01-25.pdf',
        'sha256:3333333333333333333333333333333333333333333333333333333333333333',
        'Post-window retest verified legacy cipher removal.',
        'resolved'
    ),
    (
        'beta', 'finding-beta-1', 'report-beta-1-r1', 1, 'beta-tester', 'seed-report-beta-1-r1',
        DATE '2026-01-12', '2026-01-12T12:00:00Z', 'beta-acl-2026-01-12.pdf',
        'sha256:4444444444444444444444444444444444444444444444444444444444444444',
        'Beta workspace finding confirmed.',
        'finding_confirmed'
    );
SQL

if [ "$#" -eq 0 ]; then
    set -- tests/audit-workspace-shell.spec.ts
fi

OPEN_COMPLIANCE_AUDIT_TEST_PROJECT="$project" OPEN_COMPLIANCE_BASE_URL="$origin" \
    pnpm --dir apps/web test:matrix --workers=1 "$@"
