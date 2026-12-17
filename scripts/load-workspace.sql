-- Run once on a fresh scratch database seeded with the approval example.
-- psql -X -v subjects=3000 -v runs=20 -v risks=20000 -v vendors=20000 \
--   -v controls=2000 -v people=5000 -v requests=1000 -f scripts/load-workspace.sql
-- Each subject gets one observation per run. Keep the deferred head trigger active.
\set ON_ERROR_STOP on
\set ws 'approval-example'
BEGIN;
SELECT member_id AS owner FROM workspace_members
WHERE workspace_id = :'ws' AND role = 'operator' ORDER BY member_id LIMIT 1 \gset

INSERT INTO program_controls (workspace_id, title, objective, scope, owner_member_id,
    applicability, next_review_on, created_by_member_id, request_id)
SELECT :'ws', 'Control ' || n, 'Review synthetic access', 'Test', :'owner',
       'applicable', current_date + (n % 90 - 30), :'owner', 'load-control-' || n
FROM generate_series(1, :controls) n;

INSERT INTO program_risks (workspace_id, title, risk_statement, owner_member_id,
    active_owner_member_id, likelihood, impact, created_by_member_id, request_id)
SELECT :'ws', 'Risk ' || n, 'Synthetic exposure', :'owner', :'owner', 'medium', 'high',
       :'owner', 'load-risk-' || n FROM generate_series(1, :risks) n;

WITH added AS (
    INSERT INTO vendors (workspace_id, created_by_member_id, request_id)
    SELECT :'ws', :'owner', 'load-vendor-' || n FROM generate_series(1, :vendors) n
    RETURNING id, request_id
)
INSERT INTO vendor_revisions (workspace_id, vendor_id, revision, change, name, service,
    owner_member_id, data_shared, processing_role, country, status, revised_by_member_id,
    request_id, request_digest)
SELECT :'ws', id, 1, 'created', 'Supplier ' || id, 'Synthetic service', :'owner',
       'none', 'none', 'Example', 'proposed', :'owner', request_id, sha256(request_id::bytea)
FROM added;

INSERT INTO policy_directory_people (workspace_id, external_ref, display_name, department)
SELECT :'ws', 'load-person-' || n, 'Person ' || n, 'Team ' || n % 50
FROM generate_series(1, :people) n;

INSERT INTO in_app_notifications (workspace_id, recipient_member_id, category, event_kind,
    dedupe_key, title, target_kind, target_id, target_title, link_path)
SELECT :'ws', :'owner', 'assignments', 'assignment', request_id, 'Control assigned',
       'control', id::text, title, '/controls?control=' || id
FROM program_controls WHERE workspace_id = :'ws' AND request_id LIKE 'load-control-%';

SELECT engagement_id, max(number) AS last_number FROM audit_engagement_requests
WHERE workspace_id = :'ws' GROUP BY engagement_id ORDER BY engagement_id LIMIT 1 \gset
INSERT INTO audit_engagement_requests (workspace_id, engagement_id, number, title, detail,
    owner_member_id, internal_due_on, requested_by_member_id, requested_by_role)
SELECT :'ws', :'engagement_id', :last_number + n, 'Request ' || n, 'Synthetic sample',
       :'owner', current_date + (n % 45 - 15), :'owner', 'operator'
FROM generate_series(1, :requests) n;

CREATE TEMP TABLE samples ON COMMIT DROP AS
SELECT 'load-' || n || '-' || r AS id, 'sample/target-' || n AS target,
       timestamptz '2026-01-01 UTC' + (r * :subjects + n) * interval '1 second' AS at,
       CASE (n + r) % 4 WHEN 0 THEN 'failed' WHEN 1 THEN 'insufficient_evidence'
            WHEN 2 THEN 'passed' ELSE 'not_applicable' END::check_status AS status
FROM generate_series(1, :runs) r CROSS JOIN generate_series(1, :subjects) n;

INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
SELECT :'ws', id, 'Access review', 'Synthetic run', target, at, status, 'Review'
FROM samples;
INSERT INTO connector_check_records (workspace_id, check_id, provider, rule_id, rule_version,
    target_id, target_name, coverage, coverage_reasons, record)
SELECT :'ws', id, 'github', 'github.change-approval', '1', target || '#1', target,
       'complete', '{}', jsonb_build_object('run', jsonb_build_object('requestedScope', ARRAY[target || '#1']))
FROM samples;
INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
SELECT :'ws', id, id, 'Access', 'Synthetic evidence', at, 'Fixture' FROM samples;
INSERT INTO access_events (workspace_id, member_id, kind, occurred_at)
SELECT :'ws', :'owner', 'signed_in', at FROM samples;
COMMIT;
