CREATE TABLE workspace_export_jobs (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    workspace_id text NOT NULL REFERENCES workspaces(id),
    queued_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    requested_by_member_id text,
    platform_call_id bigint REFERENCES platform_calls(id),
    CHECK (num_nonnulls(requested_by_member_id, platform_call_id) = 1),
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','running','completed','failed')),
    lease_id uuid,
    lease_expires_at timestamptz,
    CHECK ((state = 'running') = (lease_id IS NOT NULL)),
    CHECK ((state = 'running') = (lease_expires_at IS NOT NULL)),
    failure_code text CHECK (failure_code IN
        ('authorization_revoked','lease_expired','snapshot_failed','storage_failed','verification_failed')),
    CHECK ((state = 'failed') = (failure_code IS NOT NULL))
);
CREATE UNIQUE INDEX workspace_export_outstanding ON workspace_export_jobs(workspace_id)
    WHERE state IN ('queued','running');

-- The deployment event survives deletion. A platform start references the guard's
-- HTTP call, while an administrator start carries no member identity here.
ALTER TABLE platform_calls
    ADD COLUMN export_job_id text,
    ADD COLUMN export_request_id bigint REFERENCES platform_calls(id),
    ADD CHECK ((operation = 'workspace_export_queued') = (export_job_id IS NOT NULL)),
    ADD CHECK (export_request_id IS NULL OR export_job_id IS NOT NULL);
CREATE UNIQUE INDEX platform_export_transition ON platform_calls(export_job_id, operation)
    WHERE export_job_id IS NOT NULL;

ALTER TABLE access_events
    ADD COLUMN export_job_id text,
    ADD COLUMN export_initiator text CHECK (export_initiator IN ('administrator','platform')),
    ADD CHECK ((kind = 'workspace_export_queued') = (export_job_id IS NOT NULL)),
    ADD CHECK ((kind = 'workspace_export_queued') = (export_initiator IS NOT NULL));
CREATE UNIQUE INDEX activity_export_transition ON access_events(export_job_id, kind)
    WHERE export_job_id IS NOT NULL;

DO $$
DECLARE installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
        CHECK ((%s) OR kind = %L)', installed, 'workspace_export_queued');
END $$;
