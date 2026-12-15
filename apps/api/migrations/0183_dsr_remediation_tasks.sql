-- Data subject request remediation tasks (IAN-483):
-- - Acceptance tracking on data_subject_requests (with idempotency key and digest)
-- - 1:1 link from each dsr_affected_systems row to its remediation_tasks row
-- - Restate remediation_tasks source, severity, and closure checks to support
--   source_kind = 'data_subject_request' (statutory deadline due_on, no invented CVSS severity,
--   closable by fix document + verification or by decision with a note)
-- - Extend dsr_events kind check for 'accepted' and 'system_task_closed'

ALTER TABLE data_subject_requests
    ADD COLUMN accepted_at timestamptz,
    ADD COLUMN accepted_by_member_id text,
    ADD COLUMN accept_request_id text,
    ADD COLUMN accept_request_digest bytea
        CHECK (accept_request_digest IS NULL OR octet_length(accept_request_digest) = 32),
    ADD CONSTRAINT data_subject_requests_accepted_fields CHECK (
        (accepted_at IS NULL AND accepted_by_member_id IS NULL
         AND accept_request_id IS NULL AND accept_request_digest IS NULL)
        OR
        (accepted_at IS NOT NULL AND accepted_by_member_id IS NOT NULL
         AND accept_request_id IS NOT NULL AND accept_request_digest IS NOT NULL)
    );

ALTER TABLE dsr_affected_systems
    ADD COLUMN remediation_task_id bigint,
    ADD FOREIGN KEY (workspace_id, remediation_task_id)
        REFERENCES remediation_tasks (workspace_id, id);

CREATE UNIQUE INDEX dsr_affected_systems_remediation_task
    ON dsr_affected_systems (workspace_id, remediation_task_id)
    WHERE remediation_task_id IS NOT NULL;

-- Restate remediation_tasks_source (from 0155), remediation_tasks_severity (from 0076), and
-- remediation_tasks_closure (from 0178, preserving all 6 clauses verbatim) to include
-- data_subject_request tasks.
ALTER TABLE remediation_tasks
    DROP CONSTRAINT remediation_tasks_source,
    ADD CONSTRAINT remediation_tasks_source CHECK (
        (source_kind = 'github_scheduled_check'
         AND failure_run_id IS NOT NULL AND failure_check_id IS NOT NULL AND source_id = failure_check_id)
        OR
        (source_kind = 'connector_check'
         AND failure_run_id IS NULL AND failure_check_id IS NOT NULL AND due_on IS NOT NULL)
        OR
        (source_kind IN (
            'review_disposition',
            'external_finding',
            'vendor_finding',
            'control_review',
            'nonconformity',
            'data_subject_request'
         )
         AND failure_run_id IS NULL AND failure_check_id IS NULL AND due_on IS NOT NULL)
    ),
    DROP CONSTRAINT remediation_tasks_severity,
    ADD CONSTRAINT remediation_tasks_severity CHECK (
        (source_kind IN ('github_scheduled_check', 'data_subject_request')
         AND severity IS NULL AND default_due_on IS NULL AND due_reason IS NULL)
        OR
        (source_kind NOT IN ('github_scheduled_check', 'data_subject_request')
         AND severity IS NOT NULL AND default_due_on IS NOT NULL
         AND (due_on = default_due_on OR due_reason IS NOT NULL))
    ),
    DROP CONSTRAINT remediation_tasks_closure,
    ADD CONSTRAINT remediation_tasks_closure CHECK (
        (proof_check_id IS NULL AND proof_run_id IS NULL AND fix_document_id IS NULL AND closure_note IS NULL
         AND closed_connector_disconnected_at IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL AND verified_by IS NULL AND verified_at IS NULL)
        OR
        (source_kind = 'github_scheduled_check' AND proof_run_id IS NOT NULL AND proof_check_id IS NOT NULL
         AND fix_document_id IS NULL AND closure_note IS NULL AND closed_connector_disconnected_at IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind IN ('review_disposition', 'external_finding', 'vendor_finding', 'data_subject_request')
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL AND closure_note IS NULL
         AND closed_connector_disconnected_at IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fixed_by IS NOT NULL AND fixed_at IS NOT NULL
         AND (verified_by IS NULL) = (verified_at IS NULL)
         AND (verified_at IS NULL OR verified_at >= fixed_at))
        OR
        (source_kind IN ('vendor_finding', 'control_review', 'nonconformity', 'data_subject_request')
         AND closure_note IS NOT NULL AND closed_connector_disconnected_at IS NULL
         AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind IN ('connector_check', 'github_scheduled_check')
         AND closure_note IS NOT NULL AND closed_connector_disconnected_at IS NOT NULL
         AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind = 'connector_check'
         AND proof_check_id IS NOT NULL AND proof_run_id IS NULL
         AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND closure_note IS NULL AND closed_connector_disconnected_at IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NULL AND verified_at IS NOT NULL)
    );

CREATE UNIQUE INDEX remediation_tasks_one_per_dsr_system
    ON remediation_tasks (workspace_id, source_id)
    WHERE source_kind = 'data_subject_request';

-- Restate dsr_events_kind_check (from 0151) adding 'accepted' and 'system_task_closed'.
ALTER TABLE dsr_events
    DROP CONSTRAINT dsr_events_kind_check,
    ADD CONSTRAINT dsr_events_kind_check CHECK (
        kind IN (
            'created',
            'edited',
            'owner_changed',
            'identity_updated',
            'clock_paused',
            'clock_resumed',
            'deadline_extended',
            'workflow_updated',
            'accepted',
            'system_task_closed',
            'closed',
            'anonymised',
            'engagement_selected',
            'engagement_removed'
        )
    );
