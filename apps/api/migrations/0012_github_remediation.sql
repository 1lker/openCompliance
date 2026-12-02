CREATE TABLE github_remediations (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    failure_run_id bigint NOT NULL,
    failure_check_id text NOT NULL,
    owner_member_id text,
    opened_by text NOT NULL,
    opened_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    assigned_by text NOT NULL,
    assigned_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    proof_run_id bigint,
    proof_check_id text,
    verified_by text,
    verified_at timestamptz,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, failure_check_id),
    FOREIGN KEY (workspace_id, failure_run_id, failure_check_id)
        REFERENCES github_scheduled_check_run_checks (workspace_id, run_id, check_id),
    FOREIGN KEY (workspace_id, proof_run_id, proof_check_id)
        REFERENCES github_scheduled_check_run_checks (workspace_id, run_id, check_id),
    FOREIGN KEY (workspace_id, owner_member_id)
        REFERENCES workspace_members (workspace_id, member_id) ON DELETE SET NULL (owner_member_id),
    CHECK (
        (proof_run_id IS NULL AND proof_check_id IS NULL AND verified_by IS NULL AND verified_at IS NULL)
        OR
        (proof_run_id IS NOT NULL AND proof_check_id IS NOT NULL AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
    ),
    CHECK (proof_check_id IS NULL OR proof_check_id <> failure_check_id)
);

CREATE TABLE github_remediation_assignment_receipts (
    workspace_id text NOT NULL,
    actor_member_id text NOT NULL,
    request_id text NOT NULL,
    task_id bigint NOT NULL,
    owner_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, actor_member_id, request_id),
    FOREIGN KEY (workspace_id, task_id) REFERENCES github_remediations (workspace_id, id)
);

CREATE TABLE github_remediation_history (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL,
    task_id bigint NOT NULL,
    kind text NOT NULL,
    actor_member_id text NOT NULL,
    owner_member_id text,
    proof_run_id bigint,
    proof_check_id text,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    FOREIGN KEY (workspace_id, task_id) REFERENCES github_remediations (workspace_id, id),
    FOREIGN KEY (workspace_id, proof_run_id, proof_check_id)
        REFERENCES github_scheduled_check_run_checks (workspace_id, run_id, check_id),
    CHECK (
        (kind = 'assigned' AND owner_member_id IS NOT NULL AND proof_run_id IS NULL AND proof_check_id IS NULL)
        OR
        (kind = 'verified' AND proof_run_id IS NOT NULL AND proof_check_id IS NOT NULL)
    )
);

CREATE INDEX github_remediation_history_task_recent
    ON github_remediation_history (workspace_id, task_id, id DESC);

ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
ALTER TABLE access_events ADD CHECK (kind IN (
    'access_issued', 'access_revoked', 'signed_in', 'signed_out',
    'evidence_read', 'evidence_exported', 'oidc_identity_linked',
    'github_evidence_captured', 'github_window_collected', 'github_schedule_configured',
    'github_remediation_assigned', 'github_remediation_verified'
));
