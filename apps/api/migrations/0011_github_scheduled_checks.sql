CREATE TABLE github_check_schedules (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    installation_id numeric(20, 0) NOT NULL CHECK (installation_id BETWEEN 1 AND 18446744073709551615),
    repository_id numeric(20, 0) NOT NULL CHECK (repository_id BETWEEN 1 AND 18446744073709551615),
    start_at timestamptz NOT NULL CHECK (isfinite(start_at)),
    interval_hours integer NOT NULL CHECK (interval_hours BETWEEN 1 AND 168),
    enabled boolean NOT NULL,
    next_due_at timestamptz NOT NULL CHECK (isfinite(next_due_at)),
    lease_expires_at timestamptz,
    claim_fence bigint NOT NULL DEFAULT 0 CHECK (claim_fence >= 0),
    CHECK (start_at < next_due_at),
    CHECK (lease_expires_at IS NULL OR (enabled AND isfinite(lease_expires_at) AND lease_expires_at > next_due_at))
);

CREATE TABLE github_scheduled_check_runs (
    workspace_id text NOT NULL REFERENCES github_check_schedules (workspace_id),
    id bigint NOT NULL CHECK (id > 0),
    installation_id numeric(20, 0) NOT NULL CHECK (installation_id BETWEEN 1 AND 18446744073709551615),
    repository_id numeric(20, 0) NOT NULL CHECK (repository_id BETWEEN 1 AND 18446744073709551615),
    due_at timestamptz NOT NULL CHECK (isfinite(due_at)),
    window_from timestamptz NOT NULL CHECK (isfinite(window_from)),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    rule_version text NOT NULL,
    outcome check_status NOT NULL,
    complete boolean NOT NULL,
    reason text CHECK (reason IS NULL OR reason ~ '^[a-z0-9_]{1,64}$'),
    CHECK (NOT complete OR window_from <= due_at),
    CHECK (outcome <> 'passed' OR (complete AND reason IS NULL)),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, installation_id, repository_id, due_at)
);

CREATE TABLE github_scheduled_check_run_checks (
    workspace_id text NOT NULL,
    run_id bigint NOT NULL,
    check_id text NOT NULL,
    PRIMARY KEY (workspace_id, run_id, check_id),
    FOREIGN KEY (workspace_id, run_id) REFERENCES github_scheduled_check_runs (workspace_id, id),
    FOREIGN KEY (workspace_id, check_id) REFERENCES checks (workspace_id, id)
);

ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
ALTER TABLE access_events ADD CHECK (kind IN (
    'access_issued', 'access_revoked', 'signed_in', 'signed_out',
    'evidence_read', 'evidence_exported', 'oidc_identity_linked',
    'github_evidence_captured', 'github_window_collected', 'github_schedule_configured'
));
