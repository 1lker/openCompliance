CREATE TYPE review_recorded_disposition AS ENUM ('accepted', 'follow_up_requested', 'exception_noted');

CREATE TABLE review_evidence_receipts (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    evidence_revision_digest text NOT NULL CHECK (evidence_revision_digest ~ '^sha256:[0-9a-f]{64}$'),
    evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'object'),
    capture_digest text CHECK (capture_digest ~ '^sha256:[0-9a-f]{64}$'),
    PRIMARY KEY (workspace_id, check_id, evidence_revision_digest),
    FOREIGN KEY (workspace_id, check_id) REFERENCES checks (workspace_id, id)
);

CREATE TABLE review_dispositions (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    revision_number integer NOT NULL CHECK (revision_number > 0),
    disposition review_recorded_disposition NOT NULL,
    rationale text NOT NULL CHECK (length(rationale) BETWEEN 1 AND 2000),
    reviewer_member_id text NOT NULL,
    evidence_revision_digest text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, check_id, revision_number),
    FOREIGN KEY (workspace_id, check_id, evidence_revision_digest)
        REFERENCES review_evidence_receipts (workspace_id, check_id, evidence_revision_digest)
);

CREATE TABLE review_follow_ups (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    observation_id text,
    prompt text NOT NULL CHECK (length(prompt) BETWEEN 1 AND 2000),
    requested_by_member_id text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    evidence_revision_digest text NOT NULL,
    resolved_by_member_id text,
    resolved_at timestamptz,
    resolution_note text CHECK (length(resolution_note) BETWEEN 1 AND 1000),
    PRIMARY KEY (workspace_id, check_id, id),
    FOREIGN KEY (workspace_id, check_id, evidence_revision_digest)
        REFERENCES review_evidence_receipts (workspace_id, check_id, evidence_revision_digest),
    CHECK (
        (resolved_at IS NULL AND resolved_by_member_id IS NULL AND resolution_note IS NULL)
        OR (resolved_at IS NOT NULL AND resolved_by_member_id IS NOT NULL)
    )
);

CREATE TABLE review_follow_up_responses (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    follow_up_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    author_member_id text NOT NULL,
    note text NOT NULL CHECK (length(note) BETWEEN 1 AND 2000),
    source_reference text CHECK (length(source_reference) BETWEEN 1 AND 512),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, check_id, follow_up_id, id),
    FOREIGN KEY (workspace_id, check_id, follow_up_id)
        REFERENCES review_follow_ups (workspace_id, check_id, id)
);

CREATE TABLE review_mutation_requests (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    member_id text NOT NULL,
    request_id text NOT NULL,
    evidence_revision_digest text NOT NULL,
    action_digest bytea NOT NULL CHECK (octet_length(action_digest) = 32),
    adds_history boolean NOT NULL,
    PRIMARY KEY (workspace_id, check_id, member_id, request_id),
    FOREIGN KEY (workspace_id, check_id, evidence_revision_digest)
        REFERENCES review_evidence_receipts (workspace_id, check_id, evidence_revision_digest)
);

ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
ALTER TABLE access_events ADD CHECK (kind IN (
    'access_issued', 'access_revoked', 'signed_in', 'signed_out',
    'evidence_read', 'evidence_exported', 'oidc_identity_linked',
    'github_evidence_captured', 'github_window_collected', 'github_schedule_configured',
    'github_remediation_assigned', 'github_remediation_verified',
    'review_read', 'review_disposition_recorded', 'review_follow_up_opened',
    'review_follow_up_responded', 'review_follow_up_resolved'
));
