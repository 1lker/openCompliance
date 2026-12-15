ALTER TYPE workspace_role ADD VALUE 'tester';

CREATE TABLE external_findings (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id text NOT NULL DEFAULT gen_random_uuid()::text,
    created_by_member_id text NOT NULL,
    request_id text NOT NULL,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    scope text NOT NULL CHECK (length(scope) BETWEEN 1 AND 2000),
    tester_member_id text NOT NULL,
    remediation_owner_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    CHECK (tester_member_id <> remediation_owner_member_id),
    CHECK (tester_member_id <> created_by_member_id)
);

CREATE TABLE external_finding_assignments (
    workspace_id text NOT NULL,
    finding_id text NOT NULL,
    member_id text NOT NULL,
    PRIMARY KEY (workspace_id, finding_id),
    FOREIGN KEY (workspace_id, finding_id) REFERENCES external_findings (workspace_id, id),
    FOREIGN KEY (workspace_id, member_id) REFERENCES workspace_members (workspace_id, member_id) ON DELETE CASCADE
);
CREATE INDEX external_finding_assignments_member
    ON external_finding_assignments (workspace_id, member_id, finding_id);

CREATE TYPE external_report_outcome AS ENUM ('finding_confirmed', 'resolved', 'still_open', 'inconclusive');

CREATE TABLE external_finding_reports (
    workspace_id text NOT NULL,
    finding_id text NOT NULL,
    id text NOT NULL DEFAULT gen_random_uuid()::text,
    revision_number integer NOT NULL CHECK (revision_number > 0),
    recorded_by_member_id text NOT NULL,
    request_id text NOT NULL,
    assessed_on date NOT NULL CHECK (assessed_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    document_reference text NOT NULL CHECK (document_reference ~ '^[a-zA-Z0-9._-]{1,160}$'),
    document_digest text NOT NULL CHECK (document_digest ~ '^sha256:[0-9a-f]{64}$'),
    summary text NOT NULL CHECK (length(summary) BETWEEN 1 AND 2000),
    outcome external_report_outcome NOT NULL,
    PRIMARY KEY (workspace_id, finding_id, revision_number),
    UNIQUE (workspace_id, finding_id, id),
    UNIQUE (workspace_id, finding_id, recorded_by_member_id, request_id),
    FOREIGN KEY (workspace_id, finding_id) REFERENCES external_findings (workspace_id, id),
    CHECK ((revision_number = 1) = (outcome = 'finding_confirmed'))
);

ALTER TABLE access_events ADD COLUMN external_finding_id text;
ALTER TABLE access_events ADD FOREIGN KEY (workspace_id, external_finding_id) REFERENCES external_findings (workspace_id, id);
ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
ALTER TABLE access_events ADD CHECK (kind IN (
    'access_issued', 'access_revoked', 'signed_in', 'signed_out',
    'evidence_read', 'evidence_exported', 'oidc_identity_linked',
    'github_evidence_captured', 'github_window_collected', 'github_schedule_configured',
    'github_remediation_assigned', 'github_remediation_verified',
    'review_read', 'review_disposition_recorded', 'review_follow_up_opened',
    'review_follow_up_responded', 'review_follow_up_resolved',
    'external_finding_read', 'external_finding_created', 'external_report_recorded'
));
