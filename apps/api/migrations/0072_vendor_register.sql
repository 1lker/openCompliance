CREATE TYPE vendor_data_shared AS ENUM ('none', 'internal', 'personal', 'special_category');
CREATE TYPE vendor_processing_role AS ENUM ('none', 'processor', 'subprocessor');
CREATE TYPE vendor_status AS ENUM ('proposed', 'approved', 'in_use', 'ended');
CREATE TYPE vendor_tier AS ENUM ('low', 'medium', 'high');
CREATE TYPE vendor_change AS ENUM ('created', 'edited', 'tiered', 'approved', 'in_use', 'reviewed', 'ended');
CREATE TYPE vendor_data_disposition AS ENUM ('returned', 'deleted');
CREATE TYPE vendor_review_decision AS ENUM ('continue', 'continue_with_conditions', 'end_relationship');

CREATE TABLE vendors (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id)
);

-- Every change to a vendor is a new immutable revision; the latest revision is the vendor.
CREATE TABLE vendor_revisions (
    workspace_id text NOT NULL,
    vendor_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    change vendor_change NOT NULL,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 160),
    service text NOT NULL CHECK (length(service) BETWEEN 1 AND 2000),
    owner_member_id text NOT NULL,
    data_shared vendor_data_shared NOT NULL,
    processing_role vendor_processing_role NOT NULL,
    country text NOT NULL CHECK (length(country) BETWEEN 1 AND 160),
    contract_reference text CHECK (length(contract_reference) BETWEEN 1 AND 160),
    contract_signed_on date,
    dpa_reference text CHECK (length(dpa_reference) BETWEEN 1 AND 160),
    dpa_signed_on date,
    status vendor_status NOT NULL,
    tier vendor_tier,
    tier_answers jsonb,
    tier_assessed_on date,
    last_reviewed_on date,
    next_review_on date,
    approved_by_member_id text,
    approved_on date,
    approval_conditions text CHECK (length(approval_conditions) BETWEEN 1 AND 2000),
    dpa_exemption_reason text CHECK (length(dpa_exemption_reason) BETWEEN 1 AND 2000),
    ended_on date,
    data_disposition vendor_data_disposition,
    disposition_confirmation text CHECK (length(disposition_confirmation) BETWEEN 1 AND 2000),
    revised_by_member_id text NOT NULL,
    revised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (length(request_digest) = 32),
    PRIMARY KEY (workspace_id, vendor_id, revision),
    UNIQUE (workspace_id, vendor_id, revised_by_member_id, request_id),
    FOREIGN KEY (workspace_id, vendor_id) REFERENCES vendors (workspace_id, id),
    CHECK ((tier IS NULL) = (tier_answers IS NULL) AND (tier IS NULL) = (tier_assessed_on IS NULL)),
    CHECK ((dpa_reference IS NULL) = (dpa_signed_on IS NULL)),
    CHECK ((contract_reference IS NULL) = (contract_signed_on IS NULL)),
    CHECK (status NOT IN ('approved', 'in_use') OR (approved_by_member_id IS NOT NULL AND approved_on IS NOT NULL)),
    CHECK (
        status NOT IN ('approved', 'in_use') OR data_shared NOT IN ('personal', 'special_category')
        OR dpa_reference IS NOT NULL OR dpa_exemption_reason IS NOT NULL
    ),
    CHECK ((status = 'ended') = (ended_on IS NOT NULL)),
    CHECK ((ended_on IS NULL) = (data_disposition IS NULL) AND (ended_on IS NULL) = (disposition_confirmation IS NULL)),
    CHECK (status <> 'ended' OR next_review_on IS NULL)
);

CREATE VIEW vendor_current AS
SELECT DISTINCT ON (workspace_id, vendor_id) *
FROM vendor_revisions
ORDER BY workspace_id, vendor_id, revision DESC;

-- A review references received document versions from the document library; it never copies bytes.
CREATE TABLE vendor_reviews (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    vendor_id bigint NOT NULL,
    vendor_revision integer NOT NULL,
    reviewed_on date NOT NULL,
    reviewer_member_id text NOT NULL,
    report_document_id bigint,
    report_version integer,
    questionnaire_document_id bigint,
    questionnaire_version integer,
    certificate_name text CHECK (length(certificate_name) BETWEEN 1 AND 160),
    certificate_expires_on date,
    certificate_document_id bigint,
    certificate_version integer,
    decision vendor_review_decision NOT NULL,
    decision_notes text CHECK (length(decision_notes) BETWEEN 1 AND 2000),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, vendor_id, vendor_revision),
    FOREIGN KEY (workspace_id, vendor_id, vendor_revision)
        REFERENCES vendor_revisions (workspace_id, vendor_id, revision),
    FOREIGN KEY (workspace_id, report_document_id, report_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version),
    FOREIGN KEY (workspace_id, questionnaire_document_id, questionnaire_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version),
    FOREIGN KEY (workspace_id, certificate_document_id, certificate_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version),
    CHECK ((report_document_id IS NULL) = (report_version IS NULL)),
    CHECK ((questionnaire_document_id IS NULL) = (questionnaire_version IS NULL)),
    CHECK ((certificate_document_id IS NULL) = (certificate_version IS NULL)),
    CHECK ((certificate_name IS NULL) = (certificate_expires_on IS NULL)),
    CHECK (certificate_document_id IS NULL OR certificate_name IS NOT NULL)
);

CREATE INDEX vendor_reviews_certificates
    ON vendor_reviews (workspace_id, vendor_id, reviewed_on DESC, id DESC) WHERE certificate_expires_on IS NOT NULL;

CREATE TABLE vendor_findings (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    review_id bigint NOT NULL,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    description text CHECK (length(description) BETWEEN 1 AND 2000),
    risk_id bigint,
    -- The remediation task opened for this finding, when one is.
    remediation_task_id bigint,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, review_id) REFERENCES vendor_reviews (workspace_id, id),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id)
);

-- Remediation tasks live in github_remediations, or in remediation_tasks once that table is renamed;
-- the key references whichever this database has, and a later rename keeps it.
DO $$
BEGIN
    EXECUTE format(
        'ALTER TABLE vendor_findings ADD CONSTRAINT vendor_findings_remediation_task
             FOREIGN KEY (workspace_id, remediation_task_id) REFERENCES %I (workspace_id, id)',
        CASE WHEN to_regclass('remediation_tasks') IS NULL THEN 'github_remediations' ELSE 'remediation_tasks' END
    );
END
$$;

CREATE INDEX vendor_findings_review ON vendor_findings (workspace_id, review_id);
CREATE INDEX vendor_findings_risk ON vendor_findings (workspace_id, risk_id) WHERE risk_id IS NOT NULL;

-- Vendors an operator selected for an audit engagement; its reviewer reads only these.
CREATE TABLE audit_engagement_vendors (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    vendor_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, engagement_id, vendor_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, vendor_id) REFERENCES vendors (workspace_id, id)
);

CREATE INDEX audit_engagement_vendors_vendor ON audit_engagement_vendors (workspace_id, vendor_id);
