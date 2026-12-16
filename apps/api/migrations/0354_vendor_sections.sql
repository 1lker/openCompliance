-- Independent snapshots preserve the existing vendor approval and review history.
-- Empty snapshots represent clearing a section. Agreements live in typed rows so
-- file references are workspace-bound and renewals can be queried by My work.
CREATE TABLE vendor_section_revisions (
    workspace_id text NOT NULL,
    vendor_id bigint NOT NULL,
    section text NOT NULL CHECK (section IN ('services','subprocessors','agreements','stakeholders')),
    revision integer NOT NULL CHECK (revision > 0),
    items jsonb,
    revised_by_member_id text NOT NULL,
    revised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (length(request_digest) = 32),
    PRIMARY KEY (workspace_id, vendor_id, section, revision),
    UNIQUE (workspace_id, vendor_id, section, revised_by_member_id, request_id),
    FOREIGN KEY (workspace_id, vendor_id) REFERENCES vendors (workspace_id, id),
    CHECK ((section = 'agreements') = (items IS NULL)),
    CHECK (jsonb_typeof(items) = 'array' AND jsonb_array_length(items) <= 100)
);

CREATE TABLE vendor_agreements (
    workspace_id text NOT NULL,
    vendor_id bigint NOT NULL,
    section text NOT NULL DEFAULT 'agreements' CHECK (section = 'agreements'),
    revision integer NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    kind text NOT NULL CHECK (kind IN ('dpa','msa','nda','other')),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    document_id bigint,
    document_version integer,
    signed_on date,
    renewal_on date,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, vendor_id, section, revision)
        REFERENCES vendor_section_revisions (workspace_id, vendor_id, section, revision),
    FOREIGN KEY (workspace_id, document_id, document_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version),
    CHECK ((document_id IS NULL) = (document_version IS NULL)),
    CHECK (renewal_on >= signed_on)
);

CREATE INDEX vendor_agreements_revision ON vendor_agreements (workspace_id, vendor_id, revision, id);
