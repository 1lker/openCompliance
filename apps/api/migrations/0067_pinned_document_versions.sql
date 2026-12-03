-- A pin or selection repeats the version's digest; this key lets the foreign keys prove it matches.
ALTER TABLE evidence_document_versions
    ADD CONSTRAINT evidence_document_versions_digest_key
    UNIQUE (workspace_id, document_id, version, content_digest);

CREATE TABLE control_document_pins (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    control_id bigint NOT NULL,
    control_revision integer NOT NULL CHECK (control_revision > 0),
    document_id bigint NOT NULL,
    document_version integer NOT NULL,
    content_digest text NOT NULL,
    evidence_on date NOT NULL,
    pinned_by_member_id text NOT NULL,
    pinned_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    -- A selection names the pin together with the version and digest it froze.
    UNIQUE (workspace_id, control_id, id, document_id, document_version, content_digest),
    UNIQUE (workspace_id, pinned_by_member_id, request_id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id),
    FOREIGN KEY (workspace_id, document_id, document_version, content_digest)
        REFERENCES evidence_document_versions (workspace_id, document_id, version, content_digest)
);

CREATE INDEX control_document_pins_version
    ON control_document_pins (workspace_id, document_id, document_version);

CREATE TABLE audit_engagement_document_versions (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    control_id bigint NOT NULL,
    pin_id bigint NOT NULL,
    document_id bigint NOT NULL,
    document_version integer NOT NULL,
    content_digest text NOT NULL,
    evidence_on date NOT NULL,
    withdrawn_by_member_id text,
    withdrawn_at timestamptz,
    CHECK (num_nonnulls(withdrawn_by_member_id, withdrawn_at) IN (0, 2)),
    PRIMARY KEY (workspace_id, engagement_id, pin_id),
    UNIQUE (workspace_id, engagement_id, document_id, document_version),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id, pin_id, document_id, document_version, content_digest)
        REFERENCES control_document_pins (workspace_id, control_id, id, document_id, document_version, content_digest),
    FOREIGN KEY (workspace_id, document_id, document_version, content_digest)
        REFERENCES evidence_document_versions (workspace_id, document_id, version, content_digest)
);

CREATE INDEX audit_engagement_document_versions_version
    ON audit_engagement_document_versions (workspace_id, document_id, document_version);

-- A version read through an audit engagement names the engagement it was read for.
ALTER TABLE access_events DROP CONSTRAINT access_events_document_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_document_target_check CHECK (
    CASE WHEN kind = 'document_uploaded'
    THEN document_id IS NOT NULL AND document_version IS NOT NULL
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
         AND policy_id IS NULL AND policy_revision IS NULL
    WHEN kind = 'document_downloaded'
    THEN document_id IS NOT NULL AND document_version IS NOT NULL
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
         AND policy_id IS NULL AND policy_revision IS NULL
    WHEN kind = 'document_access_denied'
    THEN check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
         AND policy_id IS NULL AND policy_revision IS NULL
    ELSE document_id IS NULL AND document_version IS NULL
    END
);
