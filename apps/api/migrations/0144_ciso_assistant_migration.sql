-- Platform migration from CISO Assistant (IAN-14):
-- - optional external_code on program_controls to preserve source control codes (e.g. ref_id)
-- - content-digest deduplication indexes for migrated evidence versions and control-document pins
-- - migration_imports, migration_source_links, migration_import_links, migration_unresolved_items

ALTER TABLE program_controls
    ADD COLUMN external_code text
        CHECK (
            length(external_code) BETWEEN 1 AND 64
            AND external_code = btrim(external_code)
            AND external_code !~ '[[:cntrl:]]'
        );

-- Content-digest deduplication for migrated evidence versions and pins without altering
-- existing manual upload semantics.
CREATE UNIQUE INDEX evidence_document_versions_migration_digest
    ON evidence_document_versions (workspace_id, document_id, content_digest)
    WHERE request_id LIKE 'migration:%';

CREATE INDEX evidence_document_versions_content_digest
    ON evidence_document_versions (workspace_id, document_id, content_digest);

CREATE UNIQUE INDEX control_document_pins_migration_dedup
    ON control_document_pins (
        workspace_id,
        control_id,
        document_id,
        document_version,
        content_digest,
        evidence_on
    )
    WHERE request_id LIKE 'migration:%';

CREATE INDEX control_document_pins_content_dedup
    ON control_document_pins (
        workspace_id,
        control_id,
        document_id,
        content_digest,
        evidence_on
    );

CREATE TABLE migration_imports (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    source_platform text NOT NULL CHECK (source_platform IN ('ciso_assistant')),
    source_workspace_id text NOT NULL CHECK (length(source_workspace_id) BETWEEN 1 AND 255),
    source_workspace_name text CHECK (length(source_workspace_name) BETWEEN 1 AND 255),
    archive_file_name text CHECK (length(archive_file_name) BETWEEN 1 AND 255),
    archive_digest text NOT NULL CHECK (archive_digest ~ '^[0-9a-f]{64}$'),
    observation_period_from date CHECK (observation_period_from BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    observation_period_until date CHECK (observation_period_until BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    observation_as_of_on date CHECK (observation_as_of_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    include_outside_period_evidence boolean NOT NULL DEFAULT false,
    default_classification evidence_document_classification NOT NULL,
    default_next_review_on date NOT NULL CHECK (default_next_review_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    status text NOT NULL CHECK (status IN ('completed')),
    summary_counts jsonb NOT NULL CHECK (jsonb_typeof(summary_counts) = 'object'),
    imported_by_member_id text NOT NULL,
    imported_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, imported_by_member_id, request_id),
    CHECK (
        (observation_period_from IS NULL AND observation_period_until IS NULL AND observation_as_of_on IS NULL)
        OR (observation_period_from IS NOT NULL AND observation_period_until IS NOT NULL
            AND observation_as_of_on IS NULL AND observation_period_from < observation_period_until)
        OR (observation_period_from IS NULL AND observation_period_until IS NULL
            AND observation_as_of_on IS NOT NULL)
    )
);

CREATE INDEX migration_imports_workspace_recent
    ON migration_imports (workspace_id, id DESC);

CREATE UNIQUE INDEX migration_imports_archive_idempotency
    ON migration_imports (
        workspace_id,
        source_platform,
        archive_digest,
        (observation_period_from IS NOT NULL),
        COALESCE(observation_period_from, DATE '0001-01-01'),
        COALESCE(observation_period_until, DATE '0001-01-01'),
        (observation_as_of_on IS NOT NULL),
        COALESCE(observation_as_of_on, DATE '0001-01-01'),
        include_outside_period_evidence
    );

CREATE TABLE migration_source_links (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    source_platform text NOT NULL CHECK (source_platform IN ('ciso_assistant')),
    source_workspace_id text NOT NULL CHECK (length(source_workspace_id) BETWEEN 1 AND 255),
    source_entity_type text NOT NULL CHECK (source_entity_type IN (
        'control',
        'evidence_document',
        'evidence_version',
        'control_document_pin',
        'policy',
        'requirement_mapping',
        'policy_control_link'
    )),
    source_id text NOT NULL CHECK (length(source_id) BETWEEN 1 AND 512),
    source_version text NOT NULL DEFAULT '' CHECK (length(source_version) <= 128),
    source_code text CHECK (length(source_code) BETWEEN 1 AND 64),
    source_label text NOT NULL CHECK (length(source_label) BETWEEN 1 AND 512),
    target_entity_type text NOT NULL CHECK (target_entity_type IN (
        'program_control',
        'evidence_document',
        'evidence_document_version',
        'control_document_pin',
        'program_policy',
        'framework_requirement_mapping',
        'program_policy_control_link'
    )),
    target_id text NOT NULL CHECK (length(target_id) BETWEEN 1 AND 128),
    target_version_or_revision text CHECK (length(target_version_or_revision) BETWEEN 1 AND 64),
    content_digest text CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    first_import_id bigint NOT NULL,
    last_import_id bigint NOT NULL,
    source_metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(source_metadata) = 'object'),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, source_platform, source_workspace_id, source_entity_type, source_id, source_version),
    FOREIGN KEY (workspace_id, first_import_id) REFERENCES migration_imports (workspace_id, id),
    FOREIGN KEY (workspace_id, last_import_id) REFERENCES migration_imports (workspace_id, id)
);

CREATE TABLE migration_import_links (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    import_id bigint NOT NULL,
    source_link_id bigint NOT NULL,
    disposition text NOT NULL CHECK (disposition IN ('created', 'reused')),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, import_id, source_link_id),
    FOREIGN KEY (workspace_id, import_id) REFERENCES migration_imports (workspace_id, id),
    FOREIGN KEY (workspace_id, source_link_id) REFERENCES migration_source_links (workspace_id, id)
);

CREATE INDEX migration_import_links_by_import
    ON migration_import_links (workspace_id, import_id, id);

CREATE TABLE migration_unresolved_items (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    import_id bigint NOT NULL,
    source_entity_type text NOT NULL CHECK (length(source_entity_type) BETWEEN 1 AND 128),
    source_id text NOT NULL CHECK (length(source_id) BETWEEN 1 AND 512),
    source_label text NOT NULL CHECK (length(source_label) BETWEEN 1 AND 512),
    category text NOT NULL CHECK (category IN (
        'missing_link',
        'unsupported_field',
        'unsupported_entity',
        'outside_period',
        'validation_rejected',
        'no_inferred_pass'
    )),
    reason_code text NOT NULL CHECK (length(reason_code) BETWEEN 1 AND 128),
    detail text NOT NULL CHECK (length(detail) BETWEEN 1 AND 2000),
    governing_date date CHECK (governing_date BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    framework_key text CHECK (
        length(framework_key) BETWEEN 1 AND 128
        AND btrim(framework_key) = framework_key
    ),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, import_id) REFERENCES migration_imports (workspace_id, id)
);

CREATE INDEX migration_unresolved_items_by_import
    ON migration_unresolved_items (workspace_id, import_id, id);
