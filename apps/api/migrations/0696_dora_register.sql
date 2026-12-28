-- The contract facts the DORA register of information asks for (Implementing Regulation (EU)
-- 2024/2956). They are two more sections of a vendor, and the financial entity that keeps the register.
ALTER TABLE vendor_section_revisions
    DROP CONSTRAINT vendor_section_revisions_section_check,
    ADD CONSTRAINT vendor_section_revisions_section_check CHECK (section IN (
        'services','subprocessors','agreements','stakeholders','ict_contracts','ict_provider'));

-- Every save is a new revision, so who changed the entity and when stays readable.
CREATE TABLE dora_register_entity_revisions (
    workspace_id text NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    entity jsonb NOT NULL CHECK (jsonb_typeof(entity) = 'object'),
    revised_by_member_id text NOT NULL,
    revised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (length(request_digest) = 32),
    PRIMARY KEY (workspace_id, revision),
    UNIQUE (workspace_id, revised_by_member_id, request_id)
);
