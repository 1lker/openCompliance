-- A workspace moves from one edition of a framework to another. The earlier edition becomes
-- read-only (superseded, 0309) with its mappings kept, and records where the workspace went, who
-- moved it, when, and the digest of the request that did. An edition the framework editor replaced
-- has none of this.
ALTER TABLE framework_packs
    ADD COLUMN moved_to_pack_id bigint,
    ADD COLUMN moved_by_member_id text,
    ADD COLUMN moved_at timestamptz,
    ADD COLUMN move_request_id text,
    ADD COLUMN move_digest text,
    ADD CONSTRAINT framework_packs_move_check CHECK (
        num_nonnulls(moved_to_pack_id, moved_by_member_id, moved_at, move_request_id, move_digest) = 0
        OR (num_nonnulls(moved_to_pack_id, moved_by_member_id, moved_at, move_request_id, move_digest) = 5
            AND superseded AND moved_to_pack_id <> id)
    ),
    ADD FOREIGN KEY (workspace_id, moved_to_pack_id) REFERENCES framework_packs (workspace_id, id),
    ADD UNIQUE (workspace_id, moved_by_member_id, move_request_id);

-- framework_edition_moved: program_record names the framework and both editions.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L) NOT VALID',
        installed, 'framework_edition_moved'
    );
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_program_record_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_program_record_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_program_record_check CHECK (
             CASE WHEN kind = %L
                 THEN program_record IS NOT NULL AND jsonb_typeof(program_record) = ''object''
                 ELSE (%s)
             END) NOT VALID',
        'framework_edition_moved', installed
    );
END $$;
