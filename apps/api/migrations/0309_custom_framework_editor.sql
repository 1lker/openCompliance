-- Keep the revision counter after publication so an old browser cannot resurrect a draft.
CREATE TABLE framework_pack_editors (
    workspace_id text NOT NULL REFERENCES workspaces(id),
    framework text NOT NULL CHECK (length(framework) BETWEEN 1 AND 64),
    revision integer NOT NULL DEFAULT 0 CHECK (revision >= 0),
    draft jsonb,
    edited_by_member_id text NOT NULL,
    edited_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, framework)
);

-- Retain only the request fingerprint and result, never the discarded content.
CREATE TABLE framework_editor_requests (
    workspace_id text NOT NULL REFERENCES workspaces(id),
    member_id text NOT NULL,
    request_id text NOT NULL,
    digest text NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    PRIMARY KEY (workspace_id, member_id, request_id)
);

-- Activation is independent of edition content. Older editions can still be consulted.
ALTER TABLE framework_packs ADD COLUMN superseded boolean NOT NULL DEFAULT false;

-- Other imports can map controls too. Protect historical mappings at the common write boundary.
CREATE FUNCTION check_framework_mapping_edition() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    frozen boolean;
BEGIN
    SELECT p.superseded INTO frozen
    FROM framework_pack_requirements r
    JOIN framework_packs p ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
    WHERE (r.workspace_id, r.id) = (NEW.workspace_id, NEW.requirement_id)
    FOR SHARE OF p;
    IF frozen THEN
        RAISE EXCEPTION 'Earlier framework editions are read-only' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER framework_mapping_edition
BEFORE INSERT OR UPDATE ON framework_requirement_mappings
FOR EACH ROW EXECUTE FUNCTION check_framework_mapping_edition();

-- Preserve all previously admitted event kinds, including concurrent feature migrations.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L, %L))',
        previous_check, 'framework_draft_saved', 'framework_draft_discarded', 'framework_edition_published'
    );
END;
$$;
