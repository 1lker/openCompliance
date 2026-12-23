-- An AI model's first read of a file added as evidence. It is off until an administrator turns it on
-- (evidence_prechecks_on_at), uses the workspace's AI drafting address, model and key, and reads only what
-- was added after that moment.
ALTER TABLE ai_drafting_settings ADD COLUMN evidence_prechecks_on_at timestamptz;

-- One row for each time a stored document version was given as evidence: pinned to a control, or submitted
-- for an evidence request. The worker finds what has no row yet, so no upload writes here or waits for it.
-- Nothing reads this table to decide anything about a control, a request or a document.
CREATE TABLE evidence_prechecks (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    document_id bigint NOT NULL,
    document_version integer NOT NULL,
    control_id bigint NOT NULL,
    pin_id bigint,
    evidence_request_id bigint,
    attempt integer,
    -- not_sent: a restricted document, which never leaves the server.
    state text NOT NULL CHECK (state IN ('running', 'done', 'failed', 'not_sent')),
    tries integer NOT NULL DEFAULT 1 CHECK (tries > 0),
    -- The settings the last try used: a failed file is tried again once they are saved anew.
    settings_version bigint NOT NULL,
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at timestamptz,
    model text,
    findings jsonb,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, pin_id),
    UNIQUE (workspace_id, control_id, evidence_request_id, attempt),
    CHECK (num_nonnulls(pin_id, evidence_request_id) = 1),
    CHECK ((evidence_request_id IS NULL) = (attempt IS NULL)),
    CHECK ((state = 'running') = (finished_at IS NULL)),
    CHECK ((state = 'done') = (findings IS NOT NULL)),
    FOREIGN KEY (workspace_id, document_id, document_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id),
    FOREIGN KEY (workspace_id, pin_id) REFERENCES control_document_pins (workspace_id, id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, control_id, evidence_request_id, attempt)
        REFERENCES control_evidence_request_submissions (workspace_id, control_id, evidence_request_id, attempt)
);
CREATE INDEX evidence_prechecks_document ON evidence_prechecks (workspace_id, document_id, document_version);
CREATE INDEX evidence_prechecks_started ON evidence_prechecks (started_at);

-- A note quotes the file, so it goes with the file, whichever path deletes it.
CREATE FUNCTION evidence_prechecks_follow_file() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM evidence_prechecks
    WHERE (workspace_id, document_id, document_version) = (NEW.workspace_id, NEW.document_id, NEW.version);
    RETURN NULL;
END
$$;
CREATE TRIGGER evidence_prechecks_follow_file AFTER UPDATE OF tombstoned_at ON evidence_document_versions
    FOR EACH ROW WHEN (NEW.tombstoned_at IS NOT NULL) EXECUTE FUNCTION evidence_prechecks_follow_file();

-- Who had evidence read by the model, or stopped it, and when. A new address is recorded as turned on
-- again, because the consent is for one address.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%s))',
        installed, '''ai_evidence_reading_on'', ''ai_evidence_reading_off'''
    );
END $$;
