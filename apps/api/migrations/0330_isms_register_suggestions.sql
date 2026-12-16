-- Two more ISMS registers: approved software and services (5.9, 5.23 and 8.19) and continuity
-- dependencies (5.29 and 5.30). Both are usually filled from the vendor register.
ALTER TABLE isms_register_revisions DROP CONSTRAINT isms_register_revisions_kind_check;
ALTER TABLE isms_register_revisions ADD CONSTRAINT isms_register_revisions_kind_check
    CHECK (kind IN ('context', 'parties', 'roles', 'metrics', 'software', 'continuity'));

-- A record created from a suggestion keeps the suggestion it came from on its first revision:
-- `profile:<answer>` for a company profile answer, `vendor:<id>` for a vendor. A suggestion
-- becomes a record at most once per register, also while two operators accept it at once.
ALTER TABLE isms_register_revisions
    ADD COLUMN source text CHECK (
        source IS NULL
        OR revision = 1 AND source ~ '^(profile:[a-z][a-z0-9_]{0,40}(:[a-z][a-z0-9_]{0,40})?|vendor:[1-9][0-9]{0,18})$'
    );
CREATE UNIQUE INDEX isms_register_sources ON isms_register_revisions (workspace_id, kind, source)
    WHERE source IS NOT NULL;

-- A suggestion an operator set aside. Restoring it deletes the row; the activity log keeps both.
CREATE TABLE isms_register_suggestion_dismissals (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    kind text NOT NULL CHECK (kind IN ('context', 'parties', 'roles', 'metrics', 'software', 'continuity')),
    source text NOT NULL
        CHECK (source ~ '^(profile:[a-z][a-z0-9_]{0,40}(:[a-z][a-z0-9_]{0,40})?|vendor:[1-9][0-9]{0,18})$'),
    dismissed_by_member_id text NOT NULL,
    dismissed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, kind, source)
);

-- A dismissal or a restore names `<register>:<source>` as its item.
ALTER TABLE access_events ADD CONSTRAINT isms_register_suggestion_target_check CHECK (
    kind NOT IN ('isms_register_suggestion_dismissed', 'isms_register_suggestion_restored') OR
    (audit_engagement_id IS NULL AND audit_item_id IS NOT NULL
     AND audit_item_id ~ '^(context|parties|roles|metrics|software|continuity):(profile|vendor):')
);

-- Preserve all previously admitted event kinds, including concurrent feature migrations, and admit the
-- suggestion dismissals and restores.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        previous_check, 'isms_register_suggestion_dismissed', 'isms_register_suggestion_restored'
    );
END;
$$;
