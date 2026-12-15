-- An absent row is disabled. Changing the endpoint never carries a key forward.
CREATE TABLE ai_drafting_settings (
    workspace_id text PRIMARY KEY REFERENCES workspaces(id),
    allow_local boolean NOT NULL DEFAULT false,
    enabled boolean NOT NULL DEFAULT false,
    base_url text NOT NULL CHECK (length(base_url) BETWEEN 1 AND 2048),
    model text NOT NULL CHECK (length(model) BETWEEN 1 AND 200),
    sealed_key bytea,
    version bigint NOT NULL DEFAULT 1
);

-- Read boundary for the answer library. Only approved answers are eligible.
CREATE TABLE ai_drafting_library_answers (
    workspace_id text NOT NULL REFERENCES workspaces(id),
    id text NOT NULL CHECK (length(id) BETWEEN 1 AND 160),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 500),
    answer text NOT NULL CHECK (length(answer) BETWEEN 1 AND 16000),
    approved boolean NOT NULL DEFAULT false,
    PRIMARY KEY (workspace_id, id)
);

-- Preserve all existing activity kinds, including any added by intervening migrations.
DO $$
DECLARE existing text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT existing
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = ANY (%L::text[]))',
        existing, ARRAY['ai_drafting_settings_read', 'ai_drafting_settings_saved',
        'ai_drafting_test_requested', 'ai_policy_draft_requested', 'ai_answer_requested']);
END $$;
