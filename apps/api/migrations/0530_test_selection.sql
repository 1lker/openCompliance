-- Which tests a workspace follows: only those its active frameworks need (`needed`, the default
-- when no row is stored) or every test (`every`). A connector may differ from the workspace. A
-- test the choice leaves out still records its runs as evidence; it only stops counting as a
-- current result, raising failure alerts and asking for work.
CREATE TABLE workspace_test_selections (
    workspace_id text PRIMARY KEY REFERENCES workspaces ON DELETE CASCADE,
    mode text NOT NULL CHECK (mode IN ('needed', 'every')),
    changed_by_member_id text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE TABLE connector_test_selections (
    workspace_id text NOT NULL REFERENCES workspaces ON DELETE CASCADE,
    provider text NOT NULL CHECK (provider ~ '^[a-z0-9_]{1,64}$'),
    mode text NOT NULL CHECK (mode IN ('needed', 'every')),
    changed_by_member_id text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, provider)
);

-- The framework editions each shipped test supports directly, copied from the build's test
-- requirement mappings every time the server starts. Not workspace data.
CREATE TABLE shipped_test_rule_frameworks (
    rule_id text NOT NULL,
    framework text NOT NULL,
    edition text NOT NULL,
    PRIMARY KEY (rule_id, framework, edition)
);

-- Whether the workspace follows a test's results. Every test is followed when the workspace (or
-- the test's connector) chose every test, when the test supports no shipped framework, and when
-- no shipped framework is active, so a workspace that has not chosen its frameworks yet misses
-- nothing. Otherwise only a test that supports an active shipped framework edition is followed.
CREATE FUNCTION test_rule_needed(p_workspace text, p_rule_provider text, p_rule text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT COALESCE(
               (SELECT c.mode FROM connector_test_selections c
                WHERE (c.workspace_id, c.provider) = (p_workspace, p_rule_provider)),
               (SELECT w.mode FROM workspace_test_selections w WHERE w.workspace_id = p_workspace),
               'needed'
           ) = 'every'
        OR NOT EXISTS (SELECT 1 FROM shipped_test_rule_frameworks m WHERE m.rule_id = p_rule)
        OR NOT EXISTS (
               SELECT 1 FROM framework_packs p
               WHERE p.workspace_id = p_workspace AND p.origin = 'shipped'
                 AND COALESCE((SELECT a.active FROM framework_pack_activations a
                               WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
                               ORDER BY a.id DESC LIMIT 1), false))
        OR EXISTS (
               SELECT 1 FROM shipped_test_rule_frameworks m
               JOIN framework_packs p
                 ON p.workspace_id = p_workspace AND p.origin = 'shipped'
                AND (p.framework, p.edition) = (m.framework, m.edition)
               WHERE m.rule_id = p_rule
                 AND COALESCE((SELECT a.active FROM framework_pack_activations a
                               WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
                               ORDER BY a.id DESC LIMIT 1), false))
$$;

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
      WHERE conrelid='access_events'::regclass AND conname='access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
        CHECK ((%s) OR kind = %L)', installed, 'test_selection_changed');
END $$;
