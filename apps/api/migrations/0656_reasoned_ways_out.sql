-- A people list kept by hand that a member confirmed as whole, for a workspace with no HR system
-- and no directory as its source. Every people test may judge by it until it ends. Rows are only
-- added and withdrawn; the newest one counts.
CREATE TABLE people_list_confirmations (
    workspace_id text NOT NULL REFERENCES workspaces ON DELETE CASCADE,
    id bigint GENERATED ALWAYS AS IDENTITY,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    confirmed_by_member_id text NOT NULL,
    confirmed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    ends_at timestamptz NOT NULL,
    withdrawn_by_member_id text,
    withdrawn_at timestamptz,
    PRIMARY KEY (workspace_id, id),
    CHECK (ends_at > confirmed_at),
    CHECK ((withdrawn_by_member_id IS NULL) = (withdrawn_at IS NULL))
);

-- Whether a test applies to the workspace, as a member decided with a reason. Rows are only added;
-- the newest one counts, and a decision that the test applies takes the one before it back.
CREATE TABLE test_applicability_decisions (
    workspace_id text NOT NULL REFERENCES workspaces ON DELETE CASCADE,
    id bigint GENERATED ALWAYS AS IDENTITY,
    rule_id text NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 128),
    applies boolean NOT NULL,
    reason text CHECK (length(reason) BETWEEN 1 AND 2000),
    decided_by_member_id text NOT NULL,
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    CHECK (applies OR reason IS NOT NULL)
);
CREATE INDEX test_applicability_decisions_latest
    ON test_applicability_decisions (workspace_id, rule_id, id DESC);

-- The first run that passed or failed after a moment. A decision that a test does not apply ends
-- there: the source gave an answer, so the test counts again and no failure stays out of sight.
CREATE FUNCTION test_rule_answered_since(p_workspace text, p_rule text, p_since timestamptz)
RETURNS timestamptz LANGUAGE sql STABLE AS $$
    SELECT min(c.checked_at)
    FROM connector_check_records r
    JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
    WHERE r.workspace_id = p_workspace AND r.rule_id = p_rule
      AND c.tombstoned_at IS NULL AND c.status IN ('passed', 'failed') AND c.checked_at > p_since
$$;

CREATE FUNCTION test_rule_not_applicable(p_workspace text, p_rule text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT COALESCE((
        SELECT NOT latest.applies
               AND test_rule_answered_since(p_workspace, p_rule, latest.decided_at) IS NULL
        FROM test_applicability_decisions latest
        WHERE (latest.workspace_id, latest.rule_id) = (p_workspace, p_rule)
        ORDER BY latest.id DESC LIMIT 1), false)
$$;

-- As in 0530, and a test decided as not applicable is not followed either.
CREATE OR REPLACE FUNCTION test_rule_needed(p_workspace text, p_rule_provider text, p_rule text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT NOT test_rule_not_applicable(p_workspace, p_rule) AND (
        COALESCE(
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
                               ORDER BY a.id DESC LIMIT 1), false)))
$$;

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L, %L, %L))',
        installed, 'people_list_confirmed', 'people_list_confirmation_withdrawn',
        'test_not_applicable', 'test_applicable_again'
    );
END $$;
