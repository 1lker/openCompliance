-- Whether the workspace counted a test just before a past moment: by the decisions on whether it
-- applies made by then, the runs that had answered by then, and the frameworks active then. The choice
-- between every test and the needed ones keeps no earlier value, so today's holds. NULL is now.
CREATE FUNCTION test_rule_needed(p_workspace text, p_rule_provider text, p_rule text, p_before timestamptz)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT CASE WHEN p_before IS NULL THEN test_rule_needed(p_workspace, p_rule_provider, p_rule)
    ELSE NOT COALESCE((
        SELECT NOT latest.applies
               -- As `test_rule_answered_since`; a run deleted later had answered too.
               AND NOT EXISTS (
                   SELECT 1 FROM (
                       SELECT kept.check_id FROM connector_check_records kept
                       WHERE (kept.workspace_id, kept.rule_id) = (p_workspace, p_rule)
                       UNION ALL
                       SELECT gone.check_id FROM deleted_connector_results gone
                       WHERE gone.workspace_id = p_workspace AND gone.rule_id = p_rule
                         AND gone.provider IS NOT NULL
                   ) run
                   JOIN checks answer ON (answer.workspace_id, answer.id) = (p_workspace, run.check_id)
                   WHERE answer.status IN ('passed', 'failed')
                     AND answer.checked_at > latest.decided_at AND answer.checked_at < p_before
                     AND (answer.tombstoned_at IS NULL OR answer.tombstoned_at >= p_before))
        FROM test_applicability_decisions latest
        WHERE (latest.workspace_id, latest.rule_id) = (p_workspace, p_rule) AND latest.decided_at < p_before
        ORDER BY latest.id DESC LIMIT 1), false)
    AND (
        COALESCE(
               (SELECT c.mode FROM connector_test_selections c
                WHERE (c.workspace_id, c.provider) = (p_workspace, p_rule_provider)),
               (SELECT w.mode FROM workspace_test_selections w WHERE w.workspace_id = p_workspace),
               'needed'
           ) = 'every'
        OR NOT EXISTS (SELECT 1 FROM shipped_test_rule_frameworks m WHERE m.rule_id = p_rule)
        OR COALESCE((
               -- With no shipped framework active, every test counts.
               SELECT bool_or(EXISTS (
                          SELECT 1 FROM shipped_test_rule_frameworks m
                          WHERE (m.rule_id, m.framework, m.edition) = (p_rule, p.framework, p.edition)))
               FROM framework_packs p
               WHERE p.workspace_id = p_workspace AND p.origin = 'shipped'
                 AND COALESCE((SELECT a.active FROM framework_pack_activations a
                               WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
                                 AND a.recorded_at < p_before
                               ORDER BY a.id DESC LIMIT 1), false)), true))
    END
$$;

-- `linked_failures_ended` asks the same of its own moment.
DO $$
DECLARE
    installed text := pg_get_functiondef('linked_failures_ended(text,text,text,timestamptz)'::regprocedure);
    asked CONSTANT text := 'test_rule_needed(p_workspace, linked.provider, linked.rule_id)';
BEGIN
    IF position(asked IN installed) = 0 THEN
        RAISE EXCEPTION 'linked_failures_ended does not ask whether its test counts as expected';
    END IF;
    EXECUTE replace(installed, asked, 'test_rule_needed(p_workspace, linked.provider, linked.rule_id, p_before)');
END $$;
