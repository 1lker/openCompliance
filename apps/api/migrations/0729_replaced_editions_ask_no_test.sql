-- An edition a workspace moved away from (0667) keeps its last activation, so `test_rule_needed`
-- still took it for an active framework. With every shipped framework off, each test should count,
-- but the replaced edition left out all tests that belong to a framework.
DO $$
DECLARE
    installed text := pg_get_functiondef('test_rule_needed(text,text,text)'::regprocedure);
    shipped CONSTANT text := 'p.origin = ''shipped''';
BEGIN
    IF (length(installed) - length(replace(installed, shipped, ''))) / length(shipped) <> 2 THEN
        RAISE EXCEPTION 'test_rule_needed does not read the active frameworks as expected';
    END IF;
    EXECUTE replace(installed, shipped, shipped || ' AND NOT p.superseded');

    -- For a past moment the edition counts until the workspace moved.
    installed := pg_get_functiondef('test_rule_needed(text,text,text,timestamptz)'::regprocedure);
    IF (length(installed) - length(replace(installed, shipped, ''))) / length(shipped) <> 1 THEN
        RAISE EXCEPTION 'test_rule_needed does not read the frameworks active then as expected';
    END IF;
    EXECUTE replace(installed, shipped, shipped || ' AND (p.moved_at IS NULL OR p.moved_at >= p_before)');
END $$;
