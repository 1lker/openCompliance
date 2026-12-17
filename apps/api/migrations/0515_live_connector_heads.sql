-- check_result_heads is a webhook watermark, even after retention. A live
-- result may move backwards or disappear without changing that stream.
-- My work distinguishes pull requests. An unparseable approval never
-- supersedes another one (the old comparison of two NULLs was not true).
CREATE FUNCTION live_connector_scope(r connector_check_records)
RETURNS bytea LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN r.provider = 'github' AND r.rule_id = 'github.change-approval' THEN
        sha256(convert_to(coalesce(
            CASE WHEN jsonb_typeof(r.record->'run'->'requestedScope') = 'array' THEN
                CASE WHEN jsonb_array_length(r.record->'run'->'requestedScope') = 1
                       AND jsonb_typeof(r.record #> '{run,requestedScope,0}') = 'string'
                     THEN substring(r.record #>> '{run,requestedScope,0}' FROM '#([1-9][0-9]*)$')
                END
            END, 'check:' || r.check_id), 'UTF8'))
        ELSE ''::bytea END
$$;

CREATE TABLE live_connector_heads (
    workspace_id text NOT NULL REFERENCES workspaces ON DELETE CASCADE,
    provider text NOT NULL,
    rule_id text NOT NULL,
    target_id text NOT NULL,
    scope bytea NOT NULL,
    check_id text NOT NULL,
    checked_at timestamptz NOT NULL,
    PRIMARY KEY (workspace_id, provider, rule_id, target_id, scope)
);

-- Serialize the initial snapshot with writers, including retention deletes.
LOCK TABLE connector_check_records IN SHARE ROW EXCLUSIVE MODE;

CREATE FUNCTION advance_live_connector_head() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO live_connector_heads AS h
        (workspace_id, provider, rule_id, target_id, scope, check_id, checked_at)
    SELECT r.workspace_id, r.provider, r.rule_id, r.target_id, live_connector_scope(r), r.check_id, c.checked_at
    FROM connector_check_records r
    JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
    WHERE (r.workspace_id, r.check_id) = (NEW.workspace_id, NEW.check_id)
      AND c.tombstoned_at IS NULL
    ON CONFLICT (workspace_id, provider, rule_id, target_id, scope) DO UPDATE
    SET check_id = excluded.check_id, checked_at = excluded.checked_at
    WHERE (excluded.checked_at, excluded.check_id) > (h.checked_at, h.check_id);
    RETURN NULL;
END $$;

CREATE CONSTRAINT TRIGGER advance_live_connector_head
    AFTER INSERT ON connector_check_records DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION advance_live_connector_head();

-- Retention removes the connector record in the tombstone transaction.
-- OLD still names its subject. Lock even for a non-winning run so concurrent
-- deletions cannot promote a run that has just disappeared.
CREATE FUNCTION retire_live_connector_head() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    old_scope bytea := live_connector_scope(OLD);
    winner text;
    replacement record;
BEGIN
    SELECT check_id INTO winner FROM live_connector_heads
    WHERE (workspace_id, provider, rule_id, target_id, scope)
        = (OLD.workspace_id, OLD.provider, OLD.rule_id, OLD.target_id, old_scope)
    FOR UPDATE;
    IF winner IS DISTINCT FROM OLD.check_id THEN
        RETURN NULL;
    END IF;

    SELECT r.check_id, c.checked_at INTO replacement
    FROM connector_check_records r
    JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
    WHERE (r.workspace_id, r.provider, r.rule_id, r.target_id)
        = (OLD.workspace_id, OLD.provider, OLD.rule_id, OLD.target_id)
      AND live_connector_scope(r) = old_scope AND c.tombstoned_at IS NULL
    ORDER BY c.checked_at DESC, c.id DESC LIMIT 1;

    IF FOUND THEN
        UPDATE live_connector_heads
        SET check_id = replacement.check_id, checked_at = replacement.checked_at
        WHERE (workspace_id, provider, rule_id, target_id, scope)
            = (OLD.workspace_id, OLD.provider, OLD.rule_id, OLD.target_id, old_scope);
    ELSE
        DELETE FROM live_connector_heads
        WHERE (workspace_id, provider, rule_id, target_id, scope)
            = (OLD.workspace_id, OLD.provider, OLD.rule_id, OLD.target_id, old_scope);
    END IF;
    RETURN NULL;
END $$;

CREATE TRIGGER retire_live_connector_head AFTER DELETE ON connector_check_records
    FOR EACH ROW EXECUTE FUNCTION retire_live_connector_head();

-- Rebuild from surviving receipts, including workspaces already swept.
INSERT INTO live_connector_heads
    (workspace_id, provider, rule_id, target_id, scope, check_id, checked_at)
SELECT DISTINCT ON (r.workspace_id, r.provider, r.rule_id, r.target_id, live_connector_scope(r))
       r.workspace_id, r.provider, r.rule_id, r.target_id, live_connector_scope(r), r.check_id, c.checked_at
FROM connector_check_records r
JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
WHERE c.tombstoned_at IS NULL
ORDER BY r.workspace_id, r.provider, r.rule_id, r.target_id, live_connector_scope(r),
         c.checked_at DESC, c.id DESC;
