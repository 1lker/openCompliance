-- Leave installed subscriptions untouched. Only signed destinations may opt in.
DO $$
DECLARE
    installed_name text;
BEGIN
    SELECT conname INTO STRICT installed_name FROM pg_constraint
    WHERE conrelid = 'notification_destinations'::regclass AND contype = 'c'
      AND pg_get_expr(conbin, conrelid) LIKE '%record_events%';
    EXECUTE format('ALTER TABLE notification_destinations DROP CONSTRAINT %I', installed_name);
END $$;
ALTER TABLE notification_destinations
    ADD CONSTRAINT notification_destinations_record_events_check CHECK (
        array_position(record_events, NULL) IS NULL
        AND (kind = 'webhook' OR cardinality(record_events) = 0)
        AND record_events <@ ARRAY['evidence.submitted','evidence.decided','control.created',
            'control.updated','risk.updated','policy.published','vendor.updated','task.completed',
            'connector.health_changed','check.result_changed','audit.phase_changed']::text[]);
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'notification_deliveries'::regclass AND conname = 'notification_deliveries_event_check';
    ALTER TABLE notification_deliveries DROP CONSTRAINT notification_deliveries_event_check;
    EXECUTE format('ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_event_check
                    CHECK ((%s) OR (channel = ''webhook'' AND event IN (''check.result_changed'', ''audit.phase_changed'')))',
                    installed);
END $$;

-- The transition row lock serializes versions and delivery IDs together. Use the
-- same outbox and record key as 0468, with only the settled state alongside it.
CREATE FUNCTION queue_transition_webhook() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    topic text := TG_ARGV[0];
    entity text := split_part(topic, '.', 1);
    identifier text;
    details jsonb;
BEGIN
    IF entity = 'check' THEN
        identifier := NEW.stream_id::text;
        details := jsonb_build_object('link','/evidence?check=' || NEW.check_id,
                                      'result',NEW.result,'coverage',NEW.coverage);
    ELSE
        identifier := NEW.engagement_id;
        details := jsonb_build_object('link','/audits/engagements?engagement=' || identifier,
                                      'phase',NEW.phase);
    END IF;
    INSERT INTO notification_deliveries
        (workspace_id, destination_id, destination_name_snapshot, channel, event, record_key, dedupe_key, message)
    SELECT d.workspace_id, d.id, d.name, 'webhook', topic, entity || ':' || identifier,
           concat('record:', d.id, ':', topic, ':', identifier, ':', NEW.version),
           jsonb_build_object('event','record','topic',topic,'kind',entity,'id',identifier,
                              'version',NEW.version) || details
    FROM notification_destinations d
    WHERE d.workspace_id = NEW.workspace_id AND d.enabled AND d.kind = 'webhook'
      AND topic = ANY(d.record_events)
    FOR KEY SHARE OF d;
    RETURN NEW;
END $$;

CREATE TABLE audit_phase_heads (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    phase text NOT NULL,
    version bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (workspace_id, engagement_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements ON DELETE CASCADE
);
CREATE TRIGGER webhook_audit_phase AFTER UPDATE ON audit_phase_heads
    FOR EACH ROW WHEN (OLD.phase IS DISTINCT FROM NEW.phase)
    EXECUTE FUNCTION queue_transition_webhook('audit.phase_changed');

-- Run IDs change even on identical outcomes. Match the subject used by check
-- alerts, including the individual pull request for GitHub change approval.
-- Keep target names and subject data out of both the delivery and the cursor.
CREATE VIEW webhook_check_runs AS
SELECT c.workspace_id, c.id AS check_id, c.checked_at, c.status AS result,
       coalesce(r.coverage, u.coverage) AS coverage,
       sha256(convert_to((CASE
           WHEN r.check_id IS NOT NULL THEN jsonb_build_array(r.provider, r.rule_id, r.target_id,
               CASE WHEN r.rule_id = 'github.change-approval' THEN
                   substring(r.record #>> '{run,requestedScope,0}' FROM '#([1-9][0-9]*)$') END)
           WHEN u.check_id IS NOT NULL THEN jsonb_build_array('custom', u.rule_id, u.subject)
           ELSE jsonb_build_array('standalone', c.id)
       END)::text, 'UTF8')) AS subject_key
FROM checks c
LEFT JOIN connector_check_records r ON (r.workspace_id,r.check_id) = (c.workspace_id,c.id)
LEFT JOIN custom_rule_results u ON (u.workspace_id,u.check_id) = (c.workspace_id,c.id)
WHERE c.tombstoned_at IS NULL;

CREATE TABLE check_result_heads (
    workspace_id text NOT NULL REFERENCES workspaces ON DELETE CASCADE,
    subject_key bytea NOT NULL,
    stream_id bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    check_id text NOT NULL,
    checked_at timestamptz NOT NULL,
    result check_status NOT NULL,
    coverage text,
    version bigint NOT NULL DEFAULT 1,
    PRIMARY KEY (workspace_id, subject_key)
);

-- Seed silently so the first rerun after upgrade compares with existing work.
INSERT INTO check_result_heads (workspace_id, subject_key, check_id, checked_at, result, coverage)
SELECT DISTINCT ON (workspace_id, subject_key)
       workspace_id, subject_key, check_id, checked_at, result, coverage
FROM webhook_check_runs ORDER BY workspace_id, subject_key, checked_at DESC, check_id DESC;

CREATE TRIGGER webhook_first_result AFTER INSERT ON check_result_heads
    FOR EACH ROW EXECUTE FUNCTION queue_transition_webhook('check.result_changed');
CREATE TRIGGER webhook_changed_result AFTER UPDATE ON check_result_heads
    FOR EACH ROW WHEN (OLD.result IS DISTINCT FROM NEW.result)
    EXECUTE FUNCTION queue_transition_webhook('check.result_changed');

-- The writers insert checks before their connector or custom rule context.
-- Defer until both are visible. Advance the watermark even on a silent repeat
-- so a later historical import cannot rewind the current result.
CREATE FUNCTION record_check_result() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO check_result_heads AS h (workspace_id, subject_key, check_id, checked_at, result, coverage)
    SELECT workspace_id, subject_key, check_id, checked_at, result, coverage
    FROM webhook_check_runs WHERE workspace_id = NEW.workspace_id AND check_id = NEW.id
    ON CONFLICT (workspace_id, subject_key) DO UPDATE
    SET check_id = excluded.check_id, checked_at = excluded.checked_at,
        result = excluded.result, coverage = excluded.coverage,
        version = h.version + (h.result IS DISTINCT FROM excluded.result)::int
    WHERE (excluded.checked_at, excluded.check_id) > (h.checked_at, h.check_id);
    RETURN NEW;
END $$;
CREATE CONSTRAINT TRIGGER webhook_check_result AFTER INSERT ON checks
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION record_check_result();
