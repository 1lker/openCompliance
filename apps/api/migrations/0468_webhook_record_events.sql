-- Keep every installed event and its attribution rules, including MCP calls.
DO $$
DECLARE
    installed text;
    token_kinds text := 'kind IN (''api_token_webhooks_read'', ''api_token_webhooks_changed'')';
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
                    CHECK ((%s) OR %s)', installed, token_kinds);

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_api_token_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_api_token_target_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_api_token_target_check
                    CHECK (CASE WHEN %s
                           THEN api_token_id IS NOT NULL AND ai_assistant_tool IS NULL
                           ELSE (%s) END)', token_kinds, installed);
END $$;

DO $$
DECLARE
    installed text;
BEGIN
    -- Extend the named 0449 constraint without losing any of its record-write scopes.
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'api_tokens'::regclass AND conname = 'service_account_scopes';
    ALTER TABLE api_tokens DROP CONSTRAINT service_account_scopes;
    EXECUTE format('ALTER TABLE api_tokens ADD CONSTRAINT service_account_scopes CHECK (%s)',
        replace(installed, '''rotate_token''', '''rotate_token''::text, ''manage_webhooks'''));

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'notification_deliveries'::regclass AND conname = 'notification_deliveries_event_check';
    ALTER TABLE notification_deliveries DROP CONSTRAINT notification_deliveries_event_check;
    EXECUTE format('ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_event_check
                    CHECK ((%s) OR (channel = ''webhook'' AND event = ANY (%L::text[])))',
                    installed, ARRAY['evidence.submitted','evidence.decided','control.created','control.updated','risk.updated','policy.published','vendor.updated','task.completed','connector.health_changed']);
END $$;

ALTER TABLE notification_destinations ADD COLUMN record_events text[] NOT NULL DEFAULT '{}'
    CHECK (array_position(record_events, NULL) IS NULL
       AND (kind = 'webhook' OR cardinality(record_events) = 0)
       AND record_events <@ ARRAY['evidence.submitted','evidence.decided','control.created','control.updated','risk.updated','policy.published','vendor.updated','task.completed','connector.health_changed']::text[]);

ALTER TABLE notification_deliveries ADD COLUMN record_key text;
CREATE INDEX notification_record_head ON notification_deliveries
    (workspace_id, destination_id, record_key, id)
    WHERE status = 'pending' AND record_key IS NOT NULL;

-- Use the delivery log itself as the transactional outbox. Serialize allocation of
-- delivery IDs for the same logical record, including across different source tables.
CREATE FUNCTION queue_record_webhook() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    topic text := TG_ARGV[0];
    entity text := split_part(topic, '.', 1);
    identifier text;
    revision_number bigint;
    link text;
    stream text;
BEGIN
    IF NOT EXISTS (SELECT FROM notification_destinations WHERE workspace_id = NEW.workspace_id
                   AND kind = 'webhook' AND enabled AND topic = ANY(record_events)) THEN
        RETURN NEW;
    END IF;
    CASE topic
        WHEN 'control.created' THEN identifier := NEW.id; revision_number := 1;
        WHEN 'control.updated' THEN
            IF TG_TABLE_NAME = 'program_controls' THEN
                identifier := NEW.id;
                -- Retirement is terminal and does not create a content revision.
                SELECT coalesce(max(revision), 1)::bigint + 1 INTO revision_number
                FROM program_control_revisions
                WHERE workspace_id = NEW.workspace_id AND control_id = NEW.id;
            ELSE
                identifier := NEW.control_id;
                revision_number := NEW.revision;
            END IF;
        WHEN 'risk.updated' THEN
            identifier := NEW.risk_id;
            IF TG_TABLE_NAME = 'program_risk_lifecycle_events' THEN
                revision_number := NEW.risk_revision;
            ELSE
                revision_number := NEW.revision;
            END IF;
        WHEN 'policy.published' THEN identifier := NEW.policy_id; revision_number := NEW.revision;
        WHEN 'vendor.updated' THEN identifier := NEW.vendor_id; revision_number := NEW.revision;
        WHEN 'task.completed' THEN identifier := NEW.id; revision_number := NEW.version;
        WHEN 'connector.health_changed' THEN
            identifier := NEW.provider; revision_number := NEW.id;
            -- Health writers already serialize transitions by workspace and provider.
            IF NEW.state IS NOT DISTINCT FROM (SELECT state FROM connector_health_events
                WHERE workspace_id = NEW.workspace_id AND provider = NEW.provider AND id < NEW.id
                ORDER BY id DESC LIMIT 1) THEN RETURN NEW; END IF;
        ELSE
            identifier := NEW.evidence_request_id;
            revision_number := CASE WHEN topic = 'evidence.submitted' THEN 1 ELSE 2 END;
            link := '/controls?control=' || NEW.control_id || '&request=' || identifier;
    END CASE;
    stream := entity || ':' || identifier;
    -- A new control cannot be changed by another transaction before commit.
    IF topic <> 'control.created' THEN
        PERFORM pg_advisory_xact_lock(hashtextextended(
            jsonb_build_array('record-webhook'::text, NEW.workspace_id, stream)::text, 0));
    END IF;
    IF topic = 'risk.updated' THEN
        -- The risk row serializes revisions and lifecycle changes. Count the immutable
        -- transitions including this one, even if earlier changes had no subscribers.
        SELECT revision_number + count(*) INTO revision_number
        FROM program_risk_lifecycle_events
        WHERE workspace_id = NEW.workspace_id AND risk_id = NEW.risk_id;
    END IF;
    link := coalesce(link, CASE entity
        WHEN 'control' THEN '/controls/' || identifier
        WHEN 'risk' THEN '/risk-register?risk=' || identifier
        WHEN 'vendor' THEN '/vendors?vendor=' || identifier
        WHEN 'policy' THEN '/policies/' || identifier
        WHEN 'task' THEN '/my-work?peek=ad_hoc_task:' || identifier
        WHEN 'connector' THEN CASE
            WHEN identifier = 'email_domain' THEN '/email-domains'
            WHEN identifier IN ('people_joins','sophos_central','snowflake','tenable_vm','qualys_vmdr','fleet') THEN '/connectors'
            ELSE '/' || replace(identifier, '_', '-') END END);

    INSERT INTO notification_deliveries
        (workspace_id, destination_id, destination_name_snapshot, channel, event, record_key, dedupe_key, message)
    SELECT d.workspace_id, d.id, d.name, 'webhook', topic, stream,
           concat('record:', d.id, ':', topic, ':', identifier, ':', revision_number),
           jsonb_build_object('event','record','topic',topic,'kind',entity,'id',identifier,
                              'version',revision_number,'link',link)
    FROM notification_destinations d
    WHERE d.workspace_id = NEW.workspace_id AND d.enabled AND d.kind = 'webhook'
      AND topic = ANY(d.record_events)
    -- Skip concurrently deleted destinations before inserting their delivery FK.
    FOR KEY SHARE OF d;
    RETURN NEW;
END $$;

CREATE TRIGGER webhook_control_evidence_request_submissions AFTER INSERT ON control_evidence_request_submissions
    FOR EACH ROW EXECUTE FUNCTION queue_record_webhook('evidence.submitted');
CREATE TRIGGER webhook_control_evidence_request_reviews AFTER INSERT ON control_evidence_request_reviews
    FOR EACH ROW EXECUTE FUNCTION queue_record_webhook('evidence.decided');
CREATE TRIGGER webhook_program_controls AFTER INSERT ON program_controls
    FOR EACH ROW EXECUTE FUNCTION queue_record_webhook('control.created');
CREATE TRIGGER webhook_program_control_revisions AFTER INSERT ON program_control_revisions
    FOR EACH ROW EXECUTE FUNCTION queue_record_webhook('control.updated');
CREATE TRIGGER webhook_control_retired AFTER UPDATE OF retired_at ON program_controls
    FOR EACH ROW WHEN (OLD.retired_at IS NULL AND NEW.retired_at IS NOT NULL)
    EXECUTE FUNCTION queue_record_webhook('control.updated');
CREATE TRIGGER webhook_risk_lifecycle AFTER INSERT ON program_risk_lifecycle_events
    FOR EACH ROW EXECUTE FUNCTION queue_record_webhook('risk.updated');
CREATE TRIGGER webhook_program_risk_revisions AFTER INSERT ON program_risk_revisions
    FOR EACH ROW EXECUTE FUNCTION queue_record_webhook('risk.updated');
CREATE TRIGGER webhook_program_policy_publications AFTER INSERT ON program_policy_publications
    FOR EACH ROW EXECUTE FUNCTION queue_record_webhook('policy.published');
CREATE TRIGGER webhook_vendor_revisions AFTER INSERT ON vendor_revisions
    FOR EACH ROW WHEN (NEW.revision > 1) EXECUTE FUNCTION queue_record_webhook('vendor.updated');
CREATE TRIGGER webhook_ad_hoc_tasks AFTER UPDATE OF outcome ON ad_hoc_tasks
    FOR EACH ROW WHEN (NEW.outcome = 'done' AND OLD.outcome IS DISTINCT FROM NEW.outcome) EXECUTE FUNCTION queue_record_webhook('task.completed');
CREATE TRIGGER webhook_connector_health_events AFTER INSERT ON connector_health_events
    FOR EACH ROW EXECUTE FUNCTION queue_record_webhook('connector.health_changed');
