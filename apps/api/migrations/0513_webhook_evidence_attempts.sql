-- Every attempt of an evidence request has its own submission and review. Version them
-- by attempt so a resubmission or a second decision queues a delivery of its own
-- instead of colliding with the first attempt's dedupe key and failing the member's write.
-- Attempt n is submitted at version 2n-1 and decided at 2n, so attempt 1 keeps 1 and 2.
CREATE OR REPLACE FUNCTION queue_record_webhook() RETURNS trigger LANGUAGE plpgsql AS $$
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
            revision_number := 2 * NEW.attempt::bigint - CASE WHEN topic = 'evidence.submitted' THEN 1 ELSE 0 END;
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
