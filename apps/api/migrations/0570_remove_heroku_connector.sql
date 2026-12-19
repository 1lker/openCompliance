-- The Heroku connector is removed. Its tables, saved settings, sealed tokens and connection state
-- go. Its check results are tombstoned the way evidence retention tombstones a connector receipt:
-- the `checks` row stays so reviews, remediation tasks, nonconformities and audit links that name
-- it keep their references, while its connector record, observations and drafts are deleted and
-- every list stops showing it. A result under an active legal hold keeps its observations and
-- its review receipts untouched. Activity history (`heroku_*` events) is kept as written.

CREATE TEMPORARY TABLE removed_heroku_checks ON COMMIT DROP AS
SELECT record.workspace_id, record.check_id,
       EXISTS (
           SELECT 1 FROM evidence_legal_holds hold
           WHERE hold.workspace_id = record.workspace_id
             AND hold.evidence_class = 'connector_receipts'
             AND hold.released_at IS NULL
             AND (hold.record_id IS NULL OR hold.record_id = record.check_id)
       ) AS held
FROM connector_check_records record
WHERE record.provider = 'heroku';

DELETE FROM observations o
USING removed_heroku_checks r
WHERE (o.workspace_id, o.check_id) = (r.workspace_id, r.check_id) AND NOT r.held;

DELETE FROM check_draft_events e
USING removed_heroku_checks r
WHERE (e.workspace_id, e.check_id) = (r.workspace_id, r.check_id);

DELETE FROM check_drafts d
USING removed_heroku_checks r
WHERE (d.workspace_id, d.check_id) = (r.workspace_id, r.check_id);

UPDATE review_evidence_receipts receipt
SET evidence = jsonb_build_object(
        'tombstoned', true,
        'originalDigest', receipt.evidence_revision_digest
    ),
    capture_digest = NULL,
    tombstoned_at = statement_timestamp()
FROM removed_heroku_checks r
WHERE (receipt.workspace_id, receipt.check_id) = (r.workspace_id, r.check_id)
  AND receipt.tombstoned_at IS NULL
  AND NOT r.held;

UPDATE evidence_redactions redaction
SET redacted_payload = jsonb_build_object(
        'tombstoned', true,
        'originalDigest', redaction.original_digest,
        'redactedDigest', redaction.redacted_digest
    ),
    tombstoned_at = statement_timestamp()
FROM removed_heroku_checks r
WHERE redaction.workspace_id = r.workspace_id
  AND redaction.target_kind = 'check_receipt'
  AND redaction.check_id = r.check_id
  AND redaction.tombstoned_at IS NULL
  AND NOT r.held
  AND NOT EXISTS (
      SELECT 1 FROM audit_engagement_checks c
      JOIN audit_engagements e ON (e.workspace_id, e.id) = (c.workspace_id, c.engagement_id)
      WHERE c.workspace_id = redaction.workspace_id
        AND c.redaction_id = redaction.id
        AND e.completed_at IS NULL
        AND e.revoked_at IS NULL
  );

DELETE FROM connector_check_records WHERE provider = 'heroku';
DELETE FROM live_connector_heads WHERE provider = 'heroku';

UPDATE checks
SET tombstoned_at = statement_timestamp(),
    description = '[Removed with the Heroku connector]',
    repository = '[deleted]'
FROM removed_heroku_checks r
WHERE (checks.workspace_id, checks.id) = (r.workspace_id, r.check_id)
  AND checks.tombstoned_at IS NULL;

-- Connection state, health, saved settings and per-workspace test choices.
DELETE FROM connector_account_identities WHERE provider = 'heroku';
DELETE FROM connector_inventory WHERE provider = 'heroku';
DELETE FROM connector_health_events WHERE provider = 'heroku';
DELETE FROM connector_settings WHERE provider = 'heroku';
DELETE FROM connector_switches WHERE provider = 'heroku';
DELETE FROM connector_test_selections WHERE provider = 'heroku';
DELETE FROM test_owners WHERE rule_id LIKE 'heroku-%';
DELETE FROM test_settings WHERE rule_id LIKE 'heroku-%';
DELETE FROM shipped_test_rule_frameworks WHERE rule_id LIKE 'heroku-%';

DROP TABLE heroku_runs;
DROP TABLE heroku_check_schedules;
DROP TABLE heroku_connections;
DROP SEQUENCE heroku_connection_fence;

-- A program profile that named Heroku as a host keeps the answer as "Something else".
UPDATE program_profiles
SET cloud_providers = CASE
        WHEN 'other' = ANY (cloud_providers) THEN array_remove(cloud_providers, 'heroku')
        ELSE array_replace(cloud_providers, 'heroku', 'other')
    END
WHERE 'heroku' = ANY (cloud_providers);

-- Drop 'heroku' from each provider list, keeping whatever else the latest migration allows.
DO $$
DECLARE
    item record;
    definition text;
BEGIN
    FOR item IN
        SELECT conrelid::regclass AS relation, conname, pg_get_constraintdef(oid) AS def
        FROM pg_constraint
        WHERE conname IN (
            'connector_check_records_provider_check',
            'connector_health_events_provider_check',
            'connector_inventory_provider_check',
            'program_profiles_cloud_providers_check'
        )
    LOOP
        definition := replace(item.def, '''heroku''::text, ', '');
        IF definition LIKE '%''heroku''%' THEN
            RAISE EXCEPTION 'could not remove heroku from %', item.conname;
        END IF;
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', item.relation, item.conname);
        EXECUTE format('ALTER TABLE %s ADD CONSTRAINT %I %s', item.relation, item.conname, definition);
    END LOOP;
END $$;
