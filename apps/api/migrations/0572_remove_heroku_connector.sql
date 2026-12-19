-- The Heroku connector is removed. Its tables, saved settings, sealed tokens and connection state
-- go. Its check results are tombstoned the way evidence retention tombstones a connector receipt:
-- the `checks` row stays so reviews, remediation tasks, nonconformities and audit links that name
-- it keep their references, while its connector record, observations and drafts are deleted and
-- every list stops showing it. Activity history (`heroku_*` events) is kept as written.
--
-- Every removed check gets a row in `removed_connector_check_records`, which tells remediation that
-- its connector is gone (an open task on it can then be closed without proof). A result that
-- evidence retention would refuse to delete (under an active legal hold, or selected in an open
-- audit engagement) is still hidden, but keeps its description, observations, drafts, review
-- receipts and redactions, and its connector record moves whole into that row's `record`,
-- because no `connector_check_records` row may name 'heroku'.

CREATE TABLE removed_connector_check_records (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    provider text NOT NULL CHECK (length(provider) BETWEEN 1 AND 64),
    removed_at timestamptz NOT NULL,
    record jsonb CHECK (jsonb_typeof(record) = 'object'),
    PRIMARY KEY (workspace_id, check_id),
    FOREIGN KEY (workspace_id, check_id) REFERENCES checks (workspace_id, id) ON DELETE CASCADE
);

CREATE TEMPORARY TABLE removed_heroku_checks ON COMMIT DROP AS
SELECT record.workspace_id, record.check_id,
       EXISTS (
           SELECT 1 FROM evidence_legal_holds hold
           WHERE hold.workspace_id = record.workspace_id
             AND hold.evidence_class = 'connector_receipts'
             AND hold.released_at IS NULL
             AND (hold.record_id IS NULL OR hold.record_id = record.check_id)
       ) OR EXISTS (
           SELECT 1 FROM audit_engagement_checks selected
           JOIN audit_engagements e
             ON (e.workspace_id, e.id) = (selected.workspace_id, selected.engagement_id)
           WHERE (selected.workspace_id, selected.check_id) = (record.workspace_id, record.check_id)
             AND e.completed_at IS NULL
             AND e.revoked_at IS NULL
       ) OR EXISTS (
           SELECT 1 FROM audit_engagement_nonconformities aen
           JOIN audit_engagements e
             ON (e.workspace_id, e.id) = (aen.workspace_id, aen.engagement_id)
           JOIN nonconformities nc
             ON (nc.workspace_id, nc.id) = (aen.workspace_id, aen.nonconformity_id)
           WHERE aen.workspace_id = record.workspace_id
             AND nc.check_id = record.check_id
             AND e.completed_at IS NULL
             AND e.revoked_at IS NULL
       ) OR EXISTS (
           SELECT 1 FROM audit_engagement_applicability_statements aeas
           JOIN audit_engagements e
             ON (e.workspace_id, e.id) = (aeas.workspace_id, aeas.engagement_id)
           JOIN applicability_statement_receipt_links asrl
             ON (asrl.workspace_id, asrl.statement_id) = (aeas.workspace_id, aeas.statement_id)
           WHERE aeas.workspace_id = record.workspace_id
             AND asrl.check_id = record.check_id
             AND e.completed_at IS NULL
             AND e.revoked_at IS NULL
       ) AS held
FROM connector_check_records record
WHERE record.provider = 'heroku';

INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at, record)
SELECT kept.workspace_id, kept.check_id, kept.provider, statement_timestamp(),
       CASE WHEN r.held THEN to_jsonb(kept) - 'workspace_id' - 'check_id' END
FROM connector_check_records kept
JOIN removed_heroku_checks r ON (r.workspace_id, r.check_id) = (kept.workspace_id, kept.check_id);

-- A Heroku task whose failing check evidence retention already tombstoned has no connector record
-- left; list that check too, so the task can still be closed without proof.
INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at, record)
SELECT DISTINCT t.workspace_id, t.failure_check_id, 'heroku', statement_timestamp(), NULL::jsonb
FROM remediation_tasks t
JOIN checks c ON (c.workspace_id, c.id) = (t.workspace_id, t.failure_check_id)
WHERE t.source_kind = 'connector_check'
  AND t.failure_run_id IS NULL
  AND starts_with(t.source_id, '["heroku", ')
ON CONFLICT (workspace_id, check_id) DO NOTHING;

-- A task a later passing Heroku run already closed keeps that proof on the task, as evidence
-- retention does before it deletes a connector record (`connector_check_fixed_by` reads the
-- records deleted below).
UPDATE remediation_tasks t
SET proof_check_id = proof.id,
    verified_at = proof.checked_at,
    fix_document_id = NULL,
    fix_document_version = NULL,
    fixed_by = NULL,
    fixed_at = NULL
FROM checks proof
WHERE t.source_kind = 'connector_check'
  AND t.verified_at IS NULL
  AND t.proof_check_id IS NULL
  AND t.closure_note IS NULL
  AND EXISTS (
      SELECT 1 FROM removed_heroku_checks r
      WHERE (r.workspace_id, r.check_id) = (t.workspace_id, t.failure_check_id)
  )
  AND (proof.workspace_id, proof.id)
      = (t.workspace_id, connector_check_fixed_by(t.workspace_id, t.failure_check_id));

DELETE FROM observations o
USING removed_heroku_checks r
WHERE (o.workspace_id, o.check_id) = (r.workspace_id, r.check_id) AND NOT r.held;

DELETE FROM check_draft_events e
USING removed_heroku_checks r
WHERE (e.workspace_id, e.check_id) = (r.workspace_id, r.check_id) AND NOT r.held;

DELETE FROM check_drafts d
USING removed_heroku_checks r
WHERE (d.workspace_id, d.check_id) = (r.workspace_id, r.check_id) AND NOT r.held;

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
    description = CASE WHEN r.held THEN checks.description
                       ELSE '[Removed with the Heroku connector]' END,
    repository = CASE WHEN r.held THEN checks.repository ELSE '[deleted]' END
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
        WHERE connamespace = current_schema()::regnamespace
          AND conname IN (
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
