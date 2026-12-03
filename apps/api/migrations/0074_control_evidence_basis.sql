-- How each control is evidenced, and for an automated control the rule that checks it. Later
-- revisions carry the same keys in their definition document; these columns hold the values of
-- the original definition.
ALTER TABLE program_controls
    ADD COLUMN evidence_category text CHECK (evidence_category IN (
        'automated_rule', 'recurring_manual_evidence', 'policy', 'record'
    )),
    ADD COLUMN automated_rule text CHECK (length(automated_rule) BETWEEN 1 AND 128),
    ADD CONSTRAINT program_controls_rule_matches_category CHECK (
        (evidence_category IS NOT DISTINCT FROM 'automated_rule') = (automated_rule IS NOT NULL)
    );

-- Controls adopted from the starter library take the category and rule from the library entry
-- as it was offered when they were adopted. Hand-written and imported controls have none.
UPDATE program_controls c
SET evidence_category = e.library_entry->>'evidenceType',
    automated_rule = CASE
        WHEN e.library_entry->>'evidenceType' = 'automated_rule' THEN e.library_entry->>'automatedRule'
    END
FROM control_adoption_entries e
WHERE (e.workspace_id, e.control_id) = (c.workspace_id, c.id)
  AND e.library_entry->>'evidenceType' IN (
      'automated_rule', 'recurring_manual_evidence', 'policy', 'record'
  )
  AND ((e.library_entry->>'evidenceType' = 'automated_rule') = (e.library_entry->>'automatedRule' IS NOT NULL));

-- Revisions recorded before this change get the same values, so an adopted control that was
-- edited after adoption still shows how it is evidenced.
UPDATE program_control_revisions r
SET definition = r.definition || jsonb_build_object(
    'evidenceCategory', c.evidence_category, 'automatedRule', c.automated_rule
)
FROM program_controls c
WHERE (c.workspace_id, c.id) = (r.workspace_id, r.control_id)
  AND c.evidence_category IS NOT NULL;
