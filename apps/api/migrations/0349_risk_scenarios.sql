ALTER TABLE program_risks
    ADD COLUMN scenarios jsonb NOT NULL DEFAULT '[]'::jsonb
    CHECK (jsonb_typeof(scenarios) = 'array' AND jsonb_array_length(scenarios) <= 10);

ALTER TABLE program_risk_revisions
    ADD COLUMN scenarios jsonb NOT NULL DEFAULT '[]'::jsonb
    CHECK (jsonb_typeof(scenarios) = 'array' AND jsonb_array_length(scenarios) <= 10);

CREATE OR REPLACE VIEW program_risk_snapshots AS
SELECT workspace_id, id AS risk_id, 1 AS revision, title, risk_statement, owner_member_id,
       likelihood, impact, treatment_strategy, treatment_rationale,
       created_at AS revised_at, created_by_member_id AS revised_by_member_id,
       residual_likelihood, residual_impact, annex_a_codes,
       likelihood_score, impact_score, residual_likelihood_score, residual_impact_score, scenarios
FROM program_risks
UNION ALL
SELECT workspace_id, risk_id, revision, title, risk_statement, owner_member_id,
       likelihood, impact, treatment_strategy, treatment_rationale, revised_at, revised_by_member_id,
       residual_likelihood, residual_impact, annex_a_codes,
       likelihood_score, impact_score, residual_likelihood_score, residual_impact_score, scenarios
FROM program_risk_revisions;
