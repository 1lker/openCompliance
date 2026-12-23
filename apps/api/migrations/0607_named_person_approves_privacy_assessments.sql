-- The person named as approver of a DPIA, a transfer assessment or a DPIA screening approves it from
-- their own account. A version that waits for them carries no decision; approving it adds a version
-- recorded by the approver, which keeps who submitted it and when.

ALTER TABLE processing_activity_dpias
    ADD COLUMN awaiting_approval boolean NOT NULL DEFAULT false,
    ADD COLUMN submitted_by_member_id text,
    ADD COLUMN submitted_at timestamptz CHECK ((submitted_at IS NULL) = (submitted_by_member_id IS NULL)),
    ADD CONSTRAINT dpia_awaits_decision CHECK (
        NOT awaiting_approval OR (decision IS NULL AND assessment->>'approverId' IS NOT NULL)),
    DROP CONSTRAINT processing_activity_dpias_approver_check;

ALTER TABLE vendor_transfer_assessments
    ADD COLUMN awaiting_approval boolean NOT NULL DEFAULT false,
    ADD COLUMN submitted_by_member_id text,
    ADD COLUMN submitted_at timestamptz CHECK ((submitted_at IS NULL) = (submitted_by_member_id IS NULL)),
    ADD CONSTRAINT transfer_awaits_decision CHECK (
        NOT awaiting_approval OR (decision IS NULL AND assessment->>'approverId' IS NOT NULL));

ALTER TABLE processing_activity_dpia_screenings
    ADD COLUMN awaiting_approval boolean NOT NULL DEFAULT false,
    ADD COLUMN submitted_by_member_id text,
    ADD COLUMN submitted_at timestamptz CHECK ((submitted_at IS NULL) = (submitted_by_member_id IS NULL)),
    DROP CONSTRAINT processing_activity_dpia_screenings_approver_check;

-- NOT VALID keeps the decisions recorded before this migration, where the recorder only named the
-- approver. Every new decision is recorded by its approver: alone in a workspace with one approver, or
-- on what somebody else submitted.
ALTER TABLE processing_activity_dpias
    ADD CONSTRAINT processing_activity_dpias_approver_check CHECK (
        decision IS NULL OR (
            approver_member_id = recorded_by_member_id
            AND CASE WHEN single_operator THEN submitted_by_member_id IS NULL
                     ELSE COALESCE(submitted_by_member_id <> approver_member_id, false) END)
    ) NOT VALID;

ALTER TABLE processing_activity_dpia_screenings
    ADD CONSTRAINT processing_activity_dpia_screenings_approver_check CHECK (
        CASE WHEN awaiting_approval
                 THEN outcome = 'not_required' AND NOT single_operator
                      AND COALESCE(approver_member_id <> screened_by_member_id, false)
             WHEN approver_member_id IS NULL THEN NOT single_operator
             ELSE approver_member_id = screened_by_member_id
                  AND CASE WHEN single_operator THEN submitted_by_member_id IS NULL
                           ELSE COALESCE(submitted_by_member_id <> approver_member_id, false) END
        END
    ) NOT VALID;

CREATE OR REPLACE VIEW privacy_assessment_versions AS
SELECT d.workspace_id, 'dpia'::text AS kind, d.id, d.recorded_at,
       d.activity_id, NULL::bigint AS vendor_id, d.version, d.screening_id,
       d.assessment IS NULL AS legacy,
       COALESCE(d.assessment, jsonb_build_object(
          'description',d.description,'necessity',d.necessity_and_proportionality,
          'measures',d.measures,'residualRisk',d.residual_risk,'dpoAdvice',d.dpo_advice,
          'outcome',d.decision,'approverId',d.approver_member_id,'singleOperator',d.single_operator,
          'ownerId',d.recorded_by_member_id,
          'status',CASE WHEN d.decision IN ('approved','approved_with_measures') THEN 'approved' ELSE 'needs_update' END,
          'approvalDate',CASE WHEN d.decision IN ('approved','approved_with_measures') THEN (d.decided_at AT TIME ZONE 'UTC')::date END,
          'riskIds',ARRAY(SELECT risk_id::text FROM processing_activity_dpia_risks r
                          WHERE (r.workspace_id,r.dpia_id)=(d.workspace_id,d.id) ORDER BY risk_id)
       )) AS fields,
       EXISTS(SELECT FROM processing_activity_dpias n WHERE (n.workspace_id,n.activity_id)=(d.workspace_id,d.activity_id)
              AND n.version>d.version) AS superseded,
       d.recorded_by_member_id, d.submitted_by_member_id, d.submitted_at,
       -- A DPIA answers one screening: once the activity is screened again, nobody can approve it.
       d.awaiting_approval AND COALESCE(d.screening_id = (
           SELECT CASE WHEN s.outcome='required' THEN s.id END
           FROM processing_activity_dpia_screenings s
           WHERE (s.workspace_id,s.activity_id)=(d.workspace_id,d.activity_id) AND NOT s.awaiting_approval
           ORDER BY s.id DESC LIMIT 1), false) AS awaiting_approval
FROM processing_activity_dpias d
UNION ALL
SELECT t.workspace_id,'transfer',t.id,t.recorded_at,t.activity_id,t.vendor_id,t.vendor_revision,NULL,
       t.assessment IS NULL,
       COALESCE(t.assessment,jsonb_build_object(
           'description',t.description,'destination',t.destination,'mechanism',t.mechanism,
           'law',t.risks,'measures',t.safeguards,'residualRisk',t.residual_risk,
           'outcome',t.decision,'ownerId',t.recorded_by_member_id,'status','needs_update'
       )),
       EXISTS(SELECT FROM vendor_transfer_assessments n WHERE (n.workspace_id,n.previous_id)=(t.workspace_id,t.id)),
       t.recorded_by_member_id, t.submitted_by_member_id, t.submitted_at, t.awaiting_approval
FROM vendor_transfer_assessments t;
