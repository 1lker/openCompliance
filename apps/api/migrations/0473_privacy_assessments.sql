-- Keep original versions, decisions, signers, digests and retry keys intact.
-- A draft has no signed decision. The legacy endpoints continue to list sign-offs.
ALTER TABLE processing_activity_dpias
    ALTER COLUMN screening_id DROP NOT NULL,
    ALTER COLUMN decision DROP NOT NULL,
    ALTER COLUMN approver_member_id DROP NOT NULL,
    ALTER COLUMN decided_at DROP NOT NULL,
    ALTER COLUMN necessity_and_proportionality DROP NOT NULL,
    ALTER COLUMN measures DROP NOT NULL,
    ADD COLUMN assessment jsonb,
    ADD CONSTRAINT signed_dpia CHECK (decision IS NULL OR
        (screening_id IS NOT NULL AND approver_member_id IS NOT NULL AND decided_at IS NOT NULL
         AND necessity_and_proportionality IS NOT NULL AND measures IS NOT NULL));

CREATE TABLE dpia_additional_activities (
    workspace_id text NOT NULL,
    dpia_id bigint NOT NULL,
    activity_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, dpia_id, activity_id),
    FOREIGN KEY (workspace_id, dpia_id) REFERENCES processing_activity_dpias (workspace_id,id),
    FOREIGN KEY (workspace_id, activity_id) REFERENCES processing_activities (workspace_id,id)
);

ALTER TABLE vendor_transfer_assessments
    ADD UNIQUE (workspace_id,id),
    ADD COLUMN activity_id bigint,
    ADD COLUMN previous_id bigint,
    ADD COLUMN assessment jsonb,
    ALTER COLUMN decision DROP NOT NULL,
    ALTER COLUMN risks DROP NOT NULL,
    ALTER COLUMN safeguards DROP NOT NULL,
    ALTER COLUMN residual_risk DROP NOT NULL,
    ADD UNIQUE (workspace_id,previous_id),
    ADD FOREIGN KEY (workspace_id,activity_id) REFERENCES processing_activities (workspace_id,id),
    ADD FOREIGN KEY (workspace_id,vendor_id,previous_id) REFERENCES vendor_transfer_assessments (workspace_id,vendor_id,id);

CREATE TABLE audit_engagement_assessments (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    dpia_id bigint,
    transfer_id bigint,
    selected_by text NOT NULL,
    selected_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK (num_nonnulls(dpia_id, transfer_id) = 1),
    UNIQUE (workspace_id, engagement_id, dpia_id),
    UNIQUE (workspace_id, engagement_id, transfer_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id,id),
    FOREIGN KEY (workspace_id, dpia_id) REFERENCES processing_activity_dpias (workspace_id,id),
    FOREIGN KEY (workspace_id, transfer_id) REFERENCES vendor_transfer_assessments (workspace_id,id)
);

-- Project old records without inventing missing dates, measures, ratings or approvals.
-- This also covers subsequent writes by older clients.
CREATE VIEW privacy_assessment_versions AS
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
              AND n.version>d.version) AS superseded
FROM processing_activity_dpias d
UNION ALL
SELECT t.workspace_id,'transfer',t.id,t.recorded_at,t.activity_id,t.vendor_id,t.vendor_revision,NULL,
       t.assessment IS NULL,
       COALESCE(t.assessment,jsonb_build_object(
           'description',t.description,'destination',t.destination,'mechanism',t.mechanism,
           'law',t.risks,'measures',t.safeguards,'residualRisk',t.residual_risk,
           'outcome',t.decision,'ownerId',t.recorded_by_member_id,'status','needs_update'
       )),
       EXISTS(SELECT FROM vendor_transfer_assessments n WHERE (n.workspace_id,n.previous_id)=(t.workspace_id,t.id))
FROM vendor_transfer_assessments t;
