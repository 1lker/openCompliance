-- Treatment control unlinking keeps history (who, when, request ID) while letting a control be
-- linked again later on the same risk revision.
ALTER TABLE risk_treatment_controls
    ADD COLUMN unlinked_at timestamptz,
    ADD COLUMN unlinked_by_member_id text,
    ADD COLUMN unlink_request_id text,
    ADD CONSTRAINT risk_treatment_controls_unlink_actor_request_key
        UNIQUE (workspace_id, unlinked_by_member_id, unlink_request_id),
    ADD CONSTRAINT risk_treatment_controls_unlink_columns_check
        CHECK (num_nonnulls(unlinked_at, unlinked_by_member_id, unlink_request_id) IN (0, 3)),
    ADD CONSTRAINT risk_treatment_controls_unlinked_after_linked_check
        CHECK (unlinked_at >= linked_at);

DO $$
DECLARE name text;
BEGIN
    SELECT conname INTO STRICT name FROM pg_constraint
    WHERE conrelid = 'risk_treatment_controls'::regclass AND contype = 'u'
      AND pg_get_constraintdef(oid) = 'UNIQUE (workspace_id, risk_id, risk_revision, control_id, control_revision)';
    EXECUTE format('ALTER TABLE risk_treatment_controls DROP CONSTRAINT %I', name);
END $$;

CREATE UNIQUE INDEX risk_treatment_controls_current
    ON risk_treatment_controls (workspace_id, risk_id, risk_revision, control_id, control_revision)
    WHERE unlinked_at IS NULL;

-- Risk owner's separate acceptance of a risk revision's residual risk (ISO/IEC 27001:2022 6.1.3 f).
-- Reassessing the risk starts a new revision that has not yet been accepted by its owner.
CREATE TABLE program_risk_owner_acceptances (
    workspace_id text NOT NULL,
    risk_id bigint NOT NULL,
    risk_revision integer NOT NULL CHECK (risk_revision > 0),
    -- Revision 1 is held by the risk's original record.
    later_risk_revision integer GENERATED ALWAYS AS (NULLIF(risk_revision, 1)) STORED,
    accepted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    accepted_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, risk_id, risk_revision),
    UNIQUE (workspace_id, accepted_by_member_id, request_id),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id),
    FOREIGN KEY (workspace_id, risk_id, later_risk_revision)
        REFERENCES program_risk_revisions (workspace_id, risk_id, revision)
);

-- Structured reason codes for check exception proposals, matching risk acceptance reason codes.
-- Nullable so proposals recorded before this migration keep reading cleanly.
ALTER TABLE check_exception_proposals
    ADD COLUMN reason_code text CHECK (reason_code IN (
        'RESIDUAL_RISK_WITHIN_APPETITE',
        'PROPORTIONALITY_COST_VS_IMPACT',
        'SHARED_CLOUD_PLATFORM_LIMITATION',
        'INSURED_OR_CONTRACTUALLY_CAPPED'
    ));
