-- Allow the proposer of a pending risk acceptance to withdraw it before a decision is recorded,
-- keeping who withdrew it and when on the acceptance record (IAN-700).
ALTER TABLE program_risk_acceptances
    ADD COLUMN withdrawn_at timestamptz,
    ADD COLUMN withdrawn_by_member_id text,
    ADD COLUMN withdraw_request_id text,
    ADD CONSTRAINT program_risk_acceptances_withdraw_actor_request_key
        UNIQUE (workspace_id, withdrawn_by_member_id, withdraw_request_id),
    ADD CONSTRAINT program_risk_acceptances_withdraw_columns_check
        CHECK (num_nonnulls(withdrawn_at, withdrawn_by_member_id, withdraw_request_id) IN (0, 3)),
    ADD CONSTRAINT program_risk_acceptances_withdrawn_after_proposed_check
        CHECK (withdrawn_at >= proposed_at),
    ADD CONSTRAINT program_risk_acceptances_withdrawn_by_proposer_check
        CHECK (withdrawn_by_member_id IS NULL OR withdrawn_by_member_id = proposed_by_member_id);
