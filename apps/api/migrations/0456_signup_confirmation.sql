-- Separate receipt of the single-use confirmation from processing it. No public response
-- waits for a membership lookup, an approval decision or invitation delivery.
ALTER TABLE company_signup_requests
    ADD COLUMN requires_approval boolean NOT NULL DEFAULT true,
    ADD COLUMN verified_at timestamptz,
    ADD COLUMN retry_at timestamptz NOT NULL DEFAULT statement_timestamp();
CREATE INDEX company_signup_work ON company_signup_requests(retry_at)
    WHERE verified_at IS NOT NULL AND confirmed_at IS NULL;
