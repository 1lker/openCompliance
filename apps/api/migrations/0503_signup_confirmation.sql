-- Separate receipt of the single-use confirmation from processing it. No public response
-- waits for a membership lookup, an approval decision or invitation delivery.
ALTER TABLE company_signup_requests
    ADD COLUMN requires_approval boolean NOT NULL DEFAULT true,
    ADD COLUMN verified_at timestamptz,
    ADD COLUMN retry_at timestamptz NOT NULL DEFAULT statement_timestamp();
CREATE INDEX company_signup_work ON company_signup_requests(retry_at)
    WHERE verified_at IS NOT NULL AND confirmed_at IS NULL;

-- A repeat application is an operator decision. Do not reserve a mailbox or display name.
DROP INDEX company_signup_confirmed_email;
ALTER TABLE company_signup_requests
    ADD COLUMN possible_duplicate boolean NOT NULL DEFAULT false,
    ADD COLUMN notice_pending boolean NOT NULL DEFAULT false;
CREATE INDEX company_signup_confirmed_mailbox ON company_signup_requests(lower(email))
    WHERE confirmed_at IS NOT NULL;
CREATE INDEX company_signup_queue ON company_signup_requests(confirmed_at,id)
    WHERE confirmed_at IS NOT NULL;
CREATE INDEX signup_admin_contact ON workspace_member_profiles(lower(btrim(contact_email)))
    WHERE deactivated_at IS NULL;

-- One anonymous timestamp per reserved send, shared across API processes and restarts.
CREATE TABLE signup_confirmation_mail (reserved_at timestamptz NOT NULL DEFAULT statement_timestamp());
CREATE INDEX signup_confirmation_mail_window ON signup_confirmation_mail(reserved_at);

-- The mailbox a company registered with, and the administrator invited there. Written once
-- when a confirmed request creates the workspace. Any administrator can edit the member
-- directory, so only this address may withhold a later registration.
ALTER TABLE workspaces ADD COLUMN signup_email text, ADD COLUMN signup_member_id text;
CREATE INDEX workspace_signup_mailbox ON workspaces(lower(signup_email)) WHERE signup_email IS NOT NULL;
