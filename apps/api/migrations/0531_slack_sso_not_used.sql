-- An operator's confirmation that nobody signs in to the Slack workspace through SSO. Slack shows
-- SSO sign-in only on the Enterprise path; with this confirmed, a member whose two-factor
-- authentication is off fails the two-factor tests on every other plan.
ALTER TABLE slack_connections ADD COLUMN sso_not_used boolean NOT NULL DEFAULT false;
ALTER TABLE slack_install_states ADD COLUMN sso_not_used boolean NOT NULL DEFAULT false;
