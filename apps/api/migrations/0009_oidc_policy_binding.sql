CREATE TABLE oidc_session_policy (
    id boolean PRIMARY KEY CHECK (id),
    fingerprint bytea,
    generation bigint NOT NULL CHECK (generation > 0)
);

ALTER TABLE sessions ADD COLUMN oidc_generation bigint;
DELETE FROM sessions WHERE authentication_method = 'oidc';
ALTER TABLE sessions ADD CHECK (
    (authentication_method = 'preview' AND oidc_generation IS NULL)
    OR (authentication_method = 'oidc' AND oidc_generation IS NOT NULL AND oidc_generation > 0)
);

LOCK TABLE oidc_login_attempts IN ACCESS EXCLUSIVE MODE;
DELETE FROM oidc_login_attempts;
ALTER TABLE oidc_login_attempts
    ADD COLUMN browser_digest bytea NOT NULL CHECK (octet_length(browser_digest) = 32),
    ADD COLUMN oidc_generation bigint NOT NULL CHECK (oidc_generation > 0),
    ADD COLUMN previous_session_digest bytea CHECK (octet_length(previous_session_digest) = 32);
