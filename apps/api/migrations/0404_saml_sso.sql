CREATE TABLE workspace_saml (
    workspace_id text PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
    revision text NOT NULL,
    metadata_xml text NOT NULL,
    email_attribute text NOT NULL,
    name_attribute text NOT NULL,
    domains text[] NOT NULL,
    enforced boolean NOT NULL,
    allow_idp_initiated boolean NOT NULL DEFAULT false,
    tested_at timestamptz,
    recovery_member text NOT NULL,
    CHECK (cardinality(domains) > 0 AND (NOT enforced OR tested_at IS NOT NULL))
);

CREATE TABLE saml_requests (
    request_id text PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspace_saml ON DELETE CASCADE,
    revision text NOT NULL,
    browser_digest bytea NOT NULL,
    previous_session_digest bytea CHECK (octet_length(previous_session_digest) = 32),
    test_member text,
    return_to text,
    expires_at timestamptz NOT NULL DEFAULT (statement_timestamp() + interval '5 minutes')
);
CREATE INDEX saml_requests_expiry ON saml_requests(expires_at);

CREATE TABLE saml_assertions (
    workspace_id text NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    assertion_digest bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (workspace_id, assertion_digest)
);
CREATE INDEX saml_assertions_expiry ON saml_assertions(expires_at);

ALTER TABLE sessions ADD COLUMN saml_revision text;
-- Preserve the existing constraints on both older session types.
DO $$
DECLARE c record;
BEGIN
    FOR c IN SELECT conname, pg_get_expr(conbin, conrelid) AS rule FROM pg_constraint
        WHERE conrelid = 'sessions'::regclass AND contype = 'c'
        AND pg_get_expr(conbin, conrelid) LIKE '%authentication_method%'
    LOOP
        EXECUTE format('ALTER TABLE sessions DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK (
            ((%s) AND saml_revision IS NULL) OR (authentication_method = ''saml'' AND saml_revision IS NOT NULL
            AND identity_issuer IS NULL AND identity_subject IS NULL AND identity_acr IS NULL AND oidc_generation IS NULL))',
            c.conname, c.conname, c.rule);
    END LOOP;
    FOR c IN SELECT conrelid::regclass AS tbl, conname, pg_get_expr(conbin, conrelid) AS rule FROM pg_constraint
        WHERE (conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check')
           OR (conrelid = 'in_app_notifications'::regclass AND conname = 'in_app_notifications_event_kind_check')
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK ((%s) OR %s)',
            c.tbl, c.conname, c.conname, c.rule,
            CASE WHEN c.tbl = 'access_events'::regclass THEN 'kind IN (''break_glass_sign_in'', ''saml_settings_changed'')'
                 ELSE 'event_kind = ''break_glass_sign_in''' END);
    END LOOP;
END $$;

CREATE FUNCTION saml_domain_matches(email text, domains text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT NULLIF(btrim(email), '') IS NULL OR COALESCE(lower(reverse(split_part(reverse(btrim(email)), '@', 1))) = ANY(domains), false)
$$;
