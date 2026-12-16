-- Trust Center branding, questions and answers, and the confidentiality terms on the grant:
-- an accent the public page takes and a favicon it shows; questions and answers the organisation
-- writes; addresses and work domains whose grants skip the terms; a PDF record of each
-- acceptance kept on the grant it opened; and a custom domain proved through DNS.

ALTER TABLE trust_center_settings
    -- One of the app's accent palettes; null keeps the neutral page.
    ADD COLUMN brand_accent text CHECK (
        brand_accent IN ('blue', 'violet', 'teal', 'cyan', 'pink', 'orange', 'amber')
    ),
    -- A PNG or ICO file, checked by its signature, not by what the browser claimed.
    ADD COLUMN favicon bytea CHECK (octet_length(favicon) BETWEEN 1 AND 32768),
    ADD COLUMN favicon_content_type text CHECK (
        favicon_content_type IN ('image/png', 'image/x-icon')
    ),
    -- Lowercase addresses and work domains whose grants open without the terms.
    ADD COLUMN nda_exempt text[] NOT NULL DEFAULT '{}' CHECK (
        array_position(nda_exempt, NULL) IS NULL AND cardinality(nda_exempt) <= 200
    ),
    ADD CHECK (num_nonnulls(favicon, favicon_content_type) IN (0, 2));

-- Questions and answers the public page lists, in order.
CREATE TABLE trust_center_faqs (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    position integer NOT NULL CHECK (position >= 0 AND position < 100),
    question text NOT NULL CHECK (length(question) BETWEEN 1 AND 300),
    answer text NOT NULL CHECK (length(answer) BETWEEN 1 AND 4000),
    PRIMARY KEY (workspace_id, position)
);

ALTER TABLE trust_center_access_requests
    -- The address or work domain that let the grant skip the terms in force at approval.
    ADD COLUMN nda_exempt_match text CHECK (length(nda_exempt_match) BETWEEN 1 AND 254),
    -- The signed record of the acceptance, written in the same statement as the acceptance.
    ADD COLUMN nda_pdf bytea CHECK (octet_length(nda_pdf) BETWEEN 1 AND 262144),
    ADD CHECK (nda_exempt_match IS NULL OR (status IN ('approved', 'revoked') AND nda_version IS NULL)),
    ADD CHECK (nda_pdf IS NULL OR nda_accepted_at IS NOT NULL);

-- A domain of the organisation's own for the public page, proved by a TXT record that names a
-- random token. A new domain gets a new token and starts unproved.
ALTER TABLE trust_center_settings
    ADD COLUMN custom_domain text CHECK (length(custom_domain) BETWEEN 4 AND 253),
    ADD COLUMN custom_domain_token text CHECK (custom_domain_token ~ '^[0-9a-f]{64}$'),
    ADD COLUMN custom_domain_verified_at timestamptz,
    ADD COLUMN custom_domain_checked_at timestamptz,
    -- The alias the domain pointed at in the last check; null when it is not an alias.
    ADD COLUMN custom_domain_alias text CHECK (length(custom_domain_alias) BETWEEN 1 AND 253),
    ADD CHECK ((custom_domain IS NULL) = (custom_domain_token IS NULL)),
    ADD CHECK (custom_domain IS NOT NULL OR num_nonnulls(custom_domain_verified_at,
        custom_domain_checked_at, custom_domain_alias) = 0),
    ADD CHECK (custom_domain_verified_at IS NULL OR custom_domain_checked_at IS NOT NULL);

-- One workspace per verified domain. Naming a domain proves nothing, so it holds nothing: a
-- workspace that names someone else's domain cannot keep its owner from verifying it.
CREATE UNIQUE INDEX trust_center_settings_custom_domain
    ON trust_center_settings (lower(custom_domain)) WHERE custom_domain_verified_at IS NOT NULL;
