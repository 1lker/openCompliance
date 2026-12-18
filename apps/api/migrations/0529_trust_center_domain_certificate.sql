-- How the installed server's own request for the custom domain's certificate went: null until
-- it reports, 'ready', 'address' (the domain does not resolve to the server) or 'issuer' (the
-- certificate authority refused). Only a verified domain has a report.
ALTER TABLE trust_center_settings
    ADD COLUMN custom_domain_certificate text
        CHECK (custom_domain_certificate IN ('ready', 'address', 'issuer')),
    ADD COLUMN custom_domain_certificate_at timestamptz,
    ADD CHECK ((custom_domain_certificate IS NULL) = (custom_domain_certificate_at IS NULL)),
    ADD CHECK (custom_domain_certificate IS NULL OR custom_domain_verified_at IS NOT NULL);
