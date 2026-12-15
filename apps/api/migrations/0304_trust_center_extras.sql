-- Trust Center extras: a contact address and privacy notice link, the organisation's own links,
-- a public status and certificate per framework, and work domains whose access requests are
-- approved on arrival.

ALTER TABLE trust_center_settings
    ADD COLUMN contact_email text CHECK (length(contact_email) BETWEEN 3 AND 254),
    ADD COLUMN privacy_url text CHECK (length(privacy_url) BETWEEN 9 AND 2000 AND privacy_url ~ '^https://'),
    ADD COLUMN auto_approve_domains text[] NOT NULL DEFAULT '{}' CHECK (
        array_position(auto_approve_domains, NULL) IS NULL
    );

-- Links the organisation lists on its Trust Center (a status page, a security policy), in order.
CREATE TABLE trust_center_links (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    position integer NOT NULL CHECK (position >= 0),
    label text NOT NULL CHECK (length(label) BETWEEN 1 AND 160),
    url text NOT NULL CHECK (length(url) BETWEEN 9 AND 2000 AND url ~ '^https://'),
    PRIMARY KEY (workspace_id, position)
);

-- What the public page says about one framework: the status the organisation states and,
-- optionally, the published document that proves it (a certificate or an attestation report).
-- A framework without a row is listed by name only.
CREATE TABLE trust_center_frameworks (
    workspace_id text NOT NULL,
    pack_id bigint NOT NULL,
    status text CHECK (status IN ('in_progress', 'compliant')),
    certificate_publication_id text,
    PRIMARY KEY (workspace_id, pack_id),
    FOREIGN KEY (workspace_id, pack_id) REFERENCES framework_packs (workspace_id, id),
    FOREIGN KEY (workspace_id, certificate_publication_id)
        REFERENCES trust_center_documents (workspace_id, id),
    CHECK (num_nonnulls(status, certificate_publication_id) > 0)
);

-- A request from an address at one of the approved domains is approved on arrival and its link
-- emailed; no member decides it, so the domain stands where the approver would.
ALTER TABLE trust_center_access_requests
    ADD COLUMN auto_approved_domain text CHECK (length(auto_approved_domain) BETWEEN 1 AND 253);

ALTER TABLE trust_center_access_requests DROP CONSTRAINT trust_center_access_requests_check;
ALTER TABLE trust_center_access_requests ADD CONSTRAINT trust_center_access_requests_check CHECK (
    CASE status
    WHEN 'pending' THEN num_nonnulls(decided_by_member_id, decided_at, decline_reason,
        expires_at, token_digest, link_issued_at, nda_version, nda_accepted_at,
        auto_approved_domain) = 0
    WHEN 'declined' THEN num_nonnulls(decided_by_member_id, decided_at) = 2
        AND num_nonnulls(expires_at, token_digest, link_issued_at, nda_version,
            nda_accepted_at, auto_approved_domain) = 0
    ELSE num_nonnulls(decided_at, expires_at, token_digest, link_issued_at) = 4
        AND num_nonnulls(decided_by_member_id, auto_approved_domain) = 1
        AND decline_reason IS NULL
    END
);
