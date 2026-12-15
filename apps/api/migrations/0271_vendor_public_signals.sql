-- The domains an operator lists for a vendor, with the public signals last read for each: its
-- email-domain protection, the TLS its website serves and its security.txt. Only the latest read
-- is kept; it is read again on demand.
CREATE TABLE vendor_signal_domains (
    workspace_id text NOT NULL,
    vendor_id bigint NOT NULL,
    domain text NOT NULL CHECK (domain = lower(domain) AND char_length(domain) BETWEEN 3 AND 253),
    added_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    added_by_member_id text NOT NULL,
    read_at timestamptz,
    signals jsonb CHECK (signals IS NULL OR jsonb_typeof(signals) = 'object'),
    reader_version text,
    PRIMARY KEY (workspace_id, vendor_id, domain),
    FOREIGN KEY (workspace_id, vendor_id) REFERENCES vendors (workspace_id, id),
    CHECK ((read_at IS NULL) = (signals IS NULL) AND (signals IS NULL) = (reader_version IS NULL))
);
