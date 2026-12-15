-- A vendor keeps its contracting legal entity and four links: its website, its trust page, its
-- data processing agreement and its subprocessor list. Each is optional; a vendor picked from the
-- starter catalog starts with the catalog's values, and the operator may change them.
ALTER TABLE vendor_revisions
    ADD COLUMN legal_entity text CHECK (length(legal_entity) BETWEEN 1 AND 160),
    ADD COLUMN website text CHECK (length(website) BETWEEN 1 AND 2000),
    ADD COLUMN trust_page_url text CHECK (length(trust_page_url) BETWEEN 1 AND 2000),
    ADD COLUMN dpa_url text CHECK (length(dpa_url) BETWEEN 1 AND 2000),
    ADD COLUMN subprocessors_url text CHECK (length(subprocessors_url) BETWEEN 1 AND 2000);

-- The view's columns were fixed when it was created; it takes the new columns at its end.
CREATE OR REPLACE VIEW vendor_current AS
SELECT DISTINCT ON (workspace_id, vendor_id) *
FROM vendor_revisions
ORDER BY workspace_id, vendor_id, revision DESC;
