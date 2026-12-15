-- A vendor keeps a security page link alongside its trust page and, when created from the starter
-- catalog, the catalog vendor ID it came from so a renamed vendor is still recognised. The catalog
-- ID index is non-unique so an offboarded vendor can be added again.
ALTER TABLE vendor_revisions
    ADD COLUMN security_page_url text CHECK (length(security_page_url) BETWEEN 1 AND 2000);

-- The view's columns were fixed when it was created; it takes the new column at its end.
CREATE OR REPLACE VIEW vendor_current AS
SELECT DISTINCT ON (workspace_id, vendor_id) *
FROM vendor_revisions
ORDER BY workspace_id, vendor_id, revision DESC;

ALTER TABLE vendors
    ADD COLUMN catalog_vendor_id text CHECK (
        length(catalog_vendor_id) BETWEEN 1 AND 160
        AND catalog_vendor_id ~ '^[a-z0-9]+(-[a-z0-9]+)*$'
    );

CREATE INDEX vendors_catalog_vendor
    ON vendors (workspace_id, catalog_vendor_id)
    WHERE catalog_vendor_id IS NOT NULL;
