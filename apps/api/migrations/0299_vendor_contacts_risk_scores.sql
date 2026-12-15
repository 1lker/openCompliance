-- Only opaque IDs live in the immutable history. Deletion of a people record
-- deliberately leaves its ID unresolved in every revision that referred to it.
CREATE TABLE vendor_contacts (
    workspace_id text NOT NULL,
    vendor_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    details jsonb NOT NULL CHECK (jsonb_typeof(details) = 'object'),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    -- Null while listed on an open vendor. This anchor survives rule changes.
    inactive_at timestamptz,
    retention_due_at timestamptz CHECK (inactive_at IS NOT NULL OR retention_due_at IS NULL),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, vendor_id) REFERENCES vendors (workspace_id, id)
);
CREATE INDEX vendor_contacts_vendor ON vendor_contacts (workspace_id, vendor_id);
CREATE INDEX vendor_contacts_retention_due ON vendor_contacts (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

ALTER TABLE vendor_revisions
    ADD COLUMN contact_ids bigint[] NOT NULL DEFAULT '{}'
        CHECK (cardinality(contact_ids) <= 50),
    ADD COLUMN inherent_risk risk_level,
    ADD COLUMN residual_risk risk_level,
    ADD CONSTRAINT vendor_risk_order CHECK (
        residual_risk IS NULL OR (inherent_risk IS NOT NULL AND residual_risk <= inherent_risk)
    );

-- A writer omitting the columns inherits them. An explicit empty array clears.
ALTER TABLE vendor_revisions ALTER COLUMN contact_ids DROP DEFAULT;

CREATE FUNCTION inherit_vendor_contacts_and_risks() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.revision > 1 THEN
        SELECT contact_ids, inherent_risk, residual_risk
        INTO STRICT NEW.contact_ids, NEW.inherent_risk, NEW.residual_risk
        FROM vendor_revisions
        WHERE workspace_id = NEW.workspace_id AND vendor_id = NEW.vendor_id
          AND revision = NEW.revision - 1;
    ELSE
        NEW.contact_ids := '{}';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER inherit_vendor_contacts_and_risks
    BEFORE INSERT ON vendor_revisions
    FOR EACH ROW WHEN (NEW.contact_ids IS NULL)
    EXECUTE FUNCTION inherit_vendor_contacts_and_risks();

CREATE OR REPLACE VIEW vendor_current AS
SELECT DISTINCT ON (workspace_id, vendor_id) *
FROM vendor_revisions
ORDER BY workspace_id, vendor_id, revision DESC;
