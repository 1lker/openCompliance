ALTER TABLE vendor_revisions
    ADD COLUMN contacts jsonb NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(contacts) = 'array' AND jsonb_array_length(contacts) <= 50),
    ADD COLUMN inherent_risk_score smallint CHECK (inherent_risk_score BETWEEN 0 AND 100),
    ADD COLUMN residual_risk_score smallint CHECK (residual_risk_score BETWEEN 0 AND 100);

-- Existing rows now have empty lists. For future inserts, distinguish a writer
-- omitting these columns (bulk owner reassignment) from an explicit empty list.
ALTER TABLE vendor_revisions ALTER COLUMN contacts DROP DEFAULT;

CREATE FUNCTION inherit_vendor_contacts_and_scores() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.revision > 1 THEN
        SELECT contacts, inherent_risk_score, residual_risk_score
        INTO NEW.contacts, NEW.inherent_risk_score, NEW.residual_risk_score
        FROM vendor_revisions
        WHERE workspace_id = NEW.workspace_id AND vendor_id = NEW.vendor_id
          AND revision = NEW.revision - 1;
    END IF;
    NEW.contacts := COALESCE(NEW.contacts, '[]'::jsonb);
    RETURN NEW;
END;
$$;

CREATE TRIGGER inherit_vendor_contacts_and_scores
    BEFORE INSERT ON vendor_revisions
    FOR EACH ROW WHEN (NEW.contacts IS NULL)
    EXECUTE FUNCTION inherit_vendor_contacts_and_scores();

CREATE OR REPLACE VIEW vendor_current AS
SELECT DISTINCT ON (workspace_id, vendor_id) *
FROM vendor_revisions
ORDER BY workspace_id, vendor_id, revision DESC;
