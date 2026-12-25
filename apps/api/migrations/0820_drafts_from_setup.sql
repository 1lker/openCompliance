-- The first setup proposes vendors before anyone has said what data they receive, in which role and
-- where. Those three stay open while a vendor is proposed. The tier needs the data shared, and an
-- approved vendor needs all three.
ALTER TABLE vendor_revisions
    ALTER COLUMN data_shared DROP NOT NULL,
    ALTER COLUMN processing_role DROP NOT NULL,
    ALTER COLUMN country DROP NOT NULL,
    ADD CONSTRAINT vendor_revisions_details_check CHECK (
        status NOT IN ('approved', 'in_use')
        OR (data_shared IS NOT NULL AND processing_role IS NOT NULL AND country IS NOT NULL)
    ),
    ADD CONSTRAINT vendor_revisions_tier_data_check CHECK (tier IS NULL OR data_shared IS NOT NULL);

-- Whether the risks of an adoption stay drafts until someone reassesses them. Library version 1 made
-- every adoption a draft; since then only the first setup does, where nobody has looked at the ratings.
ALTER TABLE starter_risk_adoptions ADD COLUMN as_drafts boolean NOT NULL DEFAULT false;
UPDATE starter_risk_adoptions SET as_drafts = true WHERE library_version = 1;
