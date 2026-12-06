-- The GitHub App installation each organization-wide GitHub result was read through. The result's
-- target is the account the installation is on; this row says which installation read it, so
-- connector coverage and the GitHub settings report count an organization result only while the
-- deployment's GitHub connection still uses that installation. A result read through an earlier
-- installation stays recorded, but it neither counts nor shows as the current organization.
--
-- Results recorded before this migration have no row: nothing recorded which installation read
-- them, so they count for no installation. The next run of the organization rules, scheduled or
-- Run now, records a result that counts.
CREATE TABLE github_organization_reads (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    installation_id numeric(20, 0) NOT NULL CHECK (installation_id BETWEEN 1 AND 18446744073709551615),
    PRIMARY KEY (workspace_id, check_id),
    FOREIGN KEY (workspace_id, check_id)
        REFERENCES connector_check_records (workspace_id, check_id) ON DELETE CASCADE
);

CREATE INDEX github_organization_reads_installation
    ON github_organization_reads (workspace_id, installation_id);
