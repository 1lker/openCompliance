-- A recorded vendor whose access has to be closed for one person who left. It is a system tracked by
-- hand that applies to that departure alone, so its confirmations, deadline and overdue work are
-- those of every other system. It keeps the name the vendor had when it was put on the list.
ALTER TABLE offboarding_systems
    ADD COLUMN departure_id bigint,
    ADD COLUMN vendor_id bigint,
    ADD FOREIGN KEY (workspace_id, departure_id)
        REFERENCES policy_directory_person_departures (workspace_id, id),
    ADD FOREIGN KEY (workspace_id, vendor_id) REFERENCES vendors (workspace_id, id),
    ADD CHECK (num_nonnulls(departure_id, vendor_id) IN (0, 2)),
    ADD CHECK (vendor_id IS NULL OR kind = 'system');

-- Only the systems that apply to everybody who leaves share one list of names.
DROP INDEX offboarding_systems_active_name;
CREATE UNIQUE INDEX offboarding_systems_active_name
    ON offboarding_systems (workspace_id, lower(name))
    WHERE archived_at IS NULL AND departure_id IS NULL;

-- One standing entry per leaver and vendor.
CREATE UNIQUE INDEX offboarding_systems_active_vendor
    ON offboarding_systems (workspace_id, departure_id, vendor_id)
    WHERE archived_at IS NULL AND departure_id IS NOT NULL;
