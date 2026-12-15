-- What each device connector reported about the devices of its roster: the assigned user, stored
-- only as the SHA-256 of their lowercased email, and the security settings the device manager
-- states (disk encryption, firewall, screen lock, antivirus, OS version, last check-in). A setting
-- the connector does not report is null and never counts as met. An incomplete roster keeps the
-- postures of its last complete read, as it keeps its devices.
ALTER TABLE device_rosters
    ADD COLUMN postures jsonb NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(postures) = 'array');
