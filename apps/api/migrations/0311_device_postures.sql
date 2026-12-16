-- What each device connector reported about the devices of its roster: the assigned user, stored
-- only as the SHA-256 of their lowercased email, and each device's disk encryption as the
-- connector's own check decided it, with OS version and last check-in. A device the connector does
-- not decide is null and never counts as met.
ALTER TABLE device_rosters
    ADD COLUMN postures jsonb NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(postures) = 'array');
