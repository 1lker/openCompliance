ALTER TABLE trust_center_settings
    ADD COLUMN public_visible boolean NOT NULL DEFAULT true,
    ADD COLUMN indexing_enabled boolean NOT NULL DEFAULT true;
