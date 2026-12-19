-- No people roster yet is its own reason a leaver test could not be judged, separate from
-- `source_unavailable`: the connector read its own source, and no HR system has shared a people
-- roster with the workspace. Existing records keep their recorded coverage reasons unchanged.
ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_coverage_reasons_check;
ALTER TABLE connector_check_records ADD CHECK (coverage_reasons <@ ARRAY[
    'missing_permission', 'pagination_gap', 'rate_limit', 'source_unavailable', 'out_of_licence',
    'unconfirmed_roster', 'setting_not_set', 'overlapping_settings', 'no_people_roster'
]::text[]);
