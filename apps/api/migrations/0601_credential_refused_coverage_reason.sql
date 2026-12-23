-- A source that refused the saved credential has its own reason, separate from
-- `source_unavailable`: the source answered, and a current key or token is what helps. Existing
-- records keep their recorded coverage reasons unchanged.
ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_coverage_reasons_check;
ALTER TABLE connector_check_records ADD CHECK (coverage_reasons <@ ARRAY[
    'missing_permission', 'pagination_gap', 'rate_limit', 'source_unavailable', 'out_of_licence',
    'unconfirmed_roster', 'setting_not_set', 'overlapping_settings', 'no_people_roster',
    'not_stated', 'not_in_use', 'too_early', 'contradictory', 'credential_refused'
]::text[]);
-- A connection's health names the same reason when the credential is refused in the middle of a run.
ALTER TABLE connector_health_events DROP CONSTRAINT connector_health_events_reason_check;
ALTER TABLE connector_health_events ADD CONSTRAINT connector_health_events_reason_check CHECK (reason IN (
    'missing_permission', 'pagination_gap', 'rate_limit', 'source_unavailable', 'out_of_licence',
    'credential_refused'
));
