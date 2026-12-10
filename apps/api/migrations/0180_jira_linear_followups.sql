-- Part 1 (IAN-599): Overlapping test settings are a distinct reason coverage is not complete,
-- separate from unset settings (`setting_not_set`).
-- Existing records keep their recorded coverage reasons unchanged.
ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_coverage_reasons_check;
ALTER TABLE connector_check_records ADD CHECK (coverage_reasons <@ ARRAY[
    'missing_permission', 'pagination_gap', 'rate_limit', 'source_unavailable', 'out_of_licence',
    'unconfirmed_roster', 'setting_not_set', 'overlapping_settings'
]::text[]);

-- Part 2 (IAN-594): Store the separate access-request approval check ID alongside each Jira and
-- Linear run so change-approval and access-request-approval checks record and replay independently
-- while remaining backwards-compatible with historical runs (NULL).
ALTER TABLE jira_runs
    ADD COLUMN access_request_check_id text;

ALTER TABLE linear_runs
    ADD COLUMN access_request_check_id text;
