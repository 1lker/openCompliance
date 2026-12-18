-- SentinelOne joins the providers a connector check, connection health, and the inventory can
-- name.

ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_provider_check;
ALTER TABLE connector_check_records ADD CONSTRAINT connector_check_records_provider_check
    CHECK (provider IN (
        'github', 'google_workspace', 'google_cloud', 'email_domain', 'slack', 'azure',
        'aws', 'entra', 'okta', 'rippling', 'jumpcloud', 'supabase',
        'vercel', 'cloudflare', 'netlify', 'heroku', 'render', 'digitalocean',
        'mongodb_atlas', 'intune', 'jamf_pro', 'kandji', 'azure_devops', 'bitbucket',
        'gitlab', 'crowdstrike_falcon', 'microsoft_defender_endpoint', 'datadog', 'knowbe4', 'onepassword',
        'pagerduty', 'bamboohr', 'deel', 'jira', 'linear', 'snyk',
        'people_joins', 'sophos_central', 'snowflake', 'tenable_vm', 'qualys_vmdr', 'fleet',
        'sentinelone'
    ));
ALTER TABLE connector_health_events DROP CONSTRAINT connector_health_events_provider_check;
ALTER TABLE connector_health_events ADD CONSTRAINT connector_health_events_provider_check
    CHECK (provider IN (
        'github', 'google_workspace', 'google_cloud', 'email_domain', 'slack', 'azure',
        'aws', 'entra', 'okta', 'rippling', 'jumpcloud', 'supabase',
        'vercel', 'cloudflare', 'netlify', 'heroku', 'render', 'digitalocean',
        'mongodb_atlas', 'intune', 'jamf_pro', 'kandji', 'azure_devops', 'bitbucket',
        'gitlab', 'crowdstrike_falcon', 'microsoft_defender_endpoint', 'datadog', 'knowbe4', 'onepassword',
        'pagerduty', 'bamboohr', 'deel', 'jira', 'linear', 'snyk',
        'people_joins', 'sophos_central', 'snowflake', 'tenable_vm', 'qualys_vmdr', 'fleet',
        'sentinelone'
    ));
ALTER TABLE connector_inventory DROP CONSTRAINT connector_inventory_provider_check;
ALTER TABLE connector_inventory ADD CONSTRAINT connector_inventory_provider_check
    CHECK (provider IN (
        'github', 'google_workspace', 'google_cloud', 'azure', 'aws', 'entra',
        'okta', 'rippling', 'jumpcloud', 'supabase', 'vercel', 'cloudflare',
        'netlify', 'heroku', 'render', 'digitalocean', 'mongodb_atlas', 'intune',
        'jamf_pro', 'kandji', 'azure_devops', 'bitbucket', 'gitlab', 'crowdstrike_falcon',
        'microsoft_defender_endpoint', 'datadog', 'knowbe4', 'onepassword', 'pagerduty', 'bamboohr',
        'deel', 'jira', 'linear', 'snyk', 'sophos_central', 'snowflake',
        'tenable_vm', 'qualys_vmdr', 'fleet', 'sentinelone'
    ));

-- The schedule of the SentinelOne agent protection check of a workspace, as an operator saved it,
-- and the lease of the run in progress. No scheduled run starts until an operator enables the
-- schedule.
CREATE TABLE sentinelone_check_schedules (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    interval_hours integer CHECK (interval_hours BETWEEN 1 AND 168),
    enabled boolean NOT NULL DEFAULT false,
    next_due_at timestamptz,
    lease_until timestamptz,
    claim_fence bigint NOT NULL DEFAULT 0,
    updated_by_member_id text,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK ((interval_hours IS NULL) = (next_due_at IS NULL)
       AND (interval_hours IS NULL) = (updated_by_member_id IS NULL)),
    CHECK (interval_hours IS NOT NULL OR NOT enabled)
);
-- One run of the SentinelOne agent protection check: its outcome, the check it recorded, and the
-- receipt that replays offline. The receipt holds no API token.
CREATE TABLE sentinelone_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    scope_id text NOT NULL CHECK (scope_id <> ''),
    trigger text NOT NULL CHECK (trigger IN ('scheduled', 'manual')),
    requested_by_member_id text,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('passed', 'failed', 'insufficient_evidence')),
    complete boolean NOT NULL,
    failure text CHECK (failure IN ('secret_unreadable', 'token_refused', 'unavailable')),
    check_id text NOT NULL,
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    CHECK ((trigger = 'manual') = (requested_by_member_id IS NOT NULL)),
    CHECK (failure IS NULL OR NOT complete)
);
CREATE INDEX sentinelone_runs_latest ON sentinelone_runs (workspace_id, scope_id, id DESC);

-- The SentinelOne run and schedule events join the Activity kinds already allowed.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check FROM pg_constraint
        WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format($check$ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK (
        (%s) OR kind IN (%L, %L))$check$, previous_check,
        'sentinelone_collected', 'sentinelone_schedule_configured');
END $$;
