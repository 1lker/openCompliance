//! Read-only database queries backing operational Prometheus metrics.
//!
//! Every query aggregates across non-demo workspaces without returning workspace IDs, user
//! identifiers, tokens, or evidence text, so no dynamic or sensitive value can ever reach a
//! metrics label.

use sqlx::{FromRow, PgConnection};

use crate::{access::DEMO_WORKSPACE, connector_contract::Provider};

/// Raw per-connector row returned by the aggregated connector metrics query.
#[derive(FromRow)]
struct ConnectorRow {
    provider: String,
    scheduler_lag_seconds: f64,
    last_complete_epoch: f64,
    failed_runs: i64,
    due_schedules: i64,
}

/// Aggregated operational metrics for one connector provider across non-demo workspaces.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ConnectorSnapshot {
    pub provider: Provider,
    pub scheduler_lag_seconds: f64,
    pub last_complete_collection_timestamp_seconds: f64,
    pub failed_runs_total: u64,
    pub due_schedules: u64,
}

/// Aggregated notification failures and due background-work counts across non-demo workspaces.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, FromRow)]
pub struct NotificationAndAlertCounts {
    pub failed_email: i64,
    pub failed_webhook: i64,
    pub failed_slack: i64,
    pub failed_teams: i64,
    pub due_notifications: i64,
    pub undelivered_alerts: i64,
}

/// Every connector provider in deterministic catalog order.
pub const ALL_PROVIDERS: [Provider; 60] = [
    Provider::Github,
    Provider::GoogleWorkspace,
    Provider::GoogleCloud,
    Provider::Slack,
    Provider::EmailDomain,
    Provider::Websites,
    Provider::Azure,
    Provider::Aws,
    Provider::Entra,
    Provider::Okta,
    Provider::Rippling,
    Provider::Jumpcloud,
    Provider::Supabase,
    Provider::Vercel,
    Provider::Cloudflare,
    Provider::Netlify,
    Provider::Render,
    Provider::Digitalocean,
    Provider::MongodbAtlas,
    Provider::Intune,
    Provider::JamfPro,
    Provider::Kandji,
    Provider::AzureDevops,
    Provider::Bitbucket,
    Provider::Gitlab,
    Provider::CrowdstrikeFalcon,
    Provider::MicrosoftDefenderEndpoint,
    Provider::Datadog,
    Provider::Knowbe4,
    Provider::Onepassword,
    Provider::Pagerduty,
    Provider::Bamboohr,
    Provider::Deel,
    Provider::Jira,
    Provider::Linear,
    Provider::Snyk,
    Provider::SophosCentral,
    Provider::Snowflake,
    Provider::PeopleJoins,
    Provider::TenableVm,
    Provider::QualysVmdr,
    Provider::Fleet,
    Provider::Personio,
    Provider::Hibob,
    Provider::Auth0,
    Provider::Tailscale,
    Provider::Sentinelone,
    Provider::Oci,
    Provider::Anthropic,
    Provider::Openai,
    Provider::Clerk,
    Provider::Doppler,
    Provider::Hetzner,
    Provider::Terraform,
    Provider::Kubernetes,
    Provider::Sentry,
    Provider::Posthog,
    Provider::Notion,
    Provider::Confluence,
    Provider::Zendesk,
];

fn clamp_non_negative(value: f64) -> f64 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        0.0
    }
}

fn non_negative_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

/// Reads scheduler lag, last complete collection timestamp, failed run count, and due schedule
/// count for every connector provider in a single database round-trip.
pub(crate) async fn connector_snapshots(
    connection: &mut PgConnection,
) -> Result<Vec<ConnectorSnapshot>, sqlx::Error> {
    let rows: Vec<ConnectorRow> = sqlx::query_as(
        "WITH github_sched AS (
            SELECT s.workspace_id,
                   s.start_at,
                   s.interval_hours,
                   s.next_due_at,
                   s.lease_expires_at,
                   CASE WHEN bool_or(cp.checkpoint IS NULL) THEN NULL
                        ELSE min(cp.checkpoint) END AS min_checkpoint,
                   count(repos.repository_id) AS repo_count,
                   min(failed.failed_since) AS failed_since
            FROM github_check_schedules s
            LEFT JOIN LATERAL (
                SELECT repo.repository_id
                FROM github_repositories repo
                WHERE repo.workspace_id = s.workspace_id
                  AND repo.installation_id = s.installation_id
                  AND repo.decision = 'selected'
                UNION ALL
                SELECT s.repository_id
                WHERE s.repository_id IS NOT NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM github_repositories repo
                      WHERE repo.workspace_id = s.workspace_id
                        AND repo.installation_id = s.installation_id
                        AND repo.decision IS NOT NULL
                  )
            ) repos ON TRUE
            LEFT JOIN github_collection_checkpoints cp
              ON cp.workspace_id = s.workspace_id
             AND cp.installation_id = s.installation_id
             AND cp.repository_id = repos.repository_id
            LEFT JOIN LATERAL (
                SELECT min(run.due_at) AS failed_since
                FROM github_scheduled_check_runs run
                WHERE repos.repository_id IS NOT NULL
                  AND run.workspace_id = s.workspace_id
                  AND run.installation_id = s.installation_id
                  AND run.repository_id = repos.repository_id
                  AND NOT run.complete
                  AND run.id > COALESCE(
                      (SELECT max(done.id)
                       FROM github_scheduled_check_runs done
                       WHERE done.workspace_id = s.workspace_id
                         AND done.installation_id = s.installation_id
                         AND done.repository_id = repos.repository_id
                         AND done.complete),
                      0
                  )
            ) failed ON TRUE
            WHERE s.enabled
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'github'
                    AND inv.disconnected_at IS NOT NULL
              )
            GROUP BY s.workspace_id, s.start_at, s.interval_hours, s.next_due_at, s.lease_expires_at
        ),
        google_workspace_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_expires_at,
                   (SELECT min(r.recorded_at)
                    FROM google_directory_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND r.receipt ? 'coverage'
                      AND r.receipt->>'coverage' <> 'complete'
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM google_directory_runs done
                           WHERE done.workspace_id = s.workspace_id
                             AND COALESCE(done.receipt->>'coverage', 'complete') = 'complete'),
                          0
                      )) AS failed_since
            FROM google_workspace_schedules s
            WHERE s.enabled
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'google_workspace'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        google_cloud_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   EXISTS (
                       SELECT 1 FROM google_cloud_runs r
                       WHERE r.workspace_id = s.workspace_id
                         AND r.finished_at IS NULL
                         AND r.lease_expires_at > statement_timestamp()
                   ) AS active_run,
                   (SELECT min(r.started_at)
                    FROM google_cloud_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND r.complete = false
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM google_cloud_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete = true),
                          0
                      )) AS failed_since
            FROM google_cloud_schedules s
            WHERE s.enabled
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'google_cloud'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        slack_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM slack_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM slack_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM slack_connections s
            WHERE s.workspace_id <> $1
        ),
        email_domain_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_expires_at,
                   (SELECT min(r.started_at)
                    FROM email_domain_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM email_domain_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM email_domain_schedules s
            WHERE s.workspace_id <> $1
              AND s.interval_hours IS NOT NULL
              AND s.next_due_at IS NOT NULL
              AND EXISTS (
                  SELECT 1 FROM email_domains d WHERE d.workspace_id = s.workspace_id
              )
        ),
        website_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_expires_at,
                   (SELECT min(r.started_at)
                    FROM website_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM website_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM website_schedules s
            WHERE s.workspace_id <> $1
              AND s.interval_hours IS NOT NULL
              AND s.next_due_at IS NOT NULL
              AND EXISTS (
                  SELECT 1 FROM websites d WHERE d.workspace_id = s.workspace_id
              )
        ),
        azure_sched AS (
            SELECT s.workspace_id,
                   COALESCE(
                       (SELECT max(r.started_at) FROM azure_runs r WHERE r.workspace_id = s.workspace_id)
                           + make_interval(hours => s.interval_hours),
                       s.updated_at
                   ) AS next_due_at,
                   EXISTS (
                       SELECT 1 FROM azure_runs r
                       WHERE r.workspace_id = s.workspace_id
                         AND r.finished_at IS NULL
                         AND r.lease_expires_at > statement_timestamp()
                   ) AS active_run,
                   (SELECT min(r.started_at)
                    FROM azure_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND r.complete = false
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM azure_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete = true),
                          0
                      )) AS failed_since
            FROM azure_check_schedules s
            WHERE s.enabled
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'azure'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        aws_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM aws_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT COALESCE(r.collection_complete, r.complete)
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM aws_runs done
                           WHERE done.workspace_id = s.workspace_id
                             AND COALESCE(done.collection_complete, done.complete)),
                          0
                      )) AS failed_since
            FROM aws_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'aws'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        entra_sched AS (
            SELECT s.workspace_id,
                   COALESCE(
                       (SELECT max(r.started_at) FROM entra_runs r WHERE r.workspace_id = s.workspace_id)
                           + make_interval(hours => s.interval_hours),
                       s.updated_at
                   ) AS next_due_at,
                   EXISTS (
                       SELECT 1 FROM entra_runs r
                       WHERE r.workspace_id = s.workspace_id
                         AND r.finished_at IS NULL
                         AND r.lease_expires_at > statement_timestamp()
                   ) AS active_run,
                   (SELECT min(r.started_at)
                    FROM entra_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND r.complete = false
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM entra_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete = true),
                          0
                      )) AS failed_since
            FROM entra_check_schedules s
            WHERE s.enabled
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'entra'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        okta_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM okta_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM okta_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM okta_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'okta'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        rippling_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM rippling_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND (NOT r.complete OR NOT r.roster_complete)
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM rippling_runs done
                           WHERE done.workspace_id = s.workspace_id
                             AND done.complete AND done.roster_complete),
                          0
                      )) AS failed_since
            FROM rippling_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'rippling'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        jumpcloud_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM jumpcloud_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM jumpcloud_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM jumpcloud_connections s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'jumpcloud'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        supabase_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM supabase_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM supabase_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM supabase_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'supabase'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        vercel_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM vercel_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM vercel_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM vercel_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'vercel'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        cloudflare_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM cloudflare_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM cloudflare_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM cloudflare_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'cloudflare'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        netlify_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM netlify_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM netlify_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM netlify_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'netlify'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        render_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM render_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM render_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM render_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND EXISTS (
                  SELECT 1 FROM render_connections c WHERE c.workspace_id = s.workspace_id
              )
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'render'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        digitalocean_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM digitalocean_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM digitalocean_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM digitalocean_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND EXISTS (
                  SELECT 1 FROM digitalocean_connections c WHERE c.workspace_id = s.workspace_id
              )
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'digitalocean'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        mongodb_atlas_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM mongodb_atlas_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM mongodb_atlas_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM mongodb_atlas_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND EXISTS (
                  SELECT 1 FROM mongodb_atlas_connections c WHERE c.workspace_id = s.workspace_id
              )
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'mongodb_atlas'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        intune_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM intune_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM intune_runs done
                           WHERE done.workspace_id = s.workspace_id
                             AND done.complete),
                          0
                      )) AS failed_since
            FROM intune_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'intune'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        jamf_pro_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM jamf_pro_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM jamf_pro_runs done
                           WHERE done.workspace_id = s.workspace_id
                             AND done.complete),
                          0
                      )) AS failed_since
            FROM jamf_pro_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'jamf_pro'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        kandji_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM kandji_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM kandji_runs done
                           WHERE done.workspace_id = s.workspace_id
                             AND done.complete),
                          0
                      )) AS failed_since
            FROM kandji_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'kandji'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        azure_devops_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM azure_devops_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM azure_devops_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM azure_devops_connections s
            WHERE s.schedule_enabled
              AND s.disconnected_at IS NULL
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'azure_devops'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        bitbucket_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM bitbucket_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM bitbucket_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM bitbucket_connections s
            WHERE s.schedule_enabled
              AND s.disconnected_at IS NULL
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'bitbucket'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        gitlab_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM gitlab_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM gitlab_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM gitlab_connections s
            WHERE s.schedule_enabled
              AND s.disconnected_at IS NULL
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'gitlab'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        crowdstrike_falcon_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM crowdstrike_falcon_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM crowdstrike_falcon_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM crowdstrike_falcon_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'crowdstrike_falcon'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        microsoft_defender_endpoint_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM microsoft_defender_endpoint_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM microsoft_defender_endpoint_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM microsoft_defender_endpoint_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'microsoft_defender_endpoint'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        datadog_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM datadog_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM datadog_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM datadog_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'datadog'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        knowbe4_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM knowbe4_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM knowbe4_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM knowbe4_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'knowbe4'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        onepassword_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM onepassword_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM onepassword_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM onepassword_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'onepassword'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        pagerduty_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM pagerduty_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM pagerduty_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM pagerduty_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'pagerduty'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        bamboohr_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM bamboohr_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND (NOT r.complete OR NOT r.roster_complete)
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM bamboohr_runs done
                           WHERE done.workspace_id = s.workspace_id
                             AND done.complete AND done.roster_complete),
                          0
                      )) AS failed_since
            FROM bamboohr_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'bamboohr'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        deel_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM deel_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND (NOT r.complete OR NOT r.roster_complete)
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM deel_runs done
                           WHERE done.workspace_id = s.workspace_id
                             AND done.complete AND done.roster_complete),
                          0
                      )) AS failed_since
            FROM deel_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'deel'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        jira_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM jira_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM jira_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM jira_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'jira'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        linear_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM linear_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM linear_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM linear_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'linear'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        snyk_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM snyk_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM snyk_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM snyk_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'snyk'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        sophos_central_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM sophos_central_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM sophos_central_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM sophos_central_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'sophos_central'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        snowflake_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM snowflake_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM snowflake_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM snowflake_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'snowflake'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        tenable_vm_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM tenable_vm_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM tenable_vm_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM tenable_vm_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'tenable_vm'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        qualys_vmdr_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM qualys_vmdr_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM qualys_vmdr_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM qualys_vmdr_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'qualys_vmdr'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        sentinelone_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM sentinelone_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM sentinelone_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM sentinelone_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'sentinelone'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        tailscale_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM tailscale_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM tailscale_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM tailscale_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'tailscale'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        auth0_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM auth0_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM auth0_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM auth0_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'auth0'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        personio_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM personio_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM personio_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM personio_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'personio'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        hibob_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM hibob_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM hibob_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM hibob_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'hibob'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        fleet_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM fleet_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM fleet_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM fleet_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'fleet'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        oci_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM oci_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM oci_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM oci_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'oci'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        anthropic_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM anthropic_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM anthropic_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM anthropic_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'anthropic'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        openai_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM openai_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM openai_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM openai_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'openai'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        clerk_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM clerk_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM clerk_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM clerk_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'clerk'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        doppler_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM doppler_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM doppler_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM doppler_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'doppler'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        hetzner_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM hetzner_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM hetzner_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM hetzner_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'hetzner'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        terraform_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM terraform_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM terraform_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM terraform_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'terraform'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        kubernetes_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM kubernetes_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM kubernetes_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM kubernetes_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'kubernetes'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        sentry_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM sentry_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM sentry_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM sentry_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'sentry'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        posthog_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM posthog_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM posthog_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM posthog_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'posthog'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        notion_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM notion_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM notion_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM notion_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'notion'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        confluence_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM confluence_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM confluence_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM confluence_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'confluence'
                    AND inv.disconnected_at IS NOT NULL
              )
        ),
        zendesk_sched AS (
            SELECT s.workspace_id,
                   s.next_due_at,
                   s.lease_until,
                   (SELECT min(r.started_at)
                    FROM zendesk_runs r
                    WHERE r.workspace_id = s.workspace_id
                      AND NOT r.complete
                      AND r.id > COALESCE(
                          (SELECT max(done.id)
                           FROM zendesk_runs done
                           WHERE done.workspace_id = s.workspace_id AND done.complete),
                          0
                      )) AS failed_since
            FROM zendesk_check_schedules s
            WHERE s.enabled
              AND s.next_due_at IS NOT NULL
              AND s.workspace_id <> $1
              AND NOT EXISTS (
                  SELECT 1 FROM connector_inventory inv
                  WHERE inv.workspace_id = s.workspace_id
                    AND inv.provider = 'zendesk'
                    AND inv.disconnected_at IS NOT NULL
              )
        )
        SELECT 'github'::text AS provider,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       CASE WHEN repo_count > 0
                            THEN EXTRACT(EPOCH FROM (
                                statement_timestamp()
                                - (COALESCE(min_checkpoint, start_at) + make_interval(hours => interval_hours))
                            ))::double precision
                            ELSE 0.0::double precision END,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM github_sched
               ), 0.0::double precision) AS scheduler_lag_seconds,
               COALESCE(EXTRACT(EPOCH FROM GREATEST(
                   (SELECT max(recorded_at) FROM github_scheduled_check_runs WHERE workspace_id <> $1 AND complete),
                   (SELECT max(recorded_at) FROM github_collection_runs WHERE workspace_id <> $1 AND failure IS NULL),
                   (SELECT max(c.checked_at)
                    FROM connector_check_records r
                    JOIN checks c ON c.workspace_id = r.workspace_id AND c.id = r.check_id
                    WHERE r.workspace_id <> $1 AND r.provider = 'github' AND r.coverage = 'complete')
               ))::double precision, 0.0::double precision) AS last_complete_epoch,
               (SELECT count(*) FROM github_scheduled_check_runs WHERE workspace_id <> $1 AND NOT complete)
               + (SELECT count(*)
                  FROM github_collection_runs r
                  WHERE r.workspace_id <> $1
                    AND r.failure IS NOT NULL
                    AND NOT EXISTS (
                        SELECT 1 FROM github_scheduled_check_runs s
                        WHERE s.workspace_id = r.workspace_id
                          AND s.installation_id = r.installation_id
                          AND s.repository_id = r.repository_id
                          AND NOT s.complete
                          AND r.window_from >= s.window_from
                          AND r.window_until <= s.due_at
                    )) AS failed_runs,
               (SELECT count(*)
                FROM github_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_expires_at IS NULL OR lease_expires_at <= statement_timestamp())) AS due_schedules

        UNION ALL

        SELECT 'google_workspace'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM google_workspace_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM GREATEST(
                   (SELECT max(recorded_at)
                    FROM google_directory_runs
                    WHERE workspace_id <> $1 AND COALESCE(receipt->>'coverage', 'complete') = 'complete'),
                   (SELECT max(c.checked_at)
                    FROM connector_check_records r
                    JOIN checks c ON c.workspace_id = r.workspace_id AND c.id = r.check_id
                    WHERE r.workspace_id <> $1 AND r.provider = 'google_workspace' AND r.coverage = 'complete')
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM google_directory_runs
                WHERE workspace_id <> $1
                  AND receipt ? 'coverage'
                  AND receipt->>'coverage' <> 'complete'),
               (SELECT count(*)
                FROM google_workspace_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_expires_at IS NULL OR lease_expires_at <= statement_timestamp()))

        UNION ALL

        SELECT 'google_cloud'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM google_cloud_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM google_cloud_runs
                   WHERE workspace_id <> $1 AND complete = true
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM google_cloud_runs WHERE workspace_id <> $1 AND complete = false),
               (SELECT count(*)
                FROM google_cloud_sched
                WHERE next_due_at <= statement_timestamp() AND NOT active_run)

        UNION ALL

        SELECT 'slack'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM slack_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM slack_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM slack_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM slack_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'email_domain'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM email_domain_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM email_domain_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM email_domain_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM email_domain_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_expires_at IS NULL OR lease_expires_at <= statement_timestamp()))

        UNION ALL

        SELECT 'websites'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM website_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM website_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM website_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM website_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_expires_at IS NULL OR lease_expires_at <= statement_timestamp()))

        UNION ALL

        SELECT 'azure'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM azure_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM azure_runs WHERE workspace_id <> $1 AND complete = true
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM azure_runs WHERE workspace_id <> $1 AND complete = false),
               (SELECT count(*)
                FROM azure_sched
                WHERE next_due_at <= statement_timestamp() AND NOT active_run)

        UNION ALL

        SELECT 'aws'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM aws_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM aws_runs
                   WHERE workspace_id <> $1 AND COALESCE(collection_complete, complete)
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM aws_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM aws_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'entra'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM entra_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM entra_runs WHERE workspace_id <> $1 AND complete = true
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM entra_runs WHERE workspace_id <> $1 AND complete = false),
               (SELECT count(*)
                FROM entra_sched
                WHERE next_due_at <= statement_timestamp() AND NOT active_run)

        UNION ALL

        SELECT 'okta'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM okta_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM okta_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM okta_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM okta_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'rippling'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM rippling_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM rippling_runs
                   WHERE workspace_id <> $1 AND complete AND roster_complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM rippling_runs
                WHERE workspace_id <> $1 AND (NOT complete OR NOT roster_complete)),
               (SELECT count(*)
                FROM rippling_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'jumpcloud'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM jumpcloud_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM jumpcloud_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM jumpcloud_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM jumpcloud_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'supabase'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM supabase_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM supabase_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM supabase_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM supabase_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'vercel'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM vercel_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM vercel_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM vercel_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM vercel_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'cloudflare'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM cloudflare_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM cloudflare_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM cloudflare_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM cloudflare_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'netlify'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM netlify_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM netlify_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM netlify_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM netlify_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'render'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM render_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM render_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM render_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM render_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'digitalocean'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM digitalocean_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM digitalocean_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM digitalocean_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM digitalocean_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'mongodb_atlas'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM mongodb_atlas_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM mongodb_atlas_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM mongodb_atlas_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM mongodb_atlas_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'intune'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM intune_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM intune_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM intune_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM intune_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'jamf_pro'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM jamf_pro_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM jamf_pro_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM jamf_pro_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM jamf_pro_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'kandji'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM kandji_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM kandji_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM kandji_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM kandji_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'azure_devops'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM azure_devops_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM azure_devops_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM azure_devops_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM azure_devops_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'bitbucket'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM bitbucket_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM bitbucket_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM bitbucket_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM bitbucket_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'gitlab'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM gitlab_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM gitlab_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM gitlab_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM gitlab_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'crowdstrike_falcon'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM crowdstrike_falcon_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM crowdstrike_falcon_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM crowdstrike_falcon_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM crowdstrike_falcon_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'microsoft_defender_endpoint'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM microsoft_defender_endpoint_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM microsoft_defender_endpoint_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM microsoft_defender_endpoint_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM microsoft_defender_endpoint_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'datadog'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM datadog_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM datadog_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM datadog_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM datadog_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'knowbe4'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM knowbe4_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at) FROM knowbe4_runs WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*) FROM knowbe4_runs WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM knowbe4_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'onepassword'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM onepassword_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM onepassword_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM onepassword_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM onepassword_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'pagerduty'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM pagerduty_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM pagerduty_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM pagerduty_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM pagerduty_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'bamboohr'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM bamboohr_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM bamboohr_runs
                   WHERE workspace_id <> $1 AND complete AND roster_complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM bamboohr_runs
                WHERE workspace_id <> $1 AND (NOT complete OR NOT roster_complete)),
               (SELECT count(*)
                FROM bamboohr_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'deel'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM deel_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM deel_runs
                   WHERE workspace_id <> $1 AND complete AND roster_complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM deel_runs
                WHERE workspace_id <> $1 AND (NOT complete OR NOT roster_complete)),
               (SELECT count(*)
                FROM deel_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'jira'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM jira_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM jira_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM jira_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM jira_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'linear'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM linear_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM linear_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM linear_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM linear_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'snyk'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM snyk_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM snyk_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM snyk_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM snyk_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'sophos_central'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM sophos_central_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM sophos_central_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM sophos_central_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM sophos_central_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'snowflake'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM snowflake_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM snowflake_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM snowflake_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM snowflake_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'people_joins'::text,
               0.0::double precision,
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM people_joins_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM people_joins_runs
                WHERE workspace_id <> $1 AND NOT complete),
               0::bigint

        UNION ALL

        SELECT 'tenable_vm'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM tenable_vm_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM tenable_vm_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM tenable_vm_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM tenable_vm_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'qualys_vmdr'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM qualys_vmdr_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM qualys_vmdr_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM qualys_vmdr_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM qualys_vmdr_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'sentinelone'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM sentinelone_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM sentinelone_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM sentinelone_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM sentinelone_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'tailscale'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM tailscale_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM tailscale_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM tailscale_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM tailscale_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'auth0'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM auth0_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM auth0_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM auth0_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM auth0_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'personio'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM personio_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM personio_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM personio_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM personio_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'hibob'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM hibob_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM hibob_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM hibob_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM hibob_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'fleet'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM fleet_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM fleet_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM fleet_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM fleet_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'oci'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM oci_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM oci_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM oci_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM oci_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'openai'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM openai_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM openai_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM openai_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM openai_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'kubernetes'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM kubernetes_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM kubernetes_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM kubernetes_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM kubernetes_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'anthropic'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM anthropic_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM anthropic_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM anthropic_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM anthropic_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL
        SELECT 'clerk'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM clerk_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM clerk_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM clerk_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM clerk_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL
        SELECT 'doppler'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM doppler_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM doppler_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM doppler_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM doppler_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))
        UNION ALL
        SELECT 'terraform'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM terraform_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM terraform_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM terraform_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM terraform_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL
        SELECT 'hetzner'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM hetzner_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM hetzner_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM hetzner_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM hetzner_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'sentry'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM sentry_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM sentry_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM sentry_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM sentry_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'posthog'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM posthog_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM posthog_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM posthog_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM posthog_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'notion'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM notion_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM notion_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM notion_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM notion_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'confluence'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM confluence_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM confluence_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM confluence_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM confluence_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))

        UNION ALL

        SELECT 'zendesk'::text,
               COALESCE((
                   SELECT max(GREATEST(
                       0.0::double precision,
                       EXTRACT(EPOCH FROM (statement_timestamp() - next_due_at))::double precision,
                       COALESCE(
                           EXTRACT(EPOCH FROM (statement_timestamp() - failed_since))::double precision,
                           0.0::double precision
                       )
                   ))
                   FROM zendesk_sched
               ), 0.0::double precision),
               COALESCE(EXTRACT(EPOCH FROM (
                   SELECT max(finished_at)
                   FROM zendesk_runs
                   WHERE workspace_id <> $1 AND complete
               ))::double precision, 0.0::double precision),
               (SELECT count(*)
                FROM zendesk_runs
                WHERE workspace_id <> $1 AND NOT complete),
               (SELECT count(*)
                FROM zendesk_sched
                WHERE next_due_at <= statement_timestamp()
                  AND (lease_until IS NULL OR lease_until <= statement_timestamp()))",
    )
    .bind(DEMO_WORKSPACE)
    .fetch_all(connection)
    .await?;

    let mut by_provider: Vec<ConnectorSnapshot> = ALL_PROVIDERS
        .into_iter()
        .map(|provider| ConnectorSnapshot {
            provider,
            scheduler_lag_seconds: 0.0,
            last_complete_collection_timestamp_seconds: 0.0,
            failed_runs_total: 0,
            due_schedules: 0,
        })
        .collect();

    for row in rows {
        let Some(provider) = Provider::parse(&row.provider) else {
            continue;
        };
        if let Some(slot) = by_provider
            .iter_mut()
            .find(|item| item.provider == provider)
        {
            slot.scheduler_lag_seconds = clamp_non_negative(row.scheduler_lag_seconds);
            slot.last_complete_collection_timestamp_seconds =
                clamp_non_negative(row.last_complete_epoch);
            slot.failed_runs_total = non_negative_u64(row.failed_runs);
            slot.due_schedules = non_negative_u64(row.due_schedules);
        }
    }

    Ok(by_provider)
}

/// Reads permanent notification failures per channel plus due notification and collection-alert queues.
pub(crate) async fn notification_and_alert_counts(
    connection: &mut PgConnection,
) -> Result<NotificationAndAlertCounts, sqlx::Error> {
    sqlx::query_as(
        "SELECT
             (SELECT count(*) FROM notification_deliveries
              WHERE workspace_id <> $1 AND status = 'failed' AND channel = 'email') AS failed_email,
             (SELECT count(*) FROM notification_deliveries
              WHERE workspace_id <> $1 AND status = 'failed' AND channel = 'webhook') AS failed_webhook,
             (SELECT count(*) FROM notification_deliveries
              WHERE workspace_id <> $1 AND status = 'failed' AND channel = 'slack') AS failed_slack,
             (SELECT count(*) FROM notification_deliveries
              WHERE workspace_id <> $1 AND status = 'failed' AND channel = 'teams') AS failed_teams,
             (SELECT count(*) FROM notification_deliveries
              WHERE workspace_id <> $1
                AND status = 'pending'
                AND next_attempt_at <= statement_timestamp()
                AND (lease_expires_at IS NULL OR lease_expires_at <= statement_timestamp())) AS due_notifications,
             (SELECT count(*) FROM collection_alerts
              WHERE workspace_id <> $1 AND delivered_at IS NULL) AS undelivered_alerts",
    )
    .bind(DEMO_WORKSPACE)
    .fetch_one(connection)
    .await
}
