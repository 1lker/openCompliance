//! Queries of the connector inventory and the run times shown with it.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use crate::{
    connector_contract::{self, Provider},
    people::{PersonRef, person_sql},
    vendor_apps,
};

#[derive(sqlx::FromRow)]
pub struct Row {
    pub resources: Vec<String>,
    pub secret_reference: Option<String>,
    pub(crate) previous_secret_reference: Option<String>,
    pub(crate) rotated_at: Option<DateTime<Utc>>,
    pub disconnected_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    pub(crate) disconnected_by: Option<PersonRef>,
}

const ROW: &str = concat!(
    "SELECT inventory.resources, inventory.secret_reference,
            inventory.previous_secret_reference, inventory.rotated_at,
            inventory.disconnected_at, ",
    person_sql!(
        "inventory.workspace_id",
        "inventory.disconnected_by_member_id"
    ),
    " AS disconnected_by
     FROM connector_inventory inventory
     WHERE inventory.workspace_id = $1 AND inventory.provider = $2"
);

pub async fn read(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as::<_, Row>(ROW)
        .bind(workspace)
        .bind(provider.as_str())
        .fetch_optional(connection)
        .await
}

/// Creates the row from the bootstrap selection when missing and locks it for a change.
pub async fn lock(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    bootstrap_resources: &[String],
    member: &str,
) -> Result<Row, sqlx::Error> {
    sqlx::query(
        "INSERT INTO connector_inventory (workspace_id, provider, resources, updated_by_member_id)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (workspace_id, provider) DO NOTHING",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(bootstrap_resources)
    .bind(member)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "SELECT 1 FROM connector_inventory WHERE workspace_id = $1 AND provider = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .execute(&mut *connection)
    .await?;
    sqlx::query_as::<_, Row>(ROW)
        .bind(workspace)
        .bind(provider.as_str())
        .fetch_one(connection)
        .await
}

/// Locks the inventory row `FOR UPDATE` (creating it from `bootstrap_resources` when absent)
/// only if its `updated_at` still matches `expected_updated_at` captured before an upstream HTTP
/// call via [`crate::connector_inventory::changed_at`]. Returns `Ok(None)` when another
/// transaction created or modified the row in between.
///
/// Acquires `FOR UPDATE` directly without holding `FOR SHARE` first, preventing lock-upgrade
/// deadlocks and preserving the canonical lock order (`connector_inventory` before provider
/// connection tables).
pub async fn lock_if_unchanged(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    bootstrap_resources: &[String],
    member: &str,
    expected_updated_at: Option<DateTime<Utc>>,
) -> Result<Option<Row>, sqlx::Error> {
    let inserted = sqlx::query_scalar::<_, bool>(
        "INSERT INTO connector_inventory (workspace_id, provider, resources, updated_by_member_id)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (workspace_id, provider) DO NOTHING
         RETURNING true",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(bootstrap_resources)
    .bind(member)
    .fetch_optional(&mut *connection)
    .await?
    .is_some();
    let current_updated_at = sqlx::query_scalar::<_, DateTime<Utc>>(
        "SELECT updated_at FROM connector_inventory
         WHERE workspace_id = $1 AND provider = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .fetch_one(&mut *connection)
    .await?;
    let unchanged = if inserted {
        expected_updated_at.is_none()
    } else {
        expected_updated_at == Some(current_updated_at)
    };
    if !unchanged {
        return Ok(None);
    }
    sqlx::query_as::<_, Row>(ROW)
        .bind(workspace)
        .bind(provider.as_str())
        .fetch_one(connection)
        .await
        .map(Some)
}

pub async fn set_resources(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    resources: &[String],
    member: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE connector_inventory
         SET resources = $3, updated_by_member_id = $4, updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND provider = $2",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(resources)
    .bind(member)
    .execute(connection)
    .await?;
    Ok(())
}

/// The new reference serves the next run. The last reference that completed a run is kept
/// until the new one completes a run too: a second rotation before that keeps it, and
/// rotating back to it clears it.
pub async fn rotate(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    reference: &str,
    previous: &str,
    member: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE connector_inventory
         SET secret_reference = $3,
             previous_secret_reference = NULLIF(COALESCE(previous_secret_reference, $4), $3),
             rotated_by_member_id = $5, rotated_at = statement_timestamp(),
             updated_by_member_id = $5, updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND provider = $2",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(reference)
    .bind(previous)
    .bind(member)
    .execute(connection)
    .await?;
    Ok(())
}

/// Once a complete run used the current reference, the replaced one is never used again.
/// `used` is the reference the run read its key from; a run that started before the
/// rotation used another one and retires nothing.
pub async fn retire_previous_reference(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    used: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE connector_inventory SET previous_secret_reference = NULL
         WHERE workspace_id = $1 AND provider = $2 AND previous_secret_reference IS NOT NULL
           AND secret_reference = $3",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(used)
    .execute(connection)
    .await?;
    Ok(())
}

pub async fn set_connected(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    connected: bool,
    member: &str,
) -> Result<(), sqlx::Error> {
    if connected {
        // What was read before the disconnect counts no more: the connection may now read another
        // account. A disconnect of this same transaction only clears removed settings, which
        // `saved_settings::record_removal` records.
        sqlx::query(
            "INSERT INTO connector_settings_removals
                 (workspace_id, provider, removed_at, removed_by_member_id, restored_at)
             SELECT workspace_id, provider, disconnected_at, disconnected_by_member_id,
                    statement_timestamp()
             FROM connector_inventory
             WHERE workspace_id = $1 AND provider = $2
               AND disconnected_at < transaction_timestamp()
             ON CONFLICT (workspace_id, provider, removed_at) DO NOTHING",
        )
        .bind(workspace)
        .bind(provider.as_str())
        .execute(&mut *connection)
        .await?;
    }
    sqlx::query(
        "UPDATE connector_inventory
         SET disconnected_at = CASE WHEN $3 THEN NULL ELSE statement_timestamp() END,
             disconnected_by_member_id = CASE WHEN $3 THEN NULL ELSE $4 END,
             connection_generation = CASE
                 WHEN NOT $3 AND disconnected_at IS NULL THEN connection_generation + 1
                 ELSE connection_generation
             END,
             updated_by_member_id = $4,
             updated_at = GREATEST(statement_timestamp(), updated_at + interval '1 microsecond')
         WHERE workspace_id = $1 AND provider = $2",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(connected)
    .bind(member)
    .execute(&mut *connection)
    .await?;
    if !connected {
        vendor_apps::forget(connection, workspace, provider).await?;
    }
    Ok(())
}

/// The name the latest recorded result gave `resource`, unless that name only repeats its
/// identifier (a result recorded before the connector read the account's name).
pub(crate) async fn resource_name(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    resource: &str,
) -> Result<Option<String>, sqlx::Error> {
    let name: Option<String> = sqlx::query_scalar(
        "SELECT record.target_name
         FROM connector_check_records record
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.provider = $2 AND record.target_id = $3
         ORDER BY checks.checked_at DESC, record.check_id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(resource)
    .fetch_optional(connection)
    .await?;
    Ok(name.filter(|name| !name.contains(resource)))
}

/// Whether anything is left out of the Google Cloud organization `resources` name. A list of
/// projects names no organization, so nothing is left out of it.
pub(crate) async fn part_left_out(
    connection: &mut PgConnection,
    workspace: &str,
    resources: &[String],
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM google_cloud_exclusions
             WHERE workspace_id = $1 AND organization_id = ANY($2) AND removed_at IS NULL)",
    )
    .bind(workspace)
    .bind(resources)
    .fetch_one(connection)
    .await
}

#[derive(Default, sqlx::FromRow)]
pub(crate) struct RunTimes {
    pub(crate) last_attempt_at: Option<DateTime<Utc>>,
    pub(crate) last_complete_run_at: Option<DateTime<Utc>>,
    pub(crate) last_run_complete: Option<bool>,
    pub(crate) next_run_at: Option<DateTime<Utc>>,
}

/// The run times of the connector's runs. A connector that reads one deployment-set resource,
/// such as Microsoft Entra ID's tenant or an Okta org, counts only the runs of `resources`.
pub(crate) async fn run_times(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    resources: &[String],
) -> Result<RunTimes, sqlx::Error> {
    let query = match provider {
        // Unattended runs keep a row per repository window. A window read from the connector's page
        // keeps one in `github_collection_runs`, complete only without a failure. A test run from
        // the connector's page or a test's Run keeps only its results, which share the run's start;
        // it is complete only when every result is. Change approvals are recorded per pull request
        // and belong to the windows above, so they are not runs of their own. Neither is a custom
        // test's result: it judges what an earlier run collected.
        Provider::Github => {
            "WITH recorded_runs AS (
                SELECT max(checks.checked_at) AS finished_at,
                       bool_and(record.coverage = 'complete') AS complete
                FROM connector_check_records record
                JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
                WHERE record.workspace_id = $1 AND record.provider = 'github'
                  AND record.rule_id <> $2
                  AND NOT EXISTS (SELECT 1 FROM custom_rule_results custom
                                  WHERE (custom.workspace_id, custom.check_id)
                                      = (record.workspace_id, record.check_id))
                GROUP BY record.record #>> '{run,startedAt}'
             ),
             runs AS (
                SELECT recorded_at AS finished_at, complete FROM github_scheduled_check_runs
                WHERE workspace_id = $1
                UNION ALL
                SELECT recorded_at, failure IS NULL FROM github_collection_runs
                WHERE workspace_id = $1
                UNION ALL
                SELECT finished_at, complete FROM recorded_runs
             )
             SELECT
                (SELECT max(finished_at) FROM runs) AS last_attempt_at,
                (SELECT max(finished_at) FROM runs WHERE complete) AS last_complete_run_at,
                (SELECT complete FROM runs ORDER BY finished_at DESC, complete LIMIT 1)
                    AS last_run_complete,
                (SELECT next_due_at FROM github_check_schedules WHERE workspace_id = $1 AND enabled)
                    AS next_run_at"
        }
        // The same for Google Workspace. A run's results share its start, and it is complete only
        // when every result is. A directory run whose result was recorded is that run; one with no
        // recorded result (it failed before recording) still counts, by its receipt's coverage.
        Provider::GoogleWorkspace => {
            "WITH recorded_runs AS (
                SELECT max(checks.checked_at) AS finished_at,
                       bool_and(record.coverage = 'complete') AS complete
                FROM connector_check_records record
                JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
                WHERE record.workspace_id = $1 AND record.provider = 'google_workspace'
                  AND NOT EXISTS (SELECT 1 FROM custom_rule_results custom
                                  WHERE (custom.workspace_id, custom.check_id)
                                      = (record.workspace_id, record.check_id))
                GROUP BY record.record #>> '{run,startedAt}'
             ),
             runs AS (
                SELECT run.recorded_at AS finished_at, run.receipt->>'coverage' = 'complete' AS complete
                FROM google_directory_runs run
                WHERE run.workspace_id = $1
                  AND NOT EXISTS (
                    SELECT 1 FROM connector_check_records record
                    WHERE (record.workspace_id, record.check_id) = (run.workspace_id, run.check_id)
                  )
                UNION ALL
                SELECT finished_at, complete FROM recorded_runs
             )
             SELECT
                (SELECT max(finished_at) FROM runs) AS last_attempt_at,
                (SELECT max(finished_at) FROM runs WHERE complete) AS last_complete_run_at,
                (SELECT complete FROM runs ORDER BY finished_at DESC, complete LIMIT 1)
                    AS last_run_complete,
                (SELECT next_due_at FROM google_workspace_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::GoogleCloud => {
            "SELECT
                (SELECT max(started_at) FROM google_cloud_runs WHERE workspace_id = $1)
                    AS last_attempt_at,
                (SELECT max(finished_at) FROM google_cloud_runs WHERE workspace_id = $1 AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM google_cloud_runs WHERE workspace_id = $1
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM google_cloud_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Slack => {
            "SELECT
                (SELECT max(finished_at) FROM slack_runs WHERE workspace_id = $1) AS last_attempt_at,
                (SELECT max(finished_at) FROM slack_runs WHERE workspace_id = $1 AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM slack_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1)
                    AS last_run_complete,
                (SELECT next_due_at FROM slack_connections WHERE workspace_id = $1)
                    AS next_run_at"
        }
        Provider::EmailDomain => {
            "SELECT
                (SELECT max(finished_at) FROM email_domain_runs WHERE workspace_id = $1)
                    AS last_attempt_at,
                (SELECT max(finished_at) FROM email_domain_runs
                 WHERE workspace_id = $1 AND complete) AS last_complete_run_at,
                (SELECT complete FROM email_domain_runs WHERE workspace_id = $1
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM email_domain_schedules WHERE workspace_id = $1)
                    AS next_run_at"
        }
        Provider::Websites => {
            "SELECT
                (SELECT max(finished_at) FROM website_runs WHERE workspace_id = $1)
                    AS last_attempt_at,
                (SELECT max(finished_at) FROM website_runs
                 WHERE workspace_id = $1 AND complete) AS last_complete_run_at,
                (SELECT complete FROM website_runs WHERE workspace_id = $1
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM website_schedules WHERE workspace_id = $1)
                    AS next_run_at"
        }
        Provider::Azure => {
            "SELECT
                (SELECT max(started_at) FROM azure_runs WHERE workspace_id = $1)
                    AS last_attempt_at,
                (SELECT max(finished_at) FROM azure_runs WHERE workspace_id = $1 AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM azure_runs WHERE workspace_id = $1
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                NULL::timestamptz AS next_run_at"
        }
        Provider::Aws => {
            "SELECT
                (SELECT max(finished_at) FROM aws_runs WHERE workspace_id = $1) AS last_attempt_at,
                (SELECT max(finished_at) FROM aws_runs
                 WHERE workspace_id = $1 AND COALESCE(collection_complete, complete))
                    AS last_complete_run_at,
                (SELECT COALESCE(collection_complete, complete) FROM aws_runs
                 WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM aws_check_schedules WHERE workspace_id = $1 AND enabled)
                    AS next_run_at"
        }
        Provider::Entra => {
            "SELECT
                (SELECT max(started_at) FROM entra_runs
                 WHERE workspace_id = $1 AND tenant_id = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM entra_runs
                 WHERE workspace_id = $1 AND tenant_id = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM entra_runs WHERE workspace_id = $1 AND tenant_id = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                NULL::timestamptz AS next_run_at"
        }
        Provider::Okta => {
            "SELECT
                (SELECT max(finished_at) FROM okta_runs
                 WHERE workspace_id = $1 AND org = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM okta_runs
                 WHERE workspace_id = $1 AND org = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM okta_runs WHERE workspace_id = $1 AND org = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM okta_check_schedules WHERE workspace_id = $1 AND enabled)
                    AS next_run_at"
        }
        Provider::Rippling => {
            "SELECT
                (SELECT max(finished_at) FROM rippling_runs WHERE workspace_id = $1)
                    AS last_attempt_at,
                (SELECT max(finished_at) FROM rippling_runs WHERE workspace_id = $1 AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM rippling_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1)
                    AS last_run_complete,
                (SELECT next_due_at FROM rippling_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Jumpcloud => {
            "SELECT
                (SELECT max(finished_at) FROM jumpcloud_runs WHERE workspace_id = $1)
                    AS last_attempt_at,
                (SELECT max(finished_at) FROM jumpcloud_runs WHERE workspace_id = $1 AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM jumpcloud_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1)
                    AS last_run_complete,
                (SELECT next_due_at FROM jumpcloud_connections
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Supabase => {
            "SELECT
                (SELECT max(finished_at) FROM supabase_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM supabase_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM supabase_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM supabase_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Vercel => {
            "SELECT
                (SELECT max(finished_at) FROM vercel_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM vercel_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM vercel_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM vercel_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Cloudflare => {
            "SELECT
                (SELECT max(finished_at) FROM cloudflare_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM cloudflare_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM cloudflare_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM cloudflare_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Netlify => {
            "SELECT
                (SELECT max(finished_at) FROM netlify_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM netlify_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM netlify_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM netlify_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Render => {
            "SELECT
                (SELECT max(finished_at) FROM render_runs WHERE workspace_id = $1)
                    AS last_attempt_at,
                (SELECT max(finished_at) FROM render_runs WHERE workspace_id = $1 AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM render_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1)
                    AS last_run_complete,
                (SELECT next_due_at FROM render_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Digitalocean => {
            "SELECT
                (SELECT max(finished_at) FROM digitalocean_runs WHERE workspace_id = $1)
                    AS last_attempt_at,
                (SELECT max(finished_at) FROM digitalocean_runs WHERE workspace_id = $1 AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM digitalocean_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1)
                    AS last_run_complete,
                (SELECT next_due_at FROM digitalocean_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::MongodbAtlas => {
            "SELECT
                (SELECT max(finished_at) FROM mongodb_atlas_runs WHERE workspace_id = $1)
                    AS last_attempt_at,
                (SELECT max(finished_at) FROM mongodb_atlas_runs WHERE workspace_id = $1 AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM mongodb_atlas_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1)
                    AS last_run_complete,
                (SELECT next_due_at FROM mongodb_atlas_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Intune => {
            "SELECT
                (SELECT max(finished_at) FROM intune_runs
                 WHERE workspace_id = $1 AND tenant_id = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM intune_runs
                 WHERE workspace_id = $1 AND tenant_id = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM intune_runs WHERE workspace_id = $1 AND tenant_id = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM intune_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::JamfPro => {
            "SELECT
                (SELECT max(finished_at) FROM jamf_pro_runs
                 WHERE workspace_id = $1 AND server_host = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM jamf_pro_runs
                 WHERE workspace_id = $1 AND server_host = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM jamf_pro_runs
                 WHERE workspace_id = $1 AND server_host = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM jamf_pro_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Kandji => {
            "SELECT
                (SELECT max(finished_at) FROM kandji_runs
                 WHERE workspace_id = $1 AND api_host = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM kandji_runs
                 WHERE workspace_id = $1 AND api_host = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM kandji_runs
                 WHERE workspace_id = $1 AND api_host = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM kandji_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::AzureDevops => {
            "SELECT
                (SELECT max(r.finished_at) FROM azure_devops_runs r
                 JOIN azure_devops_connections c ON c.workspace_id = r.workspace_id
                 WHERE r.workspace_id = $1 AND lower(r.organization) = lower(c.organization))
                    AS last_attempt_at,
                (SELECT max(r.finished_at) FROM azure_devops_runs r
                 JOIN azure_devops_connections c ON c.workspace_id = r.workspace_id
                 WHERE r.workspace_id = $1 AND lower(r.organization) = lower(c.organization)
                   AND r.complete)
                    AS last_complete_run_at,
                (SELECT r.complete FROM azure_devops_runs r
                 JOIN azure_devops_connections c ON c.workspace_id = r.workspace_id
                 WHERE r.workspace_id = $1 AND lower(r.organization) = lower(c.organization)
                 ORDER BY r.id DESC LIMIT 1)
                    AS last_run_complete,
                (SELECT next_due_at FROM azure_devops_connections
                 WHERE workspace_id = $1 AND schedule_enabled AND disconnected_at IS NULL)
                    AS next_run_at"
        }
        Provider::Bitbucket => {
            "SELECT
                (SELECT max(r.finished_at) FROM bitbucket_runs r
                 JOIN bitbucket_connections c ON c.workspace_id = r.workspace_id
                 WHERE r.workspace_id = $1 AND lower(r.bb_workspace) = lower(c.bb_workspace))
                    AS last_attempt_at,
                (SELECT max(r.finished_at) FROM bitbucket_runs r
                 JOIN bitbucket_connections c ON c.workspace_id = r.workspace_id
                 WHERE r.workspace_id = $1 AND lower(r.bb_workspace) = lower(c.bb_workspace)
                   AND r.complete)
                    AS last_complete_run_at,
                (SELECT r.complete FROM bitbucket_runs r
                 JOIN bitbucket_connections c ON c.workspace_id = r.workspace_id
                 WHERE r.workspace_id = $1 AND lower(r.bb_workspace) = lower(c.bb_workspace)
                 ORDER BY r.id DESC LIMIT 1)
                    AS last_run_complete,
                (SELECT next_due_at FROM bitbucket_connections
                 WHERE workspace_id = $1 AND schedule_enabled AND disconnected_at IS NULL)
                    AS next_run_at"
        }
        Provider::Gitlab => {
            "SELECT
                (SELECT max(r.finished_at) FROM gitlab_runs r
                 JOIN gitlab_connections c ON c.workspace_id = r.workspace_id
                 WHERE r.workspace_id = $1 AND r.base_url = c.base_url)
                    AS last_attempt_at,
                (SELECT max(r.finished_at) FROM gitlab_runs r
                 JOIN gitlab_connections c ON c.workspace_id = r.workspace_id
                 WHERE r.workspace_id = $1 AND r.base_url = c.base_url AND r.complete)
                    AS last_complete_run_at,
                (SELECT r.complete FROM gitlab_runs r
                 JOIN gitlab_connections c ON c.workspace_id = r.workspace_id
                 WHERE r.workspace_id = $1 AND r.base_url = c.base_url
                 ORDER BY r.id DESC LIMIT 1)
                    AS last_run_complete,
                (SELECT next_due_at FROM gitlab_connections
                 WHERE workspace_id = $1 AND schedule_enabled AND disconnected_at IS NULL)
                    AS next_run_at"
        }
        Provider::CrowdstrikeFalcon => {
            "SELECT
                (SELECT max(finished_at) FROM crowdstrike_falcon_runs
                 WHERE workspace_id = $1 AND base_url = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM crowdstrike_falcon_runs
                 WHERE workspace_id = $1 AND base_url = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM crowdstrike_falcon_runs
                 WHERE workspace_id = $1 AND base_url = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM crowdstrike_falcon_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::MicrosoftDefenderEndpoint => {
            "SELECT
                (SELECT max(finished_at) FROM microsoft_defender_endpoint_runs
                 WHERE workspace_id = $1 AND tenant_id = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM microsoft_defender_endpoint_runs
                 WHERE workspace_id = $1 AND tenant_id = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM microsoft_defender_endpoint_runs
                 WHERE workspace_id = $1 AND tenant_id = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM microsoft_defender_endpoint_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Datadog => {
            "SELECT
                (SELECT max(finished_at) FROM datadog_runs
                 WHERE workspace_id = $1 AND site = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM datadog_runs
                 WHERE workspace_id = $1 AND site = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM datadog_runs
                 WHERE workspace_id = $1 AND site = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM datadog_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Knowbe4 => {
            "SELECT
                (SELECT max(finished_at) FROM knowbe4_runs
                 WHERE workspace_id = $1 AND base_url = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM knowbe4_runs
                 WHERE workspace_id = $1 AND base_url = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM knowbe4_runs
                 WHERE workspace_id = $1 AND base_url = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM knowbe4_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Onepassword => {
            "SELECT
                (SELECT max(finished_at) FROM onepassword_runs
                 WHERE workspace_id = $1 AND account_id = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM onepassword_runs
                 WHERE workspace_id = $1 AND account_id = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM onepassword_runs
                 WHERE workspace_id = $1 AND account_id = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM onepassword_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Pagerduty => {
            "SELECT
                (SELECT max(finished_at) FROM pagerduty_runs
                 WHERE workspace_id = $1 AND target_id = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM pagerduty_runs
                 WHERE workspace_id = $1 AND target_id = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM pagerduty_runs
                 WHERE workspace_id = $1 AND target_id = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM pagerduty_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Bamboohr => {
            "SELECT
                (SELECT max(finished_at) FROM bamboohr_runs
                 WHERE workspace_id = $1 AND subdomain = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM bamboohr_runs
                 WHERE workspace_id = $1 AND subdomain = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM bamboohr_runs
                 WHERE workspace_id = $1 AND subdomain = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM bamboohr_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Deel => {
            "SELECT
                (SELECT max(finished_at) FROM deel_runs WHERE workspace_id = $1)
                    AS last_attempt_at,
                (SELECT max(finished_at) FROM deel_runs WHERE workspace_id = $1 AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM deel_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1)
                    AS last_run_complete,
                (SELECT next_due_at FROM deel_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::SophosCentral => {
            "SELECT
                (SELECT max(finished_at) FROM sophos_central_runs WHERE workspace_id = $1)
                    AS last_attempt_at,
                (SELECT max(finished_at) FROM sophos_central_runs
                 WHERE workspace_id = $1 AND complete) AS last_complete_run_at,
                (SELECT complete FROM sophos_central_runs
                 WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM sophos_central_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Jira => {
            "SELECT
                (SELECT max(finished_at) FROM jira_runs
                 WHERE workspace_id = $1 AND cloud_id = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM jira_runs
                 WHERE workspace_id = $1 AND cloud_id = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM jira_runs
                 WHERE workspace_id = $1 AND cloud_id = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM jira_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Linear => {
            "SELECT
                (SELECT max(finished_at) FROM linear_runs
                 WHERE workspace_id = $1 AND organization = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM linear_runs
                 WHERE workspace_id = $1 AND organization = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM linear_runs
                 WHERE workspace_id = $1 AND organization = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM linear_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Snyk => {
            "SELECT
                (SELECT max(finished_at) FROM snyk_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM snyk_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM snyk_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM snyk_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::PeopleJoins => {
            "SELECT
                (SELECT max(finished_at) FROM people_joins_runs
                 WHERE workspace_id = $1) AS last_attempt_at,
                (SELECT max(finished_at) FROM people_joins_runs
                 WHERE workspace_id = $1 AND complete) AS last_complete_run_at,
                (SELECT complete FROM people_joins_runs
                 WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                NULL::timestamptz AS next_run_at"
        }
        // No connector reads the workspace's own lists: a token sends them.
        Provider::CustomLists => {
            "SELECT NULL::timestamptz AS last_attempt_at, NULL::timestamptz AS last_complete_run_at,
                    NULL::boolean AS last_run_complete, NULL::timestamptz AS next_run_at
             WHERE $1::text IS NOT NULL"
        }
        Provider::Snowflake => {
            "SELECT
                (SELECT max(finished_at) FROM snowflake_runs
                 WHERE workspace_id = $1 AND account = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM snowflake_runs
                 WHERE workspace_id = $1 AND account = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM snowflake_runs
                 WHERE workspace_id = $1 AND account = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM snowflake_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::TenableVm => {
            "SELECT
                (SELECT max(finished_at) FROM tenable_vm_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM tenable_vm_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM tenable_vm_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM tenable_vm_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::QualysVmdr => {
            "SELECT
                (SELECT max(finished_at) FROM qualys_vmdr_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM qualys_vmdr_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM qualys_vmdr_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM qualys_vmdr_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Fleet => {
            "SELECT
                (SELECT max(finished_at) FROM fleet_runs
                 WHERE workspace_id = $1 AND api_host = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM fleet_runs
                 WHERE workspace_id = $1 AND api_host = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM fleet_runs
                 WHERE workspace_id = $1 AND api_host = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM fleet_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Personio => {
            "SELECT
                (SELECT max(finished_at) FROM personio_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM personio_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM personio_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM personio_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Hibob => {
            "SELECT
                (SELECT max(finished_at) FROM hibob_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM hibob_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM hibob_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM hibob_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Auth0 => {
            "SELECT
                (SELECT max(finished_at) FROM auth0_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM auth0_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM auth0_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM auth0_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Tailscale => {
            "SELECT
                (SELECT max(finished_at) FROM tailscale_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM tailscale_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM tailscale_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM tailscale_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Sentinelone => {
            "SELECT
                (SELECT max(finished_at) FROM sentinelone_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM sentinelone_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM sentinelone_runs
                 WHERE workspace_id = $1 AND scope_id = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM sentinelone_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Oci => {
            "SELECT
                (SELECT max(finished_at) FROM oci_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM oci_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM oci_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM oci_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Anthropic => {
            "SELECT
                (SELECT max(finished_at) FROM anthropic_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM anthropic_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM anthropic_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM anthropic_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Openai => {
            "SELECT
                (SELECT max(finished_at) FROM openai_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM openai_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM openai_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM openai_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Clerk => {
            "SELECT
                (SELECT max(finished_at) FROM clerk_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM clerk_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM clerk_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM clerk_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Doppler => {
            "SELECT
                (SELECT max(finished_at) FROM doppler_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM doppler_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM doppler_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM doppler_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Hetzner => {
            "SELECT
                (SELECT max(finished_at) FROM hetzner_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM hetzner_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM hetzner_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM hetzner_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Terraform => {
            "SELECT
                (SELECT max(finished_at) FROM terraform_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM terraform_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM terraform_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM terraform_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Kubernetes => {
            "SELECT
                (SELECT max(finished_at) FROM kubernetes_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM kubernetes_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM kubernetes_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM kubernetes_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Sentry => {
            "SELECT
                (SELECT max(finished_at) FROM sentry_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM sentry_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM sentry_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM sentry_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Posthog => {
            "SELECT
                (SELECT max(finished_at) FROM posthog_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM posthog_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM posthog_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM posthog_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Notion => {
            "SELECT
                (SELECT max(finished_at) FROM notion_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM notion_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM notion_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM notion_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Confluence => {
            "SELECT
                (SELECT max(finished_at) FROM confluence_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM confluence_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM confluence_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM confluence_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
        Provider::Zendesk => {
            "SELECT
                (SELECT max(finished_at) FROM zendesk_runs
                 WHERE workspace_id = $1 AND target = ANY($2)) AS last_attempt_at,
                (SELECT max(finished_at) FROM zendesk_runs
                 WHERE workspace_id = $1 AND target = ANY($2) AND complete)
                    AS last_complete_run_at,
                (SELECT complete FROM zendesk_runs
                 WHERE workspace_id = $1 AND target = ANY($2)
                 ORDER BY id DESC LIMIT 1) AS last_run_complete,
                (SELECT next_due_at FROM zendesk_check_schedules
                 WHERE workspace_id = $1 AND enabled) AS next_run_at"
        }
    };
    let query = sqlx::query_as::<_, RunTimes>(query).bind(workspace);
    match provider {
        Provider::Entra
        | Provider::Okta
        | Provider::Supabase
        | Provider::Vercel
        | Provider::Cloudflare
        | Provider::Netlify
        | Provider::Intune
        | Provider::JamfPro
        | Provider::Kandji
        | Provider::CrowdstrikeFalcon
        | Provider::MicrosoftDefenderEndpoint
        | Provider::Datadog
        | Provider::Knowbe4
        | Provider::Onepassword
        | Provider::Pagerduty
        | Provider::Bamboohr
        | Provider::Jira
        | Provider::Linear
        | Provider::Snyk
        | Provider::Snowflake
        | Provider::TenableVm
        | Provider::QualysVmdr
        | Provider::Sentinelone
        | Provider::Tailscale
        | Provider::Auth0
        | Provider::Personio
        | Provider::Hibob
        | Provider::Fleet
        | Provider::Oci
        | Provider::Anthropic
        | Provider::Openai
        | Provider::Clerk
        | Provider::Doppler
        | Provider::Hetzner
        | Provider::Terraform
        | Provider::Kubernetes
        | Provider::Sentry
        | Provider::Posthog
        | Provider::Notion
        | Provider::Confluence
        | Provider::Zendesk => query.bind(resources),
        Provider::Github => query.bind(connector_contract::github::RULE.id),
        _ => query,
    }
    .fetch_one(connection)
    .await
}
