//! The timing every connector's schedule shares.

use std::time::Duration;

use chrono::{DateTime, Utc};

use super::Provider;

pub const POLL_INTERVAL: Duration = Duration::from_secs(30);
/// A claimed run must record its result within this lease; it is the run budget.
pub const LEASE_SECONDS: i32 = 180;
/// The hours a schedule may wait between runs.
pub const INTERVAL_HOURS: std::ops::RangeInclusive<i32> = 1..=168;

/// The hours between runs of the schedule a connector gets when an administrator first saves
/// its settings in the app.
pub const FIRST_INTERVAL_HOURS: i32 = 24;

/// The hours until a read is due again after a run that this server could not record, unless the
/// schedule is due sooner. Long enough that a database that keeps refusing a run does not make the
/// connector read its provider over and over.
pub const UNRECORDED_RETRY_HOURS: i32 = 1;

/// How often [`run_resume`] looks for leases that ran out.
const RESUME_INTERVAL: Duration = Duration::from_secs(60);

/// How a connector's schedule table is shaped, for [`read_after_save`].
#[derive(Clone, Copy)]
enum Table {
    /// `interval_hours`, `next_due_at` and `updated_by_member_id` are null until an operator
    /// saves a schedule; a run is due once `enabled` and `next_due_at` has passed.
    Due(&'static str),
    /// Like [`Table::Due`], but every column is set from the first save.
    DueSet(&'static str),
    /// No due time: a run is due while `enabled` and no run started within the interval.
    SinceLastRun(&'static str),
}

fn table(provider: Provider) -> Option<Table> {
    use Provider as P;
    use Table::{Due, DueSet, SinceLastRun};
    Some(match provider {
        P::Auth0 => Due("auth0_check_schedules"),
        P::Aws => Due("aws_check_schedules"),
        P::Bamboohr => Due("bamboohr_check_schedules"),
        P::Cloudflare => Due("cloudflare_check_schedules"),
        P::Confluence => Due("confluence_check_schedules"),
        P::CrowdstrikeFalcon => Due("crowdstrike_falcon_check_schedules"),
        P::Datadog => Due("datadog_check_schedules"),
        P::Deel => Due("deel_check_schedules"),
        P::Digitalocean => Due("digitalocean_check_schedules"),
        P::Fleet => Due("fleet_check_schedules"),
        P::Intune => Due("intune_check_schedules"),
        P::JamfPro => Due("jamf_pro_check_schedules"),
        P::Jira => Due("jira_check_schedules"),
        P::Kandji => Due("kandji_check_schedules"),
        P::Knowbe4 => Due("knowbe4_check_schedules"),
        P::Linear => Due("linear_check_schedules"),
        P::MicrosoftDefenderEndpoint => Due("microsoft_defender_endpoint_check_schedules"),
        P::MongodbAtlas => Due("mongodb_atlas_check_schedules"),
        P::Netlify => Due("netlify_check_schedules"),
        P::Notion => Due("notion_check_schedules"),
        P::Okta => Due("okta_check_schedules"),
        P::Onepassword => Due("onepassword_check_schedules"),
        P::Pagerduty => Due("pagerduty_check_schedules"),
        P::Personio => Due("personio_check_schedules"),
        P::Hibob => Due("hibob_check_schedules"),
        P::QualysVmdr => Due("qualys_vmdr_check_schedules"),
        P::Render => Due("render_check_schedules"),
        P::Rippling => Due("rippling_check_schedules"),
        P::Sentinelone => Due("sentinelone_check_schedules"),
        P::Oci => Due("oci_check_schedules"),
        P::Anthropic => Due("anthropic_check_schedules"),
        P::Openai => Due("openai_check_schedules"),
        P::Clerk => Due("clerk_check_schedules"),
        P::Doppler => Due("doppler_check_schedules"),
        P::Hetzner => Due("hetzner_check_schedules"),
        P::Terraform => Due("terraform_check_schedules"),
        P::Kubernetes => Due("kubernetes_check_schedules"),
        P::Sentry => Due("sentry_check_schedules"),
        P::Posthog => Due("posthog_check_schedules"),
        P::Snowflake => Due("snowflake_check_schedules"),
        P::Snyk => Due("snyk_check_schedules"),
        P::SophosCentral => Due("sophos_central_check_schedules"),
        P::Supabase => Due("supabase_check_schedules"),
        P::Tailscale => Due("tailscale_check_schedules"),
        P::TenableVm => Due("tenable_vm_check_schedules"),
        P::Vercel => Due("vercel_check_schedules"),
        P::Zendesk => Due("zendesk_check_schedules"),
        P::GoogleCloud => DueSet("google_cloud_schedules"),
        P::Azure => SinceLastRun("azure_check_schedules"),
        P::Entra => SinceLastRun("entra_check_schedules"),
        // GitHub and the source-control connectors read only once repositories or projects are
        // chosen, Google Workspace once an administrator grants consent, and Slack and JumpCloud
        // keep their connection in their own flow: each starts reading from that step.
        P::Github
        | P::GoogleWorkspace
        | P::Slack
        | P::Jumpcloud
        | P::AzureDevops
        | P::Bitbucket
        | P::Gitlab
        | P::EmailDomain
        | P::Websites
        | P::PeopleJoins
        | P::CustomLists => return None,
    })
}

/// The schedule switch of the connectors that keep their schedule with their connection.
fn schedule_on_connection(provider: Provider) -> Option<&'static str> {
    match provider {
        Provider::Jumpcloud => Some("enabled"),
        Provider::Bitbucket | Provider::AzureDevops | Provider::Gitlab => Some("schedule_enabled"),
        _ => None,
    }
}

/// After an administrator saves a connector's settings in the app, makes its first read due as
/// soon as the server has loaded the connector again, so its state turns verified or failing
/// without Run now. A connector nobody has scheduled yet gets a schedule every
/// [`FIRST_INTERVAL_HOURS`], which an operator can change or turn off on its page; a schedule an
/// operator turned off stays off and reads nothing.
pub async fn read_after_save(
    connection: &mut sqlx::PgConnection,
    provider: Provider,
    workspace: &str,
    member: &str,
) -> Result<(), sqlx::Error> {
    let statement = match table(provider) {
        None => {
            let Some(enabled) = schedule_on_connection(provider) else {
                return Ok(());
            };
            return sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE {}_connections SET next_due_at = statement_timestamp()
                 WHERE workspace_id = $1 AND {enabled}",
                provider.as_str()
            )))
            .bind(workspace)
            .execute(connection)
            .await
            .map(|_| ());
        }
        Some(Table::Due(table)) => format!(
            "INSERT INTO {table}
                 (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, $2, true, statement_timestamp(), $3)
             ON CONFLICT (workspace_id) DO UPDATE SET
                 interval_hours = COALESCE({table}.interval_hours, EXCLUDED.interval_hours),
                 enabled = {table}.enabled OR {table}.interval_hours IS NULL,
                 next_due_at = CASE WHEN {table}.enabled OR {table}.interval_hours IS NULL
                                    THEN statement_timestamp() ELSE {table}.next_due_at END,
                 updated_by_member_id =
                     COALESCE({table}.updated_by_member_id, EXCLUDED.updated_by_member_id),
                 updated_at = CASE WHEN {table}.interval_hours IS NULL
                                   THEN statement_timestamp() ELSE {table}.updated_at END"
        ),
        Some(Table::DueSet(table)) => format!(
            "INSERT INTO {table}
                 (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, $2, true, statement_timestamp(), $3)
             ON CONFLICT (workspace_id) DO UPDATE SET next_due_at = statement_timestamp()
             WHERE {table}.enabled"
        ),
        Some(Table::SinceLastRun(table)) => format!(
            "INSERT INTO {table} (workspace_id, interval_hours, enabled, updated_by_member_id)
             VALUES ($1, $2, true, $3)
             ON CONFLICT (workspace_id) DO NOTHING"
        ),
    };
    sqlx::query(sqlx::AssertSqlSafe(statement))
        .bind(workspace)
        .bind(FIRST_INTERVAL_HOURS)
        .bind(member)
        .execute(connection)
        .await
        .map(|_| ())
}

/// Ends the lease of a run that recorded nothing, unless a later claim holds it, and makes the next
/// read due within [`UNRECORDED_RETRY_HOURS`]: the claim had moved it a whole interval ahead. When
/// the database refuses this too the lease stays, and [`run_resume`] finds it once it has run out.
pub async fn release_unrecorded(
    pool: &sqlx::PgPool,
    provider: Provider,
    workspace: &str,
    claim_fence: i64,
) {
    let (table, enabled) = match (provider, table(provider)) {
        (_, Some(Table::Due(table))) => (table, "enabled"),
        (Provider::Jumpcloud, _) => ("jumpcloud_connections", "enabled"),
        (Provider::Bitbucket, _) => ("bitbucket_connections", "schedule_enabled"),
        (Provider::AzureDevops, _) => ("azure_devops_connections", "schedule_enabled"),
        _ => {
            tracing::error!(
                provider = provider.as_str(),
                "Connector has no fenced schedule"
            );
            return;
        }
    };
    let released = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {table} SET lease_until = NULL,
             next_due_at = CASE WHEN {enabled}
                 THEN LEAST(next_due_at, statement_timestamp() + make_interval(hours => $3))
                 ELSE next_due_at END
         WHERE workspace_id = $1 AND claim_fence = $2"
    )))
    .bind(workspace)
    .bind(claim_fence)
    .bind(UNRECORDED_RETRY_HOURS)
    .execute(pool)
    .await;
    if let Err(error) = released {
        tracing::error!(
            provider = provider.as_str(),
            %error,
            "Connector run lease could not be released"
        );
    }
}

/// SQL that is true for a run started since the installation's settings of `provider` were last
/// saved in the app, for Azure and Entra: an earlier run read with other settings, so it holds
/// back no scheduled run and an edit is read at once. `started_at` is the run's own column.
pub fn started_since_settings_saved(provider: Provider) -> String {
    format!(
        "started_at >= COALESCE((SELECT max(updated_at) FROM connector_settings
                                 WHERE workspace_id IS NULL AND provider = '{}'), '-infinity')",
        provider.as_str()
    )
}

/// SQL for the hours a schedule waits after one of its runs, for Azure and Entra, which count from
/// the start of the last run: [`UNRECORDED_RETRY_HOURS`] at most after a run that recorded nothing
/// and was closed when its lease ran out. The query names the schedule table `schedule`.
pub fn hours_after_run() -> String {
    format!(
        "CASE WHEN NOT complete AND finished_at >= lease_expires_at
              THEN LEAST(schedule.interval_hours, {UNRECORDED_RETRY_HOURS})
              ELSE schedule.interval_hours END"
    )
}

/// SQL for whether a schedule that is still due may be claimed again, for the connectors in
/// [`DUE_UNTIL_RECORDED`]: at once when its last run ended, and [`UNRECORDED_RETRY_HOURS`] after the
/// lease of a run that ran out without recording anything. `lease` names the column.
pub fn may_claim(lease: &str) -> String {
    format!(
        "({lease} IS NULL
          OR {lease} <= statement_timestamp() - make_interval(hours => {UNRECORDED_RETRY_HOURS}))"
    )
}

/// The schedules that stay due until a run is recorded, and their lease columns.
const DUE_UNTIL_RECORDED: [(&str, &str); 5] = [
    ("github_check_schedules", "lease_expires_at"),
    ("google_workspace_schedules", "lease_expires_at"),
    ("email_domain_schedules", "lease_expires_at"),
    ("website_schedules", "lease_expires_at"),
    ("gitlab_connections", "lease_until"),
];

/// Calls [`resume_interrupted`] for as long as the server runs.
pub async fn run_resume(pool: sqlx::PgPool) {
    let started_at = Utc::now();
    let mut tick = tokio::time::interval(RESUME_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        match resume_interrupted(&pool, started_at).await {
            Ok(0) => {}
            Ok(resumed) => tracing::info!(resumed, "Connector reads cut off are due again"),
            Err(error) => tracing::warn!(%error, "Could not find connector reads cut off"),
        }
    }
}

/// Makes the reads that were cut off due again; returns how many. A claim moves the next read a
/// whole interval ahead before it starts, and a run that ends clears its lease, so a lease that ran
/// out is of a run that a restart, an upgrade or a saved setting cut off, or that could not reach
/// the database when it ended. A run that still holds its lease is left alone.
///
/// A read claimed before this server started is due at once. One claimed later was most likely
/// refused by the database, so it waits [`UNRECORDED_RETRY_HOURS`] from the end of its lease: due at
/// once, it would read the provider again every few minutes for as long as the database refuses it.
pub async fn resume_interrupted(
    pool: &sqlx::PgPool,
    started_at: DateTime<Utc>,
) -> Result<u64, sqlx::Error> {
    // Most connectors' schedules hold both columns, in a schedule table or beside the connection.
    // Google Cloud, Azure and Entra keep the lease with each run and resume it in their own task;
    // [`DUE_UNTIL_RECORDED`] follows below.
    let scheduled: Vec<String> = sqlx::query_scalar(
        "SELECT quote_ident(table_name) FROM information_schema.columns
         WHERE table_schema = current_schema() AND column_name IN ('lease_until', 'next_due_at')
         GROUP BY table_name HAVING count(*) = 2 ORDER BY table_name",
    )
    .fetch_all(pool)
    .await?;
    let due_at = "lease_until + CASE
        WHEN lease_until <= $1 + make_interval(secs => $2) THEN interval '0'
        ELSE make_interval(hours => $3) END";
    let mut resumed = 0;
    for table in scheduled {
        resumed += sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET next_due_at = {due_at}
             WHERE lease_until <= statement_timestamp() AND next_due_at > {due_at}"
        )))
        .bind(started_at)
        .bind(f64::from(LEASE_SECONDS))
        .bind(UNRECORDED_RETRY_HOURS)
        .execute(pool)
        .await?
        .rows_affected();
    }
    // A run that was cut off by the last stop recorded nothing either, but need not wait an hour.
    for (table, lease) in DUE_UNTIL_RECORDED {
        resumed += sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET {lease} = NULL
             WHERE {lease} <= LEAST(statement_timestamp(), $1 + make_interval(secs => $2))"
        )))
        .bind(started_at)
        .bind(f64::from(LEASE_SECONDS))
        .execute(pool)
        .await?
        .rows_affected();
    }
    Ok(resumed)
}

/// A manual collection also satisfies a read that is already due (including the
/// first read after setup). Advance it in the lease claim, so a competing poll
/// cannot claim it after release. Leave future and disabled schedules alone.
pub async fn claim_manual(
    connection: &mut sqlx::PgConnection,
    provider: Provider,
    workspace: &str,
) -> Result<Option<i64>, sqlx::Error> {
    let Some(Table::Due(table)) = table(provider) else {
        return Err(sqlx::Error::Protocol(
            "expected a fenced connector schedule".into(),
        ));
    };
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "INSERT INTO {table} AS s (workspace_id, lease_until, claim_fence)
         VALUES ($1, statement_timestamp() + make_interval(secs => $2), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET
             claim_fence = s.claim_fence + 1,
             lease_until = EXCLUDED.lease_until,
             next_due_at = CASE WHEN s.enabled AND s.next_due_at <= statement_timestamp()
                 THEN statement_timestamp() + make_interval(hours => s.interval_hours)
                 ELSE s.next_due_at END
         WHERE s.lease_until IS NULL OR s.lease_until <= statement_timestamp()
         RETURNING claim_fence"
    )))
    .bind(workspace)
    .bind(f64::from(LEASE_SECONDS))
    .fetch_optional(connection)
    .await
}
