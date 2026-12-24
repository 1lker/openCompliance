//! Scheduled Google Workspace collection, run by the same poll, lease and fence as scheduled
//! GitHub collection. Each due run refreshes an access token from the sealed refresh token,
//! collects without a browser and records through the shared check contract. A token Google
//! refuses is deleted, health turns revoked and the run records insufficient evidence; every
//! earlier run and check stays.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use open_compliance_connectors::vendor_apps;
use open_compliance_google_workspace::{
    EssentialEightReading, Reading, SourceError, admins::Collection, oauth::RefreshError,
};
use sqlx::{Postgres, Transaction};

use crate::{
    AppState,
    connector_contract::{
        CoverageReason, Provider,
        health::{HealthChange, HealthState},
        schedule::{FIRST_INTERVAL_HOURS, LEASE_SECONDS, POLL_INTERVAL, may_claim},
    },
    connector_inventory,
    google_routes::{Config, apps, collect, grant, roster},
    oidc_store,
};

/// Older connections have a stored grant but may have only run on request.
pub async fn schedule_existing(pool: &sqlx::PgPool, config: &Config) -> Result<(), sqlx::Error> {
    if config.seal().is_none() {
        return Ok(());
    }
    let workspace = config.workspace();
    let mut tx = pool.begin().await?;
    if !connector_inventory::disconnected_held(&mut tx, workspace, Provider::GoogleWorkspace)
        .await?
        && sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM google_workspace_grants WHERE workspace_id = $1)",
        )
        .bind(workspace)
        .fetch_one(&mut *tx)
        .await?
    {
        schedule_grant(&mut tx, workspace).await?;
    }
    tx.commit().await
}

/// Called in the consent or startup transaction. Lock a possible legacy Run again row before
/// checking Activity in a fresh statement, so a concurrent operator save always wins.
pub(crate) async fn schedule_grant(
    database: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    let requested_only = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM google_workspace_schedules
         WHERE workspace_id = $1 AND NOT enabled AND interval_hours = $2
           AND (run_requested_at IS NOT NULL OR claim_fence > 0)
         FOR UPDATE",
    )
    .bind(workspace)
    .bind(FIRST_INTERVAL_HOURS)
    .fetch_optional(&mut *database)
    .await?;
    if requested_only.is_some() {
        // A manual request used to create a disabled clock without a schedule event. If
        // Activity has been purged we cannot rule out an opt-out, so leave the clock alone.
        sqlx::query(
            "UPDATE google_workspace_schedules
             SET enabled = true, next_due_at = CASE WHEN lease_expires_at IS NULL
                 THEN statement_timestamp() + make_interval(hours => interval_hours)
                 ELSE next_due_at END
             WHERE workspace_id = $1
               AND NOT EXISTS (SELECT 1 FROM access_events WHERE workspace_id = $1 AND kind = $2)
               AND NOT EXISTS (SELECT 1 FROM evidence_retention_tombstones
                               WHERE workspace_id = $1 AND evidence_class = 'activity_log')",
        )
        .bind(workspace)
        .bind(crate::google_routes::screen::SCHEDULE_CONFIGURED)
        .execute(database)
        .await?;
    } else {
        sqlx::query(
            "INSERT INTO google_workspace_schedules (workspace_id, interval_hours, enabled, next_due_at)
             VALUES ($1, $2, true, statement_timestamp() + make_interval(hours => $2))
             ON CONFLICT (workspace_id) DO NOTHING",
        )
        .bind(workspace)
        .bind(FIRST_INTERVAL_HOURS)
        .execute(database)
        .await?;
    }
    Ok(())
}

/// A claimed run, fenced against a later claim or a schedule change.
#[derive(Debug)]
pub(crate) struct Job {
    pub(crate) workspace: String,
    pub(crate) due_at: DateTime<Utc>,
    pub(crate) fence: i64,
    /// The operator who asked for this run; none for a run the schedule made due.
    pub(crate) requested_by: Option<String>,
}

/// A run request waits at most 15 minutes: one the collector could not serve by then (the
/// installation was paused, recording kept failing) is dropped instead of running much later in
/// its requester's name.
pub(crate) async fn claim(
    transaction: &mut Transaction<'_, Postgres>,
    workspace: &str,
) -> Result<Option<Job>, sqlx::Error> {
    Ok(sqlx::query_as::<_, (DateTime<Utc>, i64, Option<String>)>(sqlx::AssertSqlSafe(format!(
        "UPDATE google_workspace_schedules
         SET claim_fence = claim_fence + 1,
             lease_expires_at = statement_timestamp() + make_interval(secs => $2)
         WHERE workspace_id = $1
           AND ((enabled AND next_due_at <= statement_timestamp() AND {})
                OR run_requested_at > statement_timestamp() - interval '15 minutes')
           AND (lease_expires_at IS NULL OR lease_expires_at <= statement_timestamp())
         RETURNING next_due_at, claim_fence,
             CASE WHEN run_requested_at > statement_timestamp() - interval '15 minutes' THEN run_requested_by_member_id END",
        may_claim("lease_expires_at")
    )))
    .bind(workspace)
    .bind(f64::from(LEASE_SECONDS))
    .fetch_optional(&mut **transaction)
    .await?
    .map(|(due_at, fence, requested_by)| Job {
        workspace: workspace.to_owned(),
        due_at,
        fence,
        requested_by,
    }))
}

pub(crate) async fn lock_claim(
    transaction: &mut Transaction<'_, Postgres>,
    job: &Job,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM google_workspace_schedules
         WHERE workspace_id = $1 AND next_due_at = $2 AND claim_fence = $3
           AND (enabled OR run_requested_at IS NOT NULL)
           AND lease_expires_at > statement_timestamp()
         FOR UPDATE",
    )
    .bind(&job.workspace)
    .bind(job.due_at)
    .bind(job.fence)
    .fetch_optional(&mut **transaction)
    .await
    .map(|current| current.is_some())
}

async fn finish(transaction: &mut Transaction<'_, Postgres>, job: &Job) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE google_workspace_schedules
         SET next_due_at = CASE
                 WHEN enabled AND next_due_at <= statement_timestamp()
                     THEN next_due_at + make_interval(hours => interval_hours)
                 ELSE next_due_at
             END,
             run_requested_at = CASE WHEN $2 THEN NULL ELSE run_requested_at END,
             run_requested_by_member_id =
                 CASE WHEN $2 THEN NULL ELSE run_requested_by_member_id END,
             lease_expires_at = NULL
         WHERE workspace_id = $1",
    )
    .bind(&job.workspace)
    // A request made while a scheduled run was at work stays, and runs next.
    .bind(job.requested_by.is_some())
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

pub async fn run(state: AppState, config: Arc<Config>) {
    if config.seal().is_none() {
        return;
    }
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if run_once(&state, &config).await.is_err() {
            tracing::warn!("Could not complete a scheduled Google Workspace collection");
        }
    }
}

fn unread(
    error: SourceError,
) -> (
    Collection,
    Reading,
    EssentialEightReading,
    open_compliance_google_workspace::system_alerts::SystemAlertsReading,
) {
    (
        Collection {
            administrators: Err(error),
            accounts: Err(error),
        },
        Reading::unread(error),
        EssentialEightReading::unread(error),
        open_compliance_google_workspace::system_alerts::SystemAlertsReading::unread(error),
    )
}

fn record_failure(error: collect::RecordError) -> sqlx::Error {
    match error {
        collect::RecordError::Database(error) => error,
        collect::RecordError::Check => {
            sqlx::Error::Protocol("Google Workspace check could not be recorded".into())
        }
    }
}

/// Runs the workspace's collection when it is due. Whether a run was recorded.
pub async fn run_once(state: &AppState, config: &Config) -> Result<bool, sqlx::Error> {
    let Some(seal) = config.seal() else {
        return Ok(false);
    };
    let generation = state.access.oidc.as_ref().map(|policy| policy.generation);
    let workspace = config.workspace();
    let mut claim_tx = state.pool.begin().await?;
    if let Some(generation) = generation
        && !oidc_store::require_current_policy(&mut claim_tx, generation).await?
    {
        return Ok(false);
    }
    if open_compliance_core::installation_identity::is_paused_held(&mut claim_tx).await? {
        return Ok(false);
    }
    // Checked under the claim: a disconnect waits for it, then stops later runs.
    if connector_inventory::collection_state(
        &mut claim_tx,
        workspace,
        Provider::GoogleWorkspace,
        true,
    )
    .await?
        != connector_inventory::CollectionState::Connected
    {
        return Ok(false);
    }
    let job = claim(&mut claim_tx, workspace).await?;
    let stored = grant::read(&mut claim_tx, workspace, false).await?;
    let expected = roster::read(&mut claim_tx, workspace).await?.expected();
    let required_policy_schemas = crate::test_settings::resolve(
        &mut claim_tx,
        workspace,
        &crate::connector_contract::google_directory::essential_eight::PARAMETERS[0],
    )
    .await?
    .names(
        crate::connector_contract::google_directory::essential_eight::REQUIRED_POLICY_SCHEMAS.key,
    )
    .unwrap_or_default();
    claim_tx.commit().await?;
    let Some(job) = job else {
        return Ok(false);
    };

    let started_at = Utc::now();
    let mut refused = None;
    let mut read_apps = None;
    let mut unopened = false;
    let ((collection, reading, essential_eight, system_alerts), granted) = match &stored {
        None => (unread(SourceError::Authentication), Vec::new()),
        Some(stored) => {
            match stored.token(seal, workspace) {
                // The server has another encryption secret than the one that sealed the token, for
                // example after a restore. The token is kept: it opens again with that secret.
                None => {
                    unopened = true;
                    (
                        unread(SourceError::Authentication),
                        stored.granted_scopes.clone(),
                    )
                }
                Some(token) => {
                    let (oauth, secret) = config.client();
                    match oauth.refresh(&token, secret).await {
                        Err(RefreshError::Refused) => {
                            refused = Some(stored.connection_id.clone());
                            (
                                unread(SourceError::Authentication),
                                stored.granted_scopes.clone(),
                            )
                        }
                        Err(RefreshError::Unavailable) => (
                            unread(SourceError::Unavailable),
                            stored.granted_scopes.clone(),
                        ),
                        Err(RefreshError::ResponseTooLarge) => (
                            unread(SourceError::ResponseTooLarge),
                            stored.granted_scopes.clone(),
                        ),
                        Ok((access, scopes)) => {
                            let granted = if scopes.is_empty() {
                                stored.granted_scopes.clone()
                            } else {
                                scopes
                            };
                            let (collected, listed) = tokio::join!(
                                access.collect_all_with_policy_schemas(
                                    config.directory(),
                                    config.customer(),
                                    &expected,
                                    &granted,
                                    &required_policy_schemas,
                                ),
                                apps::read(&access, config.directory(), &granted),
                            );
                            read_apps = Some(listed);
                            (collected, granted)
                        }
                    }
                }
            }
        }
    };
    let alert_center = config.collect_alert_center().await;
    let health = if stored.is_none() || refused.is_some() || unopened {
        HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        }
    } else {
        collect::health_after(&collection)
    };

    let mut tx = state.pool.begin().await?;
    if let Some(generation) = generation
        && !oidc_store::require_current_policy(&mut tx, generation).await?
    {
        return Ok(false);
    }
    if !lock_claim(&mut tx, &job).await? {
        return Ok(false);
    }
    if let Some(connection) = &refused {
        grant::delete(&mut tx, workspace, connection).await?;
    }
    // Acquire L3(S, CR) -> L3(S, PR) and perform ALL `checks` (CR.0) writes (`record_tests` +
    // admin check) strictly BEFORE `google_admin_accounts` (PR.2) writes per
    // `open_compliance_audit::evidence_retention::engine`.
    for class in ["connector_receipts", "people_records"] {
        sqlx::query(
            "SELECT pg_advisory_xact_lock_shared(
                 hashtextextended('evidence-retention-rule:' || $1 || ':' || $2, 0)
             )",
        )
        .bind(workspace)
        .bind(class)
        .execute(&mut *tx)
        .await?;
    }
    collect::record_tests(
        &mut tx,
        workspace,
        config.customer(),
        &reading,
        &essential_eight,
        &system_alerts,
        &alert_center,
        &granted,
        started_at,
    )
    .await
    .map_err(record_failure)?;
    // Without a stored grant nothing is known of the apps, so what was read before stays.
    if stored.is_some() {
        vendor_apps::record(
            &mut tx,
            workspace,
            Provider::GoogleWorkspace,
            &read_apps.unwrap_or_else(|| apps::unread(&granted)),
        )
        .await?;
    }
    collect::record(
        &mut tx,
        workspace,
        config.customer(),
        match &job.requested_by {
            // The operator who pressed "Run again" is the run's actor; no consent took place.
            Some(member) => collect::Trigger::Consent { member },
            None => collect::Trigger::Schedule,
        },
        &collection,
        &reading.users,
        &granted,
        health,
        started_at,
    )
    .await
    .map_err(record_failure)?;
    finish(&mut tx, &job).await?;
    tx.commit().await?;
    Ok(true)
}
