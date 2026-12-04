//! Runs the Slack tests: on the connection's schedule, and when an operator asks for a run now.

use std::{sync::Arc, time::Duration};

use chrono::Utc;
use sqlx::PgPool;

use super::{
    Config,
    client::{AdminListing, Listing, SlackError},
    rules::{self, Parameters, Plan, Reading},
    store::{self, NewRun, TestResult},
};
use crate::{
    connector_contract::{Provider, health, store as checks},
    github_schedule::POLL_INTERVAL,
    github_schedule_store::LEASE_SECONDS,
};

/// Why a run recorded nothing.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RunError {
    NotConnected,
    Database,
}

impl From<sqlx::Error> for RunError {
    fn from(_: sqlx::Error) -> Self {
        Self::Database
    }
}

/// Reads the workspace once, records every test's check and the run, and returns the tests'
/// results. A token that does not open or is refused records insufficient evidence.
pub(crate) async fn run_tests(
    pool: &PgPool,
    config: &Config,
    requested_by: Option<&str>,
) -> Result<Vec<TestResult>, RunError> {
    let workspace = config.workspace();
    let stored = {
        let mut connection = pool.acquire().await?;
        store::connection(&mut connection, workspace, false).await?
    }
    .ok_or(RunError::NotConnected)?;
    let started_at = Utc::now();
    let token = config
        .seal
        .open(workspace, &stored.team_id, &stored.sealed_token);
    let budget = Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()));
    let refused = |error| {
        (
            None,
            Listing {
                members: Vec::new(),
                error: Some(error),
            },
            None,
        )
    };
    let (identity, listing, admin): (_, _, Option<AdminListing>) = match token {
        None => refused(SlackError::Authentication),
        Some(token) => {
            let read = async {
                match config.slack.identify(&token).await {
                    Ok(identity)
                        if identity.team_id == stored.team_id
                            || identity.enterprise_id.as_deref()
                                == Some(stored.team_id.as_str()) =>
                    {
                        // An org-level token lists the configured workspace; when the
                        // organization itself is configured, Slack decides what it lists.
                        let team = (identity.enterprise_id.as_deref()
                            != Some(stored.team_id.as_str()))
                        .then_some(stored.team_id.as_str());
                        let listing = config.slack.members(&token, team).await;
                        let admin = if stored.enterprise_install {
                            Some(config.slack.admin_users(&token, team).await)
                        } else {
                            None
                        };
                        (Some(identity), listing, admin)
                    }
                    Ok(_) => refused(SlackError::Authentication),
                    Err(error) => refused(error),
                }
            };
            tokio::time::timeout(budget, read)
                .await
                .unwrap_or_else(|_| refused(SlackError::Unavailable))
        }
    };
    let finished_at = Utc::now();
    let plan = identity
        .as_ref()
        .map(Plan::of)
        .or_else(|| Plan::parse(&stored.plan));
    let team_name = identity
        .as_ref()
        .map_or(stored.team_name.as_str(), |identity| {
            identity.team_name.as_str()
        });
    let reading = Reading {
        team_id: &stored.team_id,
        team_name,
        plan,
        listing: &listing,
        admin: admin.as_ref(),
        sso_enforces_mfa: stored.sso_enforces_mfa,
        started_at,
        finished_at,
    };
    let results = reading.results(Parameters {
        max_owners_and_admins: stored.max_owners_and_admins,
    });

    let mut tx = pool.begin().await?;
    // A disconnect while the run read Slack stops it from recording anything.
    if store::connection(&mut tx, workspace, true).await?.is_none() {
        return Err(RunError::NotConnected);
    }
    if let Some(identity) = &identity {
        store::refresh_identity(
            &mut tx,
            workspace,
            &identity.team_name,
            Plan::of(identity).as_str(),
            &identity.granted_scopes,
        )
        .await?;
    }
    let mut recorded = Vec::with_capacity(results.len());
    for result in &results {
        let check_id = checks::record(&mut tx, workspace, result)
            .await
            .map_err(|_| RunError::Database)?;
        recorded.push(TestResult {
            rule_id: result.collection().rule.id.to_owned(),
            check_id,
            outcome: result.outcome(),
            description: result.description().to_owned(),
        });
    }
    health::record(
        &mut tx,
        workspace,
        Provider::Slack,
        rules::health(listing.error, !listing.members.is_empty()),
    )
    .await?;
    store::record_run(
        &mut tx,
        workspace,
        NewRun {
            team_id: &stored.team_id,
            requested_by,
            started_at,
            finished_at,
            complete: listing.error.is_none(),
            checks: &recorded,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(recorded)
}

/// Runs the due scheduled run, if any. Returns whether a run was recorded.
pub(crate) async fn run_once(pool: &PgPool, config: &Config) -> Result<bool, RunError> {
    let mut tx = pool.begin().await?;
    let claimed = store::claim_due(&mut tx, config.workspace()).await?;
    tx.commit().await?;
    if !claimed {
        return Ok(false);
    }
    let result = run_tests(pool, config, None).await;
    let mut connection = pool.acquire().await?;
    store::release(&mut connection, config.workspace()).await?;
    result.map(|_| true)
}

/// Checks for a due run every poll interval, for as long as the server runs.
pub(crate) async fn run(pool: PgPool, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        match run_once(&pool, &config).await {
            Ok(_) | Err(RunError::NotConnected) => {}
            Err(RunError::Database) => tracing::warn!("Could not complete a scheduled Slack run"),
        }
    }
}
