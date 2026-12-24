//! Runs the Slack tests: on the connection's schedule, and when an operator asks for a run now.

use std::{sync::Arc, time::Duration};

use axum::http::HeaderMap;
use chrono::Utc;
use sqlx::PgPool;
use tokio::time::Instant;

use super::{
    Config,
    client::{AdminListing, Listing, SlackError},
    rules::{self, Plan, Reading},
    store::{self, NewRun, TestResult},
};
use crate::{
    AppState, ErrorCode, access,
    connector_contract::{
        Provider, health, portable,
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store as checks,
    },
    hr_roster, test_settings,
};

/// Why a run recorded nothing.
#[derive(Debug, PartialEq, Eq)]
pub enum RunError {
    /// No connection, or not the one the run read: a disconnect or reconnect since it started.
    NotConnected,
    Database,
    /// No free database connection within the request's time.
    ServerBusy,
    /// The operator who asked for the run no longer holds the session or the role: the status
    /// and error code to answer with.
    Refused(axum::http::StatusCode, ErrorCode),
}

impl From<sqlx::Error> for RunError {
    fn from(error: sqlx::Error) -> Self {
        if crate::errors::no_free_connection(&error) {
            return Self::ServerBusy;
        }
        Self::Database
    }
}

/// How long one run may read Slack: the schedule's lease.
pub fn budget() -> Duration {
    Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Who asked for a run: the schedule, or an operator whose session the recording transaction
/// checks again.
pub(crate) enum Trigger<'a> {
    Scheduled,
    Manual {
        state: &'a AppState,
        headers: &'a HeaderMap,
        member: &'a access::Member,
    },
}

/// Reads the workspace once, records every test's check and the run, and returns the tests'
/// results. A token that does not open or is refused records insufficient evidence. Nothing is
/// recorded when the connection the run read was replaced or removed meanwhile.
pub(crate) async fn run_tests(
    pool: &PgPool,
    config: &Config,
    trigger: Trigger<'_>,
    stored: store::Stored,
) -> Result<Vec<TestResult>, RunError> {
    let workspace = config.workspace();
    let started_at = Utc::now();
    let token = config
        .seal
        .open(workspace, &stored.team_id, &stored.sealed_token);
    let budget = budget();
    let deadline = Instant::now() + budget;
    let refused = |error| {
        (
            None,
            Listing {
                members: Vec::new(),
                error: Some(error),
            },
            None,
            None,
            None,
        )
    };
    let (identity, listing, admin, deactivated_admin, admins_and_owners): (
        _,
        _,
        Option<AdminListing>,
        Option<AdminListing>,
        _,
    ) = match token {
        None => refused(SlackError::Authentication),
        Some(token) => {
            let read = async {
                match config.slack.identify(&token).await {
                    Ok(identity)
                        if identity.team_id == stored.team_id
                            || identity.enterprise_id.as_deref()
                                == Some(stored.team_id.as_str()) =>
                    {
                        // An org-level token lists the workspace `auth.test` names; a
                        // workspace token ignores the parameter.
                        let team = (identity.enterprise_id.as_deref()
                            != Some(identity.team_id.as_str()))
                        .then_some(identity.team_id.as_str());
                        let listing = config.slack.members(&token, team, deadline).await;
                        let (admin, deactivated_admin, admins_and_owners) = if stored
                            .enterprise_install
                        {
                            (
                                Some(config.slack.admin_users(&token, team, deadline).await),
                                Some(
                                    config
                                        .slack
                                        .deactivated_admin_users(&token, team, deadline)
                                        .await,
                                ),
                                Some(config.slack.admins_and_owners(&token, team, deadline).await),
                            )
                        } else {
                            (None, None, None)
                        };
                        (
                            Some(identity),
                            listing,
                            admin,
                            deactivated_admin,
                            admins_and_owners,
                        )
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
    // The workspace read: on an org-level install, the one `auth.test` names.
    let (read_team_id, team_name) = identity.as_ref().map_or(
        (stored.read_team_id.as_str(), stored.team_name.as_str()),
        |identity| (identity.team_id.as_str(), identity.team_name.as_str()),
    );
    let granted_scopes: &[String] = identity
        .as_ref()
        .map(|identity| identity.granted_scopes.as_slice())
        .filter(|scopes| !scopes.is_empty())
        .unwrap_or(&stored.granted_scopes);
    let reading = Reading {
        team_id: read_team_id,
        team_name,
        plan,
        listing: &listing,
        admin: admin.as_ref(),
        deactivated_admin: deactivated_admin.as_ref(),
        admins_and_owners: admins_and_owners.as_ref(),
        granted_scopes,
        sso_enforces_mfa: stored.sso_enforces_mfa,
        sso_not_used: stored.sso_not_used,
        started_at,
        finished_at,
    };
    let mut tx = pool.begin().await?;
    let requested_by = match trigger {
        Trigger::Scheduled => None,
        Trigger::Manual {
            state,
            headers,
            member,
        } => {
            access::require_same_member(&mut tx, state, headers, member)
                .await
                .map_err(|error| RunError::Refused(error.status(), error.code()))?;
            Some(member.member_id.as_str())
        }
    };
    // A disconnect or reconnect while the run read Slack stops it from recording anything.
    if !store::still_connected(&mut tx, workspace, stored.claim_fence).await? {
        return Err(RunError::NotConnected);
    }
    if let Some(identity) = &identity {
        store::refresh_identity(&mut tx, workspace, identity).await?;
    }
    let count_settings =
        test_settings::resolve(&mut tx, workspace, &rules::OWNER_ADMIN_COUNT_PARAMETERS).await?;
    let results = reading.results(&count_settings);
    let roster = hr_roster::latest_for_checks(&mut tx, workspace, Utc::now()).await?;
    let leaver_settings =
        test_settings::resolve(&mut tx, workspace, &rules::LEAVERS_PARAMETERS).await?;
    let leavers = reading.leavers_result(workspace, &roster, &leaver_settings);
    let mut recorded = Vec::with_capacity(results.len() + 1);
    for result in results
        .into_iter()
        .map(|result| portable::without_unfit_resources(workspace, result))
        .chain([leavers])
    {
        let check_id = checks::record(&mut tx, workspace, &result)
            .await
            .map_err(|_| RunError::Database)?;
        recorded.push(TestResult {
            rule_id: result.collection().rule.id.to_owned(),
            check_id,
            outcome: result.outcome(),
            description: result.description().to_owned(),
        });
    }
    let error = reading.error();
    health::record(
        &mut tx,
        workspace,
        Provider::Slack,
        rules::health(error, !listing.members.is_empty()),
    )
    .await?;
    store::record_run(
        &mut tx,
        workspace,
        NewRun {
            team_id: read_team_id,
            requested_by,
            started_at,
            finished_at,
            complete: error.is_none(),
            checks: &recorded,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(recorded)
}

/// Runs the due scheduled run, if any. Returns whether a run was recorded.
pub async fn run_once(pool: &PgPool, config: &Config) -> Result<bool, RunError> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(false);
    }
    let claimed = store::claim_due(&mut tx, config.workspace()).await?;
    let Some(lease) = claimed else {
        return Ok(false);
    };
    let stored = store::connection(&mut tx, config.workspace(), false)
        .await?
        .ok_or(RunError::NotConnected)?;
    tx.commit().await?;
    let result = run_tests(pool, config, Trigger::Scheduled, stored).await;
    let mut connection = pool.acquire().await?;
    if matches!(result, Err(RunError::Database | RunError::ServerBusy)) {
        store::release_unrecorded(&mut connection, config.workspace(), lease).await?;
    } else {
        store::release(&mut connection, config.workspace(), lease).await?;
    }
    result.map(|_| true)
}

/// Checks for a due run every poll interval, for as long as the server runs.
pub async fn run(pool: PgPool, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        match run_once(&pool, &config).await {
            Ok(_) | Err(RunError::NotConnected) => {}
            Err(RunError::Database | RunError::ServerBusy | RunError::Refused(..)) => {
                tracing::warn!("Could not complete a scheduled Slack run");
            }
        }
    }
}

/// Use only users.list and the same workspace binding as the scheduled read. `None` when
/// Slack could not be read, an error when our own database could not.
pub async fn review_accounts(
    config: &Config,
    pool: &PgPool,
) -> Result<Option<Vec<open_compliance_connectors::ReviewIdentity>>, sqlx::Error> {
    let stored = {
        let mut db = pool.acquire().await?;
        store::connection(&mut db, config.workspace(), false).await?
    };
    Ok(match stored {
        Some(stored) => workspace_accounts(config, stored).await,
        None => None,
    })
}

async fn workspace_accounts(
    config: &Config,
    stored: store::Stored,
) -> Option<Vec<open_compliance_connectors::ReviewIdentity>> {
    use open_compliance_connectors::ReviewIdentity;
    let token = config
        .seal
        .open(config.workspace(), &stored.team_id, &stored.sealed_token)?;
    let identity = config.slack.identify(&token).await.ok()?;
    if (identity.team_id != stored.team_id
        && identity.enterprise_id.as_deref() != Some(stored.team_id.as_str()))
        || identity.team_id != stored.read_team_id
    {
        return None;
    }
    let team = (identity.enterprise_id.as_deref() != Some(identity.team_id.as_str()))
        .then_some(identity.team_id.as_str());
    let listing = config
        .slack
        .members(&token, team, Instant::now() + budget())
        .await;
    if listing.error.is_some() {
        return None;
    }
    Some(
        listing
            .members
            .into_iter()
            .filter(|m| m.active_person())
            .map(|m| ReviewIdentity {
                account: if m.name.is_empty() {
                    m.id.clone()
                } else {
                    m.name.clone()
                },
                display_name: Some(m.display_name().to_owned()),
                email: m.email().map(str::to_owned),
                mfa: m.has_2fa,
                subject: Some(m.id),
                roles: vec![
                    if m.is_owner == Some(true) {
                        "Owner"
                    } else if m.is_admin == Some(true) {
                        "Admin"
                    } else {
                        "Member"
                    }
                    .to_owned(),
                ],
                ..Default::default()
            })
            .collect(),
    )
}
