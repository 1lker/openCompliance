//! Runs the five JumpCloud critical tests on schedule and on operator demand, keeping every
//! network call outside database transactions and refusing to record if the connection changed
//! or was disconnected while JumpCloud answered.

use std::{sync::Arc, time::Duration};

use axum::http::{HeaderMap, StatusCode};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio::time::Instant;

use super::{
    COLLECTED, Config, Failure, Trigger as RunTrigger, WorkspaceConfig,
    client::ApiKey,
    rules::{
        self, DIRECTORY_INSIGHTS_SCOPE, Inputs, ORGANIZATIONS_SCOPE, PROVIDERS_SCOPE, Receipt,
        RecordedRoster, SYSTEM_INSIGHTS_SCOPE, SYSTEMS_SCOPE, SourceError, USERS_SCOPE,
    },
    store::{self, Claimed, ManualClaim, NewRun, TestResult},
};
use crate::{
    AppState, ErrorCode, access, asset_inventory,
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL, release_unrecorded},
        store as checks,
    },
    connector_inventory, device_roster, hr_roster,
    test_settings::{self, Settings},
};

/// Why a run recorded nothing.
#[derive(Debug, PartialEq, Eq)]
pub enum RunError {
    /// No connection, or it was replaced, removed, or superseded by a newer claim while JumpCloud
    /// answered.
    NotConnected,
    /// Disconnected in the connector inventory, or no longer set up for the workspace.
    Disconnected,
    /// Another scheduled or manual run currently holds the lease.
    AlreadyRunning,
    Database,
    /// No free database connection within the request's time.
    ServerBusy,
    /// The operator who asked for the run no longer holds the session or role.
    Refused(StatusCode, ErrorCode),
}

impl From<sqlx::Error> for RunError {
    fn from(error: sqlx::Error) -> Self {
        if crate::errors::no_free_connection(&error) {
            return Self::ServerBusy;
        }
        Self::Database
    }
}

/// How long one run may read JumpCloud: the schedule's lease.
pub(crate) fn budget() -> Duration {
    Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Who asked for a run: the schedule, or an operator whose session the recording transaction
/// checks again with `access::require_same_member`.
pub(crate) enum Trigger<'a> {
    Scheduled,
    Manual {
        state: &'a AppState,
        headers: &'a HeaderMap,
        member: &'a access::Member,
    },
}

/// What one observation pass collected before persisting.
pub(crate) struct Observed {
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) inputs: Inputs,
    pub(crate) failure: Option<Failure>,
    pub(crate) health: HealthChange,
}

/// Computes connection health after a run.
/// HTTP 401 (refused API key) records `Revoked` with `reason: None` (never `MissingPermission`,
/// matching `connector_inventory`).
pub(crate) fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if let Some(failure) = failure {
        return match failure {
            Failure::KeyUnreadable | Failure::KeyRefused => HealthChange {
                state: HealthState::Revoked,
                reason: None,
            },
            Failure::Unavailable => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::SourceUnavailable),
            },
        };
    }
    let errors = [
        inputs.organization_error,
        inputs.administrators_error,
        inputs.users_error,
        inputs.insights_error,
        inputs.systems_error,
        rules::effective_disk_encryption_error(inputs),
        rules::effective_bitlocker_error(inputs),
    ];
    if errors.contains(&Some(SourceError::Authentication)) {
        return HealthChange {
            state: HealthState::Revoked,
            reason: None,
        };
    }
    if let Some(error) = errors.into_iter().flatten().next() {
        return HealthChange {
            state: HealthState::Degraded,
            reason: Some(rules::coverage_reason(error)),
        };
    }
    HealthChange {
        state: HealthState::Verified,
        reason: None,
    }
}

/// Whether the JumpCloud run finished every JumpCloud API read that applies to this connection
/// without source, scope, or transport failure.
///
/// Single-organisation `jumpcloud.admin-mfa` records `Partial` coverage by design (JumpCloud
/// exposes no single-org administrator listing endpoint), and `jumpcloud.leavers-suspended`
/// records `Unknown` coverage whenever no external HR connector has recorded a complete people
/// roster (matching how Google Workspace keeps `google_directory_runs` complete independently of
/// the HR roster). Neither by-design gap marks a healthy run incomplete in `jumpcloud_runs`,
/// `ops_metrics`, or `connector_inventory`, while each check keeps its own incomplete coverage
/// state.
pub(crate) fn run_complete(inputs: &Inputs, failure: Option<Failure>) -> bool {
    failure.is_none()
        && inputs.organization.is_some()
        && inputs.organization_error.is_none()
        && (inputs.provider_id.is_none()
            || (inputs.administrators.is_some() && inputs.administrators_error.is_none()))
        && inputs.users_error.is_none()
        && inputs.insights_event_count.is_some()
        && inputs.insights_error.is_none()
        && inputs.systems_error.is_none()
        && rules::effective_disk_encryption_error(inputs).is_none()
        && rules::effective_bitlocker_error(inputs).is_none()
}

/// Performs all read-only JumpCloud calls for one run, with no database transaction open.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn observe(
    config: &WorkspaceConfig,
    org_id: &str,
    org_name: &str,
    send_org_header: bool,
    provider_id: Option<&str>,
    api_key: Option<ApiKey>,
    roster: Option<RecordedRoster>,
    users_mfa_settings: Settings,
    leavers_settings: Settings,
    disk_encryption_settings: Settings,
    deadline: Instant,
) -> Observed {
    observe_latest(
        config,
        org_id,
        org_name,
        send_org_header,
        provider_id,
        api_key,
        roster,
        Vec::new(),
        users_mfa_settings,
        leavers_settings,
        disk_encryption_settings,
        deadline,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn observe_latest(
    config: &WorkspaceConfig,
    org_id: &str,
    org_name: &str,
    send_org_header: bool,
    provider_id: Option<&str>,
    api_key: Option<ApiKey>,
    roster: Option<RecordedRoster>,
    hr_roster_conflicts: Vec<Provider>,
    users_mfa_settings: Settings,
    leavers_settings: Settings,
    disk_encryption_settings: Settings,
    deadline: Instant,
) -> Observed {
    let started_at = Utc::now();
    let org_header = send_org_header.then_some(org_id);
    let mut inputs = Inputs {
        org_id: org_id.to_owned(),
        org_name: org_name.to_owned(),
        provider_id: provider_id.map(str::to_owned),
        started_at,
        observed_at: started_at,
        missing_scopes: Vec::new(),
        organization: None,
        organization_error: None,
        administrators: None,
        administrators_error: None,
        users: Vec::new(),
        users_error: None,
        insights_event_count: None,
        insights_error: None,
        hr_roster: roster,
        hr_roster_conflicts,
        users_mfa_settings: users_mfa_settings.into_vec(),
        leavers_settings: leavers_settings.into_vec(),
        systems: Vec::new(),
        systems_error: None,
        disk_encryption_volumes: Vec::new(),
        disk_encryption_error: None,
        bitlocker_volumes: Vec::new(),
        bitlocker_error: None,
        disk_encryption_settings: disk_encryption_settings.into_vec(),
        protections: Vec::new(),
    };

    let failure = match api_key {
        None => {
            inputs.organization_error = Some(SourceError::Authentication);
            if provider_id.is_some() {
                inputs.administrators_error = Some(SourceError::Authentication);
            }
            inputs.users_error = Some(SourceError::Authentication);
            inputs.insights_error = Some(SourceError::Authentication);
            inputs.systems_error = Some(SourceError::Authentication);
            inputs.disk_encryption_error = Some(SourceError::Authentication);
            inputs.bitlocker_error = Some(SourceError::Authentication);
            Some(Failure::KeyUnreadable)
        }
        Some(key) => {
            let org_res = config
                .jumpcloud()
                .get_organization(&key, org_id, org_header, deadline)
                .await;
            match org_res {
                Ok(org) => {
                    inputs.org_name = store::bounded_org_name(&org.display_name, &org.id);
                    inputs.organization = Some(org);
                }
                Err(SourceError::Authentication) => {
                    // HTTP 401 on the initial call: key was reset or revoked. Short-circuit and
                    // classify accurately as KeyRefused (NEVER missing scope).
                    inputs.organization_error = Some(SourceError::Authentication);
                    if provider_id.is_some() {
                        inputs.administrators_error = Some(SourceError::Authentication);
                    }
                    inputs.users_error = Some(SourceError::Authentication);
                    inputs.insights_error = Some(SourceError::Authentication);
                    inputs.systems_error = Some(SourceError::Authentication);
                    inputs.disk_encryption_error = Some(SourceError::Authentication);
                    inputs.bitlocker_error = Some(SourceError::Authentication);
                    inputs.observed_at = Utc::now().max(started_at);
                    let health = run_health(&inputs, Some(Failure::KeyRefused));
                    return Observed {
                        started_at,
                        inputs,
                        failure: Some(Failure::KeyRefused),
                        health,
                    };
                }
                Err(error) => {
                    if error == SourceError::ScopeDenied {
                        inputs.missing_scopes.push(ORGANIZATIONS_SCOPE.to_owned());
                    }
                    inputs.organization_error = Some(error);
                }
            }

            if let Some(pid) = provider_id {
                let admins = config
                    .jumpcloud()
                    .list_provider_administrators(&key, pid, deadline)
                    .await;
                if admins.error == Some(SourceError::ScopeDenied) {
                    inputs.missing_scopes.push(PROVIDERS_SCOPE.to_owned());
                }
                inputs.administrators_error = admins.error;
                inputs.administrators = Some(admins.items);
            }

            let users = config
                .jumpcloud()
                .list_system_users(&key, org_header, deadline)
                .await;
            if users.error == Some(SourceError::ScopeDenied) {
                inputs.missing_scopes.push(USERS_SCOPE.to_owned());
            }
            inputs.users = users.items;
            inputs.users_error = users.error;

            let probe = config
                .jumpcloud()
                .probe_directory_insights(&key, org_header, Utc::now(), deadline)
                .await;
            if probe.error == Some(SourceError::ScopeDenied) {
                inputs
                    .missing_scopes
                    .push(DIRECTORY_INSIGHTS_SCOPE.to_owned());
            }
            inputs.insights_event_count = probe.event_count;
            inputs.insights_error = probe.error;

            let systems = config
                .jumpcloud()
                .list_systems(&key, org_header, deadline)
                .await;
            if systems.error == Some(SourceError::ScopeDenied) {
                inputs.missing_scopes.push(SYSTEMS_SCOPE.to_owned());
            }
            inputs.systems = systems.items;
            inputs.systems_error = systems.error;

            let disk_encryption = config
                .jumpcloud()
                .list_system_insights_disk_encryption(&key, org_header, deadline)
                .await;
            if disk_encryption.error == Some(SourceError::ScopeDenied) {
                inputs.missing_scopes.push(SYSTEM_INSIGHTS_SCOPE.to_owned());
            }
            inputs.disk_encryption_volumes = disk_encryption.items;
            inputs.disk_encryption_error = disk_encryption.error;

            let bitlocker = config
                .jumpcloud()
                .list_system_insights_bitlocker(&key, org_header, deadline)
                .await;
            if bitlocker.error == Some(SourceError::ScopeDenied) {
                inputs.missing_scopes.push(SYSTEM_INSIGHTS_SCOPE.to_owned());
            }
            inputs.bitlocker_volumes = bitlocker.items;
            inputs.bitlocker_error = bitlocker.error;

            // Only the device register shows these, so a gap here changes neither the connection's
            // health nor a test. Both need the licence and scope the two reads above used.
            if inputs.disk_encryption_error.is_none() && inputs.bitlocker_error.is_none() {
                inputs.protections = config
                    .jumpcloud()
                    .list_system_protections(&key, org_header, deadline)
                    .await;
            }

            inputs.missing_scopes.sort();
            inputs.missing_scopes.dedup();

            // Check whether every applicable call failed with Authentication or Unavailable and
            // read nothing. All endpoints count alongside organisation/users/insights, matching
            // `run_health` and `run_complete`.
            let observed_any = inputs.organization.is_some()
                || !inputs.users.is_empty()
                || inputs
                    .administrators
                    .as_ref()
                    .is_some_and(|list| !list.is_empty())
                || inputs.insights_event_count.is_some()
                || !inputs.systems.is_empty()
                || !inputs.disk_encryption_volumes.is_empty()
                || !inputs.bitlocker_volumes.is_empty();
            let mut all_errors = vec![
                inputs.organization_error,
                inputs.users_error,
                inputs.insights_error,
                inputs.systems_error,
                inputs.disk_encryption_error,
                inputs.bitlocker_error,
            ];
            if provider_id.is_some() {
                all_errors.push(inputs.administrators_error);
            }
            if !observed_any
                && all_errors.iter().all(Option::is_some)
                && all_errors.contains(&Some(SourceError::Authentication))
            {
                Some(Failure::KeyRefused)
            } else if !observed_any
                && all_errors
                    .iter()
                    .all(|err| *err == Some(SourceError::Unavailable))
            {
                Some(Failure::Unavailable)
            } else {
                None
            }
        }
    };

    inputs.observed_at = Utc::now().max(started_at);
    let health = run_health(&inputs, failure);
    Observed {
        started_at,
        inputs,
        failure,
        health,
    }
}

struct ClaimContext {
    claimed: Claimed,
    roster: Option<RecordedRoster>,
    hr_roster_conflicts: Vec<Provider>,
    users_mfa_settings: Settings,
    leavers_settings: Settings,
    disk_encryption_settings: Settings,
}

async fn load_context(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
    claimed: Claimed,
) -> Result<ClaimContext, sqlx::Error> {
    let (roster, hr_roster_conflicts) =
        hr_roster::latest_for_checks(&mut *connection, workspace, Utc::now())
            .await?
            .into_parts();
    let roster = roster.map(RecordedRoster::from);
    let users_mfa_settings =
        test_settings::resolve(&mut *connection, workspace, &rules::USERS_MFA_PARAMETERS).await?;
    let leavers_settings =
        test_settings::resolve(&mut *connection, workspace, &rules::LEAVERS_PARAMETERS).await?;
    let disk_encryption_settings = test_settings::resolve(
        &mut *connection,
        workspace,
        &rules::DISK_ENCRYPTION_PARAMETERS,
    )
    .await?;
    Ok(ClaimContext {
        claimed,
        roster,
        hr_roster_conflicts,
        users_mfa_settings,
        leavers_settings,
        disk_encryption_settings,
    })
}

fn timed_out_observed(context: ClaimContext, started_at: DateTime<Utc>) -> Observed {
    let ClaimContext {
        claimed,
        roster,
        hr_roster_conflicts,
        users_mfa_settings,
        leavers_settings,
        disk_encryption_settings,
    } = context;
    let administrators_error = claimed
        .provider_id
        .as_ref()
        .map(|_| SourceError::Unavailable);
    let inputs = Inputs {
        org_id: claimed.org_id,
        org_name: claimed.org_name,
        provider_id: claimed.provider_id,
        started_at,
        observed_at: Utc::now().max(started_at),
        missing_scopes: Vec::new(),
        organization: None,
        organization_error: Some(SourceError::Unavailable),
        administrators: None,
        administrators_error,
        users: Vec::new(),
        users_error: Some(SourceError::Unavailable),
        insights_event_count: None,
        insights_error: Some(SourceError::Unavailable),
        hr_roster: roster,
        hr_roster_conflicts,
        users_mfa_settings: users_mfa_settings.into_vec(),
        leavers_settings: leavers_settings.into_vec(),
        systems: Vec::new(),
        systems_error: Some(SourceError::Unavailable),
        disk_encryption_volumes: Vec::new(),
        disk_encryption_error: Some(SourceError::Unavailable),
        bitlocker_volumes: Vec::new(),
        bitlocker_error: Some(SourceError::Unavailable),
        disk_encryption_settings: disk_encryption_settings.into_vec(),
        protections: Vec::new(),
    };
    let failure = Some(Failure::Unavailable);
    let health = run_health(&inputs, failure);
    Observed {
        started_at,
        inputs,
        failure,
        health,
    }
}

/// Runs a claimed JumpCloud observation pass under the lease deadline, records all five checks,
/// updates `device_rosters` when guarded, records health transitions and the run receipt if
/// `context.claimed.claim_fence` is still current, and releases only this claim's lease however
/// the run finishes.
async fn execute_claimed(
    pool: &PgPool,
    config: &WorkspaceConfig,
    context: ClaimContext,
    trigger: Trigger<'_>,
) -> Result<Vec<TestResult>, RunError> {
    let workspace = config.workspace();
    let claim_fence = context.claimed.claim_fence;
    let outcome = run_claimed_body(pool, config, context, trigger).await;
    if outcome.is_err() {
        release_unrecorded(pool, Provider::Jumpcloud, workspace, claim_fence).await;
    }
    outcome
}

async fn run_claimed_body(
    pool: &PgPool,
    config: &WorkspaceConfig,
    context: ClaimContext,
    trigger: Trigger<'_>,
) -> Result<Vec<TestResult>, RunError> {
    let workspace = config.workspace();
    let org_id = context.claimed.org_id.clone();
    let claim_fence = context.claimed.claim_fence;
    let api_key = config
        .seal()
        .open(workspace, &org_id, &context.claimed.sealed_api_key);
    let started_at = Utc::now();
    let budget = budget();
    let deadline = Instant::now() + budget;
    let timed = tokio::time::timeout(
        budget,
        observe_latest(
            config,
            &context.claimed.org_id,
            &context.claimed.org_name,
            context.claimed.send_org_header,
            context.claimed.provider_id.as_deref(),
            api_key,
            context.roster.clone(),
            context.hr_roster_conflicts.clone(),
            context.users_mfa_settings.clone(),
            context.leavers_settings.clone(),
            context.disk_encryption_settings.clone(),
            deadline,
        ),
    )
    .await;
    let observed = timed.unwrap_or_else(|_| timed_out_observed(context, started_at));

    let (results, assessment) = rules::evaluate_run(workspace, &observed.inputs);
    let complete = run_complete(&observed.inputs, observed.failure);
    let receipt = Receipt {
        receipt_version: rules::RECEIPT_VERSION.to_owned(),
        inputs: observed.inputs,
        assessment,
    };

    let mut tx = pool.begin().await?;
    let (run_trigger, requested_by) = match trigger {
        Trigger::Scheduled => (RunTrigger::Scheduled, None),
        Trigger::Manual {
            state,
            headers,
            member,
        } => {
            access::require_same_member(&mut tx, state, headers, member)
                .await
                .map_err(|error| RunError::Refused(error.status(), error.code()))?;
            (RunTrigger::Manual, Some(member.member_id.as_str()))
        }
    };
    // Lock `connector_inventory` before `jumpcloud_connections` to match the global lock order
    // across disconnect, connect, verify, schedule, and collection runs.
    let disconnected =
        connector_inventory::disconnected_held(&mut tx, workspace, Provider::Jumpcloud).await?
            || !config.still_set_up(&mut tx).await?;
    if !store::still_connected(&mut tx, workspace, claim_fence).await? {
        return Err(RunError::NotConnected);
    }
    if disconnected {
        return Err(RunError::Disconnected);
    }
    if let Some(org) = &receipt.inputs.organization {
        store::refresh_org_name(&mut tx, workspace, &org.id, &org.display_name).await?;
    }
    let mut recorded = Vec::with_capacity(results.len());
    for result in &results {
        let check_id = checks::record(&mut tx, workspace, result)
            .await
            .map_err(|_| RunError::Database)?;
        recorded.push(TestResult {
            rule_id: result.collection().rule.id.to_owned(),
            check_id,
            outcome: rules::Outcome::from_contract(result.outcome()),
            description: result.description().to_owned(),
        });
    }
    // Guarded shared device_rosters write: JumpCloud contributes only while it manages computers.
    // A whole read without managed systems removes any prior JumpCloud row so it stops contributing.
    // Every failed read, an HTTP 403 on `/api/systems` included, keeps the last whole list and marks
    // the row incomplete so EDR checks fail closed; without a row there is nothing to keep.
    let roster = rules::device_roster(&receipt.inputs);
    if roster.complete && !roster.devices.is_empty() {
        device_roster::record_with_postures(
            &mut tx,
            workspace,
            Provider::Jumpcloud,
            &roster,
            &rules::device_postures(&receipt.inputs),
        )
        .await?;
    } else if roster.complete {
        device_roster::record_none(&mut tx, workspace, Provider::Jumpcloud, roster.as_of).await?;
    } else if store::has_device_roster(&mut tx, workspace).await? {
        device_roster::record_with_postures(
            &mut tx,
            workspace,
            Provider::Jumpcloud,
            &roster,
            &rules::device_postures(&receipt.inputs),
        )
        .await?;
    } else {
        asset_inventory::stop_counting_devices(&mut tx, workspace, Provider::Jumpcloud).await?;
    }
    health::record_change(&mut tx, workspace, Provider::Jumpcloud, observed.health).await?;
    store::record_run(
        &mut tx,
        workspace,
        NewRun {
            org_id: &org_id,
            trigger: run_trigger,
            requested_by,
            started_at: observed.started_at,
            finished_at: receipt.inputs.observed_at,
            complete,
            failure: observed.failure,
            checks: &recorded,
            receipt: &receipt,
        },
    )
    .await?;
    if let Some(member_id) = requested_by {
        let first_check_id = recorded.first().map(|check| check.check_id.as_str());
        access::event(&mut tx, workspace, member_id, COLLECTED, first_check_id).await?;
    }
    store::release(&mut tx, workspace, claim_fence).await?;
    tx.commit().await?;
    Ok(recorded)
}

/// Claims the connection lease, reads JumpCloud once for `config.workspace()`, records all five
/// checks, connection health, and the run receipt, and returns the five recorded test results.
/// Refuses to record if the connection was disconnected, replaced, or superseded while JumpCloud
/// answered.
pub(crate) async fn run_tests(
    pool: &PgPool,
    config: &WorkspaceConfig,
    trigger: Trigger<'_>,
) -> Result<Vec<TestResult>, RunError> {
    let workspace = config.workspace();
    let context = {
        let mut tx = pool.begin().await?;
        if let Trigger::Manual {
            state,
            headers,
            member,
        } = trigger
        {
            access::require_same_member(&mut tx, state, headers, member)
                .await
                .map_err(|error| RunError::Refused(error.status(), error.code()))?;
        }
        let disconnected =
            connector_inventory::disconnected_held(&mut tx, workspace, Provider::Jumpcloud).await?;
        if disconnected {
            if store::connected_org(&mut tx, workspace).await?.is_none() {
                return Err(RunError::NotConnected);
            }
            return Err(RunError::Disconnected);
        }
        let claimed = match store::claim_manual(&mut tx, workspace).await? {
            ManualClaim::NotConnected => return Err(RunError::NotConnected),
            ManualClaim::AlreadyRunning => return Err(RunError::AlreadyRunning),
            ManualClaim::Claimed(claimed) => claimed,
        };
        let context = load_context(&mut tx, workspace, claimed).await?;
        tx.commit().await?;
        context
    };

    execute_claimed(pool, config, context, trigger).await
}

/// Runs `workspace`'s scheduled JumpCloud run, if it is due. Returns whether a run was recorded.
pub async fn run_once(
    pool: &PgPool,
    config: &Arc<Config>,
    workspace: &str,
) -> Result<bool, RunError> {
    let (config, context) = {
        let mut tx = pool.begin().await?;
        if connector_inventory::disconnected_held(&mut tx, workspace, Provider::Jumpcloud).await? {
            return Ok(false);
        }
        let Some(config) = config.set_up_for(&mut tx, workspace).await? else {
            return Ok(false);
        };
        let Some(claimed) = store::claim_due(&mut tx, workspace).await? else {
            return Ok(false);
        };
        let context = load_context(&mut tx, workspace, claimed).await?;
        tx.commit().await?;
        (config, context)
    };
    execute_claimed(pool, &config, context, Trigger::Scheduled)
        .await
        .map(|_| true)
}

/// Runs every scheduled JumpCloud run that is due, one workspace after the other. A run that fails
/// is logged and keeps no other workspace from its turn.
pub async fn run_due(pool: &PgPool, config: &Arc<Config>) {
    let due = match config.workspace() {
        Some(workspace) => vec![workspace.to_owned()],
        None => match store::due_workspaces(pool).await {
            Ok(due) => due,
            Err(_) => {
                tracing::warn!("Could not read which scheduled JumpCloud runs are due");
                return;
            }
        },
    };
    for workspace in due {
        match run_once(pool, config, &workspace).await {
            Ok(_)
            | Err(RunError::NotConnected | RunError::Disconnected | RunError::AlreadyRunning) => {}
            Err(RunError::Database | RunError::ServerBusy | RunError::Refused(..)) => {
                tracing::warn!(
                    workspace = %workspace,
                    "Could not complete a scheduled JumpCloud run"
                );
            }
        }
    }
}

/// Checks for due runs every poll interval for as long as the server runs.
pub async fn run(pool: PgPool, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        run_due(&pool, &config).await;
    }
}
