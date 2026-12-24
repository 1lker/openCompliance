//! What the Google Workspace screen reads and changes: whether unattended collection can run,
//! the stored grant, the schedule, the roster and its differences, and disconnecting.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use open_compliance_connectors::vendor_apps;
use open_compliance_google_workspace::{
    SCOPES,
    admins::{Administrator, DifferenceKind, Roles},
    oauth::RefreshError,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{Config, collect, grant, hidden, lock_policy, roster};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    admin_roster,
    connector_contract::{
        Provider,
        health::{self, HealthState},
        schedule::{FIRST_INTERVAL_HOURS, INTERVAL_HOURS},
    },
    errors,
};

pub(crate) const DISCONNECTED: &str = "google_workspace_disconnected";
pub(crate) const SCHEDULE_CONFIGURED: &str = "google_schedule_configured";
pub(crate) const ROSTER_CHANGED: &str = "google_roster_changed";

type GoogleConfig = Option<Extension<Arc<Config>>>;

/// Whether this server can keep a refresh token for collection without a browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GoogleUnattendedCollection)]
pub(crate) enum Unattended {
    Available,
    /// The server encryption secret is not set up; only collection on demand runs.
    NotSetUp,
}

#[derive(Debug, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleWorkspaceSchedule)]
pub(crate) struct Schedule {
    pub(crate) enabled: bool,
    pub(crate) interval_hours: i32,
    /// Null while the schedule is off.
    #[schema(required = true)]
    pub(crate) next_run_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleRosterDifferenceView)]
pub(crate) struct DifferenceView {
    pub(crate) user_id: String,
    /// The primary email the latest account read returned.
    #[schema(required = true)]
    pub(crate) email: Option<String>,
    /// The name the latest account read returned.
    #[schema(required = true)]
    pub(crate) name: Option<String>,
    pub(crate) kind: DifferenceKind,
    /// The roles discovery found; null for a removed administrator.
    #[schema(required = true)]
    pub(crate) administrator: Option<Administrator>,
    /// The earlier exclusion a role the account gained since reopened; null otherwise.
    #[schema(required = true)]
    pub(crate) exclusion: Option<roster::Entry>,
    /// Why a new difference is new; null for a removed or unexpected one.
    #[schema(required = true)]
    pub(crate) cause: Option<roster::NewCause>,
    /// Every decision kept for this account, newest first.
    pub(crate) decisions: Vec<roster::DecisionRecord>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleRoster)]
pub(crate) struct Roster {
    /// Accounts in the checked population, then accounts kept out of it.
    pub(crate) entries: Vec<roster::Entry>,
    /// Open differences; coverage is complete only when there are none.
    pub(crate) differences: Vec<DifferenceView>,
    /// When the upgrade seeded the roster from the retired environment list.
    #[schema(required = true)]
    pub(crate) seeded_at: Option<DateTime<Utc>>,
    /// The latest complete role-assignment discovery.
    #[schema(required = true)]
    pub(crate) discovered_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleWorkspaceStatus)]
pub struct Status {
    pub(crate) unattended: Unattended,
    /// The read-only scopes consent asks for.
    pub(crate) requested_scopes: Vec<String>,
    /// The stored grant; null when none is stored.
    #[schema(required = true)]
    pub(crate) grant: Option<grant::GrantView>,
    /// Requested scopes the stored grant lacks.
    pub(crate) missing_scopes: Vec<String>,
    /// Whether the apps people sign in to with Google are read to suggest vendors: the optional
    /// scope was granted at the latest consent.
    pub(crate) suggests_vendors: bool,
    /// Connection health, separate from coverage and every check result.
    pub(crate) health: HealthState,
    #[schema(required = true)]
    pub(crate) schedule: Option<Schedule>,
    /// An operator asked for a run under the stored grant and it has not been recorded yet.
    pub(crate) run_requested: bool,
    pub(crate) roster: Roster,
}

fn configured(config: GoogleConfig, member: &Member) -> Result<Arc<Config>, AppError> {
    config
        .filter(|config| config.workspace() == member.workspace_id)
        .map(|Extension(config)| config)
        .ok_or_else(hidden)
}

pub(crate) async fn read_schedule(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Schedule>, sqlx::Error> {
    sqlx::query_as(
        "SELECT enabled, interval_hours, CASE WHEN enabled THEN next_due_at END AS next_run_at
         FROM google_workspace_schedules WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

async fn read_status(
    connection: &mut PgConnection,
    config: &Config,
    workspace: &str,
) -> Result<Status, sqlx::Error> {
    let grant = grant::view(&mut *connection, workspace).await?;
    let missing_scopes = grant
        .as_ref()
        .map(|grant| collect::missing_scopes(&grant.granted_scopes))
        .unwrap_or_default();
    let snapshot = roster::read(&mut *connection, workspace).await?;
    let mut entries = roster::entries(&mut *connection, workspace).await?;
    let mut accounts = roster::accounts(&mut *connection, workspace).await?;
    let history = roster::decisions(&mut *connection, workspace).await?;
    for entry in &mut entries {
        entry.decisions = history.get(&entry.user_id).cloned().unwrap_or_default();
    }
    let differences = snapshot
        .differences(None)
        .into_iter()
        .map(|difference| {
            let (email, name) = accounts.remove(&difference.user_id).unwrap_or_default();
            DifferenceView {
                cause: snapshot.cause(&difference),
                decisions: history
                    .get(&difference.user_id)
                    .cloned()
                    .unwrap_or_default(),
                email,
                name,
                administrator: snapshot.discovered.as_ref().and_then(|found| {
                    found
                        .iter()
                        .find(|admin| admin.user_id == difference.user_id)
                        .cloned()
                }),
                exclusion: entries
                    .iter()
                    .find(|entry| {
                        entry.user_id == difference.user_id
                            && entry.state == roster::EntryState::Excluded
                    })
                    .cloned(),
                user_id: difference.user_id,
                kind: difference.kind,
            }
        })
        .collect();
    Ok(Status {
        unattended: if config.seal().is_some() {
            Unattended::Available
        } else {
            Unattended::NotSetUp
        },
        requested_scopes: SCOPES.iter().map(|scope| (*scope).to_owned()).collect(),
        grant,
        missing_scopes,
        suggests_vendors: vendor_apps::is_granted(
            &mut *connection,
            workspace,
            Provider::GoogleWorkspace,
        )
        .await?,
        health: health::current(&mut *connection, workspace, Provider::GoogleWorkspace).await?,
        schedule: read_schedule(&mut *connection, workspace).await?,
        run_requested: sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM google_workspace_schedules
                            WHERE workspace_id = $1
                              AND run_requested_at > statement_timestamp() - interval '15 minutes')",
        )
        .bind(workspace)
        .fetch_one(&mut *connection)
        .await?,
        roster: Roster {
            entries,
            differences,
            seeded_at: snapshot.seeded_at,
            discovered_at: snapshot.discovered_at,
        },
    })
}

/// An operator write: the request origin, the operator, the connector of this workspace and a
/// current sign-in, in one transaction.
async fn operator_write(
    state: &AppState,
    config: GoogleConfig,
    headers: &HeaderMap,
) -> Result<
    (
        sqlx::Transaction<'static, sqlx::Postgres>,
        Member,
        Arc<Config>,
    ),
    AppError,
> {
    state.access.require_origin(headers)?;
    let (mut tx, member) = access::guard(state, headers).await?;
    let config = configured(config, &member)?;
    lock_policy(state, &mut tx).await?;
    Ok((tx, member, config))
}

#[utoipa::path(
    get,
    path = "/api/connectors/google-workspace/status",
    operation_id = "getGoogleWorkspaceStatus",
    responses(
        (status = 200, description = "Unattended collection, the stored grant without its token, schedule, health and the administrator roster with its differences", body = Status),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Operator access required, or the connector is not set up for this workspace", body = ApiError)
    )
)]
pub async fn status(
    State(state): State<AppState>,
    config: GoogleConfig,
    headers: HeaderMap,
) -> Result<Json<Status>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured(config, &member)?;
    let status = read_status(&mut tx, &config, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(status))
}

#[utoipa::path(
    post,
    path = "/api/connectors/google-workspace/run",
    operation_id = "requestGoogleWorkspaceRun",
    responses(
        (status = 200, description = "The run was requested; the collector starts it under the stored grant within its next poll", body = Status),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin refused", body = ApiError),
        (status = 404, description = "Operator access required, or the connector is not set up for this workspace", body = ApiError),
        (status = 409, description = "Unattended collection is not set up, no grant is stored, or the connector is disconnected", body = ApiError)
    )
)]
pub async fn request_run(
    State(state): State<AppState>,
    config: GoogleConfig,
    headers: HeaderMap,
) -> Result<Json<Status>, AppError> {
    let (mut tx, member, config) = operator_write(&state, config, &headers).await?;
    if config.seal().is_none() {
        return Err(errors::conflict(ErrorCode::UnattendedNotSetUp));
    }
    crate::connector_inventory::require_connected(
        &mut tx,
        &member.workspace_id,
        Provider::GoogleWorkspace,
    )
    .await?;
    if grant::read(&mut tx, &member.workspace_id, false)
        .await
        .map_err(errors::database_unavailable)?
        .is_none()
    {
        return Err(errors::conflict(ErrorCode::GoogleNotConnected));
    }
    // A request on an existing schedule never changes its cadence or turns it back on.
    // A request already waiting keeps its first requester; one the collector did not serve within
    // 15 minutes is replaced.
    sqlx::query(
        "INSERT INTO google_workspace_schedules
             (workspace_id, interval_hours, enabled, next_due_at,
              run_requested_at, run_requested_by_member_id)
         VALUES ($1, $2, true, statement_timestamp() + make_interval(hours => $2),
                 statement_timestamp(), $3)
         ON CONFLICT (workspace_id) DO UPDATE SET
            run_requested_at = EXCLUDED.run_requested_at,
            run_requested_by_member_id = EXCLUDED.run_requested_by_member_id
         WHERE google_workspace_schedules.run_requested_at IS NULL
            OR google_workspace_schedules.run_requested_at
                <= statement_timestamp() - interval '15 minutes'",
    )
    .bind(&member.workspace_id)
    .bind(FIRST_INTERVAL_HOURS)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let status = read_status(&mut tx, &config, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(status))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GoogleScheduleRequest)]
pub struct ScheduleRequest {
    interval_hours: i32,
    enabled: bool,
}

#[utoipa::path(
    put,
    path = "/api/connectors/google-workspace/schedule",
    operation_id = "configureGoogleWorkspaceSchedule",
    request_body = ScheduleRequest,
    responses(
        (status = 200, description = "The schedule was changed", body = Status),
        (status = 400, description = "Invalid interval", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin refused", body = ApiError),
        (status = 404, description = "Operator access required, or the connector is not set up for this workspace", body = ApiError),
        (status = 409, description = "Unattended collection is not set up, no grant is stored, or the connector is disconnected", body = ApiError)
    )
)]
pub async fn configure_schedule(
    State(state): State<AppState>,
    config: GoogleConfig,
    headers: HeaderMap,
    payload: Result<Json<ScheduleRequest>, JsonRejection>,
) -> Result<Json<Status>, AppError> {
    let (mut tx, member, config) = operator_write(&state, config, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if !INTERVAL_HOURS.contains(&payload.interval_hours) {
        return Err(errors::invalid_code(ErrorCode::InvalidScheduleInterval));
    }
    if payload.enabled {
        if config.seal().is_none() {
            return Err(errors::conflict(ErrorCode::UnattendedNotSetUp));
        }
        crate::connector_inventory::require_connected(
            &mut tx,
            &member.workspace_id,
            Provider::GoogleWorkspace,
        )
        .await?;
        if grant::read(&mut tx, &member.workspace_id, false)
            .await
            .map_err(errors::database_unavailable)?
            .is_none()
        {
            return Err(errors::conflict(ErrorCode::GoogleNotConnected));
        }
    }
    sqlx::query(
        "INSERT INTO google_workspace_schedules (workspace_id, interval_hours, enabled, next_due_at)
         VALUES ($1, $2, $3, statement_timestamp() + make_interval(hours => $2))
         ON CONFLICT (workspace_id) DO UPDATE SET
            interval_hours = EXCLUDED.interval_hours, enabled = EXCLUDED.enabled,
            next_due_at = EXCLUDED.next_due_at, lease_expires_at = NULL,
            claim_fence = google_workspace_schedules.claim_fence + 1
         WHERE (google_workspace_schedules.interval_hours, google_workspace_schedules.enabled)
             IS DISTINCT FROM (EXCLUDED.interval_hours, EXCLUDED.enabled)",
    )
    .bind(&member.workspace_id)
    .bind(payload.interval_hours)
    .bind(payload.enabled)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        SCHEDULE_CONFIGURED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let status = read_status(&mut tx, &config, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(status))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GoogleRosterDecisionRequest)]
pub struct DecisionRequest {
    decision: roster::Decision,
    /// Why, as Activity and the roster record it.
    reason: String,
    /// The roles the operator was shown for the difference, null for a removed administrator.
    /// An exclusion is refused when discovery found other roles since.
    #[serde(default)]
    shown_roles: Option<Roles>,
}

#[utoipa::path(
    post,
    path = "/api/connectors/google-workspace/roster/{userId}",
    operation_id = "decideGoogleRosterDifference",
    params(("userId" = String, Path, description = "Permanent Google user ID of the difference")),
    request_body = DecisionRequest,
    responses(
        (status = 200, description = "The difference was accepted or excluded, or the excluded account returned to the roster; the decision is kept", body = Status),
        (status = 400, description = "Invalid decision or reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin refused", body = ApiError),
        (status = 404, description = "Operator access required, or the connector is not set up for this workspace", body = ApiError),
        (status = 409, description = "No open difference for this account, and it is not an excluded account to return; or, for an exclusion, the account's roles changed since they were shown", body = ApiError)
    )
)]
pub async fn decide(
    State(state): State<AppState>,
    config: GoogleConfig,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<DecisionRequest>, JsonRejection>,
) -> Result<Json<Status>, AppError> {
    let (mut tx, member, config) = operator_write(&state, config, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    let reason = admin_roster::validate_reason(Some(payload.reason.as_str()), true)?
        .ok_or_else(errors::invalid)?;
    roster::lock(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let not_found = || errors::conflict(ErrorCode::RosterDifferenceNotFound);
    let snapshot = roster::read(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let difference = snapshot
        .differences(None)
        .into_iter()
        .find(|difference| difference.user_id == user_id);
    let subject = match &difference {
        Some(difference) => {
            let found = snapshot.discovered.as_ref().and_then(|found| {
                found
                    .iter()
                    .find(|admin| admin.user_id == difference.user_id)
                    .map(Roles::of)
            });
            if payload.decision == roster::Decision::Exclude && payload.shown_roles != found {
                return Err(errors::conflict(ErrorCode::RosterRolesChanged));
            }
            roster::Subject::Difference(difference, found)
        }
        None if snapshot.excluded.contains_key(&user_id) => roster::Subject::Excluded(&user_id),
        None => return Err(not_found()),
    };
    let decided = roster::decide(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        subject,
        payload.decision,
        reason,
    )
    .await
    .map_err(errors::database_input)?
    .ok_or_else(not_found)?;
    admin_roster::record_decision_event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        ROSTER_CHANGED,
        decided,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let status = read_status(&mut tx, &config, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(status))
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleDisconnect)]
pub struct Disconnect {
    /// Whether Google confirmed the token is revoked. When it did not, the stored token is
    /// still deleted and the administrator removes the access from their Google account.
    pub(crate) revoked_at_google: bool,
    pub(crate) status: Status,
}

#[utoipa::path(
    post,
    path = "/api/connectors/google-workspace/disconnect",
    operation_id = "disconnectGoogleWorkspaceGrant",
    responses(
        (status = 200, description = "The token was revoked at Google where Google answered, the sealed token deleted and the schedule stopped; every earlier run and check stays", body = Disconnect),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin refused", body = ApiError),
        (status = 404, description = "Operator access required, or the connector is not set up for this workspace", body = ApiError),
        (status = 409, description = "No grant is stored", body = ApiError)
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    config: GoogleConfig,
    headers: HeaderMap,
) -> Result<Json<Disconnect>, AppError> {
    let (mut tx, member, config) = operator_write(&state, config.clone(), &headers).await?;
    let resources = [config.customer().to_owned()];
    let started = begin_ending(&mut tx, &member.workspace_id, &resources, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?;
    if started.stored.is_none() {
        return Err(errors::conflict(ErrorCode::GoogleNotConnected));
    }
    tx.commit().await.map_err(errors::database_unavailable)?;

    let ending = revoke(Some(&config), &member.workspace_id, started).await;

    let (mut tx, current, _) =
        operator_write(&state, Some(Extension(config.clone())), &headers).await?;
    if current.workspace_id != member.workspace_id || current.member_id != member.member_id {
        return Err(hidden());
    }
    forget(&mut tx, &member.workspace_id, &member.member_id, &ending)
        .await
        .map_err(errors::database_unavailable)?;
    let status = read_status(&mut tx, &config, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(Disconnect {
        revoked_at_google: ending.revoked_at_google,
        status,
    }))
}

/// A disconnect that has stopped collection and still has to end the stored grant.
pub struct Started {
    stored: Option<grant::StoredGrant>,
    /// Whether this disconnect stopped a connected connector.
    stopped: bool,
}

/// Starts ending Google Workspace collection in the caller's transaction, under the lock of the
/// workspace's connector row that consent also takes: marks the connector disconnected, stops the
/// schedule, ends every consent still waiting for Google's answer and reads the stored grant. A
/// consent that completes after this commits is refused and stores nothing. The Connectors
/// screen and the Google Workspace screen both disconnect through it, then [`revoke`] and
/// [`forget`].
pub async fn begin_ending(
    connection: &mut PgConnection,
    workspace: &str,
    inventory_resources: &[String],
    member: &str,
) -> Result<Started, sqlx::Error> {
    let inventory = crate::connector_inventory::store::lock(
        &mut *connection,
        workspace,
        Provider::GoogleWorkspace,
        inventory_resources,
        member,
    )
    .await?;
    let stopped = inventory.disconnected_at.is_none();
    if stopped {
        crate::connector_inventory::store::set_connected(
            &mut *connection,
            workspace,
            Provider::GoogleWorkspace,
            false,
            member,
        )
        .await?;
    }
    sqlx::query(
        "UPDATE google_workspace_schedules
         SET enabled = false, lease_expires_at = NULL, claim_fence = claim_fence + 1,
             run_requested_at = NULL, run_requested_by_member_id = NULL
         WHERE workspace_id = $1 AND (enabled OR run_requested_at IS NOT NULL)",
    )
    .bind(workspace)
    .execute(&mut *connection)
    .await?;
    super::end_pending_consents(&mut *connection, workspace).await?;
    let stored = grant::read(&mut *connection, workspace, true).await?;
    Ok(Started { stored, stopped })
}

/// The stored grant a disconnect ends, after Google was asked to revoke it.
pub struct Ending {
    connection_id: Option<String>,
    stopped: bool,
    pub(crate) revoked_at_google: bool,
}

/// Asks Google to revoke the grant [`begin_ending`] read. Runs outside any transaction; whether
/// Google answers or not, [`forget`] then deletes the sealed token.
pub async fn revoke(config: Option<&Config>, workspace: &str, started: Started) -> Ending {
    let Started { stored, stopped } = started;
    let Some(stored) = stored else {
        return Ending {
            connection_id: None,
            stopped,
            revoked_at_google: false,
        };
    };
    let token = config
        .and_then(Config::seal)
        .and_then(|seal| stored.token(seal, workspace));
    let revoked_at_google = match (config, &token) {
        (Some(config), Some(token)) => matches!(
            config.oauth.revoke(token).await,
            Ok(()) | Err(RefreshError::Refused)
        ),
        _ => false,
    };
    drop(token);
    Ending {
        connection_id: Some(stored.connection_id),
        stopped,
        revoked_at_google,
    }
}

/// Finishes a disconnect in the caller's transaction: deletes the sealed token `ending` names
/// and records `google_workspace_disconnected` once.
pub async fn forget(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    ending: &Ending,
) -> Result<(), sqlx::Error> {
    let mut changed = ending.stopped;
    if let Some(connection_id) = &ending.connection_id {
        changed |= grant::delete(&mut *connection, workspace, connection_id).await?;
    }
    if changed {
        access::event(connection, workspace, member, DISCONNECTED, None).await?;
    }
    Ok(())
}
