//! What a person's departure does to their app membership, and undoing a departure that was
//! recorded by mistake.
//!
//! A member who may manage members can close the membership with the departure; the departure then
//! keeps the role it had. Whoever may not, and a directory that reports a leaver, leaves the
//! membership open, and My work asks the administrators to close it. The last administrator, the
//! account that opens the workspace when SAML sign-in fails and the member who records the
//! departure are never closed with it.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use open_compliance_identity::members::store as members;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    capabilities::Preset,
    control_register::policies::distribution,
    errors,
    people_register::details,
    people_source,
    program_activity::{self, ProgramRecord},
    route_guard::{self, ADMINISTER},
    validation,
};

/// Where the app membership of a person in the directory stands.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum AppMembership {
    /// The person can sign in.
    Open,
    /// The person can sign in, and nobody else administers the workspace.
    LastAdministrator,
    /// The person can sign in with the account that opens the workspace when SAML sign-in fails.
    RecoveryAccount,
    /// Closed with the departure. Undoing the departure opens it again with its old role.
    ClosedWithDeparture,
}

/// SQL: the member ID of the open membership of `person`, a row of `policy_directory_people`. A
/// person linked to no member is the member with their email, unless that member came after they
/// left and may only have been given the address.
pub fn open_membership_sql(person: &str) -> String {
    format!(
        "(CASE WHEN {person}.member_id IS NOT NULL
          THEN (SELECT member.member_id FROM workspace_members member
                WHERE (member.workspace_id, member.member_id)
                      = ({person}.workspace_id, {person}.member_id))
          ELSE (SELECT member.member_id
                FROM workspace_member_profiles profile
                JOIN workspace_members member USING (workspace_id, member_id)
                WHERE profile.workspace_id = {person}.workspace_id
                  AND profile.deactivated_at IS NULL
                  AND lower(btrim(profile.contact_email)) = lower(btrim({person}.email))
                  AND profile.created_at <= COALESCE({person}.left_at, statement_timestamp())
                ORDER BY member.member_id LIMIT 1) END)"
    )
}

/// SQL: the [`AppMembership`] of `person`, a row of `policy_directory_people`, or NULL when they
/// have none.
pub(crate) fn membership_sql(person: &str) -> String {
    format!(
        "COALESCE(
             (SELECT CASE
                 WHEN EXISTS (SELECT 1 FROM workspace_saml saml
                              WHERE saml.workspace_id = held.workspace_id
                                AND saml.recovery_member = held.member_id) THEN 'recovery_account'
                 WHEN held.role = 'operator' AND 'administrator' = ANY(held.presets)
                      AND NOT EXISTS (SELECT 1 FROM workspace_members other
                                      WHERE other.workspace_id = held.workspace_id
                                        AND other.member_id <> held.member_id
                                        AND other.role = 'operator'
                                        AND 'administrator' = ANY(other.presets))
                     THEN 'last_administrator'
                 ELSE 'open' END
              FROM workspace_members held
              WHERE held.workspace_id = {person}.workspace_id AND held.member_id = {open}),
             (SELECT 'closed_with_departure' FROM policy_directory_person_departures closed
              WHERE closed.workspace_id = {person}.workspace_id AND closed.person_id = {person}.id
                AND closed.rejoined_at IS NULL AND closed.closed_member_id IS NOT NULL))",
        open = open_membership_sql(person),
    )
}

/// Refuses whoever may not close or open a membership: the same members, in their own browser
/// session, as on the Members page.
fn require_member_manager(
    state: &AppState,
    headers: &HeaderMap,
    actor: &Member,
) -> Result<(), AppError> {
    access::personal_session(state, headers)?;
    if ADMINISTER.admits(actor) {
        Ok(())
    } else {
        Err(route_guard::wrong_role_error())
    }
}

/// Follows the choice about the membership of a person whose departure was just recorded. The
/// caller holds the workspace row. Returns whether the membership was closed.
pub(crate) async fn settle_membership(
    connection: &mut PgConnection,
    state: &AppState,
    headers: &HeaderMap,
    actor: &Member,
    person_id: i64,
    close: bool,
) -> Result<bool, AppError> {
    require_member_manager(state, headers, actor)?;
    let workspace = actor.workspace_id.as_str();
    let member: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM policy_directory_people person
         WHERE person.workspace_id = $1 AND person.id = $2",
        open_membership_sql("person"),
    )))
    .bind(workspace)
    .bind(person_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(member) = member else {
        return Ok(false);
    };
    if !close {
        sqlx::query(
            "UPDATE policy_directory_person_departures SET membership_kept_by_member_id = $3
             WHERE workspace_id = $1 AND person_id = $2 AND rejoined_at IS NULL",
        )
        .bind(workspace)
        .bind(person_id)
        .bind(&actor.member_id)
        .execute(connection)
        .await
        .map_err(errors::database_unavailable)?;
        return Ok(false);
    }
    // Nobody signs themselves out for good by recording their own last day.
    if member == actor.member_id {
        return Err(errors::invalid());
    }
    open_compliance_identity::members::routes::changeable(&state.access, actor, &member)?;
    // The person is this member from now on, so the closed membership does not add a second leaver.
    sqlx::query(
        "UPDATE policy_directory_people SET member_id = $3
         WHERE workspace_id = $1 AND id = $2 AND member_id IS NULL
           AND NOT EXISTS (SELECT 1 FROM policy_directory_people other
                           WHERE other.workspace_id = $1 AND other.member_id = $3)",
    )
    .bind(workspace)
    .bind(person_id)
    .bind(&member)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(
        "UPDATE policy_directory_person_departures departure
         SET closed_member_id = member.member_id, closed_role = member.role,
             closed_presets = member.presets, closed_custom_role_id = member.custom_role_id
         FROM workspace_members member
         WHERE departure.workspace_id = $1 AND departure.person_id = $2
           AND departure.rejoined_at IS NULL
           AND member.workspace_id = $1 AND member.member_id = $3",
    )
    .bind(workspace)
    .bind(person_id)
    .bind(&member)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    members::deactivate(connection, workspace, &member, &actor.member_id).await?;
    Ok(true)
}

#[derive(FromRow)]
struct OpenDeparture {
    id: i64,
    closed_member_id: Option<String>,
    closed_role: Option<Role>,
    closed_presets: Option<Vec<Preset>>,
    closed_custom_role_id: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UndoPersonDeparture {
    pub workspace_id: String,
    pub member_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UndonePersonDeparture {
    /// Whether the membership closed with the departure is open again. The person signs in again
    /// with a new sign-in link.
    pub membership_opened: bool,
    /// Whether that membership could not be opened again: its custom role is gone or its details
    /// were erased.
    pub membership_lost: bool,
}

#[utoipa::path(
    post,
    path = "/api/program/people/{id}/departure/undo",
    operation_id = "undoPersonDeparture",
    params(("id" = String, Path, description = "Directory person")),
    request_body = UndoPersonDeparture,
    responses(
        (status = 200, description = "The person works here again as if they had never been marked as left. A membership that was closed with the departure is open again with its old role. Repeating the request changes nothing.", body = UndonePersonDeparture),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required, and member management when the departure closed a membership", body = ApiError),
        (status = 404, description = "Person unavailable in this scope", body = ApiError),
        (status = 409, description = "Somebody else has this person's email now (person_email_taken)", body = ApiError),
        (status = 500, description = "Departure could not be undone", body = ApiError)
    )
)]
pub async fn undo(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UndoPersonDeparture>, JsonRejection>,
) -> Result<Json<UndonePersonDeparture>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    if input.workspace_id != actor.workspace_id {
        return Err(errors::not_found());
    }
    if input.member_id != actor.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    let id = validation::positive_id(&id)?;
    let workspace = actor.workspace_id.as_str();
    let (active, email): (bool, Option<String>) = sqlx::query_as(
        "SELECT active, email FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2 FOR NO KEY UPDATE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    let departure = sqlx::query_as::<_, OpenDeparture>(
        "SELECT id, closed_member_id, closed_role, closed_presets, closed_custom_role_id
         FROM policy_directory_person_departures
         WHERE workspace_id = $1 AND person_id = $2 AND rejoined_at IS NULL FOR UPDATE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut undone = UndonePersonDeparture {
        membership_opened: false,
        membership_lost: false,
    };
    if active {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(undone));
    }
    details::require_free_email(&mut tx, workspace, Some(id), email.as_deref()).await?;
    if let Some(departure) = departure {
        if departure.closed_member_id.is_some() {
            require_member_manager(&state, &headers, &actor)?;
        }
        // Closed first, so opening the membership does not count as a return.
        sqlx::query(
            "UPDATE policy_directory_person_departures
             SET rejoined_at = GREATEST(left_at, statement_timestamp()),
                 rejoined_on = (GREATEST(left_at, statement_timestamp()) AT TIME ZONE 'UTC')::date,
                 undone_at = statement_timestamp(), undone_by_member_id = $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(departure.id)
        .bind(&actor.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        sqlx::query(
            "DELETE FROM offboarding_overdue_items WHERE workspace_id = $1 AND departure_id = $2",
        )
        .bind(workspace)
        .bind(departure.id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if let (Some(member), Some(role), Some(presets)) = (
            departure.closed_member_id,
            departure.closed_role,
            departure.closed_presets,
        ) {
            undone.membership_opened = members::reopen(
                &mut tx,
                &actor,
                &member,
                role,
                &presets,
                departure.closed_custom_role_id.as_deref(),
            )
            .await?;
            undone.membership_lost = !undone.membership_opened;
        }
    }
    // Without a membership the person is no longer a former member, or the next sync would take
    // them for a leaver again.
    sqlx::query(
        "UPDATE policy_directory_people person
         SET active = true, left_on = NULL, left_at = NULL, updated_at = statement_timestamp(),
             member_id = (SELECT member.member_id FROM workspace_members member
                          WHERE (member.workspace_id, member.member_id)
                                = (person.workspace_id, person.member_id))
         WHERE person.workspace_id = $1 AND person.id = $2",
    )
    .bind(workspace)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    people_source::record_person_stayed(&mut tx, workspace, id, &actor.member_id).await?;
    distribution::reopen_active_rejoiners_in_open_rounds_in_tx(
        &mut tx,
        workspace,
        &actor.member_id,
    )
    .await?;
    program_activity::program_record(
        &mut tx,
        &actor,
        "people_departure_undone",
        ProgramRecord::person(id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(undone))
}
