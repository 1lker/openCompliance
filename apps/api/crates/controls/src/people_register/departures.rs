//! What a person's departure does to their app membership, undoing a departure that was recorded by
//! mistake, and recording that somebody who left came back.
//!
//! A member who may manage members can close the membership with the departure; the departure then
//! keeps the role it had. Whoever may not, and a directory that reports a leaver, leaves the
//! membership open, and My work asks the administrators to close it. The last administrator, the
//! account that opens the workspace when SAML sign-in fails and the member who records the
//! departure are never closed with it.
//!
//! A person can stand in the directory twice, once from its source and once as a member. Closing
//! the membership makes both of them leavers, so undoing either departure undoes both.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{NaiveDate, Utc};
use open_compliance_identity::{
    members::store::{self as members, Reopened},
    scim,
};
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
    /// Closed, and undoing the departure leaves it closed: it was ended under Members or by the
    /// directory, or its custom role is gone.
    ClosedSince,
    /// The person is linked to no member, and more than one open account has their email. Which
    /// one is theirs is decided under Members.
    SeveralAccounts,
}

/// The role a membership closed with a departure opens again with.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClosedRole {
    pub role: Role,
    pub presets: Vec<Preset>,
    #[schema(required = true)]
    pub custom_role_name: Option<String>,
}

/// SQL: the open members with the email of `person`, a row of `policy_directory_people`.
fn accounts_by_email(person: &str) -> String {
    format!(
        "FROM workspace_member_profiles profile
         JOIN workspace_members member USING (workspace_id, member_id)
         WHERE profile.workspace_id = {person}.workspace_id AND profile.deactivated_at IS NULL
           AND lower(btrim(profile.contact_email)) = lower(btrim({person}.email))"
    )
}

/// SQL: the member ID of the open membership of `person`, a row of `policy_directory_people`. A
/// person linked to no member is the only member with their email. Once they left, it is the member
/// who had it that day, since the address can belong to somebody else later.
pub fn open_membership_sql(person: &str) -> String {
    format!(
        "(CASE WHEN {person}.member_id IS NOT NULL
          THEN (SELECT member.member_id FROM workspace_members member
                WHERE (member.workspace_id, member.member_id)
                      = ({person}.workspace_id, {person}.member_id))
          WHEN {person}.active
          THEN (SELECT min(member.member_id) {accounts} HAVING count(*) = 1)
          ELSE (SELECT member.member_id
                FROM policy_directory_person_departures left_as
                JOIN workspace_members member
                  ON (member.workspace_id, member.member_id)
                     = (left_as.workspace_id, left_as.account_member_id)
                WHERE (left_as.workspace_id, left_as.person_id)
                      = ({person}.workspace_id, {person}.id)
                  AND left_as.rejoined_at IS NULL) END)",
        accounts = accounts_by_email(person),
    )
}

/// SQL: whether an open member has the email of `person`, for example since they were added again
/// under a new member ID.
fn has_account_by_email(person: &str) -> String {
    format!("EXISTS (SELECT 1 {})", accounts_by_email(person))
}

/// SQL: whether `person`, a leaver, had an account that nobody holds open now.
fn ended_account_sql(person: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_member_profiles profile
                 WHERE profile.workspace_id = {person}.workspace_id
                   AND profile.deactivated_at IS NOT NULL
                   AND (profile.member_id = {person}.member_id
                        OR profile.member_id IN (
                            SELECT left_as.account_member_id
                            FROM policy_directory_person_departures left_as
                            WHERE (left_as.workspace_id, left_as.person_id)
                                  = ({person}.workspace_id, {person}.id)
                              AND left_as.rejoined_at IS NULL)))"
    )
}

/// SQL: whether the membership that `departure` closed is still closed by it alone: nobody opened
/// it since, ended it again under Members or erased the member, the directory did not end it, and
/// the custom role it had still exists.
fn closure_stands_sql(departure: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_member_profiles profile
                 WHERE (profile.workspace_id, profile.member_id)
                       = ({departure}.workspace_id, {departure}.closed_member_id)
                   AND profile.deactivated_at = {departure}.closed_at
                   AND profile.tombstoned_at IS NULL)
         AND ({departure}.closed_custom_role_id IS NULL
              OR EXISTS (SELECT 1 FROM workspace_custom_roles custom
                         WHERE (custom.workspace_id, custom.id)
                               = ({departure}.workspace_id, {departure}.closed_custom_role_id)))"
    )
}

/// SQL: the open departures that closed a membership of `person`, as `closed`.
fn closing_departures(person: &str) -> String {
    format!(
        "FROM policy_directory_person_departures closed
         WHERE closed.workspace_id = {person}.workspace_id AND closed.rejoined_at IS NULL
           AND closed.closed_member_id IS NOT NULL
           AND (closed.person_id = {person}.id OR closed.closed_member_id = {person}.member_id)"
    )
}

/// SQL: the [`ClosedRole`] that undoing the departure of `person` gives back, or NULL when it opens
/// no membership.
pub(crate) fn closed_role_sql(person: &str) -> String {
    format!(
        "(SELECT jsonb_build_object(
              'role', {role}, 'presets', to_jsonb({presets}),
              'customRoleName', (SELECT custom.name FROM workspace_custom_roles custom
                                 WHERE (custom.workspace_id, custom.id)
                                       = (closed.workspace_id, closed.closed_custom_role_id)))
          {departures} AND {stands} LIMIT 1)",
        role = scim::current_role_sql("closed"),
        presets = scim::current_presets_sql("closed"),
        departures = closing_departures(person),
        stands = closure_stands_sql("closed"),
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
             (SELECT CASE WHEN bool_or({stands}) THEN 'closed_with_departure'
                          WHEN NOT {has_account} THEN 'closed_since' END
              {departures} HAVING count(*) > 0),
             (SELECT 'closed_since' WHERE NOT {person}.active AND {ended} AND NOT {has_account}),
             (SELECT 'several_accounts' {accounts}
                AND {person}.active AND {person}.member_id IS NULL HAVING count(*) > 1))",
        open = open_membership_sql(person),
        stands = closure_stands_sql("closed"),
        departures = closing_departures(person),
        ended = ended_account_sql(person),
        has_account = has_account_by_email(person),
        accounts = accounts_by_email(person),
    )
}

/// Refuses whoever may not close or open a membership: the same members, signed in directly in
/// their own browser session, as on the Members page. A session embedded in another site may not.
fn require_member_manager(
    state: &AppState,
    headers: &HeaderMap,
    actor: &Member,
) -> Result<(), AppError> {
    access::personal_session(state, headers)?;
    if actor.embedded_origin.is_none() && ADMINISTER.admits(actor) {
        Ok(())
    } else {
        Err(route_guard::wrong_role_error())
    }
}

/// Follows the choice about the membership of a person whose departure was just recorded: `close` is
/// the member whose membership ends, as the form showed it, or none to keep it. Refuses when the
/// person has another account by now. The caller holds the workspace row. Returns whether the
/// membership was closed.
pub(crate) async fn settle_membership(
    connection: &mut PgConnection,
    state: &AppState,
    headers: &HeaderMap,
    actor: &Member,
    person_id: i64,
    close: Option<&str>,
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
    if let Some(shown) = close
        && member.as_deref() != Some(shown)
    {
        let is_open: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM workspace_members
                            WHERE workspace_id = $1 AND member_id = $2)",
        )
        .bind(workspace)
        .bind(shown)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if is_open || member.is_some() {
            return Err(errors::conflict(ErrorCode::PersonAccountChanged));
        }
    }
    let Some(member) = member else {
        return Ok(false);
    };
    if close.is_none() {
        // A membership closed with this departure and open again since is no longer one to reopen.
        let kept = sqlx::query(
            "UPDATE policy_directory_person_departures
             SET membership_kept_by_member_id = $3, closed_member_id = NULL, closed_at = NULL,
                 closed_role = NULL,
                 closed_presets = NULL, closed_custom_role_id = NULL, closed_risk_ids = NULL,
                 closed_remediation_task_ids = NULL
             WHERE workspace_id = $1 AND person_id = $2 AND rejoined_at IS NULL
               AND membership_kept_by_member_id IS NULL",
        )
        .bind(workspace)
        .bind(person_id)
        .bind(&actor.member_id)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if kept.rows_affected() > 0 {
            program_activity::program_record(
                connection,
                actor,
                "people_membership_kept",
                ProgramRecord::person(person_id),
            )
            .await?;
        }
        return Ok(false);
    }
    // Nobody signs themselves out for good by recording their own last day.
    if member == actor.member_id {
        return Err(errors::invalid());
    }
    open_compliance_identity::members::routes::changeable(&state.access, actor, &member)?;
    members::keep_to_own_rights(connection, workspace, &member, actor).await?;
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
             closed_presets = member.presets, closed_custom_role_id = member.custom_role_id,
             closed_risk_ids = ARRAY(
                 SELECT risk.id FROM program_risks risk
                 WHERE risk.workspace_id = $1 AND risk.active_owner_member_id = $3
                 UNION
                 SELECT revision.risk_id FROM program_risk_revisions revision
                 WHERE revision.workspace_id = $1 AND revision.active_owner_member_id = $3),
             closed_remediation_task_ids = ARRAY(
                 SELECT task.id FROM remediation_tasks task
                 WHERE task.workspace_id = $1 AND task.owner_member_id = $3),
             membership_kept_by_member_id = NULL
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
    sqlx::query(
        "UPDATE policy_directory_person_departures departure
         SET closed_at = profile.deactivated_at
         FROM workspace_member_profiles profile
         WHERE departure.workspace_id = $1 AND departure.person_id = $2
           AND departure.rejoined_at IS NULL
           AND (profile.workspace_id, profile.member_id) = ($1, $3)",
    )
    .bind(workspace)
    .bind(person_id)
    .bind(&member)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(true)
}

/// The open departure of one directory row of the person whose departure is undone.
#[derive(FromRow)]
struct OpenDeparture {
    id: i64,
    person_id: i64,
    closed_member_id: Option<String>,
    /// Whether undoing this departure opens the membership again.
    reopens: bool,
    /// The role and presets it opens with.
    closed_role: Option<Role>,
    closed_presets: Option<Vec<Preset>>,
    closed_custom_role_id: Option<String>,
    closed_risk_ids: Option<Vec<i64>>,
    closed_remediation_task_ids: Option<Vec<i64>>,
}

/// The directory rows of the person `id`: itself, the others tied to a membership that an open
/// departure of theirs closed, and the one that was in use for them on the day they left.
/// Whoever got their email later is somebody else.
async fn rows_of_person(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Vec<i64>, AppError> {
    sqlx::query_scalar(
        "WITH closed AS (
             SELECT departure.closed_member_id AS member_id
             FROM policy_directory_person_departures departure
             JOIN policy_directory_people person
               ON (person.workspace_id, person.id) = (departure.workspace_id, $2)
             WHERE departure.workspace_id = $1 AND departure.rejoined_at IS NULL
               AND departure.closed_member_id IS NOT NULL
               AND (departure.person_id = $2 OR departure.closed_member_id = person.member_id)
         )
         SELECT person.id FROM policy_directory_people person
         WHERE person.workspace_id = $1
           AND (person.id = $2
                OR person.member_id IN (SELECT member_id FROM closed)
                OR EXISTS (SELECT 1 FROM policy_directory_person_departures departure
                           WHERE (departure.workspace_id, departure.person_id)
                                 = (person.workspace_id, person.id)
                             AND departure.rejoined_at IS NULL
                             AND departure.closed_member_id IN (SELECT member_id FROM closed))
                OR (person.active AND EXISTS (
                    SELECT 1 FROM policy_directory_person_departures departure
                    WHERE (departure.workspace_id, departure.person_id) = ($1, $2)
                      AND departure.rejoined_at IS NULL
                      AND person.id = ANY(departure.same_person_ids))))
         ORDER BY person.id
         FOR NO KEY UPDATE OF person",
    )
    .bind(workspace)
    .bind(id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Gives a membership that is open again the risks and remediation tasks it owned when it closed,
/// but not what somebody else has taken over since.
async fn restore_ownership(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    risks: &[i64],
    tasks: &[i64],
) -> Result<(), AppError> {
    for statement in [
        "UPDATE program_risks SET active_owner_member_id = owner_member_id
         WHERE workspace_id = $1 AND owner_member_id = $2 AND id = ANY($3)",
        "UPDATE program_risk_revisions SET active_owner_member_id = owner_member_id
         WHERE workspace_id = $1 AND owner_member_id = $2 AND risk_id = ANY($3)",
    ] {
        sqlx::query(statement)
            .bind(workspace)
            .bind(member)
            .bind(risks)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
    }
    sqlx::query(
        "UPDATE remediation_tasks SET owner_member_id = $2
         WHERE workspace_id = $1 AND owner_member_id IS NULL AND id = ANY($3)",
    )
    .bind(workspace)
    .bind(member)
    .bind(tasks)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

#[derive(FromRow)]
struct LockedPerson {
    active: bool,
    email: Option<String>,
    left_on: Option<NaiveDate>,
}

async fn lock_person(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<LockedPerson, AppError> {
    sqlx::query_as(
        "SELECT active, email, left_on FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2 FOR NO KEY UPDATE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)
}

/// Lists the people as working here again, asks for the policies their departure closed, and records
/// it as `event`. Their departures are closed already.
async fn put_back(
    connection: &mut PgConnection,
    actor: &Member,
    people: &[i64],
    event: &'static str,
) -> Result<(), AppError> {
    let workspace = actor.workspace_id.as_str();
    // Without a membership the person is no longer a former member, or the next sync would take
    // them for a leaver again.
    sqlx::query(
        "UPDATE policy_directory_people person
         SET active = true, left_on = NULL, left_at = NULL, updated_at = statement_timestamp(),
             member_id = (SELECT member.member_id FROM workspace_members member
                          WHERE (member.workspace_id, member.member_id)
                                = (person.workspace_id, person.member_id))
         WHERE person.workspace_id = $1 AND person.id = ANY($2)",
    )
    .bind(workspace)
    .bind(people)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    for &person in people {
        people_source::record_person_stayed(connection, workspace, person, &actor.member_id)
            .await?;
        program_activity::program_record(connection, actor, event, ProgramRecord::person(person))
            .await?;
    }
    distribution::reopen_active_rejoiners_in_open_rounds_in_tx(
        connection,
        workspace,
        &actor.member_id,
    )
    .await?;
    Ok(())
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
    /// Whether the person has no app membership now although they had one: it was ended separately,
    /// under Members or by the directory, its custom role is gone or its details were erased.
    pub membership_lost: bool,
}

#[utoipa::path(
    post,
    path = "/api/program/people/{id}/departure/undo",
    operation_id = "undoPersonDeparture",
    params(("id" = String, Path, description = "Directory person")),
    request_body = UndoPersonDeparture,
    responses(
        (status = 200, description = "The person works here again. A membership that was closed with the departure, and not opened or ended again since, is open again with its old role, or the one its directory groups give now, and owns the risks and remediation tasks it owned, except those somebody else took over. Sign-in methods, notification choices, places on audits and assigned reviews are not restored. A person who stands in the directory twice is put back in both places. Repeating the request changes nothing.", body = UndonePersonDeparture),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required, and member management when the departure closed a membership", body = ApiError),
        (status = 404, description = "Person unavailable in this scope", body = ApiError),
        (status = 409, description = "Somebody else has this person's email now, in People (person_email_taken) or as a member (member_exists), or the custom role (custom_role_beyond_member) or the permissions (permissions_not_held) hold more than the member may give", body = ApiError),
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
    let LockedPerson { active, email, .. } = lock_person(&mut tx, workspace, id).await?;
    let mut undone = UndonePersonDeparture {
        membership_opened: false,
        membership_lost: false,
    };
    if active {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(undone));
    }
    let rows = rows_of_person(&mut tx, workspace, id).await?;
    details::require_free_email(&mut tx, workspace, &rows, email.as_deref()).await?;
    // Read before the memberships open and the rows let go of their members.
    let ended: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT COALESCE(bool_or({}), false) FROM policy_directory_people person
         WHERE person.workspace_id = $1 AND person.id = ANY($2)",
        ended_account_sql("person"),
    )))
    .bind(workspace)
    .bind(&rows)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    // Locked in the order in which the offboarding sweep locks them.
    let departures = sqlx::query_as::<_, OpenDeparture>(sqlx::AssertSqlSafe(format!(
        "SELECT closed.id, closed.person_id, closed.closed_member_id, {} AS reopens,
                {} AS closed_role, {} AS closed_presets, closed.closed_custom_role_id,
                closed.closed_risk_ids, closed.closed_remediation_task_ids
         FROM policy_directory_person_departures closed
         WHERE closed.workspace_id = $1 AND closed.person_id = ANY($2)
           AND closed.rejoined_at IS NULL
         ORDER BY closed.id FOR UPDATE OF closed",
        closure_stands_sql("closed"),
        scim::current_role_sql("closed"),
        scim::current_presets_sql("closed"),
    )))
    .bind(workspace)
    .bind(&rows)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if departures.iter().any(|departure| departure.reopens) {
        require_member_manager(&state, &headers, &actor)?;
    }
    let ids: Vec<i64> = departures.iter().map(|departure| departure.id).collect();
    // Closed first, so opening the membership does not count as a return.
    sqlx::query(
        "UPDATE policy_directory_person_departures
         SET rejoined_at = GREATEST(left_at, statement_timestamp()),
             rejoined_on = (GREATEST(left_at, statement_timestamp()) AT TIME ZONE 'UTC')::date,
             undone_at = statement_timestamp(), undone_by_member_id = $3
         WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(workspace)
    .bind(&ids)
    .bind(&actor.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(
        "DELETE FROM offboarding_overdue_items WHERE workspace_id = $1 AND departure_id = ANY($2)",
    )
    .bind(workspace)
    .bind(&ids)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    // The latest departure knows best what the membership was.
    for departure in departures.iter().rev() {
        let (Some(member), Some(role), Some(presets)) = (
            &departure.closed_member_id,
            departure.closed_role,
            &departure.closed_presets,
        ) else {
            continue;
        };
        if !departure.reopens {
            undone.membership_lost = true;
            continue;
        }
        let custom_role = departure.closed_custom_role_id.as_deref();
        match members::reopen(&mut tx, &actor, member, role, presets, custom_role).await? {
            Reopened::Opened => {
                undone.membership_opened = true;
                scim::settle_reopened(&mut tx, workspace, departure.id)
                    .await
                    .map_err(errors::database_unavailable)?;
                restore_ownership(
                    &mut tx,
                    workspace,
                    member,
                    departure.closed_risk_ids.as_deref().unwrap_or_default(),
                    departure
                        .closed_remediation_task_ids
                        .as_deref()
                        .unwrap_or_default(),
                )
                .await?;
            }
            Reopened::AlreadyOpen => {}
            Reopened::Lost => undone.membership_lost = true,
        }
    }
    if undone.membership_lost {
        // Somebody opened it again before: the person has their account.
        undone.membership_lost = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM unnest($2::text[]) AS closed(member_id)
                            WHERE NOT EXISTS (SELECT 1 FROM workspace_members member
                                              WHERE (member.workspace_id, member.member_id)
                                                    = ($1, closed.member_id)))",
        )
        .bind(workspace)
        .bind(
            departures
                .iter()
                .filter_map(|departure| departure.closed_member_id.clone())
                .collect::<Vec<_>>(),
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    undone.membership_lost |= ended && !undone.membership_opened;
    if undone.membership_lost {
        // Somebody added them again under a new member ID: the person has an account.
        let has_account: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COALESCE(bool_or({}), false) FROM policy_directory_people person
             WHERE person.workspace_id = $1 AND person.id = ANY($2)",
            has_account_by_email("person"),
        )))
        .bind(workspace)
        .bind(&rows)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        undone.membership_lost = !has_account;
    }
    let mut people: Vec<i64> = departures
        .iter()
        .map(|departure| departure.person_id)
        .collect();
    if !people.contains(&id) {
        people.push(id);
    }
    put_back(&mut tx, &actor, &people, "people_departure_undone").await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(undone))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordPersonReturn {
    pub workspace_id: String,
    pub member_id: String,
    /// The first day they work here again: after their last day, and not ahead.
    pub returned_on: NaiveDate,
}

#[utoipa::path(
    post,
    path = "/api/program/people/{id}/departure/return",
    operation_id = "recordPersonReturn",
    params(("id" = String, Path, description = "Directory person")),
    request_body = RecordPersonReturn,
    responses(
        (status = 204, description = "The person works here again since that day. The departure stays on record with its access removals. An app membership that was closed stays closed, and accounts in connected systems stay as they are. A person who stands in the directory twice is put back in both places. Repeating the request changes nothing."),
        (status = 400, description = "Invalid request, or a day that is not after the last day or is ahead", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management and matching session required", body = ApiError),
        (status = 404, description = "Person unavailable in this scope", body = ApiError),
        (status = 409, description = "Somebody else in People has this person's email now (person_email_taken)", body = ApiError),
        (status = 500, description = "Return could not be recorded", body = ApiError)
    )
)]
pub async fn record_return(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordPersonReturn>, JsonRejection>,
) -> Result<StatusCode, AppError> {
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
    let person = lock_person(&mut tx, workspace, id).await?;
    if person.active {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(StatusCode::NO_CONTENT);
    }
    if input.returned_on > Utc::now().date_naive()
        || person
            .left_on
            .is_some_and(|left_on| input.returned_on <= left_on)
    {
        return Err(errors::invalid());
    }
    let rows = rows_of_person(&mut tx, workspace, id).await?;
    details::require_free_email(&mut tx, workspace, &rows, person.email.as_deref()).await?;
    // The day they came back, and when it was recorded.
    let mut people: Vec<i64> = sqlx::query_scalar(
        "UPDATE policy_directory_person_departures
         SET rejoined_on = GREATEST(left_on, $3),
             rejoined_at = GREATEST(left_at, statement_timestamp())
         WHERE workspace_id = $1 AND person_id = ANY($2) AND rejoined_at IS NULL
         RETURNING person_id",
    )
    .bind(workspace)
    .bind(&rows)
    .bind(input.returned_on)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if !people.contains(&id) {
        people.push(id);
    }
    put_back(&mut tx, &actor, &people, "people_return_recorded").await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}
