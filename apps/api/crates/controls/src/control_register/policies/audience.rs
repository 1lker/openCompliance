//! Minimal policy audience directory: people (workspace members and non-member/HR staff),
//! named groups with history-preserving memberships, joiner propagation, leaver closure,
//! and directory or policy-scoped exclusions (IAN-63).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_connectors::{
    hr_roster::{self, Status as HrStatus},
    people_source,
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::{IntoParams, ToSchema};

use super::{
    MAX_BATCH_IDS, bind_actor, distribution, record_optional_policy_event, require_policy,
    validate_calendar_date,
};
use crate::people_register::departures::{
    AppMembership, ClosedRole, closed_role_sql, membership_sql, open_membership_sql,
    settle_membership,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{Member, Role},
    control_register::{PAGE_SIZE, invalid, not_found, positive_id, text},
    errors, limits,
    people::{PersonRef, person_sql},
    training::{self, AssignedIn},
    valid_id, validation,
};

pub mod import;

const LEFT_WORKSPACE_REASON: &str = "Person left the workspace";
const EXTERNAL_REF_MAX: usize = 256;

/// Reference to a group a directory person currently belongs to.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAudienceGroupRef {
    pub id: String,
    pub name: String,
}

/// Summary of an active workspace-wide exclusion on a directory person.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDirectoryExclusionSummary {
    pub id: String,
    pub reason: String,
    pub excluded_at: DateTime<Utc>,
}

/// One person in the policy audience directory.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDirectoryPerson {
    pub id: String,
    #[schema(required = true)]
    pub member_id: Option<String>,
    #[schema(required = true)]
    pub member_role: Option<Role>,
    #[schema(required = true)]
    pub external_ref: Option<String>,
    pub display_name: String,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
    pub active: bool,
    pub joined_on: NaiveDate,
    /// The person's first day where one is known. `joinedOn` falls back to the day they were added.
    #[serde(default)]
    #[schema(required = true)]
    pub first_day: Option<NaiveDate>,
    #[schema(required = true)]
    pub left_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub left_at: Option<DateTime<Utc>>,
    /// The person's app membership, or null when they have none.
    #[serde(default)]
    #[schema(required = true)]
    pub app_membership: Option<AppMembership>,
    /// The member who holds that membership while it is open, which a person not linked to a
    /// member has through their email.
    #[serde(default)]
    #[schema(required = true)]
    pub app_account: Option<PersonRef>,
    /// The email of that member.
    #[serde(default)]
    #[schema(required = true)]
    pub app_account_email: Option<String>,
    /// The role the membership opens again with when the departure is undone, or null when it does not.
    #[serde(default)]
    #[schema(required = true)]
    pub closed_role: Option<ClosedRole>,
    pub groups: Vec<PolicyAudienceGroupRef>,
    #[schema(required = true)]
    pub active_workspace_exclusion: Option<PolicyDirectoryExclusionSummary>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListPolicyAudiencePeopleQuery {
    /// Filter by active status; omitted returns both active and left people.
    pub active: Option<bool>,
    /// Case-insensitive substring filter on display name, email, department, or member ID.
    pub q: Option<String>,
    /// Use `nextBefore` from the preceding page.
    pub before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDirectoryPeoplePage {
    pub access: Member,
    pub people: Vec<PolicyDirectoryPerson>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreatePolicyDirectoryPerson {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    pub display_name: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub department: Option<String>,
    #[serde(default)]
    pub external_ref: Option<String>,
    #[serde(default)]
    pub joined_on: Option<NaiveDate>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDirectoryPersonResponse {
    pub access: Member,
    pub person: PolicyDirectoryPerson,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncPolicyAudiencePeople {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDirectoryHrConflict {
    pub work_email: String,
    pub kind: hr_roster::ConflictKind,
    pub detail: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDirectorySyncResponse {
    pub access: Member,
    pub added_count: i64,
    pub updated_count: i64,
    pub leavers_closed_count: i64,
    pub joiners_propagated_count: i64,
    #[schema(required = true)]
    pub hr_provider: Option<String>,
    pub hr_conflict_count: i64,
    pub hr_conflicts: Vec<PolicyDirectoryHrConflict>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MarkPolicyPersonLeft {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    #[serde(default)]
    pub left_on: Option<NaiveDate>,
    #[serde(default)]
    pub reason: Option<String>,
    /// Whether their app membership ends too, which only a member who may manage members can say.
    /// Left out, the membership stays open and My work asks the administrators to close it.
    #[serde(default)]
    pub close_membership: Option<bool>,
    /// The member whose membership ends (`appAccount`), required with `closeMembership`.
    #[serde(default)]
    pub account_member_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDirectoryLeaverResponse {
    pub access: Member,
    pub person: PolicyDirectoryPerson,
    pub closed_recipients_count: i64,
    pub membership_closed: bool,
}

#[derive(Clone, Debug, Deserialize, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAudienceGroupMember {
    pub person_id: String,
    #[schema(required = true)]
    pub member_id: Option<String>,
    pub display_name: String,
    #[schema(required = true)]
    pub email: Option<String>,
    pub active: bool,
    pub added_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAudienceGroup {
    pub id: String,
    pub name: String,
    #[schema(required = true)]
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
    pub created_by_member_id: String,
    pub member_count: i64,
    pub members: Vec<PolicyAudienceGroupMember>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListPolicyAudienceGroupsQuery {
    /// Use `nextBefore` from the preceding page.
    pub before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAudienceGroupsResponse {
    pub access: Member,
    pub groups: Vec<PolicyAudienceGroup>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreatePolicyAudienceGroup {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub person_ids: Vec<String>,
    #[serde(default)]
    pub member_ids: Vec<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAudienceGroupResponse {
    pub access: Member,
    pub group: PolicyAudienceGroup,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddPolicyAudienceGroupMembers {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    #[serde(default)]
    pub person_ids: Vec<String>,
    #[serde(default)]
    pub member_ids: Vec<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAudienceGroupMembersAddedResponse {
    pub access: Member,
    pub group: PolicyAudienceGroup,
    pub added_count: i64,
    pub propagated_rounds_count: i64,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListPolicyExclusionsQuery {
    /// When provided, returns workspace-wide exclusions plus exclusions scoped to this policy.
    pub policy_id: Option<String>,
    /// When true, returns only currently active (`endedAt IS NULL`) exclusions.
    pub active_only: Option<bool>,
    /// Use `nextBefore` from the preceding page.
    pub before: Option<String>,
}

#[derive(Clone, Debug, Deserialize, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDirectoryExclusion {
    pub id: String,
    pub person_id: String,
    #[schema(required = true)]
    pub member_id: Option<String>,
    pub person_display_name: String,
    #[schema(required = true)]
    pub person_email: Option<String>,
    #[schema(required = true)]
    pub policy_id: Option<String>,
    #[schema(required = true)]
    pub policy_title: Option<String>,
    pub reason: String,
    pub excluded_at: DateTime<Utc>,
    pub excluded_by_member_id: String,
    #[sqlx(json)]
    pub excluded_by: PersonRef,
    #[schema(required = true)]
    pub ended_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub ended_by_member_id: Option<String>,
    #[sqlx(json)]
    #[schema(required = true)]
    pub ended_by: Option<PersonRef>,
    pub active: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDirectoryExclusionsResponse {
    pub access: Member,
    pub exclusions: Vec<PolicyDirectoryExclusion>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreatePolicyDirectoryExclusion {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    /// Directory person ID. Provide either `personId` or `targetMemberId`.
    #[serde(default)]
    pub person_id: Option<String>,
    /// Workspace member ID to exclude. Provide either `personId` or `targetMemberId`.
    #[serde(default)]
    pub target_member_id: Option<String>,
    /// Optional policy ID; omitted creates a workspace-wide exclusion across all policies.
    #[serde(default)]
    pub policy_id: Option<String>,
    /// Required reason explaining why the person is excluded (1..=2000 characters).
    pub reason: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndPolicyDirectoryExclusion {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDirectoryExclusionResponse {
    pub access: Member,
    pub exclusion: PolicyDirectoryExclusion,
    pub affected_recipients_count: i64,
}

#[derive(FromRow)]
struct PersonRow {
    id: i64,
    member_id: Option<String>,
    member_role: Option<Role>,
    external_ref: Option<String>,
    display_name: String,
    email: Option<String>,
    department: Option<String>,
    active: bool,
    joined_on: NaiveDate,
    first_day: Option<NaiveDate>,
    left_on: Option<NaiveDate>,
    left_at: Option<DateTime<Utc>>,
    app_membership: Option<AppMembership>,
    #[sqlx(json(nullable))]
    app_account: Option<PersonRef>,
    app_account_email: Option<String>,
    #[sqlx(json(nullable))]
    closed_role: Option<ClosedRole>,
}

/// SQL: the columns of a [`PersonRow`]; a condition on `p` follows.
fn person_select() -> String {
    format!(
        "SELECT p.id, p.member_id, wm.role AS member_role, p.external_ref,
                p.display_name, p.email, p.department, p.active,
                p.joined_on, {} AS first_day, p.left_on, p.left_at, {} AS app_membership,
                {} AS app_account,
                (SELECT profile.contact_email FROM workspace_member_profiles profile
                 WHERE (profile.workspace_id, profile.member_id)
                       = (p.workspace_id, account.member_id)) AS app_account_email,
                {} AS closed_role
         FROM policy_directory_people p
         LEFT JOIN workspace_members wm
           ON (wm.workspace_id, wm.member_id) = (p.workspace_id, p.member_id)
         LEFT JOIN LATERAL (SELECT {} AS member_id) account ON TRUE",
        crate::new_hires::known_start_sql("p"),
        membership_sql("p"),
        person_sql!("p.workspace_id", "account.member_id"),
        closed_role_sql("p"),
        open_membership_sql("p"),
    )
}

#[derive(FromRow)]
struct PersonGroupRow {
    person_id: i64,
    group_id: i64,
    group_name: String,
}

#[derive(FromRow)]
struct WorkspaceExclusionRow {
    person_id: i64,
    id: i64,
    reason: String,
    excluded_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct GroupRow {
    id: i64,
    name: String,
    description: Option<String>,
    created_at: DateTime<Utc>,
    created_by_member_id: String,
}

#[derive(FromRow)]
struct GroupMemberJoinRow {
    group_id: i64,
    person_id: i64,
    member_id: Option<String>,
    display_name: String,
    email: Option<String>,
    active: bool,
    added_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct ReopenRecipientRow {
    recipient_id: i64,
    round_id: i64,
    policy_id: i64,
    revision: i32,
    active_revision: i32,
    revision_digest: String,
    due_on: NaiveDate,
    member_id: Option<String>,
    assignment_id: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreatePersonFingerprint<'a> {
    display_name: &'a str,
    email: Option<&'a str>,
    department: Option<&'a str>,
    external_ref: Option<&'a str>,
    joined_on: Option<NaiveDate>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SavedPersonResponse {
    person: PolicyDirectoryPerson,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MarkPersonLeftFingerprint<'a> {
    person_id: i64,
    left_on: Option<NaiveDate>,
    reason: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    close_membership: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_member_id: Option<&'a str>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SavedLeaverResponse {
    person: PolicyDirectoryPerson,
    closed_recipients_count: i64,
    #[serde(default)]
    membership_closed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateGroupFingerprint<'a> {
    name: &'a str,
    description: Option<&'a str>,
    person_ids: Vec<&'a str>,
    member_ids: Vec<&'a str>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SavedGroupResponse {
    group: PolicyAudienceGroup,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AddGroupMembersFingerprint<'a> {
    group_id: i64,
    person_ids: Vec<&'a str>,
    member_ids: Vec<&'a str>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SavedGroupMembersAddedResponse {
    group: PolicyAudienceGroup,
    added_count: i64,
    propagated_rounds_count: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateExclusionFingerprint<'a> {
    person_id: i64,
    policy_id: Option<i64>,
    reason: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EndExclusionFingerprint {
    exclusion_id: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SavedExclusionResponse {
    exclusion: PolicyDirectoryExclusion,
    affected_recipients_count: i64,
}

const EXCLUSION_SELECT: &str = concat!(
    "SELECT e.id::text AS id,
        e.person_id::text AS person_id,
        p.member_id,
        p.display_name AS person_display_name,
        p.email AS person_email,
        e.policy_id::text AS policy_id,
        head.title AS policy_title,
        e.reason,
        e.excluded_at,
        e.excluded_by_member_id,
        ",
    person_sql!("e.workspace_id", "e.excluded_by_member_id"),
    " AS excluded_by,
        e.ended_at,
        e.ended_by_member_id,
        CASE WHEN e.ended_by_member_id IS NULL THEN 'null'::jsonb
             ELSE ",
    person_sql!("e.workspace_id", "e.ended_by_member_id"),
    "
        END AS ended_by,
        (e.ended_at IS NULL) AS active
     FROM policy_directory_exclusions e
     JOIN policy_directory_people p
       ON (p.workspace_id, p.id) = (e.workspace_id, e.person_id)
     LEFT JOIN LATERAL (
         SELECT r.title
         FROM program_policy_revisions r
         WHERE (r.workspace_id, r.policy_id) = (e.workspace_id, e.policy_id)
         ORDER BY r.revision DESC
         LIMIT 1
     ) head ON e.policy_id IS NOT NULL
     WHERE e.workspace_id = $1"
);

pub(crate) fn validate_optional_email(raw: Option<&str>) -> Result<Option<String>, AppError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(value) => {
            let clean =
                validation::single_line_text(value, limits::EMAIL_MAX).ok_or_else(invalid)?;
            let Some((local, domain)) = clean.split_once('@') else {
                return Err(invalid());
            };
            if local.is_empty() || domain.is_empty() || domain.contains('@') {
                return Err(invalid());
            }
            Ok(Some(clean))
        }
    }
}

pub(crate) fn validate_optional_single_line(
    raw: Option<&str>,
    max: usize,
) -> Result<Option<String>, AppError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(value) => Ok(Some(
            validation::single_line_text(value, max).ok_or_else(invalid)?,
        )),
    }
}

/// Inserts missing directory rows for current `workspace_members` without contending on
/// already-present rows.
pub(crate) async fn ensure_workspace_members_present_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<u64, AppError> {
    let inserted = sqlx::query(
        "INSERT INTO policy_directory_people
             (workspace_id, member_id, display_name, email, active, joined_on)
         SELECT wm.workspace_id,
                wm.member_id,
                COALESCE(NULLIF(btrim(prof.display_name), ''), wm.member_id),
                prof.contact_email,
                true,
                COALESCE((prof.created_at AT TIME ZONE 'UTC')::date,
                         (statement_timestamp() AT TIME ZONE 'UTC')::date)
         FROM workspace_members wm
         LEFT JOIN workspace_member_profiles prof
           ON (prof.workspace_id, prof.member_id) = (wm.workspace_id, wm.member_id)
         WHERE wm.workspace_id = $1
           AND NOT EXISTS (
               SELECT 1 FROM policy_directory_people existing
               WHERE existing.workspace_id = wm.workspace_id
                 AND existing.member_id = wm.member_id
           )
         ON CONFLICT (workspace_id, member_id) WHERE member_id IS NOT NULL DO NOTHING",
    )
    .bind(workspace_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(inserted.rows_affected())
}

#[derive(FromRow)]
struct WorkspaceMemberProfileRow {
    display_name: String,
    email: Option<String>,
    joined_on: NaiveDate,
    created_at: Option<DateTime<Utc>>,
    deactivated_at: Option<DateTime<Utc>>,
}

pub(crate) async fn close_open_departure_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    person_id: i64,
    rejoined_at: DateTime<Utc>,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE policy_directory_person_departures
         SET rejoined_on = (GREATEST(left_at, $3) AT TIME ZONE 'UTC')::date,
             rejoined_at = GREATEST(left_at, $3)
         WHERE workspace_id = $1
           AND person_id = $2
           AND rejoined_at IS NULL",
    )
    .bind(workspace_id)
    .bind(person_id)
    .bind(rejoined_at)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Ensures `member_id` in `workspace_id` has a directory person row and returns its ID.
/// Returns `404 not_found` if the member does not exist in `workspace_members` or the directory.
pub(crate) async fn ensure_member_person_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
) -> Result<i64, AppError> {
    if !valid_id(member_id) {
        return Err(invalid());
    }
    let existing: Option<(i64, bool, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT id, active, left_at FROM policy_directory_people
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace_id)
    .bind(member_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let in_workspace = sqlx::query_as::<_, WorkspaceMemberProfileRow>(
        "SELECT COALESCE(NULLIF(btrim(prof.display_name), ''), wm.member_id) AS display_name,
                prof.contact_email AS email,
                COALESCE((prof.created_at AT TIME ZONE 'UTC')::date,
                         (statement_timestamp() AT TIME ZONE 'UTC')::date) AS joined_on,
                prof.created_at,
                prof.deactivated_at
         FROM workspace_members wm
         LEFT JOIN workspace_member_profiles prof
           ON (prof.workspace_id, prof.member_id) = (wm.workspace_id, wm.member_id)
         WHERE wm.workspace_id = $1 AND wm.member_id = $2",
    )
    .bind(workspace_id)
    .bind(member_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    match (existing, in_workspace) {
        (Some((id, true, _)), _) => Ok(id),
        (Some((id, false, left_at)), Some(profile)) => {
            // Only reactivate a previously left member-linked directory row when the workspace
            // membership itself was genuinely re-created after `left_at` (`save_profile` sets
            // `created_at = statement_timestamp()` and clears `deactivated_at`). Never resurrect
            // directory or HR leavers on routine lookups.
            if profile.deactivated_at.is_none()
                && let Some(created) = profile.created_at
                && left_at.is_some_and(|left| created > left)
            {
                sqlx::query(
                    "UPDATE policy_directory_people
                     SET active = true, left_on = NULL, left_at = NULL,
                         display_name = $3, email = COALESCE($4, email),
                         updated_at = statement_timestamp()
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(workspace_id)
                .bind(id)
                .bind(profile.display_name)
                .bind(profile.email)
                .execute(&mut *connection)
                .await
                .map_err(errors::database_unavailable)?;

                close_open_departure_in_tx(connection, workspace_id, id, created).await?;
            }
            Ok(id)
        }
        (Some((id, false, _)), None) => Ok(id),
        (None, Some(profile)) => {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO policy_directory_people
                     (workspace_id, member_id, display_name, email, active, joined_on)
                 VALUES ($1, $2, $3, $4, true, $5)
                 ON CONFLICT (workspace_id, member_id) WHERE member_id IS NOT NULL
                 DO UPDATE SET updated_at = statement_timestamp()
                 RETURNING id",
            )
            .bind(workspace_id)
            .bind(member_id)
            .bind(profile.display_name)
            .bind(profile.email)
            .bind(profile.joined_on)
            .fetch_one(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
            Ok(id)
        }
        (None, None) => Err(not_found()),
    }
}

/// Validates and resolves `person_ids` and `member_ids` into deduplicated directory person IDs
/// belonging to `workspace_id`. Returns `404` if any referenced person or member is missing.
pub(crate) async fn resolve_person_ids_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    person_ids: &[String],
    member_ids: &[String],
) -> Result<Vec<i64>, AppError> {
    let mut parsed_person_ids = Vec::with_capacity(person_ids.len());
    for raw in person_ids {
        parsed_person_ids.push(positive_id(raw)?);
    }
    for raw in member_ids {
        if !valid_id(raw) {
            return Err(invalid());
        }
    }

    let mut resolved = Vec::new();
    let mut seen = HashSet::new();

    if !parsed_person_ids.is_empty() {
        let existing: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM policy_directory_people
             WHERE workspace_id = $1 AND id = ANY($2::bigint[])",
        )
        .bind(workspace_id)
        .bind(&parsed_person_ids)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        let existing_set: HashSet<i64> = existing.into_iter().collect();
        for id in parsed_person_ids {
            if !existing_set.contains(&id) {
                return Err(not_found());
            }
            if seen.insert(id) {
                resolved.push(id);
            }
        }
    }

    for member_id in member_ids {
        let id = ensure_member_person_in_tx(connection, workspace_id, member_id).await?;
        if seen.insert(id) {
            resolved.push(id);
        }
    }

    Ok(resolved)
}

/// Resolves exactly one target person specified by either `person_id` or `target_member_id`.
pub(crate) async fn resolve_single_person_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    person_id: Option<&str>,
    target_member_id: Option<&str>,
) -> Result<i64, AppError> {
    match (person_id, target_member_id) {
        (Some(raw_person), None) => {
            let pid = positive_id(raw_person)?;
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM policy_directory_people WHERE workspace_id = $1 AND id = $2)",
            )
            .bind(workspace_id)
            .bind(pid)
            .fetch_one(connection)
            .await
            .map_err(errors::database_unavailable)?;
            if !exists {
                return Err(not_found());
            }
            Ok(pid)
        }
        (None, Some(raw_member)) => {
            ensure_member_person_in_tx(connection, workspace_id, raw_member).await
        }
        _ => Err(invalid()),
    }
}

/// Returns `(reason, excluded_by_member_id)` if `person_id` has an active exclusion covering
/// `policy_id` (preferring a policy-specific exclusion over a workspace-wide one).
pub(crate) async fn active_exclusion_for_person_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    person_id: i64,
    policy_id: i64,
) -> Result<Option<(String, String)>, AppError> {
    sqlx::query_as(
        "SELECT reason, excluded_by_member_id
         FROM policy_directory_exclusions
         WHERE workspace_id = $1
           AND person_id = $2
           AND ended_at IS NULL
           AND (policy_id IS NULL OR policy_id = $3)
         ORDER BY (policy_id IS NULL) ASC, excluded_at DESC, id DESC
         LIMIT 1",
    )
    .bind(workspace_id)
    .bind(person_id)
    .bind(policy_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn hydrate_people(
    connection: &mut PgConnection,
    workspace_id: &str,
    rows: Vec<PersonRow>,
) -> Result<Vec<PolicyDirectoryPerson>, AppError> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
    let group_rows = sqlx::query_as::<_, PersonGroupRow>(
        "SELECT gm.person_id, g.id AS group_id, g.name AS group_name
         FROM policy_audience_group_members gm
         JOIN policy_audience_groups g
           ON (g.workspace_id, g.id) = (gm.workspace_id, gm.group_id)
         WHERE gm.workspace_id = $1
           AND gm.person_id = ANY($2::bigint[])
           AND gm.removed_at IS NULL
           AND g.archived_at IS NULL
         ORDER BY lower(g.name), g.id",
    )
    .bind(workspace_id)
    .bind(&ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut groups_by_person: HashMap<i64, Vec<PolicyAudienceGroupRef>> = HashMap::new();
    for g in group_rows {
        groups_by_person
            .entry(g.person_id)
            .or_default()
            .push(PolicyAudienceGroupRef {
                id: g.group_id.to_string(),
                name: g.group_name,
            });
    }

    let excl_rows = sqlx::query_as::<_, WorkspaceExclusionRow>(
        "SELECT person_id, id, reason, excluded_at
         FROM policy_directory_exclusions
         WHERE workspace_id = $1
           AND person_id = ANY($2::bigint[])
           AND policy_id IS NULL
           AND ended_at IS NULL",
    )
    .bind(workspace_id)
    .bind(&ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut excl_by_person: HashMap<i64, PolicyDirectoryExclusionSummary> = HashMap::new();
    for e in excl_rows {
        excl_by_person.insert(
            e.person_id,
            PolicyDirectoryExclusionSummary {
                id: e.id.to_string(),
                reason: e.reason,
                excluded_at: e.excluded_at,
            },
        );
    }

    Ok(rows
        .into_iter()
        .map(|row| PolicyDirectoryPerson {
            id: row.id.to_string(),
            member_id: row.member_id,
            member_role: row.member_role,
            external_ref: row.external_ref,
            display_name: row.display_name,
            email: row.email,
            department: row.department,
            active: row.active,
            joined_on: row.joined_on,
            first_day: row.first_day,
            left_on: row.left_on,
            left_at: row.left_at,
            app_membership: row.app_membership,
            app_account: row.app_account,
            app_account_email: row.app_account_email,
            closed_role: row.closed_role,
            groups: groups_by_person.remove(&row.id).unwrap_or_default(),
            active_workspace_exclusion: excl_by_person.remove(&row.id),
        })
        .collect())
}

/// One directory person with their app membership, or not found in this workspace.
pub async fn load_person(
    connection: &mut PgConnection,
    workspace_id: &str,
    person_id: i64,
) -> Result<PolicyDirectoryPerson, AppError> {
    let row = sqlx::query_as::<_, PersonRow>(sqlx::AssertSqlSafe(format!(
        "{} WHERE p.workspace_id = $1 AND p.id = $2",
        person_select()
    )))
    .bind(workspace_id)
    .bind(person_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let mut hydrated = hydrate_people(connection, workspace_id, vec![row]).await?;
    hydrated.pop().ok_or_else(not_found)
}

pub(crate) async fn close_person_as_leaver_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    person_id: i64,
    left_on: NaiveDate,
    left_at: Option<DateTime<Utc>>,
    reason: &str,
    actor_member_id: Option<&str>,
) -> Result<i64, AppError> {
    let left_on = validate_calendar_date(left_on)?;
    let effective_left_at: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE policy_directory_people
         SET active = false,
             left_on = $3,
             left_at = COALESCE($4, statement_timestamp()),
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2
         RETURNING left_at",
    )
    .bind(workspace_id)
    .bind(person_id)
    .bind(left_on)
    .bind(left_at)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    sqlx::query(
        "INSERT INTO policy_directory_person_departures
             (workspace_id, person_id, left_on, left_at, reason, recorded_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (workspace_id, person_id) WHERE rejoined_at IS NULL DO NOTHING",
    )
    .bind(workspace_id)
    .bind(person_id)
    .bind(left_on)
    .bind(effective_left_at)
    .bind(reason)
    .bind(actor_member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    let closed: Vec<(i64, i64, Option<i64>)> = sqlx::query_as(
        "WITH targets AS (
             SELECT r.id
             FROM policy_distribution_recipients r
             WHERE r.workspace_id = $1
               AND r.person_id = $2
               AND r.acknowledged_at IS NULL
               AND r.closed_state IS NULL
               AND EXISTS (
                   SELECT 1 FROM policy_distribution_rounds rd
                   WHERE (rd.workspace_id, rd.id) = (r.workspace_id, r.round_id)
                     AND rd.closed_at IS NULL
               )
             ORDER BY r.id
             FOR UPDATE
         )
         UPDATE policy_distribution_recipients r
         SET closed_state = 'not_required',
             closed_cause = 'leaver',
             closed_reason = $3,
             closed_at = $4,
             closed_by_member_id = $5
         FROM targets
         WHERE r.workspace_id = $1
           AND r.id = targets.id
         RETURNING r.id, r.round_id, r.assignment_id",
    )
    .bind(workspace_id)
    .bind(person_id)
    .bind(reason)
    .bind(effective_left_at)
    .bind(actor_member_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    for &(recipient_id, round_id, assignment_id) in &closed {
        if let Some(aid) = assignment_id {
            distribution::delete_unacknowledged_grant_for_assignment_in_tx(
                connection,
                workspace_id,
                aid,
            )
            .await?;
        }
        sqlx::query(
            "INSERT INTO policy_distribution_events
                 (workspace_id, round_id, recipient_id, kind, detail, actor_member_id, recorded_at)
             VALUES ($1, $2, $3, 'leaver_closed', $4, $5, $6)",
        )
        .bind(workspace_id)
        .bind(round_id)
        .bind(recipient_id)
        .bind(reason)
        .bind(actor_member_id)
        .bind(effective_left_at)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    }

    Ok(closed.len() as i64)
}

async fn hydrate_groups(
    connection: &mut PgConnection,
    workspace_id: &str,
    groups: Vec<GroupRow>,
) -> Result<Vec<PolicyAudienceGroup>, AppError> {
    if groups.is_empty() {
        return Ok(Vec::new());
    }
    let group_ids: Vec<i64> = groups.iter().map(|g| g.id).collect();
    let member_rows = sqlx::query_as::<_, GroupMemberJoinRow>(
        "SELECT gm.group_id, p.id AS person_id, p.member_id, p.display_name,
                p.email, p.active, gm.added_at
         FROM policy_audience_group_members gm
         JOIN policy_directory_people p
           ON (p.workspace_id, p.id) = (gm.workspace_id, gm.person_id)
         WHERE gm.workspace_id = $1
           AND gm.group_id = ANY($2::bigint[])
           AND gm.removed_at IS NULL
         ORDER BY lower(p.display_name), p.id",
    )
    .bind(workspace_id)
    .bind(&group_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut members_by_group: HashMap<i64, Vec<PolicyAudienceGroupMember>> = HashMap::new();
    for m in member_rows {
        members_by_group
            .entry(m.group_id)
            .or_default()
            .push(PolicyAudienceGroupMember {
                person_id: m.person_id.to_string(),
                member_id: m.member_id,
                display_name: m.display_name,
                email: m.email,
                active: m.active,
                added_at: m.added_at,
            });
    }

    Ok(groups
        .into_iter()
        .map(|g| {
            let members = members_by_group.remove(&g.id).unwrap_or_default();
            let member_count = members.iter().filter(|m| m.active).count() as i64;
            PolicyAudienceGroup {
                id: g.id.to_string(),
                name: g.name,
                description: g.description,
                created_at: g.created_at,
                created_by_member_id: g.created_by_member_id,
                member_count,
                members,
            }
        })
        .collect())
}

async fn load_group(
    connection: &mut PgConnection,
    workspace_id: &str,
    group_id: i64,
) -> Result<PolicyAudienceGroup, AppError> {
    let row = sqlx::query_as::<_, GroupRow>(
        "SELECT id, name, description, created_at, created_by_member_id
         FROM policy_audience_groups
         WHERE workspace_id = $1
           AND archived_at IS NULL
           AND id = $2",
    )
    .bind(workspace_id)
    .bind(group_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    hydrate_groups(connection, workspace_id, vec![row])
        .await?
        .into_iter()
        .next()
        .ok_or_else(not_found)
}

async fn load_groups_page(
    connection: &mut PgConnection,
    workspace_id: &str,
    before: Option<i64>,
) -> Result<(Vec<PolicyAudienceGroup>, Option<String>), AppError> {
    let mut rows = sqlx::query_as::<_, GroupRow>(
        "SELECT id, name, description, created_at, created_by_member_id
         FROM policy_audience_groups
         WHERE workspace_id = $1
           AND archived_at IS NULL
           AND ($2::bigint IS NULL OR id < $2)
         ORDER BY id DESC
         LIMIT $3",
    )
    .bind(workspace_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|g| g.id.to_string())
    } else {
        None
    };

    let groups = hydrate_groups(connection, workspace_id, rows).await?;
    Ok((groups, next_before))
}

async fn load_exclusion(
    connection: &mut PgConnection,
    workspace_id: &str,
    exclusion_id: i64,
) -> Result<PolicyDirectoryExclusion, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{EXCLUSION_SELECT} AND e.id = $2"
    )))
    .bind(workspace_id)
    .bind(exclusion_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

#[utoipa::path(
    get,
    path = "/api/program/policy-audience/people",
    operation_id = "listPolicyAudiencePeople",
    params(ListPolicyAudiencePeopleQuery),
    responses(
        (status = 200, description = "Up to 30 people in the policy audience directory", body = PolicyDirectoryPeoplePage),
        (status = 400, description = "Invalid filter or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Directory unavailable in this scope", body = ApiError),
        (status = 500, description = "Directory could not be read", body = ApiError)
    )
)]
pub async fn list_people(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ListPolicyAudiencePeopleQuery>, QueryRejection>,
) -> Result<Json<PolicyDirectoryPeoplePage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let search = validate_optional_single_line(query.q.as_deref(), limits::TITLE_MAX)?;
    let pattern = search.map(|term| format!("%{}%", term.to_lowercase()));

    ensure_workspace_members_present_in_tx(&mut tx, &member.workspace_id).await?;

    let mut rows = sqlx::query_as::<_, PersonRow>(sqlx::AssertSqlSafe(format!(
        "{} WHERE p.workspace_id = $1
           AND ($2::boolean IS NULL OR p.active = $2)
           AND ($3::text IS NULL OR lower(p.display_name) LIKE $3
                OR lower(COALESCE(p.email, '')) LIKE $3
                OR lower(COALESCE(p.department, '')) LIKE $3
                OR lower(COALESCE(p.member_id, '')) LIKE $3)
           AND ($4::bigint IS NULL OR p.id < $4)
         ORDER BY p.id DESC
         LIMIT $5",
        person_select()
    )))
    .bind(&member.workspace_id)
    .bind(query.active)
    .bind(pattern)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.id.to_string())
    } else {
        None
    };

    let people = hydrate_people(&mut tx, &member.workspace_id, rows).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyDirectoryPeoplePage {
        access: member,
        people,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/program/policy-audience/people",
    operation_id = "createPolicyAudiencePerson",
    request_body = CreatePolicyDirectoryPerson,
    responses(
        (status = 200, description = "Original directory person returned for an exact retry", body = PolicyDirectoryPersonResponse),
        (status = 201, description = "Directory person added", body = PolicyDirectoryPersonResponse),
        (status = 400, description = "Invalid person fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "Duplicate external reference, requestId reused, or somebody else has this email (person_email_taken)", body = ApiError),
        (status = 500, description = "Person could not be saved", body = ApiError)
    )
)]
pub async fn create_person(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreatePolicyDirectoryPerson>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyDirectoryPersonResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let display_name =
        validation::single_line_text(&input.display_name, limits::TITLE_MAX).ok_or_else(invalid)?;
    let email = validate_optional_email(input.email.as_deref())?;
    let department = validate_optional_single_line(input.department.as_deref(), limits::TITLE_MAX)?;
    let external_ref =
        validate_optional_single_line(input.external_ref.as_deref(), EXTERNAL_REF_MAX)?;
    let joined_on = input.joined_on.map(validate_calendar_date).transpose()?;

    let fingerprint = distribution::request_fingerprint(
        "oc-policy-create-person-v1",
        &CreatePersonFingerprint {
            display_name: &display_name,
            email: email.as_deref(),
            department: department.as_deref(),
            external_ref: external_ref.as_deref(),
            joined_on,
        },
    )?;

    if let Some(saved) = distribution::check_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "create_person",
        &input.request_id,
        &fingerprint,
    )
    .await?
    {
        let response: SavedPersonResponse = serde_json::from_value(saved)
            .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(PolicyDirectoryPersonResponse {
                access: member,
                person: response.person,
            }),
        ));
    }

    if let Some(ref ext) = external_ref {
        let dup: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM policy_directory_people
             WHERE workspace_id = $1 AND external_ref = $2)",
        )
        .bind(&member.workspace_id)
        .bind(ext)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if dup {
            return Err(errors::conflict(ErrorCode::DuplicateExternalKey));
        }
    }

    crate::access::lock_workspace(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    crate::people_register::details::require_free_email(
        &mut tx,
        &member.workspace_id,
        &[],
        email.as_deref(),
    )
    .await?;

    let person_id: i64 = sqlx::query_scalar(
        "INSERT INTO policy_directory_people
             (workspace_id, external_ref, display_name, email, department, active, joined_on,
              joined_on_known)
         VALUES ($1, $2, $3, $4, $5, true,
                 COALESCE($6::date, (statement_timestamp() AT TIME ZONE 'UTC')::date),
                 $6::date IS NOT NULL)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&external_ref)
    .bind(&display_name)
    .bind(&email)
    .bind(&department)
    .bind(joined_on)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    crate::program_activity::program_record(
        &mut tx,
        &member,
        "people_person_added",
        crate::program_activity::ProgramRecord::person(person_id),
    )
    .await?;

    let person = load_person(&mut tx, &member.workspace_id, person_id).await?;
    let response_json = serde_json::to_value(SavedPersonResponse {
        person: person.clone(),
    })
    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    distribution::save_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "create_person",
        &input.request_id,
        &fingerprint,
        &response_json,
    )
    .await?;

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(PolicyDirectoryPersonResponse {
            access: member,
            person,
        }),
    ))
}

/// The external references of people who came from a roster: the provider's name, a colon and its
/// own ID of the person.
pub const ROSTER_REF_PATTERN: &str =
    "^(rippling|bamboohr|deel|personio|hibob|google_workspace|okta|entra):";

/// What applying a people roster changed in the directory.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct AppliedRoster {
    pub(crate) added: i64,
    pub(crate) updated: i64,
    pub(crate) left: i64,
}

/// Brings the directory in line with a complete roster, or with the people `only` names by their
/// ID in the source. It adds people who work here and closes those who left; a person it does not
/// list is left as they are. When the source changed, a person who came from the earlier one now
/// names the new one.
pub(crate) async fn apply_roster_people_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: Option<&str>,
    recorded: &hr_roster::Recorded,
    only: Option<&BTreeSet<String>>,
    today: NaiveDate,
) -> Result<AppliedRoster, AppError> {
    let mut applied = AppliedRoster::default();
    let from_directory = people_source::is_provider(recorded.provider);
    let roster_providers: Vec<&str> = recorded
        .providers()
        .into_iter()
        .map(|provider| provider.as_str())
        .collect();
    // An HR roster carries no names. An identity provider's list does, with the day each account
    // was created, which stands in for the day a person joined when the directory has no hire date.
    let listed_accounts: BTreeMap<String, people_source::Account> = if from_directory {
        people_source::accounts(&mut *connection, workspace_id, recorded.provider)
            .await
            .map_err(errors::database_unavailable)?
            .into_iter()
            .map(|account| (account.account_id.clone(), account))
            .collect()
    } else {
        BTreeMap::new()
    };
    let clean_external_ref = |raw: &str| -> String {
        raw.trim()
            .chars()
            .filter(|ch| !ch.is_control())
            .take(EXTERNAL_REF_MAX)
            .collect()
    };
    let mut people: Vec<&hr_roster::Person> = recorded.roster.people.iter().collect();
    if from_directory {
        // Leavers first, so someone who was given a leaver's address is not taken for them.
        people.sort_by_key(|person| person.status != HrStatus::Leaver);
    }
    for hr_person in people {
        if only.is_some_and(|only| !only.contains(&hr_person.id)) {
            continue;
        }
        let listed = listed_accounts.get(hr_person.id.as_str());
        let listed_name = listed
            .and_then(|account| account.display_name.as_deref())
            .and_then(|raw| validation::single_line_text(raw, limits::TITLE_MAX));
        let clean_id: String = hr_person
            .id
            .trim()
            .chars()
            .filter(|ch| !ch.is_control())
            .collect();
        if clean_id.is_empty() {
            continue;
        }
        let ext_ref = clean_external_ref(&hr_person.source_external_ref(recorded.provider));
        if ext_ref.is_empty() {
            continue;
        }
        let mut candidate_refs = vec![ext_ref.clone()];
        for source in &hr_person.sources {
            let source_id: String = source
                .person_id
                .trim()
                .chars()
                .filter(|ch| !ch.is_control())
                .collect();
            if source_id.is_empty() {
                continue;
            }
            let candidate =
                clean_external_ref(&format!("{}:{source_id}", source.provider.as_str()));
            if !candidate.is_empty() && !candidate_refs.contains(&candidate) {
                candidate_refs.push(candidate);
            }
        }
        let email = hr_person
            .work_email
            .as_deref()
            .and_then(|raw| validation::single_line_text(raw, limits::EMAIL_MAX));
        let dept = hr_person
            .department
            .as_deref()
            .and_then(|raw| validation::single_line_text(raw, limits::TITLE_MAX));

        let matched: Option<(i64, bool)> = sqlx::query_as(
            "SELECT id, active FROM policy_directory_people
             WHERE workspace_id = $1 AND external_ref = ANY($2)
             ORDER BY active DESC, (external_ref = $3) DESC, id ASC
             LIMIT 1",
        )
        .bind(workspace_id)
        .bind(&candidate_refs)
        .bind(&ext_ref)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

        let matched = match matched {
            Some(found) => Some(found),
            // Someone else has the leaver's address now, so whoever it finds may be them.
            None if hr_person.status == HrStatus::Leaver
                && listed.is_some_and(|account| {
                    people_source::address_held_elsewhere(listed_accounts.values(), account)
                }) =>
            {
                None
            }
            None => {
                if let Some(ref em) = email {
                    // An identity provider can give a leaver's address to a new account. Its
                    // person is then not the leaver, and the leaver's old account does not close
                    // the person of the new one.
                    let by_email: Vec<(i64, bool)> = sqlx::query_as(
                        "SELECT id, active FROM policy_directory_people
                         WHERE workspace_id = $1 AND lower(email) = lower($2)
                           AND (NOT $3 OR CASE WHEN $4
                                THEN split_part(COALESCE(external_ref, ''), ':', 1) <> $5
                                ELSE active END)
                         LIMIT 2",
                    )
                    .bind(workspace_id)
                    .bind(em)
                    .bind(from_directory)
                    .bind(hr_person.status == HrStatus::Leaver)
                    .bind(recorded.provider.as_str())
                    .fetch_all(&mut *connection)
                    .await
                    .map_err(errors::database_unavailable)?;
                    if by_email.len() == 1 {
                        Some(by_email[0])
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        };

        let start_date = hr_person
            .start_date
            .and_then(|day| validate_calendar_date(day).ok());
        let created_on = listed
            .and_then(|account| account.created_on)
            .and_then(|day| validate_calendar_date(day).ok());
        match hr_person.status {
            HrStatus::Active => {
                if let Some((person_id, was_active)) = matched {
                    if !was_active {
                        // Waits for an erasure of this person to finish, so that the update below
                        // reads the profile as the erasure left it.
                        sqlx::query(
                            "SELECT 1 FROM policy_directory_people
                             WHERE workspace_id = $1 AND id = $2 FOR NO KEY UPDATE",
                        )
                        .bind(workspace_id)
                        .bind(person_id)
                        .execute(&mut *connection)
                        .await
                        .map_err(errors::database_unavailable)?;
                    }
                    let updated = sqlx::query(
                        "UPDATE policy_directory_people
                         SET external_ref = CASE
                                                 WHEN external_ref IS NULL
                                                   OR (external_ref ~ $6
                                                       AND split_part(external_ref, ':', 1) <> ALL($7))
                                                 THEN $3 ELSE external_ref END,
                                         display_name = CASE
                                                 WHEN $8::text IS NOT NULL AND member_id IS NULL
                                                  AND (external_ref = $3
                                                       OR lower(display_name) = lower(email))
                                                 THEN $8
                                                 -- Somebody whose details were erased came back.
                                                 WHEN active AND member_id IS NULL
                                                  AND details_erased_at IS NOT NULL
                                                  AND email IS NULL
                                                 THEN COALESCE($8, left($4, 160), display_name)
                                                 ELSE display_name END,
                             email = COALESCE($4, email),
                             department = COALESCE($5, department),
                             -- What the source says stands beside the day recorded here, which it
                             -- never replaces. The day somebody came back is not in it, so for
                             -- whoever left once nothing is taken over.
                             source_start_on = CASE WHEN $9::date IS NOT NULL AND NOT EXISTS (
                                 SELECT 1 FROM policy_directory_person_departures departure
                                 WHERE (departure.workspace_id, departure.person_id) = ($1, $2)
                                   AND departure.undone_at IS NULL
                             ) THEN $9 ELSE source_start_on END,
                             joined_on_known = joined_on_known OR COALESCE($9::date = joined_on, false)
                                 OR COALESCE($10::date = joined_on, false),
                             updated_at = statement_timestamp()
                         -- Somebody who left and whose details were erased stays without them.
                         WHERE workspace_id = $1 AND id = $2
                           AND (active OR details_erased_at IS NULL OR details_erased_at < left_at)",
                    )
                    .bind(workspace_id)
                    .bind(person_id)
                    .bind(&ext_ref)
                    .bind(&email)
                    .bind(&dept)
                    .bind(ROSTER_REF_PATTERN)
                    .bind(&roster_providers)
                    .bind(&listed_name)
                    .bind(start_date)
                    .bind(created_on)
                    .execute(&mut *connection)
                    .await
                    .map_err(errors::database_unavailable)?;
                    applied.updated += updated.rows_affected() as i64;
                } else {
                    let display: String = listed_name
                        .as_deref()
                        .or(email.as_deref())
                        .unwrap_or(clean_id.as_str())
                        .chars()
                        .take(limits::TITLE_MAX)
                        .collect();
                    let display = if display.is_empty() {
                        ext_ref.chars().take(limits::TITLE_MAX).collect()
                    } else {
                        display
                    };
                    let joined = start_date.or(created_on);
                    sqlx::query(
                        "INSERT INTO policy_directory_people
                             (workspace_id, external_ref, display_name, email, department, active,
                              joined_on, joined_on_known, source_start_on)
                         VALUES ($1, $2, $3, $4, $5, true, $6, $7, $8)
                         ON CONFLICT (workspace_id, external_ref) WHERE external_ref IS NOT NULL DO NOTHING",
                    )
                    .bind(workspace_id)
                    .bind(&ext_ref)
                    .bind(&display)
                    .bind(&email)
                    .bind(&dept)
                    .bind(joined.unwrap_or(today))
                    .bind(joined.is_some())
                    .bind(start_date)
                    .execute(&mut *connection)
                    .await
                    .map_err(errors::database_unavailable)?;
                    applied.added += 1;
                }
            }
            HrStatus::Leaver => {
                if let Some((person_id, true)) = matched {
                    let left_on = hr_person
                        .end_date
                        .and_then(|day| validate_calendar_date(day).ok())
                        .unwrap_or(today);
                    close_person_as_leaver_in_tx(
                        connection,
                        workspace_id,
                        person_id,
                        left_on,
                        None,
                        LEFT_WORKSPACE_REASON,
                        actor_member_id,
                    )
                    .await?;
                    applied.left += 1;
                }
            }
            HrStatus::NotStarted | HrStatus::Other => {}
        }
    }
    if only.is_none() {
        // Whoever started by the first full read already worked here and is not a new hire.
        sqlx::query(
            "INSERT INTO people_source_first_reads (workspace_id, provider, first_read_on)
             SELECT $1, unnest($2::text[]), $3
             ON CONFLICT DO NOTHING",
        )
        .bind(workspace_id)
        .bind(&roster_providers)
        .bind(today)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    }
    Ok(applied)
}

#[utoipa::path(
    post,
    path = "/api/program/policy-audience/people/sync",
    operation_id = "syncPolicyAudiencePeople",
    request_body = SyncPolicyAudiencePeople,
    responses(
        (status = 200, description = "Workspace members and HR roster synced into policy audience directory", body = PolicyDirectorySyncResponse),
        (status = 400, description = "Invalid sync request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 500, description = "Directory sync failed", body = ApiError)
    )
)]
pub async fn sync_people(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<SyncPolicyAudiencePeople>, JsonRejection>,
) -> Result<Json<PolicyDirectorySyncResponse>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;

    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;

    let mut added_count =
        ensure_workspace_members_present_in_tx(&mut tx, &member.workspace_id).await? as i64;

    // Only reactivate a previously left member-linked row when `workspace_member_profiles` shows
    // the membership itself was re-added after `left_at` (`save_profile` sets
    // `created_at = statement_timestamp()` and clears `deactivated_at`). Never resurrect directory
    // or HR leavers on routine syncs.
    let reactivated: Vec<(i64, DateTime<Utc>)> = sqlx::query_as(
        "UPDATE policy_directory_people p
         SET display_name = COALESCE(NULLIF(btrim(prof.display_name), ''), wm.member_id),
             email = COALESCE(prof.contact_email, p.email),
             active = true,
             left_on = NULL,
             left_at = NULL,
             updated_at = statement_timestamp()
         FROM workspace_members wm
         LEFT JOIN workspace_member_profiles prof
           ON (prof.workspace_id, prof.member_id) = (wm.workspace_id, wm.member_id)
         WHERE p.workspace_id = $1
           AND wm.workspace_id = p.workspace_id
           AND wm.member_id = p.member_id
           AND NOT p.active
           AND prof.deactivated_at IS NULL
           AND prof.created_at IS NOT NULL
           AND p.left_at IS NOT NULL
           AND prof.created_at > p.left_at
         RETURNING p.id, prof.created_at",
    )
    .bind(&member.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    for &(person_id, rejoined_at) in &reactivated {
        close_open_departure_in_tx(&mut tx, &member.workspace_id, person_id, rejoined_at).await?;
    }

    let profile_updated = sqlx::query(
        "UPDATE policy_directory_people p
         SET display_name = COALESCE(NULLIF(btrim(prof.display_name), ''), wm.member_id),
             email = COALESCE(prof.contact_email, p.email),
             updated_at = statement_timestamp()
         FROM workspace_members wm
         LEFT JOIN workspace_member_profiles prof
           ON (prof.workspace_id, prof.member_id) = (wm.workspace_id, wm.member_id)
         WHERE p.workspace_id = $1
           AND wm.workspace_id = p.workspace_id
           AND wm.member_id = p.member_id
           AND p.active
           AND (
               p.display_name IS DISTINCT FROM COALESCE(NULLIF(btrim(prof.display_name), ''), wm.member_id)
               OR (prof.contact_email IS NOT NULL AND p.email IS DISTINCT FROM prof.contact_email)
           )",
    )
    .bind(&member.workspace_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut updated_count = reactivated.len() as i64 + profile_updated.rows_affected() as i64;
    let mut leavers_closed_count: i64 = 0;

    // Close active directory rows linked to workspace members who are no longer in workspace_members.
    let departed_members: Vec<(i64, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT p.id, prof.deactivated_at
         FROM policy_directory_people p
         LEFT JOIN workspace_member_profiles prof
           ON (prof.workspace_id, prof.member_id) = (p.workspace_id, p.member_id)
         WHERE p.workspace_id = $1
           AND p.member_id IS NOT NULL
           AND p.active = true
           AND NOT EXISTS (
               SELECT 1 FROM workspace_members wm
               WHERE (wm.workspace_id, wm.member_id) = (p.workspace_id, p.member_id)
           )",
    )
    .bind(&member.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    for (person_id, deactivated_at) in departed_members {
        let left_on = deactivated_at.map(|ts| ts.date_naive()).unwrap_or(today);
        close_person_as_leaver_in_tx(
            &mut tx,
            &member.workspace_id,
            person_id,
            left_on,
            deactivated_at,
            LEFT_WORKSPACE_REASON,
            Some(&member.member_id),
        )
        .await?;
        leavers_closed_count += 1;
    }

    // Sync the latest complete HR roster (single-source or multi-HR composed). Conflicting people
    // across connected HR systems are omitted from `recorded.roster.people` so HR sync never
    // guesses on them, and an incomplete source fails closed (`!recorded.roster.complete`).
    let mut hr_provider = None;
    let mut hr_conflicts: Vec<PolicyDirectoryHrConflict> = Vec::new();
    match hr_roster::latest(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        hr_roster::Latest::One(recorded) if recorded.roster.complete => {
            hr_provider = Some(recorded.source_slugs());
            hr_conflicts = recorded
                .roster
                .conflicts
                .iter()
                .map(|conflict| PolicyDirectoryHrConflict {
                    work_email: conflict.work_email.clone(),
                    kind: conflict.kind,
                    detail: conflict.detail(),
                })
                .collect();
            let applied = apply_roster_people_in_tx(
                &mut tx,
                &member.workspace_id,
                Some(&member.member_id),
                &recorded,
                None,
                today,
            )
            .await?;
            added_count += applied.added;
            updated_count += applied.updated;
            leavers_closed_count += applied.left;
        }
        hr_roster::Latest::None | hr_roster::Latest::One(_) | hr_roster::Latest::Multiple(_) => {}
    }

    // Re-enroll currently active re-joiners whose prior open-round rows were closed as leavers.
    let mut joiners_propagated_count = distribution::reopen_active_rejoiners_in_open_rounds_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
    )
    .await? as i64;

    // Propagate any active group members missing from open rounds of policies targeting their group.
    let active_memberships: Vec<(i64, String, i64)> = sqlx::query_as(
        "SELECT g.id, g.name, gm.person_id
         FROM policy_audience_group_members gm
         JOIN policy_audience_groups g
           ON (g.workspace_id, g.id) = (gm.workspace_id, gm.group_id)
         JOIN policy_directory_people p
           ON (p.workspace_id, p.id) = (gm.workspace_id, gm.person_id)
         WHERE gm.workspace_id = $1
           AND gm.removed_at IS NULL
           AND g.archived_at IS NULL
           AND p.active = true
         ORDER BY g.id, gm.person_id",
    )
    .bind(&member.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    for (group_id, group_name, person_id) in active_memberships {
        let added = distribution::propagate_group_joiner_in_tx(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            group_id,
            &group_name,
            person_id,
        )
        .await?;
        joiners_propagated_count += added as i64;
    }

    let hr_conflict_count = hr_conflicts.len() as i64;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyDirectorySyncResponse {
        access: member,
        added_count,
        updated_count,
        leavers_closed_count,
        joiners_propagated_count,
        hr_provider,
        hr_conflict_count,
        hr_conflicts,
    }))
}

#[utoipa::path(
    post,
    path = "/api/program/policy-audience/people/{person_id}/leave",
    operation_id = "markPolicyAudiencePersonLeft",
    params(("person_id" = String, Path, description = "Directory person ID")),
    request_body = MarkPolicyPersonLeft,
    responses(
        (status = 200, description = "Person marked left and open unacknowledged rounds closed as not_required (or replayed for an identical requestId)", body = PolicyDirectoryLeaverResponse),
        (status = 400, description = "Invalid leaver request or future leftOn date", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused, or closeMembership sent by a member who may not manage members (role_not_allowed)", body = ApiError),
        (status = 404, description = "Directory person unavailable in this scope", body = ApiError),
        (status = 409, description = "requestId reused with a different payload, the person has another account than accountMemberId by now (person_account_changed), or the membership belongs to the last administrator or the SAML recovery account (last_operator)", body = ApiError),
        (status = 500, description = "Leaver update could not be saved", body = ApiError)
    )
)]
pub async fn mark_person_left(
    State(state): State<AppState>,
    Path(person_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<MarkPolicyPersonLeft>, JsonRejection>,
) -> Result<Json<PolicyDirectoryLeaverResponse>, AppError> {
    let (mut tx, member) = crate::access::guard_locking_workspace(&state, &headers).await?;
    let person_id = positive_id(&person_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let reason = match input.reason.as_deref() {
        Some(raw) => text(raw, limits::TEXT_MAX)?,
        None => LEFT_WORKSPACE_REASON.to_owned(),
    };
    let input_left_on = input.left_on.map(validate_calendar_date).transpose()?;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    if input_left_on.is_some_and(|day| day > today) {
        return Err(invalid());
    }

    let active: bool = sqlx::query_scalar(
        "SELECT active FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2 FOR NO KEY UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(person_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let fingerprint = distribution::request_fingerprint(
        "oc-policy-mark-person-left-v1",
        &MarkPersonLeftFingerprint {
            person_id,
            left_on: input_left_on,
            reason: &reason,
            close_membership: input.close_membership,
            account_member_id: input.account_member_id.as_deref(),
        },
    )?;

    if let Some(saved) = distribution::check_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "mark_person_left",
        &input.request_id,
        &fingerprint,
    )
    .await?
    {
        let response: SavedLeaverResponse = serde_json::from_value(saved)
            .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(PolicyDirectoryLeaverResponse {
            access: member,
            person: response.person,
            closed_recipients_count: response.closed_recipients_count,
            membership_closed: response.membership_closed,
        }));
    }

    let closed_recipients_count = if active {
        let left_on = input_left_on.unwrap_or(today);
        close_person_as_leaver_in_tx(
            &mut tx,
            &member.workspace_id,
            person_id,
            left_on,
            None,
            &reason,
            Some(&member.member_id),
        )
        .await?
    } else {
        0
    };
    if active {
        crate::program_activity::program_record(
            &mut tx,
            &member,
            "people_person_left",
            crate::program_activity::ProgramRecord::person(person_id),
        )
        .await?;
    }
    let membership_closed = match input.close_membership {
        Some(closes) => {
            let account = if closes {
                Some(input.account_member_id.as_deref().ok_or_else(invalid)?)
            } else {
                None
            };
            settle_membership(&mut tx, &state, &headers, &member, person_id, account).await?
        }
        None => false,
    };
    // Answers the same question for the person's account in the source of people, so nobody is
    // asked twice.
    crate::people_source::record_person_left(
        &mut tx,
        &member.workspace_id,
        person_id,
        input_left_on.unwrap_or(today),
        &member.member_id,
    )
    .await?;

    let person = load_person(&mut tx, &member.workspace_id, person_id).await?;
    let response_json = serde_json::to_value(SavedLeaverResponse {
        person: person.clone(),
        closed_recipients_count,
        membership_closed,
    })
    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    distribution::save_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "mark_person_left",
        &input.request_id,
        &fingerprint,
        &response_json,
    )
    .await?;

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyDirectoryLeaverResponse {
        access: member,
        person,
        closed_recipients_count,
        membership_closed,
    }))
}

#[utoipa::path(
    get,
    path = "/api/program/policy-audience/groups",
    operation_id = "listPolicyAudienceGroups",
    params(ListPolicyAudienceGroupsQuery),
    responses(
        (status = 200, description = "Up to 30 active audience groups with their current members", body = PolicyAudienceGroupsResponse),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Audience groups unavailable in this scope", body = ApiError),
        (status = 500, description = "Audience groups could not be read", body = ApiError)
    )
)]
pub async fn list_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ListPolicyAudienceGroupsQuery>, QueryRejection>,
) -> Result<Json<PolicyAudienceGroupsResponse>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let (groups, next_before) = load_groups_page(&mut tx, &member.workspace_id, before).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyAudienceGroupsResponse {
        access: member,
        groups,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/program/policy-audience/groups",
    operation_id = "createPolicyAudienceGroup",
    request_body = CreatePolicyAudienceGroup,
    responses(
        (status = 200, description = "Original audience group returned for an exact retry", body = PolicyAudienceGroupResponse),
        (status = 201, description = "Audience group created", body = PolicyAudienceGroupResponse),
        (status = 400, description = "Invalid group fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Workspace or referenced person unavailable in this scope", body = ApiError),
        (status = 409, description = "Active group with this name already exists or requestId reused", body = ApiError),
        (status = 500, description = "Audience group could not be saved", body = ApiError)
    )
)]
pub async fn create_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreatePolicyAudienceGroup>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyAudienceGroupResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let name = validation::single_line_text(&input.name, limits::TITLE_MAX).ok_or_else(invalid)?;
    let description = validation::optional_text(input.description.as_deref(), limits::TEXT_MAX)?;
    if input.person_ids.len() + input.member_ids.len() > MAX_BATCH_IDS {
        return Err(invalid());
    }

    let fingerprint = distribution::request_fingerprint(
        "oc-policy-create-group-v1",
        &CreateGroupFingerprint {
            name: &name,
            description: description.as_deref(),
            person_ids: distribution::sorted_unique_refs(&input.person_ids),
            member_ids: distribution::sorted_unique_refs(&input.member_ids),
        },
    )?;

    if let Some(saved) = distribution::check_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "create_group",
        &input.request_id,
        &fingerprint,
    )
    .await?
    {
        let response: SavedGroupResponse = serde_json::from_value(saved)
            .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(PolicyAudienceGroupResponse {
                access: member,
                group: response.group,
            }),
        ));
    }

    let duplicate: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM policy_audience_groups
             WHERE workspace_id = $1 AND lower(name) = lower($2) AND archived_at IS NULL
         )",
    )
    .bind(&member.workspace_id)
    .bind(&name)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if duplicate {
        return Err(errors::conflict(ErrorCode::PolicyAudienceGroupExists));
    }

    let resolved_people = resolve_person_ids_in_tx(
        &mut tx,
        &member.workspace_id,
        &input.person_ids,
        &input.member_ids,
    )
    .await?;

    let group_id: i64 = sqlx::query_scalar(
        "INSERT INTO policy_audience_groups (workspace_id, name, description, created_by_member_id)
         VALUES ($1, $2, $3, $4)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&name)
    .bind(&description)
    .bind(&member.member_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    for person_id in resolved_people {
        sqlx::query(
            "INSERT INTO policy_audience_group_members
                 (workspace_id, group_id, person_id, added_by_member_id)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (workspace_id, group_id, person_id) WHERE removed_at IS NULL DO NOTHING",
        )
        .bind(&member.workspace_id)
        .bind(group_id)
        .bind(person_id)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }

    record_optional_policy_event(&mut tx, &member, None, "policy_audience_group_updated").await?;

    let group = load_group(&mut tx, &member.workspace_id, group_id).await?;
    let response_json = serde_json::to_value(SavedGroupResponse {
        group: group.clone(),
    })
    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    distribution::save_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "create_group",
        &input.request_id,
        &fingerprint,
        &response_json,
    )
    .await?;

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(PolicyAudienceGroupResponse {
            access: member,
            group,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/program/policy-audience/groups/{group_id}/members",
    operation_id = "addPolicyAudienceGroupMembers",
    params(("group_id" = String, Path, description = "Audience group ID")),
    request_body = AddPolicyAudienceGroupMembers,
    responses(
        (status = 200, description = "Members added to group and propagated to open rounds of targeted in-force policies (or replayed for an identical requestId)", body = PolicyAudienceGroupMembersAddedResponse),
        (status = 400, description = "Invalid group ID or empty member list", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Group or referenced person unavailable in this scope", body = ApiError),
        (status = 409, description = "requestId reused with a different payload", body = ApiError),
        (status = 500, description = "Group members could not be updated", body = ApiError)
    )
)]
pub async fn add_group_members(
    State(state): State<AppState>,
    Path(group_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AddPolicyAudienceGroupMembers>, JsonRejection>,
) -> Result<Json<PolicyAudienceGroupMembersAddedResponse>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let group_id = positive_id(&group_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if input.person_ids.is_empty() && input.member_ids.is_empty() {
        return Err(errors::invalid_code(ErrorCode::PolicyAudienceRequired));
    }
    if input.person_ids.len() + input.member_ids.len() > MAX_BATCH_IDS {
        return Err(invalid());
    }

    let group_name: String = sqlx::query_scalar(
        "SELECT name FROM policy_audience_groups
         WHERE workspace_id = $1 AND id = $2 AND archived_at IS NULL
         FOR NO KEY UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(group_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let fingerprint = distribution::request_fingerprint(
        "oc-policy-add-group-members-v1",
        &AddGroupMembersFingerprint {
            group_id,
            person_ids: distribution::sorted_unique_refs(&input.person_ids),
            member_ids: distribution::sorted_unique_refs(&input.member_ids),
        },
    )?;

    if let Some(saved) = distribution::check_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "add_group_members",
        &input.request_id,
        &fingerprint,
    )
    .await?
    {
        let response: SavedGroupMembersAddedResponse = serde_json::from_value(saved)
            .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(PolicyAudienceGroupMembersAddedResponse {
            access: member,
            group: response.group,
            added_count: response.added_count,
            propagated_rounds_count: response.propagated_rounds_count,
        }));
    }

    let resolved_people = resolve_person_ids_in_tx(
        &mut tx,
        &member.workspace_id,
        &input.person_ids,
        &input.member_ids,
    )
    .await?;

    // Pre-lock any leaver-closed open-round recipient rows in ascending `r.id` order to match
    // `reopen_active_rejoiners_in_open_rounds_in_tx` and eliminate AB-BA deadlocks.
    if !resolved_people.is_empty() {
        sqlx::query_scalar::<_, i64>(
            "SELECT r.id
             FROM policy_distribution_recipients r
             JOIN policy_distribution_rounds rd
               ON (rd.workspace_id, rd.id) = (r.workspace_id, r.round_id)
             JOIN policy_distribution_active_rounds active
               ON (active.workspace_id, active.round_id) = (rd.workspace_id, rd.id)
             WHERE r.workspace_id = $1
               AND r.person_id = ANY($2::bigint[])
               AND r.acknowledged_at IS NULL
               AND r.closed_state = 'not_required'
               AND r.closed_cause = 'leaver'
               AND EXISTS (
                   SELECT 1 FROM policy_audience_rules ar
                   WHERE ar.workspace_id = rd.workspace_id
                     AND ar.policy_id = rd.policy_id
                     AND ar.target_kind = 'group'
                     AND ar.group_id = $3
                     AND ar.removed_at IS NULL
               )
             ORDER BY r.id
             FOR UPDATE OF r",
        )
        .bind(&member.workspace_id)
        .bind(&resolved_people)
        .bind(group_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }

    let had_trainings = training::assigned(
        &mut tx,
        &member.workspace_id,
        AssignedIn::People(&resolved_people),
    )
    .await?;
    let mut added_count: i64 = 0;
    let mut propagated_rounds_count: i64 = 0;
    for &person_id in &resolved_people {
        let inserted = sqlx::query(
            "INSERT INTO policy_audience_group_members
                 (workspace_id, group_id, person_id, added_by_member_id)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (workspace_id, group_id, person_id) WHERE removed_at IS NULL DO NOTHING",
        )
        .bind(&member.workspace_id)
        .bind(group_id)
        .bind(person_id)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        if inserted.rows_affected() > 0 {
            added_count += 1;
        }
        let propagated = distribution::propagate_group_joiner_in_tx(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            group_id,
            &group_name,
            person_id,
        )
        .await?;
        propagated_rounds_count += propagated as i64;
    }
    training::tell_assigned(
        &mut tx,
        &member,
        AssignedIn::People(&resolved_people),
        &had_trainings,
    )
    .await?;

    record_optional_policy_event(&mut tx, &member, None, "policy_audience_group_updated").await?;

    let group = load_group(&mut tx, &member.workspace_id, group_id).await?;
    let response_json = serde_json::to_value(SavedGroupMembersAddedResponse {
        group: group.clone(),
        added_count,
        propagated_rounds_count,
    })
    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    distribution::save_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "add_group_members",
        &input.request_id,
        &fingerprint,
        &response_json,
    )
    .await?;

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyAudienceGroupMembersAddedResponse {
        access: member,
        group,
        added_count,
        propagated_rounds_count,
    }))
}

#[utoipa::path(
    delete,
    path = "/api/program/policy-audience/groups/{group_id}/members/{person_id}",
    operation_id = "removePolicyAudienceGroupMember",
    params(
        ("group_id" = String, Path, description = "Audience group ID"),
        ("person_id" = String, Path, description = "Directory person ID")
    ),
    responses(
        (status = 200, description = "Member removed from group with history preserved", body = PolicyAudienceGroupResponse),
        (status = 400, description = "Invalid group or person ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin check refused", body = ApiError),
        (status = 404, description = "Active group membership unavailable in this scope", body = ApiError),
        (status = 500, description = "Group member could not be removed", body = ApiError)
    )
)]
pub async fn remove_group_member(
    State(state): State<AppState>,
    Path((group_id, person_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<PolicyAudienceGroupResponse>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let group_id = positive_id(&group_id)?;
    let person_id = positive_id(&person_id)?;

    let updated = sqlx::query(
        "UPDATE policy_audience_group_members
         SET removed_at = statement_timestamp(),
             removed_by_member_id = $4
         WHERE workspace_id = $1
           AND group_id = $2
           AND person_id = $3
           AND removed_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(group_id)
    .bind(person_id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if updated.rows_affected() == 0 {
        return Err(not_found());
    }

    record_optional_policy_event(&mut tx, &member, None, "policy_audience_group_updated").await?;

    let group = load_group(&mut tx, &member.workspace_id, group_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyAudienceGroupResponse {
        access: member,
        group,
    }))
}

#[utoipa::path(
    get,
    path = "/api/program/policy-audience/exclusions",
    operation_id = "listPolicyDirectoryExclusions",
    params(ListPolicyExclusionsQuery),
    responses(
        (status = 200, description = "Up to 30 workspace-wide and policy-specific directory exclusions", body = PolicyDirectoryExclusionsResponse),
        (status = 400, description = "Invalid filter or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Exclusions unavailable in this scope", body = ApiError),
        (status = 500, description = "Exclusions could not be read", body = ApiError)
    )
)]
pub async fn list_exclusions(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ListPolicyExclusionsQuery>, QueryRejection>,
) -> Result<Json<PolicyDirectoryExclusionsResponse>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let policy_id = query.policy_id.as_deref().map(positive_id).transpose()?;
    let active_only = query.active_only.unwrap_or(false);
    let before = query.before.as_deref().map(positive_id).transpose()?;

    let mut exclusions =
        sqlx::query_as::<_, PolicyDirectoryExclusion>(sqlx::AssertSqlSafe(format!(
            "{EXCLUSION_SELECT}
         AND ($2::bigint IS NULL OR e.policy_id IS NULL OR e.policy_id = $2)
         AND (NOT $3 OR e.ended_at IS NULL)
         AND ($4::bigint IS NULL OR e.id < $4)
         ORDER BY e.id DESC
         LIMIT $5"
        )))
        .bind(&member.workspace_id)
        .bind(policy_id)
        .bind(active_only)
        .bind(before)
        .bind((PAGE_SIZE + 1) as i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;

    let next_before = if exclusions.len() > PAGE_SIZE {
        exclusions.truncate(PAGE_SIZE);
        exclusions.last().map(|row| row.id.clone())
    } else {
        None
    };

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyDirectoryExclusionsResponse {
        access: member,
        exclusions,
        next_before,
    }))
}

/// Takes a person out of one policy's counts, or of all with no `policy_id`, and closes what they
/// have not answered. Returns the exclusion and how many requests it closed.
pub(crate) async fn exclude_person_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: &str,
    person_id: i64,
    policy_id: Option<i64>,
    reason: &str,
) -> Result<(i64, i64), AppError> {
    let (exclusion_id, excluded_at): (i64, DateTime<Utc>) = sqlx::query_as(
        "INSERT INTO policy_directory_exclusions
             (workspace_id, person_id, policy_id, reason, excluded_by_member_id)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, excluded_at",
    )
    .bind(workspace_id)
    .bind(person_id)
    .bind(policy_id)
    .bind(reason)
    .bind(actor_member_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    let excluded_recipients: Vec<(i64, i64, Option<i64>)> = sqlx::query_as(
        "WITH targets AS (
             SELECT r.id
             FROM policy_distribution_recipients r
             WHERE r.workspace_id = $1
               AND r.person_id = $2
               AND ($3::bigint IS NULL OR r.policy_id = $3)
               AND r.acknowledged_at IS NULL
               AND r.closed_state IS NULL
               AND EXISTS (
                   SELECT 1 FROM policy_distribution_rounds rd
                   WHERE (rd.workspace_id, rd.id) = (r.workspace_id, r.round_id)
                     AND rd.closed_at IS NULL
               )
             ORDER BY r.id
             FOR UPDATE
         )
         UPDATE policy_distribution_recipients r
         SET closed_state = 'excluded',
             closed_cause = 'excluded',
             closed_reason = $4,
             closed_at = $5,
             closed_by_member_id = $6
         FROM targets
         WHERE r.workspace_id = $1
           AND r.id = targets.id
         RETURNING r.id, r.round_id, r.assignment_id",
    )
    .bind(workspace_id)
    .bind(person_id)
    .bind(policy_id)
    .bind(reason)
    .bind(excluded_at)
    .bind(actor_member_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    for &(recipient_id, round_id, assignment_id) in &excluded_recipients {
        if let Some(aid) = assignment_id {
            distribution::delete_unacknowledged_grant_for_assignment_in_tx(
                connection,
                workspace_id,
                aid,
            )
            .await?;
        }
        sqlx::query(
            "INSERT INTO policy_distribution_events
                 (workspace_id, round_id, recipient_id, kind, detail, actor_member_id, recorded_at)
             VALUES ($1, $2, $3, 'recipient_excluded', $4, $5, $6)",
        )
        .bind(workspace_id)
        .bind(round_id)
        .bind(recipient_id)
        .bind(reason)
        .bind(actor_member_id)
        .bind(excluded_at)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    }

    Ok((exclusion_id, excluded_recipients.len() as i64))
}

#[utoipa::path(
    post,
    path = "/api/program/policy-audience/exclusions",
    operation_id = "createPolicyDirectoryExclusion",
    request_body = CreatePolicyDirectoryExclusion,
    responses(
        (status = 200, description = "Original exclusion returned for an exact retry", body = PolicyDirectoryExclusionResponse),
        (status = 201, description = "Exclusion recorded and open unacknowledged round entries marked excluded", body = PolicyDirectoryExclusionResponse),
        (status = 400, description = "Invalid exclusion fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Person or policy unavailable in this scope", body = ApiError),
        (status = 409, description = "Active exclusion already exists for this scope or requestId reused", body = ApiError),
        (status = 500, description = "Exclusion could not be saved", body = ApiError)
    )
)]
pub async fn create_exclusion(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreatePolicyDirectoryExclusion>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyDirectoryExclusionResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let reason = text(&input.reason, limits::TEXT_MAX)?;
    match (
        input.person_id.as_deref(),
        input.target_member_id.as_deref(),
    ) {
        (Some(raw_person), None) => {
            positive_id(raw_person)?;
        }
        (None, Some(raw_member)) => {
            if !valid_id(raw_member) {
                return Err(invalid());
            }
        }
        _ => return Err(invalid()),
    }
    let policy_id = input.policy_id.as_deref().map(positive_id).transpose()?;

    // Strict deadlock-free lock order:
    // (1) request advisory lock -> (2) program_policies (FOR SHARE) ->
    // (3) policy_directory_people (FOR NO KEY UPDATE) -> (4) policy_distribution_recipients
    // locked in deterministic ORDER BY r.id FOR UPDATE.
    distribution::lock_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "create_exclusion",
        &input.request_id,
    )
    .await?;

    if let Some(pid) = policy_id {
        require_policy(&mut tx, &member, pid, false).await?;
    }

    let person_id = resolve_single_person_in_tx(
        &mut tx,
        &member.workspace_id,
        input.person_id.as_deref(),
        input.target_member_id.as_deref(),
    )
    .await?;
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2
         FOR NO KEY UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(person_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let fingerprint = distribution::request_fingerprint(
        "oc-policy-create-exclusion-v1",
        &CreateExclusionFingerprint {
            person_id,
            policy_id,
            reason: &reason,
        },
    )?;

    if let Some(saved) = distribution::check_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "create_exclusion",
        &input.request_id,
        &fingerprint,
    )
    .await?
    {
        let response: SavedExclusionResponse = serde_json::from_value(saved)
            .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(PolicyDirectoryExclusionResponse {
                access: member,
                exclusion: response.exclusion,
                affected_recipients_count: response.affected_recipients_count,
            }),
        ));
    }

    let already_active: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM policy_directory_exclusions
             WHERE workspace_id = $1
               AND person_id = $2
               AND policy_id IS NOT DISTINCT FROM $3
               AND ended_at IS NULL
         )",
    )
    .bind(&member.workspace_id)
    .bind(person_id)
    .bind(policy_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if already_active {
        return Err(errors::conflict(ErrorCode::PolicyExclusionAlreadyActive));
    }

    let (exclusion_id, affected_recipients_count) = exclude_person_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        person_id,
        policy_id,
        &reason,
    )
    .await?;

    record_optional_policy_event(
        &mut tx,
        &member,
        policy_id,
        "policy_directory_exclusion_recorded",
    )
    .await?;

    let exclusion = load_exclusion(&mut tx, &member.workspace_id, exclusion_id).await?;
    let response_json = serde_json::to_value(SavedExclusionResponse {
        exclusion: exclusion.clone(),
        affected_recipients_count,
    })
    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    distribution::save_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "create_exclusion",
        &input.request_id,
        &fingerprint,
        &response_json,
    )
    .await?;

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(PolicyDirectoryExclusionResponse {
            access: member,
            exclusion,
            affected_recipients_count,
        }),
    ))
}

/// Ends an exclusion and asks the person again for what it had closed in the open rounds. Returns
/// how many requests it opened.
pub(crate) async fn end_exclusion_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: &str,
    exclusion_id: i64,
    person_id: i64,
    policy_id: Option<i64>,
) -> Result<i64, AppError> {
    let mut reopened_count: i64 = 0;
    let ended_at: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE policy_directory_exclusions
             SET ended_at = statement_timestamp(),
                 ended_by_member_id = $3
             WHERE workspace_id = $1 AND id = $2
             RETURNING ended_at",
    )
    .bind(workspace_id)
    .bind(exclusion_id)
    .bind(actor_member_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let candidates = sqlx::query_as::<_, ReopenRecipientRow>(
        "SELECT r.id AS recipient_id, r.round_id, r.policy_id, r.revision,
                    active.active_revision, rd.revision_digest, r.due_on,
                    p.member_id, r.assignment_id
             FROM policy_distribution_recipients r
             JOIN policy_distribution_rounds rd
               ON (rd.workspace_id, rd.id) = (r.workspace_id, r.round_id)
             JOIN policy_distribution_active_rounds active
               ON (active.workspace_id, active.round_id) = (rd.workspace_id, rd.id)
             JOIN policy_directory_people p
               ON (p.workspace_id, p.id) = (r.workspace_id, r.person_id)
             WHERE r.workspace_id = $1
               AND r.person_id = $2
               AND ($3::bigint IS NULL OR r.policy_id = $3)
               AND r.closed_state = 'excluded'
               AND r.acknowledged_at IS NULL
               AND p.active = true
               AND NOT EXISTS (
                   SELECT 1 FROM policy_directory_exclusions other
                   WHERE other.workspace_id = r.workspace_id
                     AND other.person_id = r.person_id
                     AND other.ended_at IS NULL
                     AND (other.policy_id IS NULL OR other.policy_id = r.policy_id)
               )
             FOR UPDATE OF r",
    )
    .bind(workspace_id)
    .bind(person_id)
    .bind(policy_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    for rec in candidates {
        sqlx::query(
            "UPDATE policy_distribution_recipients
                 SET closed_state = NULL,
                     closed_cause = NULL,
                     closed_reason = NULL,
                     closed_at = NULL,
                     closed_by_member_id = NULL,
                     member_id = COALESCE($3, member_id)
                 WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace_id)
        .bind(rec.recipient_id)
        .bind(&rec.member_id)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

        let active_digest = distribution::active_revision_digest_in_tx(
            connection,
            workspace_id,
            rec.policy_id,
            rec.revision,
            rec.active_revision,
            &rec.revision_digest,
        )
        .await?;

        distribution::ensure_participant_assignment_for_recipient_in_tx(
            connection,
            workspace_id,
            actor_member_id,
            rec.round_id,
            rec.policy_id,
            rec.active_revision,
            &active_digest,
            rec.recipient_id,
            rec.member_id.as_deref(),
            rec.due_on,
            rec.assignment_id,
        )
        .await?;

        sqlx::query(
                "INSERT INTO policy_distribution_events
                     (workspace_id, round_id, recipient_id, kind, detail, actor_member_id, recorded_at)
                 VALUES ($1, $2, $3, 'exclusion_lifted', $4, $5, $6)",
            )
            .bind(workspace_id)
            .bind(rec.round_id)
            .bind(rec.recipient_id)
            .bind("Exclusion ended; acknowledgement required")
            .bind(actor_member_id)
            .bind(ended_at)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;

        reopened_count += 1;
    }
    Ok(reopened_count)
}

#[utoipa::path(
    post,
    path = "/api/program/policy-audience/exclusions/{exclusion_id}/end",
    operation_id = "endPolicyDirectoryExclusion",
    params(("exclusion_id" = String, Path, description = "Directory exclusion ID")),
    request_body = EndPolicyDirectoryExclusion,
    responses(
        (status = 200, description = "Exclusion ended and eligible open round recipients reopened (or replayed for an identical requestId)", body = PolicyDirectoryExclusionResponse),
        (status = 400, description = "Invalid exclusion ID or request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Exclusion unavailable in this scope", body = ApiError),
        (status = 409, description = "requestId reused with a different payload", body = ApiError),
        (status = 500, description = "Exclusion could not be ended", body = ApiError)
    )
)]
pub async fn end_exclusion(
    State(state): State<AppState>,
    Path(exclusion_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EndPolicyDirectoryExclusion>, JsonRejection>,
) -> Result<Json<PolicyDirectoryExclusionResponse>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let exclusion_id = positive_id(&exclusion_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;

    let (person_id, policy_id, already_ended): (i64, Option<i64>, bool) = sqlx::query_as(
        "SELECT person_id, policy_id, (ended_at IS NOT NULL)
         FROM policy_directory_exclusions
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(exclusion_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let fingerprint = distribution::request_fingerprint(
        "oc-policy-end-exclusion-v1",
        &EndExclusionFingerprint { exclusion_id },
    )?;

    if let Some(saved) = distribution::check_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "end_exclusion",
        &input.request_id,
        &fingerprint,
    )
    .await?
    {
        let response: SavedExclusionResponse = serde_json::from_value(saved)
            .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(PolicyDirectoryExclusionResponse {
            access: member,
            exclusion: response.exclusion,
            affected_recipients_count: response.affected_recipients_count,
        }));
    }

    let reopened_count = if already_ended {
        0
    } else {
        end_exclusion_in_tx(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            exclusion_id,
            person_id,
            policy_id,
        )
        .await?
    };

    let exclusion = load_exclusion(&mut tx, &member.workspace_id, exclusion_id).await?;
    let response_json = serde_json::to_value(SavedExclusionResponse {
        exclusion: exclusion.clone(),
        affected_recipients_count: reopened_count,
    })
    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    distribution::save_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "end_exclusion",
        &input.request_id,
        &fingerprint,
        &response_json,
    )
    .await?;

    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyDirectoryExclusionResponse {
        access: member,
        exclusion,
        affected_recipients_count: reopened_count,
    }))
}
