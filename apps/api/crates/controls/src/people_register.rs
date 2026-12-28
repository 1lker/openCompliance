//! The People register (IAN-106): every person of the people directory with where they stand on
//! what the program asks of them. One row per person: the policies sent to them and how many they
//! acknowledged, the trainings assigned to them and how many they completed, the latest recorded
//! pre-employment screening that names their work email, their groups and whether an exclusion
//! takes them out of the counts.
//!
//! People come from workspace members, the HR roster sync or the identity provider chosen as the
//! source of people ([`crate::people_source`]), and manual entries (`control_register::policies::audience`); policy counts come from the open distribution
//! rounds of in-force policies; training counts from `training_person_status`; screening from the
//! newest screening import (`people_joins`), which keeps a status and a date and never a report.

pub mod departures;
pub mod details;
pub mod hr_active;

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::{IntoParams, ToSchema};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    connector_contract::health::provider_display_name,
    control_register::policies::audience::ensure_workspace_members_present_in_tx,
    errors,
    limits::TITLE_MAX,
    program_activity,
    training_roster::{self, TrainingStatus},
    validation,
};

pub(crate) const PAGE_SIZE: i64 = 50;

/// Where a person of the directory came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum PersonSource {
    /// A member of this workspace: someone who signs in to Open Compliance.
    Member,
    /// The HR roster of a connected HR system.
    HrRoster,
    /// The accounts of the identity provider that is the source of people.
    GoogleWorkspace,
    Okta,
    Entra,
    /// Added by hand.
    Manual,
}

/// The latest recorded pre-employment screening of a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum ScreeningState {
    Completed,
    Pending,
    /// The import names the person with a status it could not map.
    Unknown,
    /// No screening import names the person's work email.
    NotRecorded,
}

/// The section of the register a person stands in: left, else excluded, else overdue (a policy or
/// training past its due date), else nothing assigned, else complete (every assigned policy and
/// training done), else in progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "camelCase")]
#[sqlx(type_name = "text", rename_all = "camelCase")]
pub enum PersonSection {
    Overdue,
    InProgress,
    Complete,
    NothingAssigned,
    Excluded,
    Left,
}

/// `sectioned`: the people of [`PEOPLE_CTE`] with the section each stands in.
const SECTIONED: &str = "sectioned AS (
         SELECT people.*,
                CASE WHEN NOT people.active THEN 'left'
                     WHEN people.excluded_reason IS NOT NULL THEN 'excluded'
                     WHEN people.policies_overdue > 0 OR people.trainings_overdue > 0 THEN 'overdue'
                     WHEN people.policies_assigned = 0 AND people.trainings_assigned = 0
                          THEN 'nothingAssigned'
                     WHEN people.policies_done >= people.policies_assigned
                          AND people.trainings_done >= people.trainings_assigned THEN 'complete'
                     ELSE 'inProgress' END AS section
         FROM people
     )";

/// The register's order, which the organisation chart's page links follow too: overdue first,
/// then in progress, complete, nothing assigned, excluded and left, each by name.
const SECTION_ORDER: &str = "array_position(
         ARRAY['overdue', 'inProgress', 'complete', 'nothingAssigned', 'excluded', 'left'],
         section),
     lower(display_name), id";

/// Which people the register lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PeopleStatusFilter {
    #[default]
    Active,
    Left,
    All,
}

/// Counts of what was asked of a person.
#[derive(Clone, Copy, Debug, Default, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PersonTaskCounts {
    /// Asked of them: policies in an open round, trainings assigned.
    pub assigned: i64,
    /// Acknowledged or completed.
    pub done: i64,
    /// Not done, and the due date has passed.
    pub overdue: i64,
}

/// A group the person belongs to.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PersonGroup {
    pub id: String,
    pub name: String,
}

/// A training record a connected training tool (such as KnowBe4) holds for the person, matched
/// by work email in the tool's latest complete collection.
#[derive(Clone, Debug, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorTraining {
    /// The connector that collected it, by name.
    pub source: String,
    /// The course or campaign, when the tool names it.
    #[schema(required = true)]
    pub content_name: Option<String>,
    pub status: TrainingStatus,
    #[schema(required = true)]
    pub completed_on: Option<NaiveDate>,
}

/// Where a training tool's record stands in a person's list: what needs attention comes first.
const fn attention(status: TrainingStatus) -> u8 {
    match status {
        TrainingStatus::PastDue => 0,
        TrainingStatus::Incomplete => 1,
        TrainingStatus::Unknown => 2,
        TrainingStatus::Completed => 3,
        TrainingStatus::Cancelled => 4,
    }
}

/// One connected training tool's latest collection.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrainingCollection {
    /// The connector, by name.
    pub source: String,
    pub collected_at: DateTime<Utc>,
    /// False when the tool's last collection did not finish: its records are not shown.
    pub complete: bool,
}

/// What connected training tools hold for one person of the register.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PersonTrainingRecords {
    pub access: Member,
    /// Past due first, then what is not completed, then completions, newest first.
    pub records: Vec<ConnectorTraining>,
    /// Each connected tool's latest collection; empty when no training tool is connected.
    pub collections: Vec<TrainingCollection>,
    /// Another active person has the same work email, so the records could be either person's and
    /// none is shown.
    pub shared_email: bool,
}

/// An account with no unique active directory match. An account may have no enrollments.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnmatchedTraining {
    email: String,
    source: String,
    records: Vec<ConnectorTraining>,
}

pub(crate) struct TrainingMatches {
    pub(crate) collections: Vec<TrainingCollection>,
    pub(crate) by_person: std::collections::HashMap<i64, Vec<ConnectorTraining>>,
    unmatched: Vec<UnmatchedTraining>,
}

pub(crate) async fn unmatched_training(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<Vec<UnmatchedTraining>, AppError> {
    Ok(training_matches(connection, workspace).await?.unmatched)
}

// Use the same decision for the person panel and the unmatched list. Never credit two
// accounts sharing an address, or one account whose aliases point at different people.
pub(crate) async fn training_matches(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<TrainingMatches, AppError> {
    use std::collections::{BTreeMap, BTreeSet, HashMap};

    let snapshots = training_roster::latest_for_people(connection, workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let mut result = TrainingMatches {
        collections: Vec::new(),
        by_person: HashMap::new(),
        unmatched: Vec::new(),
    };
    if snapshots.is_empty() {
        return Ok(result);
    }
    ensure_workspace_members_present_in_tx(connection, workspace).await?;
    let people = sqlx::query_as::<_, (i64, String)>(
        "SELECT id, lower(btrim(email)) FROM policy_directory_people
         WHERE workspace_id = $1 AND active AND email IS NOT NULL",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut directory = HashMap::new();
    for (id, email) in people {
        directory.entry(email).or_insert_with(Vec::new).push(id);
    }
    for (provider, snapshot) in snapshots {
        let source = provider_display_name(provider);
        result.collections.push(TrainingCollection {
            source: source.to_owned(),
            collected_at: snapshot.as_of,
            complete: snapshot.complete,
        });
        let mut accounts = BTreeMap::<String, Vec<ConnectorTraining>>::new();
        let mut owners = HashMap::<String, Vec<&str>>::new();
        for addresses in &snapshot.users {
            if let Some(primary) = addresses.first() {
                accounts.entry(primary.clone()).or_default();
                for address in addresses {
                    owners.entry(address.clone()).or_default().push(primary);
                }
            }
        }
        for record in snapshot.records {
            let email = record.work_email.trim().to_ascii_lowercase();
            let key = match owners.get(&email).map(Vec::as_slice) {
                Some([primary]) => (*primary).to_owned(),
                _ => email,
            };
            accounts.entry(key).or_default().push(ConnectorTraining {
                source: source.to_owned(),
                content_name: record.content_name,
                status: record.status,
                completed_on: record.completed_on,
            });
        }
        let mut candidates = HashMap::<&str, BTreeSet<i64>>::new();
        let mut ambiguous = BTreeSet::new();
        for (address, users) in &owners {
            for &user in users {
                if users.len() > 1 {
                    ambiguous.insert(address.as_str());
                    ambiguous.insert(user);
                }
                if let Some(ids) = directory.get(address) {
                    candidates.entry(user).or_default().extend(ids);
                }
            }
        }
        for (email, records) in accounts {
            let ids = if owners.contains_key(&email) {
                candidates.remove(email.as_str()).unwrap_or_default()
            } else {
                // Older snapshots and email-only enrollments have no account address set.
                directory
                    .get(&email)
                    .into_iter()
                    .flatten()
                    .copied()
                    .collect()
            };
            if let Some(&id) = ids.first()
                && ids.len() == 1
                && !ambiguous.contains(email.as_str())
            {
                result.by_person.entry(id).or_default().extend(records);
            } else {
                result.unmatched.push(UnmatchedTraining {
                    email,
                    source: source.to_owned(),
                    records,
                });
            }
        }
    }
    Ok(result)
}

/// The most training tool records one person's panel lists.
const MAX_PERSON_TRAINING_RECORDS: usize = 200;

#[utoipa::path(
    get,
    path = "/api/program/people/{id}/training-records",
    operation_id = "listPersonTrainingRecords",
    params(("id" = String, Path, description = "Directory person")),
    responses(
        (status = 200, description = "What connected training tools recorded for the person, matched by work email in each tool's latest complete collection", body = PersonTrainingRecords),
        (status = 400, description = "Invalid person ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Person unavailable in this scope", body = ApiError),
        (status = 500, description = "Training records could not be read", body = ApiError)
    )
)]
pub async fn training_records(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<PersonTrainingRecords>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let shared_email = shares_email(&mut tx, &member.workspace_id, id)
        .await?
        .ok_or_else(errors::not_found)?;
    let mut matches = training_matches(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let mut records = matches.by_person.remove(&id).unwrap_or_default();
    records.sort_by(|a, b| {
        attention(a.status)
            .cmp(&attention(b.status))
            .then_with(|| b.completed_on.cmp(&a.completed_on))
            .then_with(|| a.content_name.cmp(&b.content_name))
    });
    records.truncate(MAX_PERSON_TRAINING_RECORDS);
    Ok(Json(PersonTrainingRecords {
        access: member,
        records,
        collections: matches.collections,
        shared_email,
    }))
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryManager {
    pub id: String,
    pub display_name: String,
    #[schema(required = true)]
    pub email: Option<String>,
}

/// One person of the register.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegisterPerson {
    /// The directory person's ID.
    pub id: String,
    pub display_name: String,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub manager: Option<DirectoryManager>,
    pub source: PersonSource,
    /// Their workspace role, when they are a member.
    #[schema(required = true)]
    pub member_role: Option<Role>,
    pub active: bool,
    pub joined_on: NaiveDate,
    #[schema(required = true)]
    pub left_on: Option<NaiveDate>,
    pub groups: Vec<PersonGroup>,
    /// Why an active workspace-wide exclusion takes them out of the counts.
    #[schema(required = true)]
    pub excluded_reason: Option<String>,
    pub policies: PersonTaskCounts,
    pub trainings: PersonTaskCounts,
    pub screening: ScreeningState,
    #[schema(required = true)]
    pub screening_completed_on: Option<NaiveDate>,
    pub section: PersonSection,
    /// Whether a privacy request can erase their details through this entry (`person:<id>`): they left,
    /// details of them are still here, and they never had an account or their account was erased before.
    pub erasable: bool,
}

/// How many people matching the filters stand in each section of the register, whatever the page.
/// A person is in one section: left, else excluded, else overdue (a policy or training past its
/// due date), else nothing assigned, else complete (every assigned policy and training done),
/// else in progress.
#[derive(Clone, Copy, Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeopleSections {
    pub overdue: i64,
    pub in_progress: i64,
    pub complete: i64,
    pub nothing_assigned: i64,
    pub excluded: i64,
    pub left: i64,
}

/// A page of the register: overdue people first, then in progress, complete, nothing assigned,
/// excluded and left, each by name.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeopleRegisterPage {
    pub access: Member,
    pub people: Vec<RegisterPerson>,
    /// People matching the filters.
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
    pub sections: PeopleSections,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct PeopleRegisterQuery {
    /// Name, email or department contains this text (case-insensitive).
    pub q: Option<String>,
    /// `active` (default), `left` or `all`.
    #[param(inline)]
    pub status: Option<PeopleStatusFilter>,
    /// Only people with something overdue.
    pub overdue: Option<bool>,
    /// Only people in this group.
    pub group: Option<String>,
    /// Only leavers whom the HR system lists as active. Needs `status` `left` or `all`.
    pub hr_active: Option<bool>,
    /// Only people whose details a privacy request can erase through their entry.
    pub erasable: Option<bool>,
    /// 1-based page number.
    pub page: Option<String>,
}

#[derive(FromRow)]
struct PersonRow {
    id: i64,
    display_name: String,
    email: Option<String>,
    department: Option<String>,
    manager_id: Option<i64>,
    manager_name: Option<String>,
    manager_email: Option<String>,
    source: PersonSource,
    member_role: Option<Role>,
    active: bool,
    joined_on: NaiveDate,
    left_on: Option<NaiveDate>,
    #[sqlx(json)]
    groups: Vec<PersonGroup>,
    excluded_reason: Option<String>,
    policies_assigned: i64,
    policies_done: i64,
    policies_overdue: i64,
    trainings_assigned: i64,
    trainings_done: i64,
    trainings_overdue: i64,
    screening: ScreeningState,
    screening_completed_on: Option<NaiveDate>,
    section: PersonSection,
    erasable: bool,
}

/// A person of a register page, with the counts over every person matching the filters.
#[derive(FromRow)]
struct PeoplePageRow {
    #[sqlx(flatten)]
    person: PersonRow,
    total: i64,
    section_overdue: i64,
    section_in_progress: i64,
    section_complete: i64,
    section_nothing_assigned: i64,
    section_excluded: i64,
    section_left: i64,
}

impl From<PersonRow> for RegisterPerson {
    fn from(row: PersonRow) -> Self {
        Self {
            id: row.id.to_string(),
            display_name: row.display_name,
            email: row.email,
            department: row.department,
            manager: row
                .manager_id
                .zip(row.manager_name)
                .map(|(id, display_name)| DirectoryManager {
                    id: id.to_string(),
                    display_name,
                    email: row.manager_email,
                }),
            source: row.source,
            member_role: row.member_role,
            active: row.active,
            joined_on: row.joined_on,
            left_on: row.left_on,
            groups: row.groups,
            excluded_reason: row.excluded_reason,
            policies: PersonTaskCounts {
                assigned: row.policies_assigned,
                done: row.policies_done,
                overdue: row.policies_overdue,
            },
            trainings: PersonTaskCounts {
                assigned: row.trainings_assigned,
                done: row.trainings_done,
                overdue: row.trainings_overdue,
            },
            screening: row.screening,
            screening_completed_on: row.screening_completed_on,
            section: row.section,
            erasable: row.erasable,
        }
    }
}

/// Every directory person of workspace `$1` with the columns the register shows. The screening
/// import is the newest one; a record matches a person by work email, case-insensitively.
const PEOPLE_CTE: &str = "WITH latest_screening AS (
         SELECT records
         FROM people_joins_screening_imports
         WHERE workspace_id = $1
         ORDER BY imported_at DESC, id DESC
         LIMIT 1
     ),
     screening AS (
         SELECT DISTINCT ON (lower(record->>'workEmail'))
                lower(record->>'workEmail') AS email,
                record->>'status' AS status,
                (record->>'completedOn')::date AS completed_on
         FROM latest_screening, jsonb_array_elements(records) AS record
         WHERE record ? 'workEmail'
         ORDER BY lower(record->>'workEmail'),
                  (record->>'status' = 'completed') DESC,
                  (record->>'completedOn')::date DESC NULLS LAST
     ),
     people AS (
         SELECT person.id, person.display_name, person.email, person.department,
                manager.id AS manager_id, manager.display_name AS manager_name, manager.email AS manager_email,
                CASE WHEN person.member_id IS NOT NULL THEN 'member'
                     WHEN person.external_ref ~ '^(rippling|bamboohr|deel|personio|hibob):' THEN 'hr_roster'
                     WHEN person.external_ref ~ '^(google_workspace|okta|entra):'
                          THEN split_part(person.external_ref, ':', 1)
                     ELSE 'manual' END AS source,
                account.role AS member_role,
                person.active, person.joined_on, person.left_on,
                COALESCE((
                    SELECT jsonb_agg(jsonb_build_object('id', grp.id::text, 'name', grp.name)
                                     ORDER BY lower(grp.name), grp.id)
                    FROM policy_audience_group_members membership
                    JOIN policy_audience_groups grp
                      ON (grp.workspace_id, grp.id) = (membership.workspace_id, membership.group_id)
                    WHERE (membership.workspace_id, membership.person_id)
                          = (person.workspace_id, person.id)
                      AND membership.removed_at IS NULL
                      AND grp.archived_at IS NULL
                ), '[]'::jsonb) AS groups,
                (SELECT exclusion.reason FROM policy_directory_exclusions exclusion
                 WHERE (exclusion.workspace_id, exclusion.person_id)
                       = (person.workspace_id, person.id)
                   AND exclusion.policy_id IS NULL AND exclusion.ended_at IS NULL
                 ORDER BY exclusion.id DESC LIMIT 1) AS excluded_reason,
                policy.assigned AS policies_assigned,
                policy.done AS policies_done,
                policy.overdue AS policies_overdue,
                training.assigned AS trainings_assigned,
                training.done AS trainings_done,
                training.overdue AS trainings_overdue,
                CASE WHEN screening.status IN ('completed', 'pending', 'unknown')
                     THEN screening.status ELSE 'not_recorded' END AS screening,
                screening.completed_on AS screening_completed_on,
                NOT person.active
                AND ((person.details_erased_at >= person.left_at) IS NOT TRUE OR person.erasure_unfinished)
                AND (person.member_id IS NULL OR EXISTS (
                    SELECT 1 FROM workspace_member_profiles profile
                    WHERE (profile.workspace_id, profile.member_id)
                          = (person.workspace_id, person.member_id)
                      AND profile.tombstoned_at IS NOT NULL
                )) AS erasable
         FROM policy_directory_people person
         LEFT JOIN policy_directory_people manager
           ON (manager.workspace_id, manager.id) = (person.workspace_id, person.manager_id)
          AND manager.active AND person.active
         LEFT JOIN workspace_members account
           ON (account.workspace_id, account.member_id) = (person.workspace_id, person.member_id)
         CROSS JOIN LATERAL (
             SELECT count(*) FILTER (WHERE recipient.closed_state IS NULL
                                        OR recipient.acknowledged_at IS NOT NULL) AS assigned,
                    count(*) FILTER (WHERE recipient.acknowledged_at IS NOT NULL) AS done,
                    count(*) FILTER (WHERE recipient.acknowledged_at IS NULL
                                       AND recipient.closed_state IS NULL
                                       AND recipient.due_on
                                           < (statement_timestamp() AT TIME ZONE 'UTC')::date)
                        AS overdue
             FROM policy_distribution_recipients recipient
             JOIN policy_distribution_active_rounds round
               ON (round.workspace_id, round.round_id) = (recipient.workspace_id, recipient.round_id)
             WHERE (recipient.workspace_id, recipient.person_id) = (person.workspace_id, person.id)
         ) policy
         CROSS JOIN LATERAL (
             SELECT count(*) FILTER (WHERE status.state <> 'excluded') AS assigned,
                    count(*) FILTER (WHERE status.state = 'complete') AS done,
                    count(*) FILTER (WHERE status.state = 'overdue') AS overdue
             FROM training_person_status status
             WHERE (status.workspace_id, status.person_id) = (person.workspace_id, person.id)
         ) training
         LEFT JOIN screening ON screening.email = lower(person.email)
         WHERE person.workspace_id = $1
     )";

/// One directory person as the register shows them, or none in this workspace.
pub async fn person(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Option<RegisterPerson>, AppError> {
    let row = sqlx::query_as::<_, PersonRow>(sqlx::AssertSqlSafe(format!(
        "{PEOPLE_CTE},
         {SECTIONED}
         SELECT people.* FROM sectioned people WHERE people.id = $2"
    )))
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(row.map(RegisterPerson::from))
}

/// Whether another active person has the same work email as this one; none when the person is not in
/// this workspace. What is matched by email could then be either person's.
pub async fn shares_email(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Option<bool>, AppError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM policy_directory_people other
                        WHERE other.workspace_id = person.workspace_id AND other.id <> person.id
                          AND other.active AND lower(other.email) = lower(person.email))
         FROM policy_directory_people person
         WHERE person.workspace_id = $1 AND person.id = $2",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get,
    path = "/api/program/people",
    operation_id = "listPeopleRegister",
    params(PeopleRegisterQuery),
    responses(
        (status = 200, description = "Up to 50 people of the directory by section (overdue first), then name, with their policies, trainings, screening, groups and exclusion", body = PeopleRegisterPage),
        (status = 400, description = "Invalid filter or page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "People could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<PeopleRegisterQuery>, QueryRejection>,
) -> Result<Json<PeopleRegisterPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let search = match query.q.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(text) => Some(
            validation::single_line_text(text, TITLE_MAX)
                .ok_or_else(errors::invalid)?
                .to_lowercase(),
        ),
    };
    let pattern = search.map(|term| {
        format!(
            "%{}%",
            term.replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        )
    });
    let group = query
        .group
        .as_deref()
        .map(validation::positive_id)
        .transpose()?;
    let page = match query.page.as_deref() {
        None => 1,
        Some(raw) => validation::positive_id(raw)?,
    };
    if page > 100_000 {
        return Err(errors::invalid());
    }
    let status = query.status.unwrap_or_default();

    ensure_workspace_members_present_in_tx(&mut tx, &member.workspace_id).await?;

    let only_hr_active: Option<Vec<i64>> = if query.hr_active.unwrap_or(false) {
        let listed = hr_active::listed_active(&mut tx, &member.workspace_id, None).await?;
        Some(listed.active.into_keys().collect())
    } else {
        None
    };
    let rows = sqlx::query_as::<_, PeoplePageRow>(sqlx::AssertSqlSafe(format!(
        "{PEOPLE_CTE},
         {SECTIONED}
         SELECT people.*, count(*) OVER () AS total,
                count(*) FILTER (WHERE people.section = 'overdue') OVER () AS section_overdue,
                count(*) FILTER (WHERE people.section = 'inProgress') OVER () AS section_in_progress,
                count(*) FILTER (WHERE people.section = 'complete') OVER () AS section_complete,
                count(*) FILTER (WHERE people.section = 'nothingAssigned') OVER ()
                    AS section_nothing_assigned,
                count(*) FILTER (WHERE people.section = 'excluded') OVER () AS section_excluded,
                count(*) FILTER (WHERE people.section = 'left') OVER () AS section_left
         FROM sectioned people
         WHERE ($2::text = 'all' OR people.active = ($2::text = 'active'))
           AND ($3::text IS NULL
                OR lower(people.display_name) LIKE $3
                OR lower(COALESCE(people.email, '')) LIKE $3
                OR lower(COALESCE(people.department, '')) LIKE $3)
           AND (NOT $8 OR people.erasable)
           AND ($9::bigint[] IS NULL OR people.id = ANY($9))
           AND (NOT $4 OR people.policies_overdue > 0 OR people.trainings_overdue > 0)
           AND ($5::bigint IS NULL OR EXISTS (
                SELECT 1 FROM policy_audience_group_members membership
                WHERE (membership.workspace_id, membership.group_id, membership.person_id)
                      = ($1, $5, people.id)
                  AND membership.removed_at IS NULL))
         ORDER BY {SECTION_ORDER}
         LIMIT $6 OFFSET $7"
    )))
    .bind(&member.workspace_id)
    .bind(match status {
        PeopleStatusFilter::Active => "active",
        PeopleStatusFilter::Left => "left",
        PeopleStatusFilter::All => "all",
    })
    .bind(pattern)
    .bind(query.overdue.unwrap_or(false))
    .bind(group)
    .bind(PAGE_SIZE)
    .bind((page - 1) * PAGE_SIZE)
    .bind(query.erasable.unwrap_or(false))
    .bind(only_hr_active)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    tx.commit().await.map_err(errors::database_unavailable)?;

    let total = rows.first().map_or(0, |row| row.total);
    let sections = rows
        .first()
        .map_or_else(PeopleSections::default, |row| PeopleSections {
            overdue: row.section_overdue,
            in_progress: row.section_in_progress,
            complete: row.section_complete,
            nothing_assigned: row.section_nothing_assigned,
            excluded: row.section_excluded,
            left: row.section_left,
        });
    let people = rows
        .into_iter()
        .map(|row| RegisterPerson::from(row.person))
        .collect();
    Ok(Json(PeopleRegisterPage {
        access: member,
        people,
        total,
        page,
        page_size: PAGE_SIZE,
        sections,
    }))
}

#[derive(Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct OrgChartPerson {
    pub id: String,
    pub display_name: String,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
    #[schema(required = true)]
    pub manager_id: Option<String>,
    #[schema(required = true)]
    pub manager_name: Option<String>,
    #[schema(required = true)]
    pub manager_email: Option<String>,
    /// Page containing this person's peek in the unfiltered active register.
    pub page: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OrgChart {
    pub access: Member,
    pub people: Vec<OrgChartPerson>,
    pub has_more: bool,
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct OrgChartQuery {
    /// Search a person, department or manager.
    pub q: Option<String>,
    /// 1-based page of up to 50 direct reports.
    pub page: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/program/people/org-chart",
    operation_id = "peopleOrgChart",
    params(OrgChartQuery),
    responses(
        (status = 200, description = "Active directory people and their active managers", body = OrgChart),
        (status = 400, description = "Invalid search or page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "People could not be read", body = ApiError)
    )
)]
pub async fn org_chart(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<OrgChartQuery>, QueryRejection>,
) -> Result<Json<OrgChart>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let page = validation::positive_id(query.page.as_deref().unwrap_or("1"))?;
    if page > 100_000 {
        return Err(errors::invalid());
    }
    let term = match query.q.as_deref().map(str::trim) {
        None | Some("") => String::new(),
        Some(text) => validation::single_line_text(text, TITLE_MAX).ok_or_else(errors::invalid)?,
    };
    ensure_workspace_members_present_in_tx(&mut tx, &member.workspace_id).await?;
    // Rank before searching so links always open the unfiltered active register.
    let mut people = sqlx::query_as::<_, OrgChartPerson>(sqlx::AssertSqlSafe(format!(
        "{PEOPLE_CTE},
         {SECTIONED},
         directory AS (
             SELECT id, display_name, email, department, manager_id,
                    1 + (row_number() OVER (ORDER BY {SECTION_ORDER}) - 1) / $2::bigint AS page
             FROM sectioned WHERE active
         )
         SELECT p.id::text AS id, p.display_name, p.email, p.department, p.page,
                m.id::text AS manager_id, m.display_name AS manager_name, m.email AS manager_email
         FROM directory p LEFT JOIN directory m ON m.id = p.manager_id
         WHERE $3 = '' OR strpos(lower(p.display_name), lower($3)) > 0
            OR strpos(lower(p.email), lower($3)) > 0
            OR strpos(lower(p.department), lower($3)) > 0
            OR strpos(lower(m.display_name), lower($3)) > 0
            OR strpos(lower(m.email), lower($3)) > 0
         ORDER BY lower(m.display_name), m.id, lower(p.department), lower(p.display_name), p.id
         LIMIT $2 + 1 OFFSET $4"
    )))
    .bind(&member.workspace_id)
    .bind(PAGE_SIZE)
    .bind(term)
    .bind((page - 1) * PAGE_SIZE)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let has_more = people.len() > PAGE_SIZE as usize;
    people.truncate(PAGE_SIZE as usize);
    Ok(Json(OrgChart {
        access: member,
        people,
        has_more,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetDirectoryManager {
    pub workspace_id: String,
    pub member_id: String,
    /// Explicit null removes the current assignment. Omission is invalid.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required = true)]
    pub manager_id: Option<String>,
    /// The manager when the person was read, empty for none. When it is somebody else by now, nothing
    /// changes and the answer is 409 `revision_changed`. Without it, any manager is replaced.
    pub expected_manager_id: Option<String>,
}

#[utoipa::path(
    put,
    path = "/api/program/people/{id}/manager",
    operation_id = "setDirectoryManager",
    params(("id" = String, Path, description = "Directory person")),
    request_body = SetDirectoryManager,
    responses(
        (status = 204, description = "Manager updated"),
        (status = 400, description = "Invalid input or reporting cycle", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Active person or manager unavailable", body = ApiError),
        (status = 409, description = "The person has another manager than the expected one", body = ApiError),
        (status = 500, description = "Manager could not be saved", body = ApiError)
    )
)]
pub async fn set_manager(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SetDirectoryManager>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(errors::not_found());
    }
    if input.member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    let id = validation::positive_id(&id)?;
    let manager = input
        .manager_id
        .as_deref()
        .map(validation::positive_id)
        .transpose()?;
    // Serialize edits before taking either person's row lock. A concurrent
    // reversal must see the committed chain when the trigger checks it.
    sqlx::query("SELECT id FROM workspaces WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&member.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let before = sqlx::query_as::<_, (Option<i64>, bool)>(
        "SELECT p.manager_id, COALESCE(m.active, false)
         FROM policy_directory_people p
         LEFT JOIN policy_directory_people m ON (m.workspace_id, m.id) = (p.workspace_id, p.manager_id)
         WHERE p.workspace_id = $1 AND p.id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let (Some((current, active)), Some(expected)) = (before, &input.expected_manager_id) {
        // The register shows no manager for a person whose manager left.
        let shown = current.filter(|_| active);
        if shown.map(|id| id.to_string()).unwrap_or_default() != *expected && shown != manager {
            return Err(errors::conflict(ErrorCode::RevisionChanged));
        }
    }
    let changed = sqlx::query(
        "UPDATE policy_directory_people SET manager_id = $3, updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2 AND active
           AND ($3::bigint IS NULL OR EXISTS (
               SELECT 1 FROM policy_directory_people m
               WHERE m.workspace_id = $1 AND m.id = $3 AND m.active FOR SHARE
           ))",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(manager)
    .execute(&mut *tx)
    .await
    .map_err(|error| {
        if error
            .as_database_error()
            .is_some_and(|e| e.is_check_violation())
        {
            errors::invalid()
        } else {
            errors::database_unavailable(error)
        }
    })?;
    if changed.rows_affected() == 0 {
        return Err(errors::not_found());
    }
    if let Some((previous, _)) = before
        && previous != manager
    {
        program_activity::program_record(
            &mut tx,
            &member,
            "people_manager_changed",
            program_activity::ProgramRecord::Person {
                id: id.to_string(),
                previous_id: previous.map(|id| id.to_string()),
                current_id: manager.map(|id| id.to_string()),
            },
        )
        .await?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}
