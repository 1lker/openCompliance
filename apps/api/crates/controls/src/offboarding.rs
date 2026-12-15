//! Offboarding access evidence (IAN-107): for every person who left, when their access to each
//! in-scope system ended and whether that was within the time the access policy allows.
//!
//! A leaver is a departure of the people directory, with its end date. The systems that apply to
//! it are
//!
//! - every connector leaver rule (a rule with the `leaver_grace_days` setting) that has recorded a
//!   run in the workspace, one system per rule and target. Its proof is the first complete run on
//!   or after the end date that lists the person as having no account or an inactive one, read
//!   from the run's own `who-left-<order>-<person>` observation. A partial or unknown run proves
//!   nothing, and a run that does not list the person one by one proves nothing either;
//! - every system and shared account tracked by hand that was not archived before the end date.
//!   A named member confirms each removal with the day and a reference, and a leaver never
//!   confirms their own. A connected system the connector could not prove may be confirmed the
//!   same way.
//! - workspace checklist tasks, each with its own owner and due offset. A member confirms
//!   completion with the same audit trail. Only explicitly optional tasks can omit a reference.
//!
//! Access is due to be removed by the end of the end date plus the removal days (UTC), a workspace
//! setting that mirrors the access policy, 1 day by default. Each system is then removed on time,
//! late (removed after the deadline, which stays late), overdue (not removed and the deadline has
//! passed) or open (not removed yet, still in time). Everything is derived when it is read, so
//! the record of a leaver always follows the evidence the workspace holds.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Json,
    extract::{Path, Query, State, rejection::JsonRejection, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::{DateTime, Datelike, Days, NaiveDate, NaiveTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::{IntoParams, ToSchema};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{Provider, health::provider_display_name},
    control_register::policies::{
        audience::ensure_workspace_members_present_in_tx, roster::csv_safe_cell,
    },
    errors,
    limits::TITLE_MAX,
    people::{PersonRef, person_sql},
    test_catalog, validation,
};

/// Days after the end date by which access is removed when the workspace has not set its own.
pub const DEFAULT_REMOVAL_DAYS: i32 = 1;
/// The most removal days the setting accepts.
pub const MAX_REMOVAL_DAYS: i32 = 30;
/// The most systems a workspace tracks by hand at once.
pub const MAX_ACTIVE_SYSTEMS: i64 = 100;
/// The most leavers one list or export reads.
pub const MAX_LEAVERS: i64 = 2000;
const PAGE_SIZE: usize = 50;
const REFERENCE_MAX: usize = 300;
const LEAVER_SETTING: &str = "leaver_grace_days";

/// Where the removal of one leaver's access to one system stands, or the worst of them for the
/// whole record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OffboardingState {
    /// Not removed, and the deadline has passed.
    Overdue,
    /// Removed after the deadline. It stays late.
    Late,
    /// Not removed yet, and the deadline has not passed.
    Open,
    /// Removed by the deadline.
    OnTime,
}

/// Which leavers a list shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OffboardingStateFilter {
    /// At least one item is open or overdue, even if another was completed late.
    Unresolved,
    Overdue,
    Late,
    Open,
    OnTime,
}

/// What kind of system an item is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum OffboardingSystemKind {
    /// A connected system whose leaver rule reads its accounts.
    Connector,
    /// A system without a connector, confirmed by hand.
    System,
    /// A shared or service account whose credentials are rotated, confirmed by hand.
    SharedAccount,
    /// A non-access task confirmed by hand.
    Checklist,
}

/// What proves, or fails to prove, one item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OffboardingEvidence {
    /// A complete connector run on or after the end date found no account or an inactive one.
    Observed,
    /// A member confirmed completion, with a reference when required.
    Confirmed,
    /// The latest complete connector run on or after the end date found the account active.
    StillActive,
    /// Nothing proves the removal yet.
    NotVerified,
}

/// A system the workspace tracks by hand.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingSystem {
    pub id: String,
    pub name: String,
    pub kind: OffboardingSystemKind,
    #[schema(required = true)]
    pub owner: Option<PersonRef>,
    /// Whether the named owner still has program management access.
    #[schema(required = true)]
    pub owner_eligible: Option<bool>,
    #[schema(required = true)]
    pub due_offset_days: Option<i32>,
    pub evidence_required: bool,
    pub created_at: DateTime<Utc>,
    #[schema(required = true)]
    pub archived_at: Option<DateTime<Utc>>,
}

/// A connected system whose leaver rule has run in the workspace.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingConnector {
    /// `provider/rule/target`, which a confirmation names.
    pub key: String,
    pub provider: Provider,
    pub name: String,
    /// The account, organisation or workspace the rule reads.
    pub target_name: String,
    /// When its leaver rule last recorded a run.
    pub last_run_at: DateTime<Utc>,
}

/// The workspace's offboarding setting.
#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingSettings {
    /// Days after the end date by which access is removed (UTC), from 0 to 30.
    pub removal_days: i32,
    /// Whether the workspace has not set its own value and the default applies.
    pub is_default: bool,
}

/// A removal a member confirmed by hand.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingConfirmation {
    pub id: String,
    pub removed_on: NaiveDate,
    pub reference: String,
    pub confirmed_by: PersonRef,
    pub confirmed_at: DateTime<Utc>,
}

/// One access removal or checklist task for a leaver.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingItem {
    /// `connector:<provider/rule/target>` or `system:<id>`.
    pub key: String,
    pub kind: OffboardingSystemKind,
    pub name: String,
    /// For a connected system: the account, organisation or workspace its rule reads.
    #[schema(required = true)]
    pub target_name: Option<String>,
    #[schema(required = true)]
    pub provider: Option<Provider>,
    /// For a system tracked by hand: its ID.
    #[schema(required = true)]
    pub system_id: Option<String>,
    #[schema(required = true)]
    pub owner: Option<PersonRef>,
    /// Whether the named owner still has program management access.
    #[schema(required = true)]
    pub owner_eligible: Option<bool>,
    #[schema(required = true)]
    pub due_offset_days: Option<i32>,
    pub evidence_required: bool,
    pub deadline_on: NaiveDate,
    pub state: OffboardingState,
    pub evidence: OffboardingEvidence,
    /// The day the removal or checklist completion counts on.
    #[schema(required = true)]
    pub removed_on: Option<NaiveDate>,
    /// When the connector run that proves the removal finished.
    #[schema(required = true)]
    pub observed_at: Option<DateTime<Utc>>,
    /// The check recorded for that run.
    #[schema(required = true)]
    pub observed_check_id: Option<String>,
    /// When a complete connector run last found the account still active, on or after the end date.
    #[schema(required = true)]
    pub last_active_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub confirmation: Option<OffboardingConfirmation>,
}

/// The person who left.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingPerson {
    /// The directory person's ID.
    pub id: String,
    pub display_name: String,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
}

/// Counts across access removals and checklist items.
#[derive(Clone, Copy, Debug, Default, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingCounts {
    pub systems: i64,
    pub on_time: i64,
    pub late: i64,
    pub open: i64,
    pub overdue: i64,
}

/// One person who left, with each system that applies to them.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingRecord {
    /// The departure's ID.
    pub id: String,
    pub person: OffboardingPerson,
    /// The end date.
    pub left_on: NaiveDate,
    /// When the departure was recorded.
    pub recorded_at: DateTime<Utc>,
    /// Why the person left the directory, as recorded.
    pub reason: String,
    /// The last day access may still be in place (UTC).
    pub deadline_on: NaiveDate,
    /// The worst state of its systems; on time when no system applies.
    pub state: OffboardingState,
    pub counts: OffboardingCounts,
    pub items: Vec<OffboardingItem>,
}

/// Leavers by state, over the whole period whatever the state filter.
#[derive(Clone, Copy, Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingSummary {
    pub leavers: i64,
    pub overdue: i64,
    pub late: i64,
    pub open: i64,
    pub on_time: i64,
}

/// A page of leavers, newest end date first.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingPage {
    pub access: Member,
    pub settings: OffboardingSettings,
    pub systems: Vec<OffboardingSystem>,
    pub connectors: Vec<OffboardingConnector>,
    pub records: Vec<OffboardingRecord>,
    /// Leavers matching the filters.
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
    pub summary: OffboardingSummary,
}

/// One leaver's record after a change.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingRecordResponse {
    pub access: Member,
    pub record: OffboardingRecord,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct OffboardingQuery {
    /// Leavers whose end date is on or after this day.
    pub from: Option<NaiveDate>,
    /// Leavers whose end date is on or before this day.
    pub to: Option<NaiveDate>,
    /// Only leavers in this state.
    #[param(inline)]
    pub state: Option<OffboardingStateFilter>,
    /// 1-based page number.
    pub page: Option<String>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct OffboardingExportQuery {
    /// Leavers whose end date is on or after this day.
    pub from: Option<NaiveDate>,
    /// Leavers whose end date is on or before this day.
    pub to: Option<NaiveDate>,
}

/// The session a change is made in.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OffboardingActor {
    pub workspace_id: String,
    pub member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateOffboardingSettings {
    pub workspace_id: String,
    pub member_id: String,
    /// Days after the end date by which access is removed, from 0 to 30.
    pub removal_days: i32,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateOffboardingSystem {
    pub workspace_id: String,
    pub member_id: String,
    /// Up to 160 characters, unique among the active systems.
    pub name: String,
    /// `system`, `shared_account` or `checklist`. Checklist items require ownerMemberId, dueOffsetDays and evidenceRequired. Omit these for access removals.
    pub kind: OffboardingSystemKind,
    pub owner_member_id: Option<String>,
    /// Calendar days after the end date, 0 through 365.
    pub due_offset_days: Option<i32>,
    pub evidence_required: Option<bool>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfirmOffboardingRemoval {
    pub workspace_id: String,
    pub member_id: String,
    /// The item's key: `system:<id>` or `connector:<provider/rule/target>`.
    pub item_key: String,
    /// The day access was removed or the item completed (UTC), not in the future.
    pub removed_on: NaiveDate,
    /// A ticket number, link or other reference. Optional only when the checklist permits it.
    #[serde(default)]
    pub reference: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingSettingsResponse {
    pub access: Member,
    pub settings: OffboardingSettings,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingSystemResponse {
    pub access: Member,
    pub system: OffboardingSystem,
}

fn bound_to_session(workspace_id: &str, member_id: &str, member: &Member) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(errors::not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

/// The connector leaver rules: every rule of the catalogue with the leaver grace days setting.
fn leaver_rules() -> Vec<String> {
    let rules: BTreeSet<&str> = test_catalog::rule_parameters()
        .filter(|rule| {
            rule.parameters
                .iter()
                .any(|parameter| parameter.key == LEAVER_SETTING)
        })
        .map(|rule| rule.rule_id)
        .collect();
    rules.into_iter().map(str::to_owned).collect()
}

/// The last day access may still be in place.
pub fn deadline_on(left_on: NaiveDate, removal_days: i32) -> NaiveDate {
    left_on
        .checked_add_days(Days::new(u64::try_from(removal_days.max(0)).unwrap_or(0)))
        .unwrap_or(NaiveDate::MAX)
}

/// Where one item stands from the day its removal counts on, the deadline and today.
pub fn item_state(
    removed_on: Option<NaiveDate>,
    deadline: NaiveDate,
    today: NaiveDate,
) -> OffboardingState {
    match removed_on {
        Some(day) if day <= deadline => OffboardingState::OnTime,
        Some(_) => OffboardingState::Late,
        None if today > deadline => OffboardingState::Overdue,
        None => OffboardingState::Open,
    }
}

/// What a connector run's leaver observation key says about a person: the standing order the
/// shared leaver rules write (0 still active after the grace days, 1 undecided, 2 still active and
/// not due, 3 no account or inactive) and the HR person ID.
fn parse_leaver_key(key: &str) -> Option<(u8, &str)> {
    let rest = key.strip_prefix("who-left-")?;
    let (order, person) = rest.split_once('-')?;
    let order: u8 = order.parse().ok()?;
    (order <= 3 && !person.is_empty()).then_some((order, person))
}

/// The HR person IDs a directory person's external reference can appear under in a run: the
/// namespaced `provider:id` of a composed roster and the bare ID of a single-source one.
fn hr_person_ids(external_ref: &str) -> Vec<String> {
    let mut ids = vec![external_ref.to_owned()];
    if let Some((provider, id)) = external_ref.split_once(':')
        && matches!(provider, "rippling" | "bamboohr" | "deel")
        && !id.is_empty()
    {
        ids.push(id.to_owned());
    }
    ids
}

#[derive(FromRow)]
struct ConnectorRow {
    provider: String,
    rule_id: String,
    target_id: String,
    target_name: String,
    last_run_at: DateTime<Utc>,
}

struct Connector {
    key: String,
    rule_id: String,
    target_id: String,
    view: OffboardingConnector,
}

async fn settings(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<OffboardingSettings, AppError> {
    let days = sqlx::query_scalar::<_, i32>(
        "SELECT removal_days FROM offboarding_settings WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(OffboardingSettings {
        removal_days: days.unwrap_or(DEFAULT_REMOVAL_DAYS),
        is_default: days.is_none(),
    })
}

#[derive(FromRow)]
struct SystemRow {
    id: i64,
    name: String,
    kind: OffboardingSystemKind,
    #[sqlx(json(nullable))]
    owner: Option<PersonRef>,
    workspace_id: String,
    owner_role: Option<access::Role>,
    owner_presets: Option<Vec<open_compliance_core::capabilities::Preset>>,
    due_offset_days: Option<i32>,
    evidence_required: bool,
    created_at: DateTime<Utc>,
    archived_at: Option<DateTime<Utc>>,
}

impl SystemRow {
    // Recheck membership and presets on every read and mutation response.
    // A former owner must not prevent another manager completing or archiving a task.
    fn owner_eligible(&self) -> Option<bool> {
        let owner = self.owner.as_ref()?;
        Some(self.owner_role.is_some_and(|role| {
            open_compliance_core::route_guard::MANAGE_PROGRAM.admits(&Member::new(
                &self.workspace_id,
                &owner.id,
                role,
                self.owner_presets.as_deref().unwrap_or_default(),
            ))
        }))
    }
}

impl From<SystemRow> for OffboardingSystem {
    fn from(row: SystemRow) -> Self {
        Self {
            id: row.id.to_string(),
            owner_eligible: row.owner_eligible(),
            name: row.name,
            kind: row.kind,
            owner: row.owner,
            due_offset_days: row.due_offset_days,
            evidence_required: row.evidence_required,
            created_at: row.created_at,
            archived_at: row.archived_at,
        }
    }
}

const SYSTEM_COLUMNS: &str = concat!(
    "id, name, kind, created_at, archived_at, due_offset_days, evidence_required, ",
    person_sql!(
        "offboarding_systems.workspace_id",
        "offboarding_systems.owner_member_id"
    ),
    " AS owner, workspace_id,
     (SELECT m.role FROM workspace_members m
      WHERE (m.workspace_id, m.member_id) =
            (offboarding_systems.workspace_id, offboarding_systems.owner_member_id)) AS owner_role,
     (SELECT m.presets FROM workspace_members m
      WHERE (m.workspace_id, m.member_id) =
            (offboarding_systems.workspace_id, offboarding_systems.owner_member_id)) AS owner_presets"
);

async fn systems(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<SystemRow>, AppError> {
    sqlx::query_as::<_, SystemRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {SYSTEM_COLUMNS}
         FROM offboarding_systems
         WHERE workspace_id = $1
         ORDER BY archived_at IS NOT NULL, lower(name), id"
    )))
    .bind(workspace)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn connectors(
    connection: &mut PgConnection,
    workspace: &str,
    rules: &[String],
) -> Result<Vec<Connector>, AppError> {
    let rows = sqlx::query_as::<_, ConnectorRow>(
        "SELECT record.provider, record.rule_id, record.target_id,
                (array_agg(record.target_name ORDER BY run.checked_at DESC))[1] AS target_name,
                max(run.checked_at) AS last_run_at
         FROM connector_check_records record
         JOIN checks run ON (run.workspace_id, run.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.rule_id = ANY($2)
         GROUP BY record.provider, record.rule_id, record.target_id",
    )
    .bind(workspace)
    .bind(rules)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut connectors: Vec<Connector> = rows
        .into_iter()
        .filter_map(|row| {
            let provider = Provider::parse(&row.provider)?;
            Some(Connector {
                key: format!("{}/{}/{}", row.provider, row.rule_id, row.target_id),
                rule_id: row.rule_id,
                target_id: row.target_id,
                view: OffboardingConnector {
                    key: String::new(),
                    provider,
                    name: provider_display_name(provider).to_owned(),
                    target_name: row.target_name,
                    last_run_at: row.last_run_at,
                },
            })
        })
        .collect();
    for connector in &mut connectors {
        connector.view.key.clone_from(&connector.key);
    }
    connectors.sort_by(|a, b| {
        (a.view.name.to_lowercase(), &a.view.target_name, &a.key).cmp(&(
            b.view.name.to_lowercase(),
            &b.view.target_name,
            &b.key,
        ))
    });
    Ok(connectors)
}

#[derive(FromRow)]
struct DepartureRow {
    id: i64,
    person_id: i64,
    member_id: Option<String>,
    external_ref: Option<String>,
    display_name: String,
    email: Option<String>,
    department: Option<String>,
    left_on: NaiveDate,
    left_at: DateTime<Utc>,
    reason: String,
}

const DEPARTURE_SELECT: &str = "SELECT departure.id, departure.person_id, person.member_id,
            person.external_ref, person.display_name, person.email, person.department,
            departure.left_on, departure.left_at, departure.reason
     FROM policy_directory_person_departures departure
     JOIN policy_directory_people person
       ON (person.workspace_id, person.id) = (departure.workspace_id, departure.person_id)
     WHERE departure.workspace_id = $1";

async fn departures(
    connection: &mut PgConnection,
    workspace: &str,
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
) -> Result<Vec<DepartureRow>, AppError> {
    sqlx::query_as::<_, DepartureRow>(sqlx::AssertSqlSafe(format!(
        "{DEPARTURE_SELECT}
           AND ($2::date IS NULL OR departure.left_on >= $2)
           AND ($3::date IS NULL OR departure.left_on <= $3)
         ORDER BY departure.left_on DESC, departure.id DESC
         LIMIT $4"
    )))
    .bind(workspace)
    .bind(from)
    .bind(to)
    .bind(MAX_LEAVERS)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn departure(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Option<DepartureRow>, AppError> {
    sqlx::query_as::<_, DepartureRow>(sqlx::AssertSqlSafe(format!(
        "{DEPARTURE_SELECT} AND departure.id = $2"
    )))
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[derive(FromRow)]
struct HitRow {
    rule_id: String,
    target_id: String,
    key: String,
    since: DateTime<Utc>,
    first_at: DateTime<Utc>,
    first_check: String,
    last_at: DateTime<Utc>,
}

/// What the connectors' complete runs on or after each end date say, per rule, target and leaver
/// key. Only the keys of the listed leavers are looked up, by primary key.
async fn hits(
    connection: &mut PgConnection,
    workspace: &str,
    rules: &[String],
    departures: &[DepartureRow],
) -> Result<Vec<HitRow>, AppError> {
    let mut keys = Vec::new();
    let mut since = Vec::new();
    for departure in departures {
        let Some(external_ref) = departure.external_ref.as_deref() else {
            continue;
        };
        let start = day_start(departure.left_on);
        for id in hr_person_ids(external_ref) {
            for order in 0..=3 {
                keys.push(format!("who-left-{order}-{id}"));
                since.push(start);
            }
        }
    }
    let Some(earliest) = since.iter().min().copied() else {
        return Ok(Vec::new());
    };
    sqlx::query_as::<_, HitRow>(
        "WITH wanted AS (
             SELECT DISTINCT key, since FROM unnest($2::text[], $3::timestamptz[]) AS w(key, since)
         ),
         runs AS (
             SELECT record.rule_id, record.target_id, record.check_id, run.checked_at
             FROM connector_check_records record
             JOIN checks run ON (run.workspace_id, run.id) = (record.workspace_id, record.check_id)
             WHERE record.workspace_id = $1
               AND record.rule_id = ANY($4)
               AND record.coverage = 'complete'
               AND run.checked_at >= $5
         )
         SELECT runs.rule_id, runs.target_id, wanted.key, wanted.since,
                min(runs.checked_at) AS first_at,
                (array_agg(runs.check_id ORDER BY runs.checked_at, runs.check_id))[1] AS first_check,
                max(runs.checked_at) AS last_at
         FROM wanted
         JOIN runs ON runs.checked_at >= wanted.since
         JOIN observations fact
           ON (fact.workspace_id, fact.id) = ($1, runs.check_id || ':' || wanted.key)
         GROUP BY runs.rule_id, runs.target_id, wanted.key, wanted.since",
    )
    .bind(workspace)
    .bind(&keys)
    .bind(&since)
    .bind(rules)
    .bind(earliest)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[derive(FromRow)]
struct ConfirmationRow {
    id: i64,
    departure_id: i64,
    system_id: Option<i64>,
    connector_key: Option<String>,
    removed_on: NaiveDate,
    reference: String,
    #[sqlx(json)]
    confirmed_by: PersonRef,
    confirmed_at: DateTime<Utc>,
}

async fn confirmations(
    connection: &mut PgConnection,
    workspace: &str,
    departures: &[i64],
) -> Result<Vec<ConfirmationRow>, AppError> {
    sqlx::query_as::<_, ConfirmationRow>(concat!(
        "SELECT confirmation.id, confirmation.departure_id, confirmation.system_id,
                confirmation.connector_key, confirmation.removed_on, confirmation.reference,
                ",
        person_sql!(
            "confirmation.workspace_id",
            "confirmation.confirmed_by_member_id"
        ),
        " AS confirmed_by, confirmation.confirmed_at
         FROM offboarding_confirmations confirmation
         WHERE confirmation.workspace_id = $1
           AND confirmation.departure_id = ANY($2)
           AND confirmation.withdrawn_at IS NULL"
    ))
    .bind(workspace)
    .bind(departures)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

fn day_start(day: NaiveDate) -> DateTime<Utc> {
    day.and_time(NaiveTime::MIN).and_utc()
}

async fn today_utc(connection: &mut PgConnection) -> Result<NaiveDate, AppError> {
    sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// What a connector found for one leaver on or after their end date.
#[derive(Default)]
struct Found {
    removed: Option<(DateTime<Utc>, String)>,
    last_active: Option<DateTime<Utc>>,
}

/// Everything a set of records is built from.
struct Evidence {
    settings: OffboardingSettings,
    today: NaiveDate,
    systems: Vec<SystemRow>,
    connectors: Vec<Connector>,
    found: BTreeMap<(i64, String), Found>,
    confirmations: Vec<ConfirmationRow>,
}

async fn evidence(
    connection: &mut PgConnection,
    workspace: &str,
    departures: &[DepartureRow],
) -> Result<Evidence, AppError> {
    let settings = settings(&mut *connection, workspace).await?;
    let today = today_utc(&mut *connection).await?;
    let systems = systems(&mut *connection, workspace).await?;
    let rules = leaver_rules();
    let connectors = connectors(&mut *connection, workspace, &rules).await?;
    let hits = hits(&mut *connection, workspace, &rules, departures).await?;
    let ids: Vec<i64> = departures.iter().map(|departure| departure.id).collect();
    let confirmations = confirmations(&mut *connection, workspace, &ids).await?;

    // Which departure each looked-up key belongs to.
    let mut owners: BTreeMap<(String, DateTime<Utc>), Vec<i64>> = BTreeMap::new();
    for departure in departures {
        let Some(external_ref) = departure.external_ref.as_deref() else {
            continue;
        };
        for id in hr_person_ids(external_ref) {
            owners
                .entry((id, day_start(departure.left_on)))
                .or_default()
                .push(departure.id);
        }
    }
    let connector_of: BTreeMap<(&str, &str), &str> = connectors
        .iter()
        .map(|connector| {
            (
                (connector.rule_id.as_str(), connector.target_id.as_str()),
                connector.key.as_str(),
            )
        })
        .collect();
    let mut found: BTreeMap<(i64, String), Found> = BTreeMap::new();
    for hit in &hits {
        let Some((order, person)) = parse_leaver_key(&hit.key) else {
            continue;
        };
        let Some(connector) = connector_of.get(&(hit.rule_id.as_str(), hit.target_id.as_str()))
        else {
            continue;
        };
        let Some(departures) = owners.get(&(person.to_owned(), hit.since)) else {
            continue;
        };
        for departure in departures {
            let entry = found
                .entry((*departure, (*connector).to_owned()))
                .or_default();
            match order {
                3 if entry
                    .removed
                    .as_ref()
                    .is_none_or(|(at, _)| hit.first_at < *at) =>
                {
                    entry.removed = Some((hit.first_at, hit.first_check.clone()));
                }
                0 | 2 => {
                    entry.last_active = entry.last_active.max(Some(hit.last_at));
                }
                _ => {}
            }
        }
    }
    Ok(Evidence {
        settings,
        today,
        systems,
        connectors,
        found,
        confirmations,
    })
}

fn confirmation_view(row: &ConfirmationRow) -> OffboardingConfirmation {
    OffboardingConfirmation {
        id: row.id.to_string(),
        removed_on: row.removed_on,
        reference: row.reference.clone(),
        confirmed_by: row.confirmed_by.clone(),
        confirmed_at: row.confirmed_at,
    }
}

/// Checklist tasks start with new departures. A backdated HR import must not
/// create an obligation before the task existed, even if recorded later.
fn system_applies(system: &SystemRow, departure: &DepartureRow) -> bool {
    if system.kind == OffboardingSystemKind::Checklist {
        return departure.left_on >= system.created_at.date_naive()
            && departure.left_at >= system.created_at
            && system.archived_at.is_none_or(|archived| {
                departure.left_at <= archived && departure.left_on <= archived.date_naive()
            });
    }
    system
        .archived_at
        .is_none_or(|archived| archived.date_naive() >= departure.left_on)
}

fn build(evidence: &Evidence, departure: &DepartureRow) -> OffboardingRecord {
    let deadline = deadline_on(departure.left_on, evidence.settings.removal_days);
    let today = evidence.today;
    let mut items = Vec::new();
    for connector in &evidence.connectors {
        let found = evidence.found.get(&(departure.id, connector.key.clone()));
        let confirmation = evidence.confirmations.iter().find(|row| {
            row.departure_id == departure.id
                && row.connector_key.as_deref() == Some(connector.key.as_str())
        });
        let observed = found.and_then(|found| found.removed.clone());
        let observed_on = observed.as_ref().map(|(at, _)| at.date_naive());
        let confirmed_on = confirmation.map(|row| row.removed_on);
        // The earlier of what the connector proves and what a member confirmed.
        let (evidence_kind, removed_on) = match (observed_on, confirmed_on) {
            (Some(seen), Some(confirmed)) if confirmed < seen => {
                (OffboardingEvidence::Confirmed, Some(confirmed))
            }
            (Some(seen), _) => (OffboardingEvidence::Observed, Some(seen)),
            (None, Some(confirmed)) => (OffboardingEvidence::Confirmed, Some(confirmed)),
            (None, None) if found.and_then(|found| found.last_active).is_some() => {
                (OffboardingEvidence::StillActive, None)
            }
            (None, None) => (OffboardingEvidence::NotVerified, None),
        };
        items.push(OffboardingItem {
            key: format!("connector:{}", connector.key),
            kind: OffboardingSystemKind::Connector,
            name: connector.view.name.clone(),
            target_name: Some(connector.view.target_name.clone()),
            provider: Some(connector.view.provider),
            system_id: None,
            owner: None,
            owner_eligible: None,
            due_offset_days: None,
            evidence_required: true,
            deadline_on: deadline,
            state: item_state(removed_on, deadline, today),
            evidence: evidence_kind,
            removed_on,
            observed_at: observed.as_ref().map(|(at, _)| *at),
            observed_check_id: observed.map(|(_, check)| check),
            last_active_at: found.and_then(|found| found.last_active),
            confirmation: confirmation.map(confirmation_view),
        });
    }
    for system in &evidence.systems {
        let confirmation = evidence
            .confirmations
            .iter()
            .find(|row| row.departure_id == departure.id && row.system_id == Some(system.id));
        if !system_applies(system, departure) && confirmation.is_none() {
            continue;
        }
        let deadline = system
            .due_offset_days
            .map_or(deadline, |days| deadline_on(departure.left_on, days));
        let removed_on = confirmation.map(|row| row.removed_on);
        items.push(OffboardingItem {
            key: format!("system:{}", system.id),
            kind: system.kind,
            name: system.name.clone(),
            target_name: None,
            provider: None,
            system_id: Some(system.id.to_string()),
            owner: system.owner.clone(),
            owner_eligible: system.owner_eligible(),
            due_offset_days: system.due_offset_days,
            evidence_required: system.evidence_required,
            deadline_on: deadline,
            state: item_state(removed_on, deadline, today),
            evidence: if confirmation.is_some() {
                OffboardingEvidence::Confirmed
            } else {
                OffboardingEvidence::NotVerified
            },
            removed_on,
            observed_at: None,
            observed_check_id: None,
            last_active_at: None,
            confirmation: confirmation.map(confirmation_view),
        });
    }
    let mut counts = OffboardingCounts {
        systems: items.len() as i64,
        ..OffboardingCounts::default()
    };
    for item in &items {
        match item.state {
            OffboardingState::OnTime => counts.on_time += 1,
            OffboardingState::Late => counts.late += 1,
            OffboardingState::Open => counts.open += 1,
            OffboardingState::Overdue => counts.overdue += 1,
        }
    }
    let state = items
        .iter()
        .map(|item| item.state)
        .min()
        .unwrap_or(OffboardingState::OnTime);
    OffboardingRecord {
        id: departure.id.to_string(),
        person: OffboardingPerson {
            id: departure.person_id.to_string(),
            display_name: departure.display_name.clone(),
            email: departure.email.clone(),
            department: departure.department.clone(),
        },
        left_on: departure.left_on,
        recorded_at: departure.left_at,
        reason: departure.reason.clone(),
        deadline_on: deadline,
        state,
        counts,
        items,
    }
}

fn matches(filter: Option<OffboardingStateFilter>, record: &OffboardingRecord) -> bool {
    let state = record.state;
    match filter {
        None => true,
        Some(OffboardingStateFilter::Unresolved) => {
            record.counts.open > 0 || record.counts.overdue > 0
        }
        Some(OffboardingStateFilter::Overdue) => state == OffboardingState::Overdue,
        Some(OffboardingStateFilter::Late) => state == OffboardingState::Late,
        Some(OffboardingStateFilter::Open) => state == OffboardingState::Open,
        Some(OffboardingStateFilter::OnTime) => state == OffboardingState::OnTime,
    }
}

fn period(from: Option<NaiveDate>, to: Option<NaiveDate>) -> Result<(), AppError> {
    let floor = NaiveDate::from_ymd_opt(1970, 1, 1).unwrap_or(NaiveDate::MIN);
    let ceiling = NaiveDate::from_ymd_opt(9999, 12, 31).unwrap_or(NaiveDate::MAX);
    for day in [from, to].into_iter().flatten() {
        if day < floor || day > ceiling {
            return Err(errors::invalid());
        }
    }
    if let (Some(from), Some(to)) = (from, to)
        && from > to
    {
        return Err(errors::invalid_code(ErrorCode::OffboardingPeriodInvalid));
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/api/program/offboarding",
    operation_id = "listOffboarding",
    params(OffboardingQuery),
    responses(
        (status = 200, description = "Up to 50 leavers by end date, newest first, each with every system that applies to them and how its access removal is proven", body = OffboardingPage),
        (status = 400, description = "Invalid filter, page or period (offboarding_period_invalid)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "Leavers could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<OffboardingQuery>, QueryRejection>,
) -> Result<Json<OffboardingPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    period(query.from, query.to)?;
    let page = match query.page.as_deref() {
        None => 1,
        Some(raw) => validation::positive_id(raw)?,
    };
    if page > 100_000 {
        return Err(errors::invalid());
    }
    ensure_workspace_members_present_in_tx(&mut tx, &member.workspace_id).await?;
    let departures = departures(&mut tx, &member.workspace_id, query.from, query.to).await?;
    let evidence = evidence(&mut tx, &member.workspace_id, &departures).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let all: Vec<OffboardingRecord> = departures
        .iter()
        .map(|departure| build(&evidence, departure))
        .collect();
    let mut summary = OffboardingSummary {
        leavers: all.len() as i64,
        ..OffboardingSummary::default()
    };
    for record in &all {
        match record.state {
            OffboardingState::Overdue => summary.overdue += 1,
            OffboardingState::Late => summary.late += 1,
            OffboardingState::Open => summary.open += 1,
            OffboardingState::OnTime => summary.on_time += 1,
        }
    }
    let matching: Vec<OffboardingRecord> = all
        .into_iter()
        .filter(|record| matches(query.state, record))
        .collect();
    let total = matching.len() as i64;
    let start = usize::try_from(page - 1)
        .unwrap_or(usize::MAX)
        .saturating_mul(PAGE_SIZE);
    let records = matching.into_iter().skip(start).take(PAGE_SIZE).collect();
    let Evidence {
        settings,
        systems,
        connectors,
        ..
    } = evidence;
    Ok(Json(OffboardingPage {
        access: member,
        settings,
        systems: systems.into_iter().map(OffboardingSystem::from).collect(),
        connectors: connectors
            .into_iter()
            .map(|connector| connector.view)
            .collect(),
        records,
        total,
        page,
        page_size: PAGE_SIZE as i64,
        summary,
    }))
}

async fn record_of(
    connection: &mut PgConnection,
    workspace: &str,
    departure: DepartureRow,
) -> Result<OffboardingRecord, AppError> {
    let rows = [departure];
    let evidence = evidence(connection, workspace, &rows).await?;
    Ok(build(&evidence, &rows[0]))
}

#[utoipa::path(
    get,
    path = "/api/program/offboarding/{id}",
    operation_id = "getOffboardingRecord",
    params(("id" = String, Path, description = "Departure ID")),
    responses(
        (status = 200, description = "One leaver with every system that applies to them", body = OffboardingRecordResponse),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Leaver unavailable in this scope", body = ApiError),
        (status = 500, description = "Leaver could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<OffboardingRecordResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let row = departure(&mut tx, &member.workspace_id, id)
        .await?
        .ok_or_else(errors::not_found)?;
    let record = record_of(&mut tx, &member.workspace_id, row).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(OffboardingRecordResponse {
        access: member,
        record,
    }))
}

#[utoipa::path(
    put,
    path = "/api/program/offboarding/settings",
    operation_id = "updateOffboardingSettings",
    request_body = UpdateOffboardingSettings,
    responses(
        (status = 200, description = "Removal days saved", body = OffboardingSettingsResponse),
        (status = 400, description = "Removal days outside 0 to 30 (offboarding_removal_days_invalid)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 500, description = "Setting could not be saved", body = ApiError)
    )
)]
pub async fn update_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<UpdateOffboardingSettings>, JsonRejection>,
) -> Result<Json<OffboardingSettingsResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    if !(0..=MAX_REMOVAL_DAYS).contains(&input.removal_days) {
        return Err(errors::invalid_code(
            ErrorCode::OffboardingRemovalDaysInvalid,
        ));
    }
    sqlx::query(
        "INSERT INTO offboarding_settings (workspace_id, removal_days, updated_by_member_id)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id) DO UPDATE
         SET removal_days = EXCLUDED.removal_days,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(input.removal_days)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(OffboardingSettingsResponse {
        access: member,
        settings: OffboardingSettings {
            removal_days: input.removal_days,
            is_default: false,
        },
    }))
}

#[utoipa::path(
    post,
    path = "/api/program/offboarding/systems",
    operation_id = "createOffboardingSystem",
    request_body = CreateOffboardingSystem,
    responses(
        (status = 201, description = "Checklist items apply only to new departures from creation until archive. Manual systems also apply to earlier departures.", body = OffboardingSystemResponse),
        (status = 400, description = "Invalid name or kind, or too many active systems (offboarding_system_limit)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "An active system has this name (offboarding_system_name_taken)", body = ApiError),
        (status = 500, description = "System could not be added", body = ApiError)
    )
)]
pub async fn create_system(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateOffboardingSystem>, JsonRejection>,
) -> Result<(StatusCode, Json<OffboardingSystemResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let name = validation::single_line_text(&input.name, TITLE_MAX).ok_or_else(errors::invalid)?;
    match (
        input.kind,
        input.owner_member_id.as_deref(),
        input.due_offset_days,
        input.evidence_required,
    ) {
        (OffboardingSystemKind::Checklist, Some(owner), Some(0..=365), Some(_)) => {
            access::require_admitted_member(
                &mut tx,
                &member.workspace_id,
                owner,
                &open_compliance_core::route_guard::MANAGE_PROGRAM,
            )
            .await?;
        }
        (
            OffboardingSystemKind::System | OffboardingSystemKind::SharedAccount,
            None,
            None,
            None,
        ) => {}
        _ => return Err(errors::invalid()),
    }
    // One writer at a time per workspace, so the limit and the name stay true.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('offboarding_systems:' || $1, 0))")
        .bind(&member.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let (active, taken): (i64, bool) = sqlx::query_as(
        "SELECT count(*), coalesce(bool_or(lower(name) = lower($2)), false)
         FROM offboarding_systems
         WHERE workspace_id = $1 AND archived_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&name)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if taken {
        return Err(errors::conflict(ErrorCode::OffboardingSystemNameTaken));
    }
    if active >= MAX_ACTIVE_SYSTEMS {
        return Err(errors::invalid_code(ErrorCode::OffboardingSystemLimit));
    }
    let row = sqlx::query_as::<_, SystemRow>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO offboarding_systems (workspace_id, name, kind, created_by_member_id,
             owner_member_id, due_offset_days, evidence_required)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING {SYSTEM_COLUMNS}"
    )))
    .bind(&member.workspace_id)
    .bind(&name)
    .bind(input.kind)
    .bind(&member.member_id)
    .bind(&input.owner_member_id)
    .bind(input.due_offset_days)
    .bind(input.evidence_required.unwrap_or(true))
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(OffboardingSystemResponse {
            access: member,
            system: row.into(),
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/program/offboarding/systems/{id}/archive",
    operation_id = "archiveOffboardingSystem",
    params(("id" = String, Path, description = "System ID")),
    request_body = OffboardingActor,
    responses(
        (status = 200, description = "Checklist items stop applying to new departures immediately. Manual systems apply through today UTC. Confirmations stay.", body = OffboardingSystemResponse),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Active system unavailable in this scope", body = ApiError),
        (status = 500, description = "System could not be archived", body = ApiError)
    )
)]
pub async fn archive_system(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<OffboardingActor>, JsonRejection>,
) -> Result<Json<OffboardingSystemResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let row = sqlx::query_as::<_, SystemRow>(sqlx::AssertSqlSafe(format!(
        "UPDATE offboarding_systems
         SET archived_at = statement_timestamp(), archived_by_member_id = $3
         WHERE workspace_id = $1 AND id = $2 AND archived_at IS NULL
         RETURNING {SYSTEM_COLUMNS}"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(OffboardingSystemResponse {
        access: member,
        system: row.into(),
    }))
}

fn completion_reference(value: &str, required: bool) -> Result<String, AppError> {
    if !required && value.trim().is_empty() {
        return Ok(String::new());
    }
    validation::single_line_text(value, REFERENCE_MAX).ok_or_else(errors::invalid)
}

/// Locks a leaver's departure for a change and reads it.
async fn lock_departure(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<DepartureRow, AppError> {
    sqlx::query("SELECT 1 FROM policy_directory_person_departures WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
        .bind(workspace)
        .bind(id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    departure(connection, workspace, id)
        .await?
        .ok_or_else(errors::not_found)
}

/// Whether the signed-in member is the person who left: the same member, or a member whose contact
/// email is the leaver's email.
async fn is_leaver(
    connection: &mut PgConnection,
    member: &Member,
    departure: &DepartureRow,
) -> Result<bool, AppError> {
    if departure.member_id.as_deref() == Some(member.member_id.as_str()) {
        return Ok(true);
    }
    let Some(email) = departure.email.as_deref() else {
        return Ok(false);
    };
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
             SELECT 1 FROM workspace_member_profiles
             WHERE workspace_id = $1 AND member_id = $2
               AND lower(btrim(contact_email)) = lower(btrim($3))
         )",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(email)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    post,
    path = "/api/program/offboarding/{id}/confirmations",
    operation_id = "confirmOffboardingRemoval",
    params(("id" = String, Path, description = "Departure ID")),
    request_body = ConfirmOffboardingRemoval,
    responses(
        (status = 201, description = "Item confirmed; the leaver's record as it stands now", body = OffboardingRecordResponse),
        (status = 400, description = "Invalid item, reference, or a day in the future or before 2000 (offboarding_removal_date_invalid)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required, or the leaver confirming their own removal (offboarding_self_confirmation)", body = ApiError),
        (status = 404, description = "Leaver or system unavailable in this scope", body = ApiError),
        (status = 409, description = "The item already has a standing confirmation (offboarding_already_confirmed)", body = ApiError),
        (status = 500, description = "Item could not be confirmed", body = ApiError)
    )
)]
pub async fn confirm(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ConfirmOffboardingRemoval>, JsonRejection>,
) -> Result<(StatusCode, Json<OffboardingRecordResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let today = today_utc(&mut tx).await?;
    if input.removed_on > today || input.removed_on.year() < 2000 {
        return Err(errors::invalid_code(
            ErrorCode::OffboardingRemovalDateInvalid,
        ));
    }
    let row = lock_departure(&mut tx, &member.workspace_id, id).await?;
    if is_leaver(&mut tx, &member, &row).await? {
        return Err(errors::forbidden(ErrorCode::OffboardingSelfConfirmation));
    }
    let (system_id, connector_key, evidence_required) =
        if let Some(raw) = input.item_key.strip_prefix("system:") {
            let system = validation::positive_id(raw)?;
            let definition = systems(&mut tx, &member.workspace_id)
                .await?
                .into_iter()
                .find(|candidate| candidate.id == system && system_applies(candidate, &row))
                .ok_or_else(errors::not_found)?;
            (Some(system), None, definition.evidence_required)
        } else if let Some(key) = input.item_key.strip_prefix("connector:") {
            let known = connectors(&mut tx, &member.workspace_id, &leaver_rules())
                .await?
                .into_iter()
                .any(|connector| connector.key == key);
            if !known {
                return Err(errors::not_found());
            }
            (None, Some(key.to_owned()), true)
        } else {
            return Err(errors::invalid());
        };
    let reference = completion_reference(&input.reference, evidence_required)?;
    let inserted = sqlx::query(
        "INSERT INTO offboarding_confirmations
             (workspace_id, departure_id, system_id, connector_key, removed_on, reference,
              confirmed_by_member_id, evidence_required)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(system_id)
    .bind(&connector_key)
    .bind(input.removed_on)
    .bind(&reference)
    .bind(&member.member_id)
    .bind(evidence_required)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if inserted.rows_affected() == 0 {
        return Err(errors::conflict(ErrorCode::OffboardingAlreadyConfirmed));
    }
    let record = record_of(&mut tx, &member.workspace_id, row).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(OffboardingRecordResponse {
            access: member,
            record,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/program/offboarding/{id}/confirmations/{confirmation_id}/withdraw",
    operation_id = "withdrawOffboardingConfirmation",
    params(
        ("id" = String, Path, description = "Departure ID"),
        ("confirmation_id" = String, Path, description = "Confirmation ID")
    ),
    request_body = OffboardingActor,
    responses(
        (status = 200, description = "Confirmation withdrawn and kept with who withdrew it and when; the leaver's record as it stands now", body = OffboardingRecordResponse),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Leaver or standing confirmation unavailable in this scope", body = ApiError),
        (status = 500, description = "Confirmation could not be withdrawn", body = ApiError)
    )
)]
pub async fn withdraw(
    State(state): State<AppState>,
    Path((id, confirmation)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<OffboardingActor>, JsonRejection>,
) -> Result<Json<OffboardingRecordResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let confirmation = validation::positive_id(&confirmation)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let row = lock_departure(&mut tx, &member.workspace_id, id).await?;
    let withdrawn = sqlx::query(
        "UPDATE offboarding_confirmations
         SET withdrawn_at = statement_timestamp(), withdrawn_by_member_id = $4
         WHERE workspace_id = $1 AND departure_id = $2 AND id = $3 AND withdrawn_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(confirmation)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if withdrawn.rows_affected() == 0 {
        return Err(errors::not_found());
    }
    let record = record_of(&mut tx, &member.workspace_id, row).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(OffboardingRecordResponse {
        access: member,
        record,
    }))
}

fn state_label(state: OffboardingState, checklist: bool) -> &'static str {
    match state {
        OffboardingState::OnTime if checklist => "On time",
        OffboardingState::Late if checklist => "Late",
        OffboardingState::OnTime => "Removed on time",
        OffboardingState::Late => "Removed late",
        OffboardingState::Open => "Open",
        OffboardingState::Overdue => "Overdue",
    }
}

fn kind_label(kind: OffboardingSystemKind) -> &'static str {
    match kind {
        OffboardingSystemKind::Checklist => "Checklist item",
        OffboardingSystemKind::Connector => "Connected system",
        OffboardingSystemKind::System => "System tracked by hand",
        OffboardingSystemKind::SharedAccount => "Shared account (rotate credentials)",
    }
}

fn evidence_text(item: &OffboardingItem) -> String {
    match item.evidence {
        OffboardingEvidence::Observed => format!(
            "Connector run {} found no active account",
            item.observed_check_id.as_deref().unwrap_or("")
        ),
        OffboardingEvidence::Confirmed => {
            item.confirmation.as_ref().map_or_else(String::new, |row| {
                let who = if row.confirmed_by.display_name.is_empty() {
                    row.confirmed_by.id.as_str()
                } else {
                    row.confirmed_by.display_name.as_str()
                };
                let mut text = format!(
                    "Confirmed by {who} on {}",
                    row.confirmed_at.format("%Y-%m-%d %H:%M UTC")
                );
                if !row.reference.is_empty() {
                    text.push_str(": ");
                    text.push_str(&row.reference);
                }
                text
            })
        }
        OffboardingEvidence::StillActive => item.last_active_at.map_or_else(String::new, |at| {
            format!(
                "Account still active at {}",
                at.format("%Y-%m-%d %H:%M UTC")
            )
        }),
        OffboardingEvidence::NotVerified => "Not verified".to_owned(),
    }
}

/// The leaver population of a period as CSV, one row per leaver and system (one row with no system
/// for a leaver no system applies to), with spreadsheet formula prefixes neutralized.
pub fn render_csv(records: &[OffboardingRecord], removal_days: i32) -> Result<Vec<u8>, AppError> {
    let mut writer = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_writer(Vec::new());
    let fail = |_| AppError::internal(ErrorCode::AccessUnavailable);
    writer
        .write_record([
            "Leaver",
            "Email",
            "Department",
            "End date",
            "Deadline",
            "Due offset days",
            "Leaver state",
            "Item",
            "Kind",
            "Item state",
            "Completed on",
            "Observed at",
            "Evidence",
            "Owner",
            "Evidence required",
        ])
        .map_err(fail)?;
    for record in records {
        let checklist = record
            .items
            .iter()
            .any(|item| item.kind == OffboardingSystemKind::Checklist);
        let leaver = |deadline: NaiveDate, days: i32| {
            vec![
                csv_safe_cell(&record.person.display_name),
                csv_safe_cell(record.person.email.as_deref().unwrap_or("")),
                csv_safe_cell(record.person.department.as_deref().unwrap_or("")),
                record.left_on.to_string(),
                deadline.to_string(),
                days.to_string(),
                state_label(record.state, checklist).to_owned(),
            ]
        };
        if record.items.is_empty() {
            let mut row = leaver(record.deadline_on, removal_days);
            row.extend(["", "", "", "", "", "No system applies", "", ""].map(str::to_owned));
            writer.write_record(&row).map_err(fail)?;
        }
        for item in &record.items {
            let name = match &item.target_name {
                Some(target) => format!("{} ({target})", item.name),
                None => item.name.clone(),
            };
            let mut row = leaver(
                item.deadline_on,
                item.due_offset_days.unwrap_or(removal_days),
            );
            row.extend([
                csv_safe_cell(&name),
                kind_label(item.kind).to_owned(),
                state_label(item.state, item.kind == OffboardingSystemKind::Checklist).to_owned(),
                item.removed_on
                    .map(|day| day.to_string())
                    .unwrap_or_default(),
                item.observed_at
                    .map(|at| at.format("%Y-%m-%dT%H:%M:%SZ").to_string())
                    .unwrap_or_default(),
                csv_safe_cell(&evidence_text(item)),
                csv_safe_cell(
                    item.owner
                        .as_ref()
                        .map_or("", |owner| owner.display_name.as_str()),
                ),
                item.evidence_required.to_string(),
            ]);
            writer.write_record(&row).map_err(fail)?;
        }
    }
    writer
        .into_inner()
        .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))
}

#[utoipa::path(
    get,
    path = "/api/program/offboarding/export",
    operation_id = "exportOffboarding",
    params(OffboardingExportQuery),
    responses(
        (status = 200, description = "Every leaver of the period with each system, its state and its evidence, as CSV", body = String, content_type = "text/csv"),
        (status = 400, description = "Invalid period (offboarding_period_invalid)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "Leavers could not be read", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<OffboardingExportQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    period(query.from, query.to)?;
    ensure_workspace_members_present_in_tx(&mut tx, &member.workspace_id).await?;
    let departures = departures(&mut tx, &member.workspace_id, query.from, query.to).await?;
    let evidence = evidence(&mut tx, &member.workspace_id, &departures).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let records: Vec<OffboardingRecord> = departures
        .iter()
        .map(|departure| build(&evidence, departure))
        .collect();
    let bytes = render_csv(&records, evidence.settings.removal_days)?;
    let name = match (query.from, query.to) {
        (Some(from), Some(to)) => format!("leavers-{from}-to-{to}.csv"),
        (Some(from), None) => format!("leavers-from-{from}.csv"),
        (None, Some(to)) => format!("leavers-to-{to}.csv"),
        (None, None) => "leavers.csv".to_owned(),
    };
    Ok(open_compliance_core::attachment::response(
        "text/csv; charset=utf-8",
        &name,
        bytes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(text: &str) -> NaiveDate {
        NaiveDate::parse_from_str(text, "%Y-%m-%d").unwrap()
    }

    #[test]
    fn only_optional_completions_allow_blank_references() {
        for blank in ["", "  ", "\t"] {
            assert!(completion_reference(blank, true).is_err());
            assert_eq!(completion_reference(blank, false).unwrap(), "");
        }
        for required in [false, true] {
            assert_eq!(
                completion_reference("  Receipt 42 ", required).unwrap(),
                "Receipt 42"
            );
            assert!(completion_reference("one\ntwo", required).is_err());
            assert!(completion_reference(&"x".repeat(REFERENCE_MAX + 1), required).is_err());
        }
    }

    #[test]
    fn checklist_deadlines_drive_the_record_independently_of_access_policy() {
        let left_on = day("2026-12-30");
        let departure = DepartureRow {
            id: 1,
            person_id: 2,
            member_id: None,
            external_ref: None,
            display_name: "Avery Example".into(),
            email: None,
            department: None,
            left_on,
            left_at: day_start(left_on),
            reason: String::new(),
        };
        let owner = PersonRef {
            id: "owner".into(),
            display_name: "Morgan Example".into(),
            active: Some(true),
        };
        let mut evidence = Evidence {
            settings: OffboardingSettings {
                removal_days: 10,
                is_default: false,
            },
            today: day("2027-01-01"),
            systems: vec![SystemRow {
                id: 3,
                name: "Laptop return".into(),
                kind: OffboardingSystemKind::Checklist,
                owner: Some(owner.clone()),
                workspace_id: "example".into(),
                owner_role: None,
                owner_presets: None,
                due_offset_days: Some(2),
                evidence_required: true,
                created_at: day_start(left_on),
                archived_at: None,
            }],
            connectors: vec![],
            found: BTreeMap::new(),
            confirmations: vec![],
        };
        let record = build(&evidence, &departure);
        assert_eq!(record.deadline_on, day("2027-01-09"));
        assert_eq!(record.items[0].deadline_on, evidence.today);
        assert_eq!(record.state, OffboardingState::Open);
        evidence.today = day("2027-01-02");
        assert_eq!(build(&evidence, &departure).counts.overdue, 1);
        evidence.confirmations.push(ConfirmationRow {
            id: 4,
            departure_id: 1,
            system_id: Some(3),
            connector_key: None,
            removed_on: evidence.today,
            reference: "Receipt 42".into(),
            confirmed_by: owner,
            confirmed_at: day_start(evidence.today),
        });
        let record = build(&evidence, &departure);
        assert_eq!(record.state, OffboardingState::Late);
        let csv = String::from_utf8(render_csv(&[record], 10).unwrap()).unwrap();
        assert!(csv.contains("2027-01-01,2,Late,Laptop return,Checklist item"));
        assert!(csv.contains("Receipt 42,Morgan Example,true"));
        evidence.confirmations.clear();
        assert_eq!(
            build(&evidence, &departure).state,
            OffboardingState::Overdue
        );
    }

    #[test]
    fn the_deadline_is_the_end_date_plus_the_removal_days() {
        assert_eq!(deadline_on(day("2026-12-01"), 1), day("2026-12-02"));
        assert_eq!(deadline_on(day("2026-12-01"), 0), day("2026-12-01"));
        assert_eq!(deadline_on(day("2026-12-31"), 30), day("2027-01-30"));
    }

    #[test]
    fn late_stays_late_and_open_turns_overdue_after_the_deadline() {
        let deadline = day("2026-12-02");
        assert_eq!(
            item_state(Some(day("2026-12-02")), deadline, day("2026-12-10")),
            OffboardingState::OnTime
        );
        assert_eq!(
            item_state(Some(day("2026-12-03")), deadline, day("2026-12-10")),
            OffboardingState::Late
        );
        assert_eq!(
            item_state(None, deadline, day("2026-12-02")),
            OffboardingState::Open
        );
        assert_eq!(
            item_state(None, deadline, day("2026-12-03")),
            OffboardingState::Overdue
        );
    }

    #[test]
    fn leaver_keys_name_the_standing_and_the_hr_person() {
        assert_eq!(
            parse_leaver_key("who-left-3-rippling:42"),
            Some((3, "rippling:42"))
        );
        assert_eq!(parse_leaver_key("who-left-0-a-b"), Some((0, "a-b")));
        assert_eq!(parse_leaver_key("who-left-4-x"), None);
        assert_eq!(parse_leaver_key("who-left-3-"), None);
        assert_eq!(parse_leaver_key("summary-nobody-left"), None);
    }

    #[test]
    fn an_hr_reference_matches_the_composed_and_the_bare_id() {
        assert_eq!(hr_person_ids("rippling:42"), ["rippling:42", "42"]);
        assert_eq!(hr_person_ids("manual-ref"), ["manual-ref"]);
        assert_eq!(hr_person_ids("other:42"), ["other:42"]);
    }

    #[test]
    fn the_record_state_is_the_worst_of_its_systems() {
        let states = [
            OffboardingState::OnTime,
            OffboardingState::Open,
            OffboardingState::Late,
        ];
        assert_eq!(states.iter().min(), Some(&OffboardingState::Late));
        assert!(OffboardingState::Overdue < OffboardingState::Late);
    }
}
