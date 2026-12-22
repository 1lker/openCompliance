//! New hires (#2013): one checklist for each person who starts, from their start date.
//!
//! A person becomes a new hire when a source of people (an HR system or the identity provider the
//! people come from) lists them with a start date after the day that source was first read in
//! full. Whoever started by then already worked here. A workspace member or a person added by
//! hand is never taken for a new hire on its own: a program manager adds them, and dismisses one
//! that is wrong.
//!
//! Four steps are read from what the workspace already records:
//!
//! - policies: every policy sent to the person in an open round is acknowledged;
//! - trainings: every training assigned to them here is completed, and every course a connected
//!   training tool lists for them;
//! - background screening: the newest screening import says theirs is completed;
//! - device: a device assigned to them meets the settings its device manager reports.
//!
//! Each is tracked once the workspace has the record it reads, unless the workspace says
//! otherwise. The team adds its own steps, with an owner and a due date counted from the start
//! date, and a member confirms them with a day and a reference. Screening and device can be
//! confirmed the same way when they are recorded elsewhere. Nobody confirms their own.
//!
//! Records that are missing, partial or could not be read never count as done. A recorded step
//! follows the live records through the person's first weeks. After that, or once they left, the
//! last result it was seen done with stands (`new_hire_step_results`), so a policy sent a year
//! later or a replaced laptop does not reopen an old checklist. A training completion that is
//! withdrawn later does.
//!
//! `new_hire_open_steps` lists the open steps for the work queue. A background sweep and every
//! change keep it in step, and a step that becomes overdue is told once to its owner, or to
//! program management when it has none.
//!
//! An audit engagement samples new hires from its "people who joined" population and its audit
//! team reads the sampled person's checklist through the engagement. The checklist is shown with
//! the sample and never settles it.

use std::collections::{BTreeMap, HashMap};

use axum::{
    Json,
    extract::{Path, Query, State, rejection::JsonRejection, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::{DateTime, Datelike, Days, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool};
use utoipa::{IntoParams, ToSchema};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    capabilities::Capability,
    control_register::policies::{audience::ROSTER_REF_PATTERN, roster::csv_safe_cell},
    devices::{self, DeviceStanding},
    errors,
    limits::TITLE_MAX,
    notification_events::{
        self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
    },
    offboarding::{
        ANNOUNCE_WITHIN_DAYS, OffboardingActor, OffboardingDocument, OffboardingSample,
        bound_to_session, completion_reference, deadline_on, is_person, period, proof_documents,
        today_utc,
    },
    people::{NamesPeople, PersonRef, person_sql},
    people_register::training_matches,
    route_guard::MANAGE_PROGRAM,
    training_roster::TrainingStatus,
    validation,
};

/// Days after the start date during which the recorded steps follow the live records. It is also
/// the due date of policies and trainings nobody has assigned to the person.
const FIRST_WEEKS_DAYS: i32 = 30;
/// A person who started longer ago than this is no longer found as a new hire.
const FOUND_WITHIN_DAYS: u64 = 90;
/// Days after the start date by which screening is done when the workspace has not said.
const DEFAULT_SCREENING_DAYS: i32 = 0;
/// Days after the start date by which a device is set up when the workspace has not said.
const DEFAULT_DEVICE_DAYS: i32 = 7;
/// The latest due date of a step, in days after the start date.
const MAX_DUE_OFFSET_DAYS: i32 = 365;
/// How far ahead a start date added by hand may lie.
const MAX_START_AHEAD_DAYS: u64 = 365;
/// The first year a date may name.
const FIRST_YEAR: i32 = 2000;
/// How far a hire's start date may lie from the first day an audit population gives them.
const SAMPLE_START_TOLERANCE_DAYS: i32 = 90;
/// The most steps of its own a workspace tracks at once.
const MAX_ACTIVE_STEPS: i64 = 50;
/// The most new hires one list or export reads.
const MAX_NEW_HIRES: i64 = 2000;
const PAGE_SIZE: usize = 50;
const MAX_PAGE: i64 = 100_000;
/// The longest device description a result keeps.
const DETAIL_MAX: usize = 400;
const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);

/// What a step asks for.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize, ToSchema, sqlx::Type,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum NewHireStepKind {
    /// Acknowledge the policies sent to them.
    Policies,
    /// Complete the trainings assigned to them.
    Trainings,
    /// Background screening.
    Screening,
    /// A device that meets the settings its device manager reports.
    Device,
    /// A step the team added.
    Team,
}

impl NewHireStepKind {
    /// The steps the product reads from its own records, in the order a checklist shows them.
    const RECORDED: [Self; 4] = [
        Self::Screening,
        Self::Policies,
        Self::Trainings,
        Self::Device,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Policies => "policies",
            Self::Trainings => "trainings",
            Self::Screening => "screening",
            Self::Device => "device",
            Self::Team => "team",
        }
    }

    fn recorded(value: &str) -> Option<Self> {
        Self::RECORDED
            .into_iter()
            .find(|kind| kind.as_str() == value)
    }

    /// The name used where no reader's language is known: the export, a notice, the work queue.
    const fn label(self) -> &'static str {
        match self {
            Self::Policies => "Policies acknowledged",
            Self::Trainings => "Trainings completed",
            Self::Screening => "Background screening",
            Self::Device => "Device set up",
            Self::Team => "Team step",
        }
    }

    /// Whether a member may confirm it by hand. Policies and trainings are done by the person and
    /// have their own records.
    const fn confirmable(self) -> bool {
        matches!(self, Self::Screening | Self::Device | Self::Team)
    }

    /// Days after the start date by which it is done, unless the workspace says otherwise.
    const fn default_due_days(self) -> Option<i32> {
        match self {
            Self::Screening => Some(DEFAULT_SCREENING_DAYS),
            Self::Device => Some(DEFAULT_DEVICE_DAYS),
            Self::Policies | Self::Trainings | Self::Team => None,
        }
    }
}

/// Where one step stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NewHireStepState {
    /// Not done, and the due date has passed.
    Overdue,
    /// Not done, and still in time.
    Open,
    /// Done after its due date.
    Late,
    /// Done by its due date.
    OnTime,
    /// Not done when the person left.
    LeftOpen,
    /// The person is excluded from policies and trainings.
    NotRequired,
}

impl NewHireStepState {
    const fn is_done(self) -> bool {
        matches!(self, Self::Late | Self::OnTime)
    }

    const fn is_unfinished(self) -> bool {
        matches!(self, Self::Overdue | Self::Open)
    }
}

/// What proves, or fails to prove, one step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NewHireEvidence {
    /// The workspace's own records say it is done.
    Recorded,
    /// A member confirmed it.
    Confirmed,
    /// Some of the policies or trainings are done.
    Partial,
    /// Nothing records it yet.
    NotRecorded,
    /// The screening import lists the person as pending or with a status it could not read.
    Pending,
    /// A device is assigned to them and does not meet its settings.
    NeedsAttention,
    /// No policy was sent, or no training assigned, to them.
    NothingAssigned,
    /// A connected tool's last read was incomplete, so nothing is decided from it.
    Unreadable,
    /// The step is tracked and the workspace has no record it could read.
    NotSetUp,
    /// The person is excluded from policies and trainings.
    Excluded,
}

/// Where a new hire's checklist stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NewHireState {
    /// A step is past its due date.
    Overdue,
    /// A step is open, or no step is tracked.
    InProgress,
    /// Every step is done, at least one after its due date.
    CompletedLate,
    /// Every step was done by its due date.
    Completed,
    /// They left with steps not done.
    Left,
}

/// Which new hires a list shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NewHireStateFilter {
    /// Overdue or in progress.
    Unfinished,
    Overdue,
    /// Every step done, on time or late.
    Completed,
    Left,
}

/// How the workspace tracks a step the product reads from its records.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHireRecordedStep {
    pub kind: NewHireStepKind,
    /// Whether new hires have this step.
    pub tracked: bool,
    /// Whether the workspace decided that itself. Otherwise the step is tracked once the workspace
    /// has the record it reads.
    pub is_default: bool,
    /// Whether the workspace has the record it reads: a policy sent out, a training, a screening
    /// import, a connected device manager.
    pub available: bool,
    /// Who is asked for it. Always null for policies and trainings: the person does those.
    #[schema(required = true)]
    pub owner: Option<PersonRef>,
    /// Whether the named owner still has program management access.
    #[schema(required = true)]
    pub owner_eligible: Option<bool>,
    /// Days after the start date by which it is done. Null for policies and trainings, which carry
    /// their own due dates.
    #[schema(required = true)]
    pub due_offset_days: Option<i32>,
}

impl NamesPeople for NewHireRecordedStep {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.owner.iter_mut().collect()
    }
}

/// A step the team added.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHireTeamStep {
    pub id: String,
    pub name: String,
    pub owner: PersonRef,
    /// Whether the named owner still has program management access.
    pub owner_eligible: bool,
    /// Days after the start date by which it is done.
    pub due_offset_days: i32,
    /// Whether a confirmation needs a reference.
    pub evidence_required: bool,
    /// It applies to people who start on or after this day.
    pub applies_from: NaiveDate,
    pub created_at: DateTime<Utc>,
    #[schema(required = true)]
    pub archived_at: Option<DateTime<Utc>>,
}

/// A member's confirmation that a step was done.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHireConfirmation {
    pub id: String,
    pub completed_on: NaiveDate,
    pub reference: String,
    pub confirmed_by: PersonRef,
    pub confirmed_at: DateTime<Utc>,
    /// The proof attached when it was confirmed. The audit team sees the documents the
    /// engagement shares with it.
    pub documents: Vec<OffboardingDocument>,
}

/// One step of one person's checklist.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHireStep {
    /// `policies`, `trainings`, `screening`, `device` or `step:<id>`.
    pub key: String,
    pub kind: NewHireStepKind,
    pub name: String,
    #[schema(required = true)]
    pub owner: Option<PersonRef>,
    /// Whether the named owner still has program management access.
    #[schema(required = true)]
    pub owner_eligible: Option<bool>,
    /// The day it is due. For policies and trainings: the earliest date still missed or ahead, or
    /// the latest one once all are done.
    pub deadline_on: NaiveDate,
    pub state: NewHireStepState,
    pub evidence: NewHireEvidence,
    /// The day it was done.
    #[schema(required = true)]
    pub completed_on: Option<NaiveDate>,
    /// How many of its policies, trainings or devices are done. 1 of 1 for a single task.
    pub done: i64,
    pub total: i64,
    /// The device and its manager.
    #[schema(required = true)]
    pub detail: Option<String>,
    /// Whether a member can confirm it by hand now.
    pub confirmable: bool,
    /// Whether a confirmation needs a reference.
    pub evidence_required: bool,
    #[schema(required = true)]
    pub confirmation: Option<NewHireConfirmation>,
}

/// The person who started.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHirePerson {
    /// The directory person's ID.
    pub id: String,
    pub display_name: String,
    #[schema(required = true)]
    pub email: Option<String>,
    #[schema(required = true)]
    pub department: Option<String>,
}

/// One new hire with their checklist.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHireRecord {
    pub id: String,
    pub person: NewHirePerson,
    pub start_on: NaiveDate,
    /// The member who added them by hand; null when a source of people listed them.
    #[schema(required = true)]
    pub added_by: Option<PersonRef>,
    pub recorded_at: DateTime<Utc>,
    /// The day they left, when they no longer work here.
    #[schema(required = true)]
    pub left_on: Option<NaiveDate>,
    pub state: NewHireState,
    /// Steps done and steps asked for.
    pub done: i64,
    pub total: i64,
    /// The earliest due date of a step that is not done.
    #[schema(required = true)]
    pub next_due_on: Option<NaiveDate>,
    pub steps: Vec<NewHireStep>,
    /// The audit engagements that sampled this person, oldest sample first.
    pub samples: Vec<OffboardingSample>,
}

impl NamesPeople for NewHireRecord {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people: Vec<&mut PersonRef> = self.added_by.iter_mut().collect();
        for step in &mut self.steps {
            people.extend(step.owner.as_mut());
            if let Some(confirmation) = &mut step.confirmation {
                people.push(&mut confirmation.confirmed_by);
            }
        }
        people
    }
}

/// New hires by state, over the whole period whatever the state filter.
#[derive(Clone, Copy, Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHireSummary {
    pub new_hires: i64,
    pub overdue: i64,
    pub in_progress: i64,
    pub completed: i64,
    pub left: i64,
}

/// A page of new hires, newest start date first.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHirePage {
    pub access: Member,
    pub recorded_steps: Vec<NewHireRecordedStep>,
    /// The team's own steps, archived ones last.
    pub team_steps: Vec<NewHireTeamStep>,
    pub records: Vec<NewHireRecord>,
    /// New hires matching the filters.
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
    pub summary: NewHireSummary,
}

/// One new hire after a change.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHireResponse {
    pub access: Member,
    pub record: NewHireRecord,
}

/// A person who is not a new hire after all.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHireDismissed {
    pub access: Member,
    pub id: String,
}

/// How the workspace tracks new hires after a change.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHireStepsResponse {
    pub access: Member,
    pub recorded_steps: Vec<NewHireRecordedStep>,
    pub team_steps: Vec<NewHireTeamStep>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct NewHireQuery {
    /// People who started on or after this day.
    pub from: Option<NaiveDate>,
    /// People who started on or before this day.
    pub to: Option<NaiveDate>,
    /// Only new hires in this state.
    #[param(inline)]
    pub state: Option<NewHireStateFilter>,
    /// 1-based page number.
    pub page: Option<String>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct NewHireExportQuery {
    /// People who started on or after this day.
    pub from: Option<NaiveDate>,
    /// People who started on or before this day.
    pub to: Option<NaiveDate>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddNewHire {
    pub workspace_id: String,
    pub member_id: String,
    /// The directory person's ID.
    pub person_id: String,
    /// Their first day, from 2000 to a year ahead.
    pub start_on: NaiveDate,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateNewHireRecordedStep {
    pub workspace_id: String,
    pub member_id: String,
    pub tracked: bool,
    /// Who is asked for it. Only for `screening` and `device`.
    #[serde(default)]
    pub owner_member_id: Option<String>,
    /// Days after the start date, 0 through 365. Only for `screening` and `device`.
    #[serde(default)]
    pub due_offset_days: Option<i32>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateNewHireStep {
    pub workspace_id: String,
    pub member_id: String,
    /// Up to 160 characters, unique among the active steps.
    pub name: String,
    pub owner_member_id: String,
    /// Days after the start date, 0 through 365.
    pub due_offset_days: i32,
    pub evidence_required: bool,
    /// It applies to people who start on or after this day; today when left out.
    #[serde(default)]
    pub applies_from: Option<NaiveDate>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssignNewHireStep {
    pub workspace_id: String,
    pub member_id: String,
    pub owner_member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfirmNewHireStep {
    pub workspace_id: String,
    pub member_id: String,
    /// The step's key: `screening`, `device` or `step:<id>`.
    pub step_key: String,
    /// The day it was done (UTC), not in the future.
    pub completed_on: NaiveDate,
    /// A ticket number, link or other reference. Optional only when the step permits it.
    #[serde(default)]
    pub reference: String,
    /// Up to 5 evidence documents of the workspace that prove it.
    #[serde(default)]
    pub document_ids: Vec<String>,
}

#[derive(FromRow)]
struct HireRow {
    id: i64,
    person_id: i64,
    member_id: Option<String>,
    display_name: String,
    email: Option<String>,
    department: Option<String>,
    start_on: NaiveDate,
    recorded_at: DateTime<Utc>,
    #[sqlx(json(nullable))]
    added_by: Option<PersonRef>,
    excluded: bool,
    left_on: Option<NaiveDate>,
}

impl HireRow {
    /// Whether the last result a recorded step was seen done with now stands.
    fn settled(&self, today: NaiveDate) -> bool {
        self.left_on.is_some() || today > deadline_on(self.start_on, FIRST_WEEKS_DAYS)
    }
}

const HIRE_SELECT: &str = concat!(
    "SELECT hire.id, hire.person_id, person.member_id, person.display_name, person.email,
            person.department, hire.start_on, hire.recorded_at,
            ",
    person_sql!("hire.workspace_id", "hire.added_by_member_id"),
    " AS added_by,
            EXISTS (
                SELECT 1 FROM policy_directory_exclusions exclusion
                WHERE (exclusion.workspace_id, exclusion.person_id)
                      = (hire.workspace_id, hire.person_id)
                  AND exclusion.policy_id IS NULL AND exclusion.ended_at IS NULL
            ) AS excluded,
            (SELECT departure.left_on FROM policy_directory_person_departures departure
             WHERE (departure.workspace_id, departure.person_id)
                   = (hire.workspace_id, hire.person_id)
               AND departure.rejoined_at IS NULL) AS left_on
     FROM new_hires hire
     JOIN policy_directory_people person
       ON (person.workspace_id, person.id) = (hire.workspace_id, hire.person_id)
     WHERE hire.workspace_id = $1 AND hire.dismissed_at IS NULL"
);

async fn hires(
    connection: &mut PgConnection,
    workspace: &str,
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
) -> Result<Vec<HireRow>, AppError> {
    sqlx::query_as::<_, HireRow>(sqlx::AssertSqlSafe(format!(
        "{HIRE_SELECT}
           AND ($2::date IS NULL OR hire.start_on >= $2)
           AND ($3::date IS NULL OR hire.start_on <= $3)
         ORDER BY hire.start_on DESC, hire.id DESC
         LIMIT $4"
    )))
    .bind(workspace)
    .bind(from)
    .bind(to)
    .bind(MAX_NEW_HIRES)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn hire(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Option<HireRow>, AppError> {
    sqlx::query_as::<_, HireRow>(sqlx::AssertSqlSafe(format!(
        "{HIRE_SELECT} AND hire.id = $2"
    )))
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Records everyone a source of people lists with a start date after the day it was first read,
/// and within the last 90 days. A person already recorded, a dismissed one too, is left alone.
async fn find_new_hires(connection: &mut PgConnection, workspace: &str) -> Result<(), AppError> {
    let today = today_utc(&mut *connection).await?;
    let since = today
        .checked_sub_days(Days::new(FOUND_WITHIN_DAYS))
        .unwrap_or(NaiveDate::MIN);
    sqlx::query(
        "INSERT INTO new_hires (workspace_id, person_id, start_on)
         SELECT person.workspace_id, person.id, person.joined_on
         FROM policy_directory_people person
         JOIN people_source_first_reads source
           ON source.workspace_id = person.workspace_id
          AND source.provider = split_part(person.external_ref, ':', 1)
         LEFT JOIN workspace_members account
           ON (account.workspace_id, account.member_id) = (person.workspace_id, person.member_id)
         WHERE person.workspace_id = $1
           AND person.active
           AND person.external_ref ~ $2
           AND person.joined_on > source.first_read_on
           AND person.joined_on >= $3
           -- An outside reviewer or tester is not part of the workforce.
           AND (account.role IS NULL OR account.role IN ('operator', 'participant'))
           AND NOT EXISTS (
               SELECT 1 FROM policy_directory_exclusions exclusion
               WHERE (exclusion.workspace_id, exclusion.person_id)
                     = (person.workspace_id, person.id)
                 AND exclusion.policy_id IS NULL AND exclusion.ended_at IS NULL
           )
           AND NOT EXISTS (
               SELECT 1 FROM new_hires known
               WHERE (known.workspace_id, known.person_id) = (person.workspace_id, person.id)
           )
         ORDER BY person.joined_on, person.id
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(ROSTER_REF_PATTERN)
    .bind(since)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

#[derive(FromRow)]
struct RecordedStepRow {
    step: NewHireStepKind,
    tracked: bool,
    #[sqlx(json(nullable))]
    owner: Option<PersonRef>,
    owner_eligible: Option<bool>,
    due_offset_days: Option<i32>,
}

#[derive(FromRow)]
struct TeamStepRow {
    id: i64,
    name: String,
    #[sqlx(json)]
    owner: PersonRef,
    owner_eligible: bool,
    due_offset_days: i32,
    evidence_required: bool,
    applies_from: NaiveDate,
    created_at: DateTime<Utc>,
    archived_at: Option<DateTime<Utc>>,
}

impl TeamStepRow {
    /// It applies to people who start from its first day until it is archived.
    fn applies(&self, hire: &HireRow) -> bool {
        hire.start_on >= self.applies_from
            && self
                .archived_at
                .is_none_or(|archived| hire.start_on <= archived.date_naive())
    }

    fn view(&self) -> NewHireTeamStep {
        NewHireTeamStep {
            id: self.id.to_string(),
            name: self.name.clone(),
            owner: self.owner.clone(),
            owner_eligible: self.owner_eligible,
            due_offset_days: self.due_offset_days,
            evidence_required: self.evidence_required,
            applies_from: self.applies_from,
            created_at: self.created_at,
            archived_at: self.archived_at,
        }
    }
}

/// SQL: whether the owner of `step` may still own it.
fn owner_eligible_sql() -> String {
    format!(
        "EXISTS (
             SELECT 1 FROM workspace_members m
             WHERE (m.workspace_id, m.member_id) = (step.workspace_id, step.owner_member_id)
               AND {}
         )",
        MANAGE_PROGRAM.member_sql("m")
    )
}

async fn team_steps(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<TeamStepRow>, AppError> {
    let owner = person_sql!("step.workspace_id", "step.owner_member_id");
    let eligible = owner_eligible_sql();
    sqlx::query_as::<_, TeamStepRow>(sqlx::AssertSqlSafe(format!(
        "SELECT step.id, step.name, {owner} AS owner, {eligible} AS owner_eligible,
                step.due_offset_days, step.evidence_required, step.applies_from,
                step.created_at, step.archived_at
         FROM new_hire_steps step
         WHERE step.workspace_id = $1
         ORDER BY step.archived_at IS NOT NULL, step.due_offset_days, lower(step.name), step.id"
    )))
    .bind(workspace)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// How each recorded step is tracked: what the workspace set, or its default.
async fn recorded_steps(
    connection: &mut PgConnection,
    workspace: &str,
    has_devices: bool,
) -> Result<Vec<NewHireRecordedStep>, AppError> {
    let (policies, trainings, screening): (bool, bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM policy_distribution_active_rounds WHERE workspace_id = $1),
                EXISTS (SELECT 1 FROM trainings WHERE workspace_id = $1 AND archived_at IS NULL)
                OR EXISTS (
                    SELECT 1 FROM training_completion_snapshots snapshot
                    LEFT JOIN connector_inventory connector
                      ON (connector.workspace_id, connector.provider)
                         = (snapshot.workspace_id, snapshot.provider)
                    WHERE snapshot.workspace_id = $1 AND connector.disconnected_at IS NULL
                      AND snapshot.connection_generation
                          = COALESCE(connector.connection_generation, 0)),
                EXISTS (SELECT 1 FROM people_joins_screening_imports WHERE workspace_id = $1)",
    )
    .bind(workspace)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let owner = person_sql!("step.workspace_id", "step.owner_member_id");
    let eligible = owner_eligible_sql();
    let rows = sqlx::query_as::<_, RecordedStepRow>(sqlx::AssertSqlSafe(format!(
        "SELECT step.step, step.tracked, {owner} AS owner,
                CASE WHEN step.owner_member_id IS NOT NULL THEN {eligible} END AS owner_eligible,
                step.due_offset_days
         FROM new_hire_recorded_steps step
         WHERE step.workspace_id = $1"
    )))
    .bind(workspace)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(NewHireStepKind::RECORDED
        .into_iter()
        .map(|kind| {
            let available = match kind {
                NewHireStepKind::Policies => policies,
                NewHireStepKind::Trainings => trainings,
                NewHireStepKind::Screening => screening,
                NewHireStepKind::Device => has_devices,
                NewHireStepKind::Team => false,
            };
            let row = rows.iter().find(|row| row.step == kind);
            NewHireRecordedStep {
                kind,
                tracked: row.map_or(available, |row| row.tracked),
                is_default: row.is_none(),
                available,
                owner: row.and_then(|row| row.owner.clone()),
                owner_eligible: row.and_then(|row| row.owner_eligible),
                due_offset_days: row
                    .and_then(|row| row.due_offset_days)
                    .or(kind.default_due_days()),
            }
        })
        .collect())
}

/// What the live records say about one recorded step of one person.
#[derive(Clone, Debug)]
struct Live {
    evidence: NewHireEvidence,
    /// The day everything was done and whether all of it was in time.
    completed: Option<(NaiveDate, bool)>,
    /// The earliest due date still missed or ahead, or the latest one once all are done.
    deadline_on: NaiveDate,
    done: i64,
    total: i64,
    detail: Option<String>,
    training_completion_ids: Vec<i64>,
}

impl Live {
    /// Not done, for the reason `evidence` gives.
    const fn missing(evidence: NewHireEvidence, deadline_on: NaiveDate, total: i64) -> Self {
        Self {
            evidence,
            completed: None,
            deadline_on,
            done: 0,
            total,
            detail: None,
            training_completion_ids: Vec::new(),
        }
    }

    /// Whether the records could be read at all: if not, they say nothing against an earlier result.
    const fn readable(&self) -> bool {
        !matches!(
            self.evidence,
            NewHireEvidence::Unreadable | NewHireEvidence::NotSetUp
        )
    }
}

/// One policy or training asked of a person.
#[derive(FromRow)]
struct AskedRow {
    /// Whose it is: the directory person for a policy, the new hire for a training.
    subject_id: i64,
    due_on: NaiveDate,
    /// The day it was done.
    done_on: Option<NaiveDate>,
    completion_id: Option<i64>,
}

/// Every policy sent to these people in an open round, with the first time they acknowledged it in
/// any round: a new version sent in their first weeks does not undo that.
async fn policies(
    connection: &mut PgConnection,
    workspace: &str,
    people: &[i64],
) -> Result<Vec<AskedRow>, AppError> {
    sqlx::query_as::<_, AskedRow>(
        "SELECT asked.person_id AS subject_id,
                COALESCE(acknowledged.due_on, asked.due_on) AS due_on,
                (acknowledged.acknowledged_at AT TIME ZONE 'UTC')::date AS done_on,
                NULL::bigint AS completion_id
         FROM (
             SELECT recipient.person_id, recipient.policy_id, min(recipient.due_on) AS due_on
             FROM policy_distribution_recipients recipient
             JOIN policy_distribution_active_rounds round
               ON (round.workspace_id, round.round_id)
                  = (recipient.workspace_id, recipient.round_id)
             WHERE recipient.workspace_id = $1 AND recipient.person_id = ANY($2)
               AND (recipient.closed_state IS NULL OR recipient.acknowledged_at IS NOT NULL)
             GROUP BY recipient.person_id, recipient.policy_id
         ) asked
         LEFT JOIN LATERAL (
             SELECT first.acknowledged_at, first.due_on
             FROM policy_distribution_recipients first
             WHERE first.workspace_id = $1 AND first.person_id = asked.person_id
               AND first.policy_id = asked.policy_id AND first.acknowledged_at IS NOT NULL
             ORDER BY first.acknowledged_at, first.id
             LIMIT 1
         ) acknowledged ON true",
    )
    .bind(workspace)
    .bind(people)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Every training assigned to these people here, with their first completion since they started or
/// one that still counts from before.
async fn trainings(
    connection: &mut PgConnection,
    workspace: &str,
    rows: &[HireRow],
) -> Result<Vec<AskedRow>, AppError> {
    let ids: Vec<i64> = rows.iter().map(|row| row.id).collect();
    let people: Vec<i64> = rows.iter().map(|row| row.person_id).collect();
    let starts: Vec<NaiveDate> = rows.iter().map(|row| row.start_on).collect();
    sqlx::query_as::<_, AskedRow>(
        "SELECT hire.id AS subject_id, status.assigned_on + training.due_days AS due_on,
                completion.completed_on AS done_on, completion.id AS completion_id
         FROM unnest($2::bigint[], $3::bigint[], $4::date[]) AS hire(id, person_id, start_on)
         JOIN training_person_status status
           ON status.workspace_id = $1 AND status.person_id = hire.person_id
          AND status.state <> 'excluded'
         JOIN trainings training
           ON (training.workspace_id, training.id) = (status.workspace_id, status.training_id)
         LEFT JOIN LATERAL (
             SELECT completion.id, completion.completed_on
             FROM training_completions completion
             WHERE (completion.workspace_id, completion.training_id, completion.person_id)
                   = (status.workspace_id, status.training_id, status.person_id)
               AND completion.withdrawn_at IS NULL
               AND (completion.completed_on >= hire.start_on
                    OR (status.state = 'complete'
                        AND completion.completed_on = status.completed_on))
             ORDER BY completion.completed_on, completion.id
             LIMIT 1
         ) completion ON true",
    )
    .bind(workspace)
    .bind(&ids)
    .bind(&people)
    .bind(&starts)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Puts the policies or trainings asked of one person together.
fn asked<'a>(rows: impl Iterator<Item = &'a AskedRow>, unassigned_deadline: NaiveDate) -> Live {
    let rows: Vec<&AskedRow> = rows.collect();
    let total = rows.len() as i64;
    let done: Vec<NaiveDate> = rows.iter().filter_map(|row| row.done_on).collect();
    let next_due = rows
        .iter()
        .filter(|row| row.done_on.is_none())
        .map(|row| row.due_on)
        .min();
    let latest_due = rows.iter().map(|row| row.due_on).max();
    let evidence = if rows.is_empty() {
        NewHireEvidence::NothingAssigned
    } else if next_due.is_none() {
        NewHireEvidence::Recorded
    } else if done.is_empty() {
        NewHireEvidence::NotRecorded
    } else {
        NewHireEvidence::Partial
    };
    Live {
        evidence,
        completed: match (next_due, done.iter().max()) {
            (None, Some(last)) => Some((
                *last,
                rows.iter()
                    .all(|row| row.done_on.is_some_and(|day| day <= row.due_on)),
            )),
            _ => None,
        },
        deadline_on: next_due.or(latest_due).unwrap_or(unassigned_deadline),
        done: done.len() as i64,
        total,
        detail: None,
        training_completion_ids: rows.iter().filter_map(|row| row.completion_id).collect(),
    }
}

#[derive(FromRow)]
struct ScreeningRow {
    person_id: i64,
    status: String,
    completed_on: Option<NaiveDate>,
}

/// What the newest screening import says about these people, by work email. An address two active
/// people share decides nothing. A completed screening without a day counts from its import.
async fn screenings(
    connection: &mut PgConnection,
    workspace: &str,
    people: &[i64],
) -> Result<Vec<ScreeningRow>, AppError> {
    sqlx::query_as::<_, ScreeningRow>(
        "WITH latest AS (
             SELECT records, (imported_at AT TIME ZONE 'UTC')::date AS imported_on
             FROM people_joins_screening_imports
             WHERE workspace_id = $1
             ORDER BY imported_at DESC, id DESC
             LIMIT 1
         )
         SELECT DISTINCT ON (person.id) person.id AS person_id, record->>'status' AS status,
                CASE WHEN record->>'status' = 'completed'
                     THEN COALESCE((record->>'completedOn')::date, latest.imported_on)
                END AS completed_on
         FROM latest
         CROSS JOIN LATERAL jsonb_array_elements(latest.records) AS record
         JOIN policy_directory_people person
           ON person.workspace_id = $1 AND person.id = ANY($2)
          AND lower(person.email) = lower(record->>'workEmail')
         WHERE NOT EXISTS (
             SELECT 1 FROM policy_directory_people other
             WHERE other.workspace_id = $1 AND other.id <> person.id AND other.active
               AND lower(other.email) = lower(person.email)
         )
         ORDER BY person.id, (record->>'status' = 'completed') DESC,
                  (record->>'completedOn')::date DESC NULLS LAST",
    )
    .bind(workspace)
    .bind(people)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[derive(FromRow)]
struct ResultRow {
    new_hire_id: i64,
    step: NewHireStepKind,
    completed_on: NaiveDate,
    deadline_on: NaiveDate,
    on_time: bool,
    total: i32,
    detail: Option<String>,
}

/// The results recorded steps were last seen done with. One that rests on a training completion
/// withdrawn since is left out.
async fn results(
    connection: &mut PgConnection,
    workspace: &str,
    hires: &[i64],
) -> Result<HashMap<(i64, NewHireStepKey), ResultRow>, AppError> {
    let rows = sqlx::query_as::<_, ResultRow>(
        "SELECT result.new_hire_id, result.step, result.completed_on, result.deadline_on,
                result.on_time, result.total, result.detail
         FROM new_hire_step_results result
         WHERE result.workspace_id = $1 AND result.new_hire_id = ANY($2)
           AND NOT EXISTS (
               SELECT 1 FROM training_completions completion
               WHERE completion.workspace_id = result.workspace_id
                 AND completion.id = ANY(result.training_completion_ids)
                 AND completion.withdrawn_at IS NOT NULL
           )",
    )
    .bind(workspace)
    .bind(hires)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|row| ((row.new_hire_id, row.step.as_str()), row))
        .collect())
}

/// A recorded step's name, as a map key.
type NewHireStepKey = &'static str;

#[derive(FromRow)]
struct ConfirmationRow {
    id: i64,
    new_hire_id: i64,
    step_key: String,
    completed_on: NaiveDate,
    reference: String,
    #[sqlx(json)]
    confirmed_by: PersonRef,
    confirmed_at: DateTime<Utc>,
    #[sqlx(json)]
    documents: Vec<OffboardingDocument>,
}

impl ConfirmationRow {
    fn view(&self) -> NewHireConfirmation {
        NewHireConfirmation {
            id: self.id.to_string(),
            completed_on: self.completed_on,
            reference: self.reference.clone(),
            confirmed_by: self.confirmed_by.clone(),
            confirmed_at: self.confirmed_at,
            documents: self.documents.clone(),
        }
    }
}

async fn confirmations(
    connection: &mut PgConnection,
    workspace: &str,
    hires: &[i64],
) -> Result<HashMap<(i64, String), ConfirmationRow>, AppError> {
    let rows = sqlx::query_as::<_, ConfirmationRow>(concat!(
        "SELECT confirmation.id, confirmation.new_hire_id,
                COALESCE(confirmation.recorded_step, 'step:' || confirmation.step_id) AS step_key,
                confirmation.completed_on, confirmation.reference,
                ",
        person_sql!(
            "confirmation.workspace_id",
            "confirmation.confirmed_by_member_id"
        ),
        " AS confirmed_by, confirmation.confirmed_at,
                COALESCE((
                    SELECT jsonb_agg(jsonb_build_object('id', document.id::text, 'title', document.title)
                                     ORDER BY document.id)
                    FROM new_hire_confirmation_documents link
                    JOIN evidence_documents document
                      ON (document.workspace_id, document.id) = (link.workspace_id, link.document_id)
                    WHERE (link.workspace_id, link.confirmation_id)
                        = (confirmation.workspace_id, confirmation.id)
                ), '[]'::jsonb) AS documents
         FROM new_hire_confirmations confirmation
         WHERE confirmation.workspace_id = $1
           AND confirmation.new_hire_id = ANY($2)
           AND confirmation.withdrawn_at IS NULL"
    ))
    .bind(workspace)
    .bind(hires)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|row| ((row.new_hire_id, row.step_key.clone()), row))
        .collect())
}

#[derive(FromRow)]
struct SampleRow {
    new_hire_id: i64,
    engagement_id: String,
    engagement_title: String,
    sampled_at: DateTime<Utc>,
}

/// The audit engagements whose "people who joined" population sampled each hire. A population row
/// names the person and the first day the People register gives them.
async fn samples(
    connection: &mut PgConnection,
    workspace: &str,
    hires: &[i64],
) -> Result<Vec<SampleRow>, AppError> {
    sqlx::query_as::<_, SampleRow>(
        "SELECT hire.id AS new_hire_id, engagement.id AS engagement_id,
                engagement.title AS engagement_title, min(draw.drawn_at) AS sampled_at
         FROM new_hires hire
         JOIN audit_engagement_population_rows item
           ON item.workspace_id = hire.workspace_id
          AND item.item_key = 'person:' || hire.person_id
         JOIN audit_engagement_populations population
           ON (population.workspace_id, population.id) = (item.workspace_id, item.population_id)
          AND population.kind = 'people_joined'
          AND abs((item.facts->>'date')::date - hire.start_on) <= $3
         JOIN audit_engagement_population_samples sample
           ON (sample.workspace_id, sample.population_id, sample.ordinal)
            = (item.workspace_id, item.population_id, item.ordinal)
         JOIN audit_engagement_population_draws draw
           ON (draw.workspace_id, draw.id) = (sample.workspace_id, sample.draw_id)
         JOIN audit_engagements engagement
           ON (engagement.workspace_id, engagement.id)
            = (population.workspace_id, population.engagement_id)
         WHERE hire.workspace_id = $1 AND hire.id = ANY($2)
         GROUP BY hire.id, engagement.id, engagement.title
         ORDER BY min(draw.drawn_at), engagement.id",
    )
    .bind(workspace)
    .bind(hires)
    .bind(SAMPLE_START_TOLERANCE_DAYS)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Everything a set of checklists is built from.
struct Evidence {
    today: NaiveDate,
    recorded: Vec<NewHireRecordedStep>,
    team: Vec<TeamStepRow>,
    live: HashMap<(i64, NewHireStepKey), Live>,
    results: HashMap<(i64, NewHireStepKey), ResultRow>,
    confirmations: HashMap<(i64, String), ConfirmationRow>,
    samples: Vec<SampleRow>,
}

/// What the device managers say about each person's devices.
struct DeviceEvidence {
    connected: bool,
    complete: bool,
    /// By directory person: the standing of each device, its description and when it was read.
    by_person: HashMap<i64, Vec<(DeviceStanding, String, NaiveDate)>>,
}

async fn device_evidence(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<DeviceEvidence, AppError> {
    let owners = devices::people_by_digest(&mut *connection, workspace).await?;
    let (devices, sources) = devices::read_devices(connection, workspace, &owners).await?;
    let read_on: BTreeMap<&str, NaiveDate> = sources
        .iter()
        .map(|source| (source.provider.as_str(), source.as_of.date_naive()))
        .collect();
    let mut by_person: HashMap<i64, Vec<(DeviceStanding, String, NaiveDate)>> = HashMap::new();
    for (device, _) in &devices {
        let Some(person) = device
            .owner
            .as_ref()
            .and_then(|owner| owner.id.parse::<i64>().ok())
        else {
            continue;
        };
        let Some(read_on) = read_on.get(device.provider.as_str()) else {
            continue;
        };
        let name = device.name.as_deref().unwrap_or(&device.device_id);
        let detail = format!("{name} ({})", device.source)
            .chars()
            .take(DETAIL_MAX)
            .collect();
        by_person
            .entry(person)
            .or_default()
            .push((device.standing, detail, *read_on));
    }
    Ok(DeviceEvidence {
        connected: !sources.is_empty(),
        complete: sources.iter().all(|source| source.complete),
        by_person,
    })
}

fn device(evidence: &DeviceEvidence, person: i64, deadline: NaiveDate) -> Live {
    let assigned = evidence
        .by_person
        .get(&person)
        .map(Vec::as_slice)
        .unwrap_or_default();
    if let Some((_, detail, read_on)) = assigned
        .iter()
        .find(|(standing, ..)| *standing == DeviceStanding::Meets)
    {
        return Live {
            evidence: NewHireEvidence::Recorded,
            completed: Some((*read_on, *read_on <= deadline)),
            deadline_on: deadline,
            done: 1,
            total: 1,
            detail: Some(detail.clone()),
            training_completion_ids: Vec::new(),
        };
    }
    let attention = assigned
        .iter()
        .find(|(standing, ..)| *standing == DeviceStanding::Attention);
    let reason = if !evidence.connected {
        NewHireEvidence::NotSetUp
    } else if attention.is_some() {
        NewHireEvidence::NeedsAttention
    } else if !evidence.complete {
        NewHireEvidence::Unreadable
    } else {
        NewHireEvidence::NotRecorded
    };
    Live {
        detail: attention
            .or(assigned.first())
            .map(|(_, detail, _)| detail.clone()),
        ..Live::missing(reason, deadline, 1)
    }
}

fn screening(row: Option<&ScreeningRow>, available: bool, deadline: NaiveDate) -> Live {
    match row {
        Some(row) if row.status == "completed" => match row.completed_on {
            Some(day) => Live {
                evidence: NewHireEvidence::Recorded,
                completed: Some((day, day <= deadline)),
                deadline_on: deadline,
                done: 1,
                total: 1,
                detail: None,
                training_completion_ids: Vec::new(),
            },
            None => Live::missing(NewHireEvidence::Pending, deadline, 1),
        },
        Some(_) => Live::missing(NewHireEvidence::Pending, deadline, 1),
        None if available => Live::missing(NewHireEvidence::NotRecorded, deadline, 1),
        None => Live::missing(NewHireEvidence::NotSetUp, deadline, 1),
    }
}

/// What a connected training tool lists for a person, as what was asked of them. A completion
/// without a day proves nothing.
fn tool_training(
    new_hire: i64,
    due_on: NaiveDate,
    status: TrainingStatus,
    completed_on: Option<NaiveDate>,
    today: NaiveDate,
) -> Option<AskedRow> {
    if status == TrainingStatus::Cancelled {
        return None;
    }
    Some(AskedRow {
        subject_id: new_hire,
        due_on: if status == TrainingStatus::PastDue {
            // The tool says it is late and not by when.
            due_on.min(today.pred_opt().unwrap_or(today))
        } else {
            due_on
        },
        done_on: completed_on.filter(|_| status == TrainingStatus::Completed),
        completion_id: None,
    })
}

async fn evidence(
    connection: &mut PgConnection,
    workspace: &str,
    rows: &[HireRow],
) -> Result<Evidence, AppError> {
    let today = today_utc(&mut *connection).await?;
    let ids: Vec<i64> = rows.iter().map(|row| row.id).collect();
    let people: Vec<i64> = rows.iter().map(|row| row.person_id).collect();
    let devices = device_evidence(&mut *connection, workspace).await?;
    let recorded = recorded_steps(&mut *connection, workspace, devices.connected).await?;
    let team = team_steps(&mut *connection, workspace).await?;
    let results = results(&mut *connection, workspace, &ids).await?;
    let confirmations = confirmations(&mut *connection, workspace, &ids).await?;
    let samples = samples(&mut *connection, workspace, &ids).await?;
    let mut policies_of: HashMap<i64, Vec<AskedRow>> = HashMap::new();
    for row in policies(&mut *connection, workspace, &people).await? {
        policies_of.entry(row.subject_id).or_default().push(row);
    }
    let mut trainings_of: HashMap<i64, Vec<AskedRow>> = HashMap::new();
    for row in trainings(&mut *connection, workspace, rows).await? {
        trainings_of.entry(row.subject_id).or_default().push(row);
    }
    let tools = training_matches(&mut *connection, workspace).await?;
    let tools_complete = tools
        .collections
        .iter()
        .all(|collection| collection.complete);
    let screenings: HashMap<i64, ScreeningRow> = screenings(&mut *connection, workspace, &people)
        .await?
        .into_iter()
        .map(|row| (row.person_id, row))
        .collect();

    let mut live = HashMap::new();
    for row in rows {
        let unassigned = deadline_on(row.start_on, FIRST_WEEKS_DAYS);
        for step in &recorded {
            let due = step
                .due_offset_days
                .map_or(unassigned, |days| deadline_on(row.start_on, days));
            let found = match step.kind {
                NewHireStepKind::Policies => asked(
                    policies_of.get(&row.person_id).into_iter().flatten(),
                    unassigned,
                ),
                NewHireStepKind::Trainings => {
                    let listed: Vec<AskedRow> = tools
                        .by_person
                        .get(&row.person_id)
                        .into_iter()
                        .flatten()
                        .filter_map(|course| {
                            tool_training(
                                row.id,
                                unassigned,
                                course.status,
                                course.completed_on,
                                today,
                            )
                        })
                        .collect();
                    let found = asked(
                        trainings_of
                            .get(&row.id)
                            .into_iter()
                            .flatten()
                            .chain(&listed),
                        unassigned,
                    );
                    if tools_complete || (found.completed.is_none() && found.total > 0) {
                        found
                    } else {
                        // The tool may hold a course this person has not done.
                        Live {
                            evidence: NewHireEvidence::Unreadable,
                            completed: None,
                            ..found
                        }
                    }
                }
                NewHireStepKind::Screening => {
                    screening(screenings.get(&row.person_id), step.available, due)
                }
                NewHireStepKind::Device => device(&devices, row.person_id, due),
                NewHireStepKind::Team => continue,
            };
            live.insert((row.id, step.kind.as_str()), found);
        }
    }
    Ok(Evidence {
        today,
        recorded,
        team,
        live,
        results,
        confirmations,
        samples,
    })
}

fn step_state(
    completed: Option<bool>,
    deadline: NaiveDate,
    today: NaiveDate,
    left: bool,
) -> NewHireStepState {
    match completed {
        Some(true) => NewHireStepState::OnTime,
        Some(false) => NewHireStepState::Late,
        None if left => NewHireStepState::LeftOpen,
        None if today > deadline => NewHireStepState::Overdue,
        None => NewHireStepState::Open,
    }
}

/// One recorded step of one person, or `None` when it is not tracked and nothing was ever
/// recorded for it.
fn recorded_step(
    evidence: &Evidence,
    row: &HireRow,
    step: &NewHireRecordedStep,
) -> Option<NewHireStep> {
    let key = step.kind.as_str();
    let live = evidence.live.get(&(row.id, key))?;
    let result = evidence.results.get(&(row.id, key));
    let confirmation = evidence.confirmations.get(&(row.id, key.to_owned()));
    if !step.tracked && result.is_none() && confirmation.is_none() {
        return None;
    }
    let mut item = NewHireStep {
        key: key.to_owned(),
        kind: step.kind,
        name: step.kind.label().to_owned(),
        owner: step.owner.clone(),
        owner_eligible: step.owner_eligible,
        deadline_on: live.deadline_on,
        state: NewHireStepState::Open,
        evidence: live.evidence,
        completed_on: None,
        done: live.done,
        total: live.total,
        detail: live.detail.clone(),
        confirmable: false,
        evidence_required: true,
        confirmation: confirmation.map(ConfirmationRow::view),
    };
    let standing =
        result.filter(|_| row.settled(evidence.today) || !step.tracked || !live.readable());
    let mut completed = live.completed;
    if let Some(result) = standing {
        completed = Some((result.completed_on, result.on_time));
        item.deadline_on = result.deadline_on;
        item.evidence = NewHireEvidence::Recorded;
        item.done = i64::from(result.total);
        item.total = i64::from(result.total);
        item.detail.clone_from(&result.detail);
    } else if step.kind == NewHireStepKind::Device
        && let (Some((day, _)), Some(result)) = (completed, result)
    {
        // The device was set up when it was first seen, not at the latest read.
        let first = day.min(result.completed_on);
        completed = Some((first, first <= item.deadline_on));
    }
    if let Some(confirmation) = confirmation
        && completed.is_none_or(|(day, _)| confirmation.completed_on < day)
    {
        completed = Some((
            confirmation.completed_on,
            confirmation.completed_on <= item.deadline_on,
        ));
        item.evidence = NewHireEvidence::Confirmed;
        item.done = item.total;
    }
    if completed.is_none()
        && row.excluded
        && matches!(
            step.kind,
            NewHireStepKind::Policies | NewHireStepKind::Trainings
        )
    {
        item.state = NewHireStepState::NotRequired;
        item.evidence = NewHireEvidence::Excluded;
        return Some(item);
    }
    item.completed_on = completed.map(|(day, _)| day);
    item.state = step_state(
        completed.map(|(_, on_time)| on_time),
        item.deadline_on,
        evidence.today,
        row.left_on.is_some(),
    );
    item.confirmable = step.kind.confirmable() && !item.state.is_done();
    Some(item)
}

fn team_step(evidence: &Evidence, row: &HireRow, step: &TeamStepRow) -> Option<NewHireStep> {
    let key = format!("step:{}", step.id);
    let confirmation = evidence.confirmations.get(&(row.id, key.clone()));
    if !step.applies(row) && confirmation.is_none() {
        return None;
    }
    let deadline = deadline_on(row.start_on, step.due_offset_days);
    let completed_on = confirmation.map(|row| row.completed_on);
    let state = step_state(
        completed_on.map(|day| day <= deadline),
        deadline,
        evidence.today,
        row.left_on.is_some(),
    );
    Some(NewHireStep {
        key,
        kind: NewHireStepKind::Team,
        name: step.name.clone(),
        owner: Some(step.owner.clone()),
        owner_eligible: Some(step.owner_eligible),
        deadline_on: deadline,
        state,
        evidence: if confirmation.is_some() {
            NewHireEvidence::Confirmed
        } else {
            NewHireEvidence::NotRecorded
        },
        completed_on,
        done: i64::from(confirmation.is_some()),
        total: 1,
        detail: None,
        confirmable: !state.is_done(),
        evidence_required: step.evidence_required,
        confirmation: confirmation.map(ConfirmationRow::view),
    })
}

/// Where a whole checklist stands. One without a step is not complete: nothing was asked.
fn record_state(steps: &[NewHireStep]) -> NewHireState {
    let any = |state: NewHireStepState| steps.iter().any(|step| step.state == state);
    if any(NewHireStepState::LeftOpen) {
        NewHireState::Left
    } else if any(NewHireStepState::Overdue) {
        NewHireState::Overdue
    } else if any(NewHireStepState::Open) || !steps.iter().any(|step| step.state.is_done()) {
        NewHireState::InProgress
    } else if any(NewHireStepState::Late) {
        NewHireState::CompletedLate
    } else {
        NewHireState::Completed
    }
}

fn build(evidence: &Evidence, row: &HireRow) -> NewHireRecord {
    let steps: Vec<NewHireStep> = evidence
        .recorded
        .iter()
        .filter_map(|step| recorded_step(evidence, row, step))
        .chain(
            evidence
                .team
                .iter()
                .filter_map(|step| team_step(evidence, row, step)),
        )
        .collect();
    let state = match record_state(&steps) {
        // Nothing was tracked for someone who has left since.
        NewHireState::InProgress if row.left_on.is_some() => NewHireState::Left,
        state => state,
    };
    NewHireRecord {
        id: row.id.to_string(),
        person: NewHirePerson {
            id: row.person_id.to_string(),
            display_name: row.display_name.clone(),
            email: row.email.clone(),
            department: row.department.clone(),
        },
        start_on: row.start_on,
        added_by: row.added_by.clone(),
        recorded_at: row.recorded_at,
        left_on: row.left_on,
        state,
        done: steps.iter().filter(|step| step.state.is_done()).count() as i64,
        total: steps
            .iter()
            .filter(|step| step.state != NewHireStepState::NotRequired)
            .count() as i64,
        next_due_on: steps
            .iter()
            .filter(|step| step.state.is_unfinished())
            .map(|step| step.deadline_on)
            .min(),
        steps,
        samples: evidence
            .samples
            .iter()
            .filter(|sample| sample.new_hire_id == row.id)
            .map(|sample| OffboardingSample {
                engagement_id: sample.engagement_id.clone(),
                engagement_title: sample.engagement_title.clone(),
                sampled_at: sample.sampled_at,
            })
            .collect(),
    }
}

/// Keeps what the live records say about the recorded steps of everyone still in their first
/// weeks, and the first time a later one is seen done.
async fn keep_results(
    connection: &mut PgConnection,
    workspace: &str,
    evidence: &Evidence,
    rows: &[HireRow],
) -> Result<(), AppError> {
    for row in rows {
        for step in evidence.recorded.iter().filter(|step| step.tracked) {
            let key = step.kind.as_str();
            let Some(live) = evidence.live.get(&(row.id, key)) else {
                continue;
            };
            let known = evidence.results.get(&(row.id, key));
            if known.is_some() && row.settled(evidence.today) {
                continue;
            }
            let Some((completed_on, on_time)) = live.completed else {
                if live.readable() {
                    sqlx::query(
                        "DELETE FROM new_hire_step_results
                         WHERE workspace_id = $1 AND new_hire_id = $2 AND step = $3",
                    )
                    .bind(workspace)
                    .bind(row.id)
                    .bind(key)
                    .execute(&mut *connection)
                    .await
                    .map_err(errors::database_unavailable)?;
                }
                continue;
            };
            let (completed_on, on_time) = match known {
                Some(first) if step.kind == NewHireStepKind::Device => {
                    let day = completed_on.min(first.completed_on);
                    (day, day <= live.deadline_on)
                }
                _ => (completed_on, on_time),
            };
            sqlx::query(
                "INSERT INTO new_hire_step_results
                     (workspace_id, new_hire_id, step, completed_on, deadline_on, on_time, total,
                      detail, training_completion_ids)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                 ON CONFLICT (workspace_id, new_hire_id, step) DO UPDATE
                 SET completed_on = EXCLUDED.completed_on, deadline_on = EXCLUDED.deadline_on,
                     on_time = EXCLUDED.on_time, total = EXCLUDED.total, detail = EXCLUDED.detail,
                     training_completion_ids = EXCLUDED.training_completion_ids,
                     seen_at = statement_timestamp()",
            )
            .bind(workspace)
            .bind(row.id)
            .bind(key)
            .bind(completed_on)
            .bind(live.deadline_on)
            .bind(on_time)
            .bind(i32::try_from(live.total).unwrap_or(i32::MAX))
            .bind(&live.detail)
            .bind(&live.training_completion_ids)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
        }
    }
    Ok(())
}

/// Whether an unfinished step belongs in the work queue. A policy or training asked of the person
/// is already there as their own work.
fn is_team_work(step: &NewHireStep) -> bool {
    step.state.is_unfinished()
        && (step.kind.confirmable() || step.evidence == NewHireEvidence::NothingAssigned)
}

/// Brings the open steps of these people in line with their checklists, and announces each step
/// that has just become overdue: to its owner while they may still own it, else to program
/// management, one notice per person. A notice is sent once: its dedupe key outlives the row.
async fn sync_open_steps(
    connection: &mut PgConnection,
    workspace: &str,
    today: NaiveDate,
    records: &[NewHireRecord],
) -> Result<(), AppError> {
    let mut hires = Vec::new();
    let (mut ids, mut keys, mut names, mut owners, mut deadlines) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for record in records {
        let Ok(hire) = record.id.parse::<i64>() else {
            continue;
        };
        hires.push(hire);
        for step in record.steps.iter().filter(|step| is_team_work(step)) {
            ids.push(hire);
            keys.push(step.key.clone());
            names.push(step.name.clone());
            owners.push(
                step.owner
                    .as_ref()
                    .filter(|_| step.owner_eligible == Some(true))
                    .map(|owner| owner.id.clone()),
            );
            deadlines.push(step.deadline_on);
        }
    }
    if hires.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "DELETE FROM new_hire_open_steps step
         WHERE step.workspace_id = $1 AND step.new_hire_id = ANY($2)
           AND NOT EXISTS (
               SELECT 1 FROM unnest($3::bigint[], $4::text[]) AS kept(new_hire_id, step_key)
               WHERE (kept.new_hire_id, kept.step_key) = (step.new_hire_id, step.step_key)
           )",
    )
    .bind(workspace)
    .bind(&hires)
    .bind(&ids)
    .bind(&keys)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(
        "INSERT INTO new_hire_open_steps
             (workspace_id, new_hire_id, step_key, step_name, owner_member_id, deadline_on)
         SELECT $1, row.new_hire_id, row.step_key, row.step_name, row.owner_member_id, row.deadline_on
         FROM unnest($2::bigint[], $3::text[], $4::text[], $5::text[], $6::date[])
              AS row(new_hire_id, step_key, step_name, owner_member_id, deadline_on)
         ON CONFLICT (workspace_id, new_hire_id, step_key) DO UPDATE
             SET step_name = EXCLUDED.step_name, owner_member_id = EXCLUDED.owner_member_id,
                 deadline_on = EXCLUDED.deadline_on",
    )
    .bind(workspace)
    .bind(&ids)
    .bind(&keys)
    .bind(&names)
    .bind(&owners)
    .bind(&deadlines)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    // The demo workspace sends no notifications.
    if workspace == "demo" {
        return Ok(());
    }
    let due: Vec<(i64, String, String, Option<String>, NaiveDate)> = sqlx::query_as(
        "UPDATE new_hire_open_steps SET announced_at = statement_timestamp()
         WHERE workspace_id = $1 AND new_hire_id = ANY($2)
           AND announced_at IS NULL AND deadline_on < $3
         RETURNING new_hire_id, step_key, step_name, owner_member_id, deadline_on",
    )
    .bind(workspace)
    .bind(&hires)
    .bind(today)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let announce_from = today
        .checked_sub_days(Days::new(ANNOUNCE_WITHIN_DAYS))
        .unwrap_or(NaiveDate::MIN);
    let mut unowned: BTreeMap<i64, String> = BTreeMap::new();
    let mut notices = Vec::new();
    for (hire, key, name, owner, deadline) in due {
        if deadline < announce_from {
            continue;
        }
        match owner {
            Some(owner) => notices.push((hire, key, Some(name), RecipientScope::members([owner]))),
            None => {
                let first = unowned.entry(hire).or_insert_with(|| key.clone());
                if key < *first {
                    *first = key;
                }
            }
        }
    }
    notices.extend(unowned.into_iter().map(|(hire, key)| {
        (
            hire,
            format!("team:{key}"),
            None,
            RecipientScope::capability(Capability::ProgramManagement),
        )
    }));
    for (hire, key, step, recipients) in notices {
        let id = hire.to_string();
        let Some(record) = records.iter().find(|record| record.id == id) else {
            continue;
        };
        let title: String = match step {
            Some(step) => format!("{}: {step}", record.person.display_name),
            None => record.person.display_name.clone(),
        }
        .chars()
        .take(TITLE_MAX)
        .collect();
        let event = NewNotificationEvent::new(
            workspace,
            NotificationEventKind::NewHireOverdue,
            format!("new-hire-overdue:{hire}:{key}"),
            NotificationTarget::new(
                "new_hire",
                id.clone(),
                title,
                format!("/people?tab=new-hires&peek={id}"),
            ),
            recipients,
        );
        notification_events::emit_in_connection(&mut *connection, event)
            .await
            .map_err(errors::database_unavailable)?;
    }
    Ok(())
}

/// Builds the checklists of these people and keeps what follows from them.
async fn settle(
    connection: &mut PgConnection,
    workspace: &str,
    rows: &[HireRow],
) -> Result<(Evidence, Vec<NewHireRecord>), AppError> {
    let evidence = evidence(&mut *connection, workspace, rows).await?;
    let records: Vec<NewHireRecord> = rows.iter().map(|row| build(&evidence, row)).collect();
    keep_results(&mut *connection, workspace, &evidence, rows).await?;
    sync_open_steps(connection, workspace, evidence.today, &records).await?;
    Ok((evidence, records))
}

/// Finds new hires and brings every checklist of a workspace up to date. It locks the records
/// before it reads them, as a confirmation does, so the two take turns.
async fn refresh(connection: &mut PgConnection, workspace: &str) -> Result<Evidence, AppError> {
    find_new_hires(&mut *connection, workspace).await?;
    sqlx::query(
        "SELECT 1 FROM new_hires
         WHERE workspace_id = $1 AND dismissed_at IS NULL ORDER BY id FOR NO KEY UPDATE",
    )
    .bind(workspace)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let rows = hires(&mut *connection, workspace, None, None).await?;
    Ok(settle(connection, workspace, &rows).await?.0)
}

/// Keeps the checklists of every workspace up to date, every ten minutes: an acknowledgement, a
/// connector read or the passing of a day changes one without any request here.
pub async fn run_new_hire_sweep(pool: PgPool) {
    let mut tick = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        tick.tick().await;
        if let Err(error) = sweep(&pool).await {
            tracing::warn!(code = ?error.code(), "New hire checklists could not be refreshed");
        }
    }
}

/// One pass of [`run_new_hire_sweep`]. A workspace that fails is logged and tried again on the
/// next pass; the others go on.
async fn sweep(pool: &PgPool) -> Result<(), AppError> {
    let workspaces: Vec<String> = sqlx::query_scalar(
        "SELECT workspace_id FROM people_source_first_reads
         UNION SELECT workspace_id FROM new_hires
         ORDER BY workspace_id",
    )
    .fetch_all(pool)
    .await
    .map_err(errors::database_unavailable)?;
    for workspace in workspaces {
        if let Err(error) = sweep_workspace(pool, &workspace).await {
            tracing::warn!(
                workspace,
                code = ?error.code(),
                "New hire checklists of a workspace could not be refreshed"
            );
        }
    }
    Ok(())
}

/// Brings one workspace's checklists up to date.
pub async fn sweep_workspace(pool: &PgPool, workspace: &str) -> Result<(), AppError> {
    let mut tx = pool.begin().await.map_err(errors::database_unavailable)?;
    refresh(&mut tx, workspace).await?;
    tx.commit().await.map_err(errors::database_unavailable)
}

fn matches(filter: Option<NewHireStateFilter>, state: NewHireState) -> bool {
    match filter {
        None => true,
        Some(NewHireStateFilter::Unfinished) => {
            matches!(state, NewHireState::Overdue | NewHireState::InProgress)
        }
        Some(NewHireStateFilter::Overdue) => state == NewHireState::Overdue,
        Some(NewHireStateFilter::Completed) => {
            matches!(state, NewHireState::Completed | NewHireState::CompletedLate)
        }
        Some(NewHireStateFilter::Left) => state == NewHireState::Left,
    }
}

#[utoipa::path(
    get,
    path = "/api/program/new-hires",
    operation_id = "listNewHires",
    params(NewHireQuery),
    responses(
        (status = 200, description = "Up to 50 new hires, overdue ones first, then by start date, newest first, each with their checklist", body = NewHirePage),
        (status = 400, description = "Invalid filter, page or period (new_hire_period_invalid)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "New hires could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<NewHireQuery>, QueryRejection>,
) -> Result<Json<NewHirePage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    period(query.from, query.to, ErrorCode::NewHirePeriodInvalid)?;
    let page = match query.page.as_deref() {
        None => 1,
        Some(raw) => validation::positive_id(raw)?,
    };
    if page > MAX_PAGE {
        return Err(errors::invalid());
    }
    find_new_hires(&mut tx, &member.workspace_id).await?;
    let rows = hires(&mut tx, &member.workspace_id, query.from, query.to).await?;
    let evidence = evidence(&mut tx, &member.workspace_id, &rows).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let all: Vec<NewHireRecord> = rows.iter().map(|row| build(&evidence, row)).collect();
    let mut summary = NewHireSummary {
        new_hires: all.len() as i64,
        ..NewHireSummary::default()
    };
    for record in &all {
        match record.state {
            NewHireState::Overdue => summary.overdue += 1,
            NewHireState::InProgress => summary.in_progress += 1,
            NewHireState::Completed | NewHireState::CompletedLate => summary.completed += 1,
            NewHireState::Left => summary.left += 1,
        }
    }
    let mut matching: Vec<NewHireRecord> = all
        .into_iter()
        .filter(|record| matches(query.state, record.state))
        .collect();
    // Whoever is overdue leads; the sort is stable, so each part stays newest first.
    matching.sort_by_key(|record| record.state != NewHireState::Overdue);
    let total = matching.len() as i64;
    let start = usize::try_from(page - 1)
        .unwrap_or(usize::MAX)
        .saturating_mul(PAGE_SIZE);
    Ok(Json(NewHirePage {
        access: member,
        team_steps: evidence.team.iter().map(TeamStepRow::view).collect(),
        recorded_steps: evidence.recorded,
        records: matching.into_iter().skip(start).take(PAGE_SIZE).collect(),
        total,
        page,
        page_size: PAGE_SIZE as i64,
        summary,
    }))
}

#[utoipa::path(
    get,
    path = "/api/program/new-hires/{id}",
    operation_id = "getNewHire",
    params(("id" = String, Path, description = "New hire ID")),
    responses(
        (status = 200, description = "One new hire with every step of their checklist", body = NewHireResponse),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "New hire unavailable in this scope", body = ApiError),
        (status = 500, description = "New hire could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<NewHireResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let row = hire(&mut tx, &member.workspace_id, id)
        .await?
        .ok_or_else(errors::not_found)?;
    let rows = [row];
    let evidence = evidence(&mut tx, &member.workspace_id, &rows).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(NewHireResponse {
        access: member,
        record: build(&evidence, &rows[0]),
    }))
}

/// Builds one checklist after a change and keeps what follows from it.
async fn settle_one(
    connection: &mut PgConnection,
    workspace: &str,
    row: HireRow,
) -> Result<NewHireRecord, AppError> {
    let (_, mut records) = settle(connection, workspace, std::slice::from_ref(&row)).await?;
    records.pop().ok_or_else(errors::not_found)
}

#[utoipa::path(
    post,
    path = "/api/program/new-hires",
    operation_id = "addNewHire",
    request_body = AddNewHire,
    responses(
        (status = 201, description = "The person is tracked as a new hire from their start date", body = NewHireResponse),
        (status = 400, description = "Invalid person, or a start date before 2000 or more than a year ahead (new_hire_date_invalid)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Person unavailable in this scope, or they no longer work here", body = ApiError),
        (status = 409, description = "The person is already tracked as a new hire (new_hire_already_tracked)", body = ApiError),
        (status = 500, description = "New hire could not be added", body = ApiError)
    )
)]
pub async fn add(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<AddNewHire>, JsonRejection>,
) -> Result<(StatusCode, Json<NewHireResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let person = validation::positive_id(&input.person_id)?;
    let today = today_utc(&mut tx).await?;
    let latest = today
        .checked_add_days(Days::new(MAX_START_AHEAD_DAYS))
        .unwrap_or(NaiveDate::MAX);
    if input.start_on.year() < FIRST_YEAR || input.start_on > latest {
        return Err(errors::invalid_code(ErrorCode::NewHireDateInvalid));
    }
    // The person's row is locked, so two requests cannot both find them untracked.
    sqlx::query(
        "SELECT 1 FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2 AND active FOR NO KEY UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(person)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    // Someone who left since they were last tracked starts again.
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO new_hires (workspace_id, person_id, start_on, added_by_member_id)
         SELECT $1, $2, $3, $4
         WHERE NOT EXISTS (
             SELECT 1 FROM new_hires known
             WHERE known.workspace_id = $1 AND known.person_id = $2 AND known.dismissed_at IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM policy_directory_person_departures departure
                   WHERE (departure.workspace_id, departure.person_id)
                         = (known.workspace_id, known.person_id)
                     AND departure.left_on >= known.start_on AND departure.left_on <= $3
               )
         )
         ON CONFLICT DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(person)
    .bind(input.start_on)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?
    .ok_or_else(|| errors::conflict(ErrorCode::NewHireAlreadyTracked))?;
    let row = hire(&mut tx, &member.workspace_id, id)
        .await?
        .ok_or_else(errors::not_found)?;
    let record = settle_one(&mut tx, &member.workspace_id, row).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(NewHireResponse {
            access: member,
            record,
        }),
    ))
}

/// Locks a new hire for a change and reads them.
async fn lock_hire(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<HireRow, AppError> {
    sqlx::query(
        "SELECT 1 FROM new_hires
         WHERE workspace_id = $1 AND id = $2 AND dismissed_at IS NULL FOR UPDATE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    hire(connection, workspace, id)
        .await?
        .ok_or_else(errors::not_found)
}

#[utoipa::path(
    post,
    path = "/api/program/new-hires/{id}/dismiss",
    operation_id = "dismissNewHire",
    params(("id" = String, Path, description = "New hire ID")),
    request_body = OffboardingActor,
    responses(
        (status = 200, description = "The person is not a new hire. The record is kept with who said so and when, and a source of people does not bring it back", body = NewHireDismissed),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "New hire unavailable in this scope", body = ApiError),
        (status = 500, description = "New hire could not be dismissed", body = ApiError)
    )
)]
pub async fn dismiss(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<OffboardingActor>, JsonRejection>,
) -> Result<Json<NewHireDismissed>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    lock_hire(&mut tx, &member.workspace_id, id).await?;
    sqlx::query(
        "UPDATE new_hires SET dismissed_at = statement_timestamp(), dismissed_by_member_id = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query("DELETE FROM new_hire_open_steps WHERE workspace_id = $1 AND new_hire_id = $2")
        .bind(&member.workspace_id)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(NewHireDismissed {
        access: member,
        id: id.to_string(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/program/new-hires/{id}/confirmations",
    operation_id = "confirmNewHireStep",
    params(("id" = String, Path, description = "New hire ID")),
    request_body = ConfirmNewHireStep,
    responses(
        (status = 201, description = "Step confirmed; the checklist as it stands now", body = NewHireResponse),
        (status = 400, description = "Invalid step or reference, or a day in the future or before 2000 (new_hire_date_invalid)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required, or the new hire confirming their own step (new_hire_self_confirmation)", body = ApiError),
        (status = 404, description = "New hire or step unavailable in this scope", body = ApiError),
        (status = 409, description = "The step is already done (new_hire_already_confirmed)", body = ApiError),
        (status = 500, description = "Step could not be confirmed", body = ApiError)
    )
)]
pub async fn confirm(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ConfirmNewHireStep>, JsonRejection>,
) -> Result<(StatusCode, Json<NewHireResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let today = today_utc(&mut tx).await?;
    if input.completed_on > today || input.completed_on.year() < FIRST_YEAR {
        return Err(errors::invalid_code(ErrorCode::NewHireDateInvalid));
    }
    let row = lock_hire(&mut tx, &member.workspace_id, id).await?;
    if is_person(
        &mut tx,
        &member,
        row.member_id.as_deref(),
        row.email.as_deref(),
    )
    .await?
    {
        return Err(errors::forbidden(ErrorCode::NewHireSelfConfirmation));
    }
    let rows = [row];
    let evidence = evidence(&mut tx, &member.workspace_id, &rows).await?;
    let [row] = rows;
    let step = build(&evidence, &row)
        .steps
        .into_iter()
        .find(|step| step.key == input.step_key && step.kind.confirmable())
        .ok_or_else(errors::not_found)?;
    if !step.confirmable {
        return Err(errors::conflict(ErrorCode::NewHireAlreadyConfirmed));
    }
    let (step_id, recorded_step) = match step.key.strip_prefix("step:") {
        Some(raw) => (Some(validation::positive_id(raw)?), None),
        None => (None, Some(step.key.as_str())),
    };
    let reference = completion_reference(&input.reference, step.evidence_required)?;
    let documents = proof_documents(&mut tx, &member, &input.document_ids).await?;
    let confirmation = sqlx::query_scalar::<_, i64>(
        "INSERT INTO new_hire_confirmations
             (workspace_id, new_hire_id, step_id, recorded_step, evidence_required, completed_on,
              reference, confirmed_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(step_id)
    .bind(recorded_step)
    .bind(step.evidence_required)
    .bind(input.completed_on)
    .bind(&reference)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?
    .ok_or_else(|| errors::conflict(ErrorCode::NewHireAlreadyConfirmed))?;
    if !documents.is_empty() {
        sqlx::query(
            "INSERT INTO new_hire_confirmation_documents (workspace_id, confirmation_id, document_id)
             SELECT $1, $2, unnest($3::bigint[])",
        )
        .bind(&member.workspace_id)
        .bind(confirmation)
        .bind(&documents)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    let record = settle_one(&mut tx, &member.workspace_id, row).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(NewHireResponse {
            access: member,
            record,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/program/new-hires/{id}/confirmations/{confirmation_id}/withdraw",
    operation_id = "withdrawNewHireConfirmation",
    params(
        ("id" = String, Path, description = "New hire ID"),
        ("confirmation_id" = String, Path, description = "Confirmation ID")
    ),
    request_body = OffboardingActor,
    responses(
        (status = 200, description = "Confirmation withdrawn and kept with who withdrew it and when; the checklist as it stands now", body = NewHireResponse),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "New hire or standing confirmation unavailable in this scope", body = ApiError),
        (status = 500, description = "Confirmation could not be withdrawn", body = ApiError)
    )
)]
pub async fn withdraw(
    State(state): State<AppState>,
    Path((id, confirmation)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<OffboardingActor>, JsonRejection>,
) -> Result<Json<NewHireResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let confirmation = validation::positive_id(&confirmation)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let row = lock_hire(&mut tx, &member.workspace_id, id).await?;
    let withdrawn = sqlx::query(
        "UPDATE new_hire_confirmations
         SET withdrawn_at = statement_timestamp(), withdrawn_by_member_id = $4
         WHERE workspace_id = $1 AND new_hire_id = $2 AND id = $3 AND withdrawn_at IS NULL",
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
    let record = settle_one(&mut tx, &member.workspace_id, row).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(NewHireResponse {
        access: member,
        record,
    }))
}

/// Brings every checklist in line with changed steps and answers with the steps.
async fn steps_response(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    member: Member,
) -> Result<NewHireStepsResponse, AppError> {
    let evidence = refresh(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(NewHireStepsResponse {
        access: member,
        team_steps: evidence.team.iter().map(TeamStepRow::view).collect(),
        recorded_steps: evidence.recorded,
    })
}

#[utoipa::path(
    put,
    path = "/api/program/new-hires/recorded-steps/{step}",
    operation_id = "updateNewHireRecordedStep",
    params(("step" = String, Path, description = "`policies`, `trainings`, `screening` or `device`")),
    request_body = UpdateNewHireRecordedStep,
    responses(
        (status = 200, description = "How the step is tracked from now on, for every new hire it was not already done for", body = NewHireStepsResponse),
        (status = 400, description = "Invalid due days, or an owner or due days for policies or trainings", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Step or owner unavailable in this scope", body = ApiError),
        (status = 500, description = "Step could not be saved", body = ApiError)
    )
)]
pub async fn update_recorded_step(
    State(state): State<AppState>,
    Path(step): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateNewHireRecordedStep>, JsonRejection>,
) -> Result<Json<NewHireStepsResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let kind = NewHireStepKind::recorded(&step).ok_or_else(errors::not_found)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    if (!kind.confirmable() && (input.owner_member_id.is_some() || input.due_offset_days.is_some()))
        || input
            .due_offset_days
            .is_some_and(|days| !(0..=MAX_DUE_OFFSET_DAYS).contains(&days))
    {
        return Err(errors::invalid());
    }
    if let Some(owner) = input.owner_member_id.as_deref() {
        access::require_admitted_member(&mut tx, &member.workspace_id, owner, &MANAGE_PROGRAM)
            .await?;
    }
    sqlx::query(
        "INSERT INTO new_hire_recorded_steps
             (workspace_id, step, tracked, owner_member_id, due_offset_days, updated_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (workspace_id, step) DO UPDATE
         SET tracked = EXCLUDED.tracked, owner_member_id = EXCLUDED.owner_member_id,
             due_offset_days = EXCLUDED.due_offset_days,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(kind.as_str())
    .bind(input.tracked)
    .bind(&input.owner_member_id)
    .bind(input.due_offset_days)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    Ok(Json(steps_response(tx, member).await?))
}

#[utoipa::path(
    post,
    path = "/api/program/new-hires/steps",
    operation_id = "createNewHireStep",
    request_body = CreateNewHireStep,
    responses(
        (status = 201, description = "Step added. It applies to people who start on or after `appliesFrom`", body = NewHireStepsResponse),
        (status = 400, description = "Invalid name, due days or first day, or too many active steps (new_hire_step_limit)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Workspace or owner unavailable in this scope", body = ApiError),
        (status = 409, description = "An active step has this name (new_hire_step_name_taken)", body = ApiError),
        (status = 500, description = "Step could not be added", body = ApiError)
    )
)]
pub async fn create_step(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateNewHireStep>, JsonRejection>,
) -> Result<(StatusCode, Json<NewHireStepsResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let name = validation::single_line_text(&input.name, TITLE_MAX).ok_or_else(errors::invalid)?;
    let today = today_utc(&mut tx).await?;
    let applies_from = input.applies_from.unwrap_or(today);
    let latest = today
        .checked_add_days(Days::new(MAX_START_AHEAD_DAYS))
        .unwrap_or(NaiveDate::MAX);
    if !(0..=MAX_DUE_OFFSET_DAYS).contains(&input.due_offset_days)
        || applies_from.year() < FIRST_YEAR
        || applies_from > latest
    {
        return Err(errors::invalid());
    }
    access::require_admitted_member(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        &MANAGE_PROGRAM,
    )
    .await?;
    // One writer at a time per workspace, so the limit and the name stay true.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('new_hire_steps:' || $1, 0))")
        .bind(&member.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let (active, taken): (i64, bool) = sqlx::query_as(
        "SELECT count(*), coalesce(bool_or(lower(name) = lower($2)), false)
         FROM new_hire_steps
         WHERE workspace_id = $1 AND archived_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&name)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if taken {
        return Err(errors::conflict(ErrorCode::NewHireStepNameTaken));
    }
    if active >= MAX_ACTIVE_STEPS {
        return Err(errors::invalid_code(ErrorCode::NewHireStepLimit));
    }
    sqlx::query(
        "INSERT INTO new_hire_steps
             (workspace_id, name, owner_member_id, due_offset_days, evidence_required,
              applies_from, created_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&member.workspace_id)
    .bind(&name)
    .bind(&input.owner_member_id)
    .bind(input.due_offset_days)
    .bind(input.evidence_required)
    .bind(applies_from)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    Ok((StatusCode::CREATED, Json(steps_response(tx, member).await?)))
}

#[utoipa::path(
    put,
    path = "/api/program/new-hires/steps/{id}/owner",
    operation_id = "assignNewHireStep",
    params(("id" = String, Path, description = "Step ID")),
    request_body = AssignNewHireStep,
    responses(
        (status = 200, description = "The step and everything still open on it belong to the new owner", body = NewHireStepsResponse),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Active step or owner unavailable in this scope", body = ApiError),
        (status = 500, description = "Step could not be assigned", body = ApiError)
    )
)]
pub async fn assign_step(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AssignNewHireStep>, JsonRejection>,
) -> Result<Json<NewHireStepsResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    access::require_admitted_member(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        &MANAGE_PROGRAM,
    )
    .await?;
    let assigned = sqlx::query(
        "UPDATE new_hire_steps SET owner_member_id = $3
         WHERE workspace_id = $1 AND id = $2 AND archived_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&input.owner_member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if assigned.rows_affected() == 0 {
        return Err(errors::not_found());
    }
    Ok(Json(steps_response(tx, member).await?))
}

#[utoipa::path(
    post,
    path = "/api/program/new-hires/steps/{id}/archive",
    operation_id = "archiveNewHireStep",
    params(("id" = String, Path, description = "Step ID")),
    request_body = OffboardingActor,
    responses(
        (status = 200, description = "The step does not apply to people who start after today. Whoever started before keeps it", body = NewHireStepsResponse),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Active step unavailable in this scope", body = ApiError),
        (status = 500, description = "Step could not be archived", body = ApiError)
    )
)]
pub async fn archive_step(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<OffboardingActor>, JsonRejection>,
) -> Result<Json<NewHireStepsResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let archived = sqlx::query(
        "UPDATE new_hire_steps
         SET archived_at = statement_timestamp(), archived_by_member_id = $3
         WHERE workspace_id = $1 AND id = $2 AND archived_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if archived.rows_affected() == 0 {
        return Err(errors::not_found());
    }
    Ok(Json(steps_response(tx, member).await?))
}

/// The checklist of the person a sampled row of a "people who joined" population names.
/// `shared_with` names the engagement when the reader is on its audit team: the record then keeps
/// only what that engagement shares, the proof documents it selected and its own sample, and
/// leaves out the person's email.
pub async fn sampled_record(
    connection: &mut PgConnection,
    workspace: &str,
    person_id: i64,
    joined_on: NaiveDate,
    shared_with: Option<&str>,
) -> Result<Option<NewHireRecord>, AppError> {
    let row = sqlx::query_as::<_, HireRow>(sqlx::AssertSqlSafe(format!(
        "{HIRE_SELECT} AND hire.person_id = $2 AND abs(hire.start_on - $3) <= $4
         ORDER BY abs(hire.start_on - $3), hire.id DESC LIMIT 1"
    )))
    .bind(workspace)
    .bind(person_id)
    .bind(joined_on)
    .bind(SAMPLE_START_TOLERANCE_DAYS)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let evidence = evidence(&mut *connection, workspace, std::slice::from_ref(&row)).await?;
    let mut record = build(&evidence, &row);
    if let Some(engagement) = shared_with {
        let selected: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT document_id::text FROM audit_engagement_document_versions
             WHERE workspace_id = $1 AND engagement_id = $2 AND withdrawn_at IS NULL",
        )
        .bind(workspace)
        .bind(engagement)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        record.person.email = None;
        record
            .samples
            .retain(|sample| sample.engagement_id == engagement);
        for step in &mut record.steps {
            step.confirmable = false;
            if let Some(confirmation) = &mut step.confirmation {
                confirmation
                    .documents
                    .retain(|document| selected.contains(&document.id));
            }
        }
    }
    Ok(Some(record))
}

/// SQL predicate: population row `r` of a "people who joined" population names a new hire.
pub fn has_record_sql() -> String {
    format!(
        "EXISTS (
             SELECT 1 FROM new_hires hire
             WHERE hire.workspace_id = r.workspace_id AND hire.dismissed_at IS NULL
               AND 'person:' || hire.person_id = r.item_key
               AND abs((r.facts->>'date')::date - hire.start_on) <= {SAMPLE_START_TOLERANCE_DAYS})"
    )
}

const fn record_state_label(state: NewHireState) -> &'static str {
    match state {
        NewHireState::Overdue => "Overdue",
        NewHireState::InProgress => "In progress",
        NewHireState::CompletedLate => "Completed late",
        NewHireState::Completed => "Completed",
        NewHireState::Left => "Left with steps open",
    }
}

const fn step_state_label(state: NewHireStepState) -> &'static str {
    match state {
        NewHireStepState::Overdue => "Overdue",
        NewHireStepState::Open => "Open",
        NewHireStepState::Late => "Done late",
        NewHireStepState::OnTime => "Done on time",
        NewHireStepState::LeftOpen => "Not done before they left",
        NewHireStepState::NotRequired => "Not required",
    }
}

fn evidence_text(step: &NewHireStep) -> String {
    match step.evidence {
        NewHireEvidence::Recorded => match &step.detail {
            Some(detail) => format!("Recorded: {detail}"),
            None if step.total > 1 => format!("Recorded: {} of {}", step.done, step.total),
            None => "Recorded".to_owned(),
        },
        NewHireEvidence::Confirmed => step.confirmation.as_ref().map_or_else(String::new, |row| {
            let who = if row.confirmed_by.display_name.is_empty() {
                &row.confirmed_by.id
            } else {
                &row.confirmed_by.display_name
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
        }),
        NewHireEvidence::Partial => format!("{} of {} done", step.done, step.total),
        NewHireEvidence::NotRecorded => "Nothing recorded".to_owned(),
        NewHireEvidence::Pending => "Screening pending".to_owned(),
        NewHireEvidence::NeedsAttention => step.detail.as_ref().map_or_else(
            || "Device settings not met".to_owned(),
            |detail| format!("Device settings not met: {detail}"),
        ),
        NewHireEvidence::NothingAssigned => "Nothing assigned to them".to_owned(),
        NewHireEvidence::Unreadable => "The last read of the source was incomplete".to_owned(),
        NewHireEvidence::NotSetUp => "No source connected".to_owned(),
        NewHireEvidence::Excluded => "Excluded from policies and trainings".to_owned(),
    }
}

/// The new hires of a period as CSV, one row per person and step (one row with no step for a
/// person without any), with spreadsheet formula prefixes neutralized.
fn render_csv(records: &[NewHireRecord]) -> Result<Vec<u8>, AppError> {
    let mut writer = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_writer(Vec::new());
    let fail = |_| AppError::internal(ErrorCode::AccessUnavailable);
    writer
        .write_record([
            "New hire",
            "Email",
            "Department",
            "Start date",
            "End date",
            "Checklist state",
            "Step",
            "Step state",
            "Due date",
            "Done on",
            "Evidence",
            "Owner",
        ])
        .map_err(fail)?;
    for record in records {
        let person = [
            csv_safe_cell(&record.person.display_name),
            csv_safe_cell(record.person.email.as_deref().unwrap_or("")),
            csv_safe_cell(record.person.department.as_deref().unwrap_or("")),
            record.start_on.to_string(),
            record
                .left_on
                .map(|day| day.to_string())
                .unwrap_or_default(),
            record_state_label(record.state).to_owned(),
        ];
        if record.steps.is_empty() {
            let mut row = person.to_vec();
            row.extend(["No step applies", "", "", "", "", ""].map(str::to_owned));
            writer.write_record(&row).map_err(fail)?;
        }
        for step in &record.steps {
            let mut row = person.to_vec();
            row.extend([
                csv_safe_cell(&step.name),
                step_state_label(step.state).to_owned(),
                step.deadline_on.to_string(),
                step.completed_on
                    .map(|day| day.to_string())
                    .unwrap_or_default(),
                csv_safe_cell(&evidence_text(step)),
                csv_safe_cell(
                    step.owner
                        .as_ref()
                        .map_or("", |owner| owner.display_name.as_str()),
                ),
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
    path = "/api/program/new-hires/export",
    operation_id = "exportNewHires",
    params(NewHireExportQuery),
    responses(
        (status = 200, description = "Every new hire of the period with each step, its state and its evidence, as CSV", body = String, content_type = "text/csv"),
        (status = 400, description = "Invalid period (new_hire_period_invalid)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "New hires could not be read", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<NewHireExportQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    period(query.from, query.to, ErrorCode::NewHirePeriodInvalid)?;
    find_new_hires(&mut tx, &member.workspace_id).await?;
    let rows = hires(&mut tx, &member.workspace_id, query.from, query.to).await?;
    let evidence = evidence(&mut tx, &member.workspace_id, &rows).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let records: Vec<NewHireRecord> = rows.iter().map(|row| build(&evidence, row)).collect();
    let name = match (query.from, query.to) {
        (Some(from), Some(to)) => format!("new-hires-{from}-to-{to}.csv"),
        (Some(from), None) => format!("new-hires-from-{from}.csv"),
        (None, Some(to)) => format!("new-hires-to-{to}.csv"),
        (None, None) => "new-hires.csv".to_owned(),
    };
    Ok(open_compliance_core::attachment::response(
        "text/csv; charset=utf-8",
        &name,
        render_csv(&records)?,
    ))
}
