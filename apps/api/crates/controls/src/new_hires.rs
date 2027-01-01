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
//! - policies: every policy sent to the person in a round in force is acknowledged, for this start;
//! - trainings: every training assigned to them here is completed, and every course a connected
//!   training tool lists for them;
//! - background screening: the newest screening import has theirs completed on a day, with an
//!   outcome the screening test's settings accept;
//! - device: a device assigned to them has its disk encrypted, and none of theirs does not.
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
//! What a person was asked is kept (`new_hire_checklist_steps`) with the due date they were given.
//! Turning a step off or archiving it closes it where it is open and says who did so and when; a
//! new due date reaches only steps that are open and in time, and it and a corrected start date
//! are listed with the checklist. Dismissing a checklist needs a reason and somebody else, and an
//! audit still opens it.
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

use open_compliance_connectors::hr_roster;
use open_compliance_core::{
    file_turns,
    register_csv_export::{CsvSeparator, RegisterCsv, refuse_more, write_file},
};
use open_compliance_hr::people_joins::{
    parser::{ScreeningRecord, ScreeningStatus},
    rules::{
        ACCEPTED_OUTCOMES, BACKGROUND_CHECK_PARAMETERS, EXEMPT_ROLES_OR_COUNTRIES, MATCH_KEY,
        START_DATE_TOLERANCE_DAYS, ScreeningMatchKey, exempt_from_screening,
    },
};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    capabilities::Capability,
    control_register::policies::audience::ROSTER_REF_PATTERN,
    devices::{self, DeviceStanding},
    errors,
    evidence_documents::{NamesDocuments, names_as_seen_by},
    limits::{EXPORT_ROWS_MAX, TITLE_MAX},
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
    test_settings,
    training_roster::TrainingStatus,
    validation,
};

/// Days after the start date during which the recorded steps follow the live records. It is also
/// the due date of policies and trainings nobody has assigned to the person.
const FIRST_WEEKS_DAYS: i32 = 30;
/// A person who started longer ago than this is no longer found as a new hire.
const FOUND_WITHIN_DAYS: u64 = 90;
/// Days after the start date by which screening is done when neither the checklist nor the
/// background check test has a setting for it.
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
/// How many checklists are read from the records at a time.
const CHECKLIST_BATCH: usize = 500;
/// The longest reason for removing somebody from the list.
const DISMISS_REASON_MAX: usize = 500;
/// Days before the start date from which an acknowledgement counts: policies are often sent to
/// somebody who has signed and not started.
const PREBOARDING_DAYS: i32 = 30;
/// Someone back within this many days never left; later than that they start again.
const RETURN_GAP_DAYS: i32 = 30;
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
    /// Done, and the records do not show whether it was in time.
    Done,
    /// Not done when the person left.
    LeftOpen,
    /// The person is excluded from policies and trainings or exempt from screening, or the step
    /// was removed before it was done.
    NotRequired,
}

impl NewHireStepState {
    const fn is_done(self) -> bool {
        matches!(self, Self::Late | Self::OnTime | Self::Done)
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
    /// The screening is completed with an outcome the workspace does not accept.
    NotAccepted,
    /// The screening is completed, and the workspace has not said which outcomes it accepts.
    OutcomesNotSet,
    /// The screening records do not settle it: the day or the outcome is missing, the day is
    /// ahead, two records differ, or they name people by an ID the directory does not hold.
    NotDecided,
    /// A device is assigned to them and does not meet its settings.
    NeedsAttention,
    /// The policies in force were acknowledged before this start, and not since.
    BeforeStart,
    /// No policy was sent, or no training assigned, to them.
    NothingAssigned,
    /// A connected tool's last read was incomplete, so nothing is decided from it.
    Unreadable,
    /// The step is tracked and the workspace has no record it could read.
    NotSetUp,
    /// The person is excluded from policies and trainings.
    Excluded,
    /// The background check test exempts their role or country.
    Exempt,
    /// The step was turned off or archived before it was done.
    Removed,
}

/// Where a new hire's checklist stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NewHireState {
    /// A step is past its due date.
    Overdue,
    /// A step is open, or no step is tracked.
    InProgress,
    /// Every step is done, at least one after its due date or removed when it was past it.
    CompletedLate,
    /// Every step was done by its due date, or none of them is required.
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
    /// The background check test's tolerance, where screening follows it because the workspace
    /// gave the step no due days of its own.
    #[serde(skip)]
    tolerance: Option<i32>,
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

/// Who took a step off a checklist before it was done: the step was turned off or archived.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHireStepRemoval {
    pub removed_by: PersonRef,
    pub removed_at: DateTime<Utc>,
}

/// A date that was changed after it was given.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHireDateChange {
    /// The step whose due date changed; null for the start date.
    #[schema(required = true)]
    pub step_key: Option<String>,
    pub from_day: NaiveDate,
    pub to_day: NaiveDate,
    /// Null when the source of people corrected it.
    #[schema(required = true)]
    pub changed_by: Option<PersonRef>,
    pub changed_at: DateTime<Utc>,
}

/// Why a person was taken off the list of new hires.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHireDismissal {
    /// Null when the source of people corrected the start to one before it was connected.
    #[schema(required = true)]
    pub dismissed_by: Option<PersonRef>,
    pub dismissed_at: DateTime<Utc>,
    pub reason: String,
}

/// A training the person completed by answering its questions right.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewHireQuestionsPassed {
    /// The training's title.
    pub training: String,
    /// The version of the questions they passed.
    pub question_version: i32,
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
    /// The trainings done by answering their questions right, by title.
    pub questions_passed: Vec<NewHireQuestionsPassed>,
    /// Whether a member can confirm it by hand now.
    pub confirmable: bool,
    /// Whether a confirmation needs a reference.
    pub evidence_required: bool,
    #[schema(required = true)]
    pub confirmation: Option<NewHireConfirmation>,
    #[schema(required = true)]
    pub removal: Option<NewHireStepRemoval>,
}

impl NewHireStep {
    /// Whether it was past its due date when it was removed.
    fn removed_overdue(&self) -> bool {
        self.removal
            .as_ref()
            .is_some_and(|removal| removal.removed_at.date_naive() > self.deadline_on)
    }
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
    /// Whether this checklist is off the list. Its steps are shown as they stood that day.
    pub dismissed: bool,
    /// Why this checklist, or an earlier one of the same start, was taken off the list, oldest
    /// first.
    pub dismissals: Vec<NewHireDismissal>,
    /// The dates changed after they were given, oldest first.
    pub date_changes: Vec<NewHireDateChange>,
}

impl NamesDocuments for NewHireRecord {
    fn document_names(&mut self) -> Vec<&mut Option<String>> {
        self.steps
            .iter_mut()
            .filter_map(|step| step.confirmation.as_mut())
            .flat_map(|confirmation| &mut confirmation.documents)
            .map(|document| &mut document.title)
            .collect()
    }
}

impl NamesPeople for NewHireRecord {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people: Vec<&mut PersonRef> = self.added_by.iter_mut().collect();
        for step in &mut self.steps {
            people.extend(step.owner.as_mut());
            if let Some(confirmation) = &mut step.confirmation {
                people.push(&mut confirmation.confirmed_by);
            }
            if let Some(removal) = &mut step.removal {
                people.push(&mut removal.removed_by);
            }
        }
        people.extend(
            self.dismissals
                .iter_mut()
                .filter_map(|dismissal| dismissal.dismissed_by.as_mut()),
        );
        people.extend(
            self.date_changes
                .iter_mut()
                .filter_map(|change| change.changed_by.as_mut()),
        );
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
    /// What stands between the cells: comma (default) or semicolon.
    #[serde(default)]
    #[param(inline, required = false)]
    pub separator: CsvSeparator,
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
pub struct DismissNewHire {
    pub workspace_id: String,
    pub member_id: String,
    /// Why they are not a new hire, up to 500 characters. An audit that sampled them reads it.
    pub reason: String,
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
    /// The day they were taken off the list.
    dismissed_on: Option<NaiveDate>,
}

impl HireRow {
    /// Whether the last result a recorded step was seen done with now stands.
    fn settled(&self, today: NaiveDate) -> bool {
        self.left_on.is_some()
            || self.dismissed_on.is_some()
            || today > deadline_on(self.start_on, FIRST_WEEKS_DAYS)
    }
}

/// SQL: whether `departure` ended a stay for good: they are still away, or came back later than a
/// gap that a mistaken read or a short break explains. An undone departure ended nothing.
fn left_for_good_sql(departure: &str) -> String {
    format!(
        "({departure}.undone_at IS NULL
          AND ({departure}.rejoined_at IS NULL
               OR {departure}.rejoined_on - {departure}.left_on > {RETURN_GAP_DAYS}))"
    )
}

/// SQL: whether the person of `known` left for good after that start and before the day `start`,
/// which makes `start` another start.
fn left_between_sql(known: &str, start: &str) -> String {
    let for_good = left_for_good_sql("departure");
    format!(
        "EXISTS (
             SELECT 1 FROM policy_directory_person_departures departure
             WHERE (departure.workspace_id, departure.person_id)
                   = ({known}.workspace_id, {known}.person_id)
               AND departure.left_on >= {known}.start_on AND departure.left_on <= {start}
               AND {for_good})"
    )
}

/// SQL: the first day of `person`: the one their source gives, else a day recorded here that is
/// known. Null when neither is.
pub fn known_start_sql(person: &str) -> String {
    format!(
        "COALESCE({person}.source_start_on,
                  CASE WHEN {person}.joined_on_known THEN {person}.joined_on END)"
    )
}

/// SQL: the first day of the person `person`, where one is known. Somebody who came back was here
/// before the first time they left.
pub fn first_day_sql(person: &str) -> String {
    let known = known_start_sql(person);
    format!(
        "(CASE WHEN {known} IS NOT NULL THEN LEAST({known}, (
             SELECT min(departure.left_on) FROM policy_directory_person_departures departure
             WHERE (departure.workspace_id, departure.person_id) = ({person}.workspace_id, {person}.id)
               AND departure.undone_at IS NULL)) END)"
    )
}

/// SQL: whether an account of an address that `person`, who left, shares with `other` is known to have
/// been over before `other` came: it `began` by the last day of `person` and `ended` before the first
/// day of `other` (dates). Whatever is not known leaves it in doubt, and so does a legal hold on `other`.
pub fn before_other_came_sql(began: &str, ended: &str) -> String {
    let first_day = first_day_sql("other");
    format!(
        "(COALESCE({began} <= person.left_on AND {ended} < {first_day}, false) AND {NOT_HELD_OTHER})"
    )
}

/// SQL: whether no open legal hold covers `other`.
pub const NOT_HELD_OTHER: &str = "NOT EXISTS (
         SELECT 1 FROM evidence_legal_holds hold
         WHERE hold.workspace_id = other.workspace_id AND hold.evidence_class = 'people_records'
           AND hold.released_at IS NULL
           AND (hold.record_id IS NULL
                OR hold.record_id IN ('person:' || other.id, 'member:' || other.member_id)))";

/// SQL: new hires of workspace `$1`, dismissed ones too.
fn hire_select() -> String {
    let added_by = person_sql!("hire.workspace_id", "hire.added_by_member_id");
    let for_good = left_for_good_sql("departure");
    format!(
        "SELECT hire.id, hire.person_id, person.member_id, person.display_name, person.email,
                person.department, hire.start_on, hire.recorded_at, {added_by} AS added_by,
                EXISTS (
                    SELECT 1 FROM policy_directory_exclusions exclusion
                    WHERE (exclusion.workspace_id, exclusion.person_id)
                          = (hire.workspace_id, hire.person_id)
                      AND exclusion.policy_id IS NULL AND exclusion.ended_at IS NULL
                ) AS excluded,
                (SELECT departure.left_on FROM policy_directory_person_departures departure
                 WHERE (departure.workspace_id, departure.person_id)
                       = (hire.workspace_id, hire.person_id)
                   -- Someone who withdrew before their first day left before they started.
                   AND (departure.rejoined_at IS NULL OR departure.left_on >= hire.start_on)
                   AND {for_good}
                 ORDER BY departure.left_on, departure.id
                 LIMIT 1) AS left_on,
                (hire.dismissed_at AT TIME ZONE 'UTC')::date AS dismissed_on
         FROM new_hires hire
         JOIN policy_directory_people person
           ON (person.workspace_id, person.id) = (hire.workspace_id, hire.person_id)
         WHERE hire.workspace_id = $1"
    )
}

async fn hires(
    connection: &mut PgConnection,
    workspace: &str,
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
) -> Result<Vec<HireRow>, AppError> {
    sqlx::query_as::<_, HireRow>(sqlx::AssertSqlSafe(format!(
        "{}
           AND hire.dismissed_at IS NULL
           AND ($2::date IS NULL OR hire.start_on >= $2)
           AND ($3::date IS NULL OR hire.start_on <= $3)
         ORDER BY hire.start_on DESC, hire.id DESC",
        hire_select()
    )))
    .bind(workspace)
    .bind(from)
    .bind(to)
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
        "{} AND hire.dismissed_at IS NULL AND hire.id = $2",
        hire_select()
    )))
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Records everyone a source of people lists with a start date after the day it was first read,
/// and within the last 90 days. Someone back after they had left starts on the day they came back.
/// A person already recorded for that start, a dismissed one too, is left alone.
async fn find_new_hires(connection: &mut PgConnection, workspace: &str) -> Result<(), AppError> {
    let today = today_utc(&mut *connection).await?;
    let since = today
        .checked_sub_days(Days::new(FOUND_WITHIN_DAYS))
        .unwrap_or(NaiveDate::MIN);
    correct_start_dates(&mut *connection, workspace).await?;
    let for_good = left_for_good_sql("departure");
    let left_since = left_between_sql("known", "start.day");
    let first_day = known_start_sql("person");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO new_hires (workspace_id, person_id, start_on)
         SELECT person.workspace_id, person.id, start.day
         FROM policy_directory_people person
         JOIN people_source_first_reads source
           ON source.workspace_id = person.workspace_id
          AND source.provider = split_part(person.external_ref, ':', 1)
         CROSS JOIN LATERAL (
             SELECT GREATEST(
                 {first_day},
                 (SELECT max(departure.rejoined_on)
                  FROM policy_directory_person_departures departure
                  WHERE (departure.workspace_id, departure.person_id)
                        = (person.workspace_id, person.id)
                    AND departure.rejoined_at IS NOT NULL AND {for_good})
             ) AS day
         ) start
         LEFT JOIN workspace_members account
           ON (account.workspace_id, account.member_id) = (person.workspace_id, person.member_id)
         WHERE person.workspace_id = $1
           AND person.active
           AND person.external_ref ~ $2
           AND start.day > source.first_read_on
           AND start.day >= $3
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
                 AND NOT {left_since}
           )
         ORDER BY start.day, person.id
         ON CONFLICT DO NOTHING"
    )))
    .bind(workspace)
    .bind(ROSTER_REF_PATTERN)
    .bind(since)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Takes over a start date the source of people corrected, for whoever it listed as a new hire and
/// who never left. The due dates of their steps move with it, and the change is kept. Someone who
/// turns out to have worked here before the source was connected is no new hire: their checklist is
/// dismissed as it stands, and comes back when the source corrects the date again.
async fn correct_start_dates(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), AppError> {
    let first_day = known_start_sql("person");
    // Never left, and no other checklist stands for them.
    let one_start = "hire.workspace_id = $1 AND hire.added_by_member_id IS NULL
               AND person.external_ref ~ $2
               AND NOT EXISTS (
                   SELECT 1 FROM policy_directory_person_departures departure
                   WHERE (departure.workspace_id, departure.person_id)
                         = (person.workspace_id, person.id)
                     AND departure.undone_at IS NULL
               )
               AND NOT EXISTS (
                   SELECT 1 FROM new_hires other
                   WHERE (other.workspace_id, other.person_id) = (hire.workspace_id, hire.person_id)
                     AND other.id <> hire.id AND other.dismissed_at IS NULL
               )";
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH known AS (
             SELECT hire.id
             FROM new_hires hire
             JOIN policy_directory_people person
               ON (person.workspace_id, person.id) = (hire.workspace_id, hire.person_id)
             JOIN people_source_first_reads source
               ON source.workspace_id = person.workspace_id
              AND source.provider = split_part(person.external_ref, ':', 1)
             WHERE {one_start} AND hire.dismissed_at IS NULL
               AND ({first_day} <= source.first_read_on AND hire.start_on > source.first_read_on
                    -- Found under an earlier source, and there before that one too.
                    OR {first_day} < hire.start_on AND {first_day} <= (
                        SELECT min(earliest.first_read_on) FROM people_source_first_reads earliest
                        WHERE earliest.workspace_id = hire.workspace_id))
             FOR NO KEY UPDATE OF hire
         ), closed AS (
             DELETE FROM new_hire_open_steps step USING known
             WHERE step.workspace_id = $1 AND step.new_hire_id = known.id
         )
         UPDATE new_hires hire
         SET dismissed_at = statement_timestamp(), dismissed_reason = $3
         FROM known WHERE hire.workspace_id = $1 AND hire.id = known.id"
    )))
    .bind(workspace)
    .bind(ROSTER_REF_PATTERN)
    .bind(STARTED_BEFORE_REASON)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE new_hires hire SET dismissed_at = NULL, dismissed_reason = NULL
         FROM policy_directory_people person
         JOIN people_source_first_reads source
           ON source.workspace_id = person.workspace_id
          AND source.provider = split_part(person.external_ref, ':', 1)
         WHERE (person.workspace_id, person.id) = (hire.workspace_id, hire.person_id)
           AND {one_start}
           AND hire.dismissed_by_member_id IS NULL AND hire.dismissed_reason = $3
           AND {first_day} > source.first_read_on"
    )))
    .bind(workspace)
    .bind(ROSTER_REF_PATTERN)
    .bind(STARTED_BEFORE_REASON)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH corrected AS (
             SELECT hire.workspace_id, hire.id, hire.start_on AS from_day, {first_day} AS to_day
             FROM new_hires hire
             JOIN policy_directory_people person
               ON (person.workspace_id, person.id) = (hire.workspace_id, hire.person_id)
             WHERE {one_start} AND hire.dismissed_at IS NULL
               AND {first_day} <> hire.start_on
               AND {first_day} >= DATE '2000-01-01'
             FOR NO KEY UPDATE OF hire
         ), moved AS (
             UPDATE new_hires hire SET start_on = corrected.to_day
             FROM corrected
             WHERE (hire.workspace_id, hire.id) = (corrected.workspace_id, corrected.id)
         ), due AS (
             UPDATE new_hire_checklist_steps step
             SET deadline_on = step.deadline_on + (corrected.to_day - corrected.from_day)
             FROM corrected
             WHERE (step.workspace_id, step.new_hire_id) = (corrected.workspace_id, corrected.id)
               AND step.removed_at IS NULL
         )
         INSERT INTO new_hire_date_changes (workspace_id, new_hire_id, from_day, to_day)
         SELECT workspace_id, id, from_day, to_day FROM corrected"
    )))
    .bind(workspace)
    .bind(ROSTER_REF_PATTERN)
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
    /// Until it is archived it applies to people who start from its first day. Whoever was asked
    /// for it before keeps it (`new_hire_checklist_steps`).
    fn applies(&self, hire: &HireRow) -> bool {
        self.archived_at.is_none()
            && hire.dismissed_on.is_none()
            && hire.start_on >= self.applies_from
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

/// Days after the start date by which the background check test wants the screening done, once the
/// workspace has said so.
async fn screening_tolerance(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<i32>, AppError> {
    let settings = test_settings::resolve(connection, workspace, &BACKGROUND_CHECK_PARAMETERS)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(settings
        .days(START_DATE_TOLERANCE_DAYS.key)
        .map(|days| i32::from(days).min(MAX_DUE_OFFSET_DAYS)))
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
                          = COALESCE(connector.connection_generation, 0)
                      AND NOT connector_source_gone(snapshot.workspace_id, snapshot.provider,
                                                    snapshot.as_of, statement_timestamp())),
                EXISTS (SELECT 1 FROM people_joins_screening_imports WHERE workspace_id = $1)",
    )
    .bind(workspace)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let tolerance = screening_tolerance(&mut *connection, workspace).await?;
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
                    .or(tolerance.filter(|_| kind == NewHireStepKind::Screening))
                    .or(kind.default_due_days()),
                tolerance: tolerance.filter(|_| {
                    kind == NewHireStepKind::Screening
                        && row.is_none_or(|row| row.due_offset_days.is_none())
                }),
            }
        })
        .collect())
}

/// What the live records say about one recorded step of one person.
#[derive(Clone, Debug)]
struct Live {
    evidence: NewHireEvidence,
    /// The day everything was done and whether all of it was in time, when that is known.
    completed: Option<(NaiveDate, Option<bool>)>,
    /// The earliest due date still missed or ahead, or the latest one once all are done.
    deadline_on: NaiveDate,
    done: i64,
    total: i64,
    detail: Option<String>,
    training_completion_ids: Vec<i64>,
    /// The day a complete read showed no device of theirs that meets its settings.
    missing_on: Option<NaiveDate>,
    /// Whether the screening test exempts them; `None` when that cannot be told.
    exempt: Option<bool>,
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
            missing_on: None,
            exempt: None,
        }
    }

    /// Whether the records say anything against an earlier result. Records that could not be read
    /// do not, and neither does a policy or training that is no longer asked of anyone.
    const fn readable(&self) -> bool {
        !matches!(
            self.evidence,
            NewHireEvidence::Unreadable
                | NewHireEvidence::NotSetUp
                | NewHireEvidence::NothingAssigned
        )
    }
}

/// One policy or training asked of a person.
#[derive(FromRow)]
struct AskedRow {
    /// The new hire it was asked of.
    subject_id: i64,
    due_on: NaiveDate,
    /// The day it was done.
    done_on: Option<NaiveDate>,
    completion_id: Option<i64>,
    /// It was done, too long before this start to count.
    before_start: bool,
}

/// Every policy sent to these people in a round in force. An acknowledgement counts for the round
/// it was given in, from 30 days before the start date and after any earlier stay: one of an
/// earlier version, or from an earlier job here, does not.
async fn policies(
    connection: &mut PgConnection,
    workspace: &str,
    rows: &[HireRow],
) -> Result<Vec<AskedRow>, AppError> {
    let ids: Vec<i64> = rows.iter().map(|row| row.id).collect();
    let people: Vec<i64> = rows.iter().map(|row| row.person_id).collect();
    let starts: Vec<NaiveDate> = rows.iter().map(|row| row.start_on).collect();
    let for_good = left_for_good_sql("departure");
    sqlx::query_as::<_, AskedRow>(sqlx::AssertSqlSafe(format!(
        "SELECT asked.subject_id, asked.due_on,
                CASE WHEN asked.acknowledged_on >= asked.counts_from
                     THEN asked.acknowledged_on END AS done_on,
                NULL::bigint AS completion_id,
                COALESCE(asked.acknowledged_on < asked.counts_from, false) AS before_start
         FROM (
             SELECT hire.id AS subject_id, recipient.due_on,
                    (recipient.acknowledged_at AT TIME ZONE 'UTC')::date AS acknowledged_on,
                    GREATEST(hire.start_on - $5, (
                        SELECT max(departure.left_on) + 1
                        FROM policy_directory_person_departures departure
                        WHERE departure.workspace_id = $1 AND departure.person_id = hire.person_id
                          AND departure.left_on < hire.start_on AND {for_good}
                    )) AS counts_from
             FROM unnest($2::bigint[], $3::bigint[], $4::date[]) AS hire(id, person_id, start_on)
             JOIN policy_distribution_recipients recipient
               ON recipient.workspace_id = $1 AND recipient.person_id = hire.person_id
             JOIN policy_distribution_active_rounds round
               ON (round.workspace_id, round.round_id)
                  = (recipient.workspace_id, recipient.round_id)
             WHERE recipient.closed_state IS NULL OR recipient.acknowledged_at IS NOT NULL
         ) asked"
    )))
    .bind(workspace)
    .bind(&ids)
    .bind(&people)
    .bind(&starts)
    .bind(PREBOARDING_DAYS)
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
                completion.completed_on AS done_on, completion.id AS completion_id,
                false AS before_start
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
    } else if rows
        .iter()
        .all(|row| row.done_on.is_some() || row.before_start)
    {
        // What is left was acknowledged for an earlier start and is not asked again.
        NewHireEvidence::BeforeStart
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
                Some(
                    rows.iter()
                        .all(|row| row.done_on.is_some_and(|day| day <= row.due_on)),
                ),
            )),
            _ => None,
        },
        deadline_on: next_due.or(latest_due).unwrap_or(unassigned_deadline),
        done: done.len() as i64,
        total,
        detail: None,
        training_completion_ids: rows.iter().filter_map(|row| row.completion_id).collect(),
        missing_on: None,
        exempt: None,
    }
}

/// What the newest screening import says, read the way the workspace's screening test reads it.
struct Screenings {
    /// The import's records, or `None` when it was incomplete or could not be read.
    records: Option<Vec<ScreeningRecord>>,
    imported: bool,
    match_key: Option<ScreeningMatchKey>,
    /// The outcomes the workspace accepts, in lower case; `None` while it has not said.
    accepted: Option<Vec<String>>,
    /// The ID each person has in their source, and their address when nobody else active uses it.
    people: HashMap<i64, (Option<String>, Option<String>)>,
    /// Whether the test's settings exempt each person, for those it can tell.
    exempt: HashMap<i64, bool>,
}

/// Whom of `people` (directory ID, reference in their source, address) the screening test exempts
/// by role or country. Only a complete roster on which their sources agree tells.
async fn screening_exemptions(
    connection: &mut PgConnection,
    workspace: &str,
    tokens: &[String],
    people: &[(i64, Option<String>, Option<String>)],
) -> Result<HashMap<i64, bool>, AppError> {
    if tokens.iter().all(|token| token.trim().is_empty()) {
        return Ok(people.iter().map(|(id, ..)| (*id, false)).collect());
    }
    let latest = hr_roster::latest(connection, workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let Some(recorded) = latest.single().filter(|recorded| recorded.roster.complete) else {
        return Ok(HashMap::new());
    };
    let mut by_ref: HashMap<String, Option<bool>> = HashMap::new();
    let mut by_email: HashMap<String, Option<bool>> = HashMap::new();
    for person in &recorded.roster.people {
        let exempt = exempt_from_screening(person, tokens);
        by_ref.insert(person.source_external_ref(recorded.provider), exempt);
        for source in &person.sources {
            by_ref.insert(
                format!("{}:{}", source.provider.as_str(), source.person_id.trim()),
                exempt,
            );
        }
        if let Some(email) = person.key(hr_roster::MatchKey::WorkEmail) {
            // Two people with one address do not tell which of them it is.
            by_email
                .entry(email)
                .and_modify(|known| *known = None)
                .or_insert(exempt);
        }
    }
    Ok(people
        .iter()
        .filter_map(|(id, reference, email)| {
            let found = reference
                .as_ref()
                .and_then(|reference| by_ref.get(reference))
                .or_else(|| email.as_ref().and_then(|email| by_email.get(email)));
            Some((*id, (*found?)?))
        })
        .collect())
}

async fn screenings(
    connection: &mut PgConnection,
    workspace: &str,
    people: &[i64],
) -> Result<Screenings, AppError> {
    let import: Option<(bool, serde_json::Value)> = sqlx::query_as(
        "SELECT complete, records FROM people_joins_screening_imports
         WHERE workspace_id = $1
         ORDER BY imported_at DESC, id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let settings =
        test_settings::resolve(&mut *connection, workspace, &BACKGROUND_CHECK_PARAMETERS)
            .await
            .map_err(errors::database_unavailable)?;
    let keys: Vec<(i64, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT person.id,
                CASE WHEN person.external_ref ~ $3 THEN person.external_ref END,
                CASE WHEN NOT EXISTS (
                    SELECT 1 FROM policy_directory_people other
                    WHERE other.workspace_id = $1 AND other.id <> person.id AND other.active
                      AND lower(other.email) = lower(person.email)
                ) THEN lower(person.email) END
         FROM policy_directory_people person
         WHERE person.workspace_id = $1 AND person.id = ANY($2)",
    )
    .bind(workspace)
    .bind(people)
    .bind(ROSTER_REF_PATTERN)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let exempt = screening_exemptions(
        connection,
        workspace,
        &settings
            .names(EXEMPT_ROLES_OR_COUNTRIES.key)
            .unwrap_or_default(),
        &keys,
    )
    .await?;
    Ok(Screenings {
        exempt,
        imported: import.is_some(),
        records: import
            .filter(|(complete, _)| *complete)
            .and_then(|(_, records)| serde_json::from_value(records).ok()),
        match_key: match settings.label(MATCH_KEY.key) {
            // The address is what the directory and an import have in common.
            None => Some(ScreeningMatchKey::WorkEmail),
            Some(raw) => ScreeningMatchKey::parse(&raw),
        },
        accepted: settings.names(ACCEPTED_OUTCOMES.key).map(|names| {
            names
                .iter()
                .map(|name| name.trim().to_lowercase())
                .collect()
        }),
        people: keys
            .into_iter()
            .map(|(id, reference, email)| {
                let in_source = reference
                    .as_deref()
                    .and_then(|reference| reference.split_once(':'))
                    .map(|(_, id)| id.to_owned());
                (id, (in_source, email))
            })
            .collect(),
    })
}

impl Screenings {
    /// Where the screening of one person stands. Only one completed on a known day that is not
    /// ahead, with an outcome the workspace accepts, is done.
    fn of(&self, person: i64, today: NaiveDate, deadline: NaiveDate) -> Live {
        match self.completed_on(person, today) {
            Ok(day) => Live {
                evidence: NewHireEvidence::Recorded,
                completed: Some((day, Some(day <= deadline))),
                done: 1,
                ..Live::missing(NewHireEvidence::Recorded, deadline, 1)
            },
            Err(reason) => Live {
                exempt: self.exempt.get(&person).copied(),
                ..Live::missing(reason, deadline, 1)
            },
        }
    }

    fn completed_on(&self, person: i64, today: NaiveDate) -> Result<NaiveDate, NewHireEvidence> {
        if !self.imported {
            return Err(NewHireEvidence::NotSetUp);
        }
        let records = self.records.as_ref().ok_or(NewHireEvidence::Unreadable)?;
        let (reference, email) = self
            .people
            .get(&person)
            .ok_or(NewHireEvidence::NotRecorded)?;
        let same = |ours: &Option<String>, theirs: &Option<String>| {
            ours.as_deref()
                .zip(theirs.as_deref())
                .is_some_and(|(ours, theirs)| ours.eq_ignore_ascii_case(theirs.trim()))
        };
        let mut found: Vec<&ScreeningRecord> = Vec::new();
        for record in records {
            let matches = match self.match_key {
                Some(ScreeningMatchKey::WorkEmail) => same(email, &record.work_email),
                Some(ScreeningMatchKey::PersonId) => same(reference, &record.person_id),
                // The directory holds no candidate ID.
                Some(ScreeningMatchKey::CandidateId) | None => {
                    return Err(NewHireEvidence::NotDecided);
                }
            };
            if matches && !found.contains(&record) {
                found.push(record);
            }
        }
        let record = match found.as_slice() {
            [] => return Err(NewHireEvidence::NotRecorded),
            [record] => record,
            _ => return Err(NewHireEvidence::NotDecided),
        };
        if record.status != ScreeningStatus::Completed {
            return Err(NewHireEvidence::Pending);
        }
        let (Some(day), Some(outcome)) = (record.completed_on, record.outcome_category.as_deref())
        else {
            return Err(NewHireEvidence::NotDecided);
        };
        if day > today {
            return Err(NewHireEvidence::NotDecided);
        }
        let accepted = self
            .accepted
            .as_ref()
            .ok_or(NewHireEvidence::OutcomesNotSet)?;
        if accepted.contains(&outcome.trim().to_lowercase()) {
            Ok(day)
        } else {
            Err(NewHireEvidence::NotAccepted)
        }
    }
}

#[derive(FromRow)]
struct ResultRow {
    new_hire_id: i64,
    step: NewHireStepKind,
    completed_on: NaiveDate,
    deadline_on: NaiveDate,
    on_time: Option<bool>,
    total: i32,
    detail: Option<String>,
    training_completion_ids: Vec<i64>,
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
                result.on_time, result.total, result.detail, result.training_completion_ids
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

/// Which of these training completions rest on questions answered right.
async fn questions_passed(
    connection: &mut PgConnection,
    workspace: &str,
    completions: &[i64],
) -> Result<HashMap<i64, NewHireQuestionsPassed>, AppError> {
    let rows = sqlx::query_as::<_, (i64, String, i32)>(
        "SELECT completion.id, training.title, completion.question_version
         FROM training_completions completion
         JOIN trainings training
           ON (training.workspace_id, training.id) = (completion.workspace_id, completion.training_id)
         WHERE completion.workspace_id = $1 AND completion.id = ANY($2)
           AND completion.question_version IS NOT NULL",
    )
    .bind(workspace)
    .bind(completions)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|(id, training, question_version)| {
            let passed = NewHireQuestionsPassed {
                training,
                question_version,
            };
            (id, passed)
        })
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

/// A step a new hire was asked for, as it was first given to them.
#[derive(FromRow)]
struct GivenRow {
    new_hire_id: i64,
    step_key: String,
    deadline_on: Option<NaiveDate>,
    missing_seen_on: Option<NaiveDate>,
    exempt: bool,
    removed_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    removed_by: Option<PersonRef>,
}

impl GivenRow {
    fn removal(&self) -> Option<NewHireStepRemoval> {
        self.removed_by
            .clone()
            .zip(self.removed_at)
            .map(|(removed_by, removed_at)| NewHireStepRemoval {
                removed_by,
                removed_at,
            })
    }
}

async fn given(
    connection: &mut PgConnection,
    workspace: &str,
    hires: &[i64],
) -> Result<HashMap<(i64, String), GivenRow>, AppError> {
    let rows = sqlx::query_as::<_, GivenRow>(concat!(
        "SELECT step.new_hire_id, step.step_key, step.deadline_on, step.missing_seen_on,
                step.exempt, step.removed_at, ",
        person_sql!("step.workspace_id", "step.removed_by_member_id"),
        " AS removed_by
         FROM new_hire_checklist_steps step
         WHERE step.workspace_id = $1 AND step.new_hire_id = ANY($2)"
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
struct DateChangeRow {
    new_hire_id: i64,
    step_key: Option<String>,
    from_day: NaiveDate,
    to_day: NaiveDate,
    #[sqlx(json(nullable))]
    changed_by: Option<PersonRef>,
    changed_at: DateTime<Utc>,
}

async fn date_changes(
    connection: &mut PgConnection,
    workspace: &str,
    hires: &[i64],
) -> Result<Vec<DateChangeRow>, AppError> {
    sqlx::query_as::<_, DateChangeRow>(concat!(
        "SELECT change.new_hire_id, change.step_key, change.from_day, change.to_day,
                ",
        person_sql!("change.workspace_id", "change.changed_by_member_id"),
        " AS changed_by, change.changed_at
         FROM new_hire_date_changes change
         WHERE change.workspace_id = $1 AND change.new_hire_id = ANY($2)
         ORDER BY change.id"
    ))
    .bind(workspace)
    .bind(hires)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[derive(FromRow)]
struct DismissalRow {
    new_hire_id: i64,
    #[sqlx(json(nullable))]
    dismissed_by: Option<PersonRef>,
    dismissed_at: DateTime<Utc>,
    reason: String,
}

/// Why each checklist, or an earlier one of the same person's start, was taken off the list.
async fn dismissals(
    connection: &mut PgConnection,
    workspace: &str,
    hires: &[i64],
) -> Result<Vec<DismissalRow>, AppError> {
    sqlx::query_as::<_, DismissalRow>(concat!(
        "SELECT hire.id AS new_hire_id, ",
        person_sql!("gone.workspace_id", "gone.dismissed_by_member_id"),
        " AS dismissed_by, gone.dismissed_at, gone.dismissed_reason AS reason
         FROM new_hires hire
         JOIN new_hires gone
           ON (gone.workspace_id, gone.person_id) = (hire.workspace_id, hire.person_id)
          AND abs(gone.start_on - hire.start_on) <= $3
         WHERE hire.workspace_id = $1 AND hire.id = ANY($2) AND gone.dismissed_at IS NOT NULL
         ORDER BY gone.dismissed_at, gone.id"
    ))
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
    given: HashMap<(i64, String), GivenRow>,
    date_changes: Vec<DateChangeRow>,
    dismissals: Vec<DismissalRow>,
    /// By training completion.
    questions_passed: HashMap<i64, NewHireQuestionsPassed>,
}

impl Evidence {
    /// The questions passed among these training completions, by the training's title.
    fn passed(&self, completions: &[i64]) -> Vec<NewHireQuestionsPassed> {
        let mut passed: Vec<_> = completions
            .iter()
            .filter_map(|id| self.questions_passed.get(id).cloned())
            .collect();
        passed.sort_by(|a, b| a.training.cmp(&b.training));
        passed
    }

    /// Whether this person was never given a step.
    fn is_new(&self, hire: i64) -> bool {
        !self.given.keys().any(|(id, _)| *id == hire)
    }

    /// Whether the screening test exempts this person. After their first weeks, or while it cannot
    /// be told, what was seen last stands.
    fn exempt(&self, row: &HireRow) -> bool {
        let seen = self
            .given
            .get(&(row.id, NewHireStepKind::Screening.as_str().to_owned()))
            .map(|given| given.exempt);
        let live = self
            .live
            .get(&(row.id, NewHireStepKind::Screening.as_str()))
            .and_then(|live| live.exempt);
        match seen {
            Some(seen) if row.settled(self.today) => seen,
            seen => live.or(seen).unwrap_or(false),
        }
    }
}

/// One person's device as its manager's latest read shows it.
struct SeenDevice {
    standing: DeviceStanding,
    /// The device's name and its manager.
    detail: String,
    read_on: NaiveDate,
    /// Whether that read was whole. After one that was not, the device is as an earlier read left it.
    complete: bool,
}

/// What the device managers say about each person's devices.
struct DeviceEvidence {
    connected: bool,
    complete: bool,
    /// The oldest of the managers' latest reads.
    read_on: Option<NaiveDate>,
    /// By directory person.
    by_person: HashMap<i64, Vec<SeenDevice>>,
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
    let mut by_person: HashMap<i64, Vec<SeenDevice>> = HashMap::new();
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
        // A laptop is set up once its disk is encrypted. The other settings the register shows are
        // not part of this step, so a manager that starts to report one reopens nothing.
        let standing = match device.disk_encrypted {
            Some(false) => DeviceStanding::Attention,
            Some(true) if device.source_complete => DeviceStanding::Meets,
            _ => DeviceStanding::NotReported,
        };
        by_person.entry(person).or_default().push(SeenDevice {
            standing,
            detail,
            read_on: *read_on,
            complete: device.source_complete,
        });
    }
    Ok(DeviceEvidence {
        connected: !sources.is_empty(),
        complete: sources.iter().all(|source| source.complete),
        read_on: read_on.values().min().copied(),
        by_person,
    })
}

/// Whether a device first seen set up on `day` was in time. One seen after its due date was late
/// only when an earlier read, also after that date, showed it missing.
fn device_on_time(
    day: NaiveDate,
    deadline: NaiveDate,
    missing_on: Option<NaiveDate>,
) -> Option<bool> {
    if day <= deadline {
        Some(true)
    } else {
        missing_on
            .filter(|missing| *missing > deadline)
            .map(|_| false)
    }
}

/// Where a person's devices stand. One that does not meet its settings counts over one that does.
fn device(evidence: &DeviceEvidence, person: i64, deadline: NaiveDate) -> Live {
    let assigned = evidence
        .by_person
        .get(&person)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let standing = |wanted: DeviceStanding| {
        assigned
            .iter()
            .find(|device| device.standing == wanted)
            .map(|device| (device.detail.clone(), device.read_on))
    };
    if let Some((detail, _)) = standing(DeviceStanding::Attention) {
        return Live {
            detail: Some(detail),
            // A read that failed did not see the device, so its day proves nothing missing.
            missing_on: assigned
                .iter()
                .filter(|device| device.complete && device.standing == DeviceStanding::Attention)
                .map(|device| device.read_on)
                .max(),
            ..Live::missing(NewHireEvidence::NeedsAttention, deadline, 1)
        };
    }
    // Another manager's incomplete read may leave out a device that does not meet its settings.
    if let Some((detail, read_on)) = standing(DeviceStanding::Meets).filter(|_| evidence.complete) {
        return Live {
            completed: Some((read_on, device_on_time(read_on, deadline, None))),
            done: 1,
            detail: Some(detail),
            ..Live::missing(NewHireEvidence::Recorded, deadline, 1)
        };
    }
    let reason = if !evidence.connected {
        NewHireEvidence::NotSetUp
    } else if !evidence.complete {
        NewHireEvidence::Unreadable
    } else {
        NewHireEvidence::NotRecorded
    };
    Live {
        detail: assigned.first().map(|device| device.detail.clone()),
        // A device whose settings are not reported may have been set up all along.
        missing_on: evidence
            .read_on
            .filter(|_| assigned.is_empty() && reason == NewHireEvidence::NotRecorded),
        ..Live::missing(reason, deadline, 1)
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
        before_start: false,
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
    for row in policies(&mut *connection, workspace, rows).await? {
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
    let screenings = screenings(&mut *connection, workspace, &people).await?;
    let given = given(&mut *connection, workspace, &ids).await?;
    let date_changes = date_changes(&mut *connection, workspace, &ids).await?;
    let dismissals = dismissals(&mut *connection, workspace, &ids).await?;

    let mut live = HashMap::new();
    for row in rows {
        let unassigned = deadline_on(row.start_on, FIRST_WEEKS_DAYS);
        for step in &recorded {
            let due = given
                .get(&(row.id, step.kind.as_str().to_owned()))
                .and_then(|given| given.deadline_on)
                .or_else(|| {
                    step.due_offset_days
                        .map(|days| deadline_on(row.start_on, days))
                })
                .unwrap_or(unassigned);
            // Nobody is late here whom the background check test still passes.
            let due = step
                .tolerance
                .map_or(due, |days| due.max(deadline_on(row.start_on, days)));
            let found = match step.kind {
                NewHireStepKind::Policies => {
                    asked(policies_of.get(&row.id).into_iter().flatten(), unassigned)
                }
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
                NewHireStepKind::Screening => screenings.of(row.person_id, today, due),
                NewHireStepKind::Device => device(&devices, row.person_id, due),
                NewHireStepKind::Team => continue,
            };
            live.insert((row.id, step.kind.as_str()), found);
        }
    }
    let completions: Vec<i64> = live
        .values()
        .flat_map(|live| &live.training_completion_ids)
        .chain(
            results
                .values()
                .flat_map(|result| &result.training_completion_ids),
        )
        .copied()
        .collect();
    let questions_passed = questions_passed(&mut *connection, workspace, &completions).await?;
    Ok(Evidence {
        today,
        recorded,
        team,
        live,
        results,
        confirmations,
        samples,
        given,
        date_changes,
        dismissals,
        questions_passed,
    })
}

/// Where a step stands on `today`. `completed` is whether it was done in time, when it was done.
fn step_state(
    completed: Option<Option<bool>>,
    deadline: NaiveDate,
    today: NaiveDate,
    left: bool,
) -> NewHireStepState {
    match completed {
        Some(Some(true)) => NewHireStepState::OnTime,
        Some(Some(false)) => NewHireStepState::Late,
        Some(None) => NewHireStepState::Done,
        None if left => NewHireStepState::LeftOpen,
        None if today > deadline => NewHireStepState::Overdue,
        None => NewHireStepState::Open,
    }
}

/// One recorded step of one person, or `None` when they were never asked for it.
fn recorded_step(
    evidence: &Evidence,
    row: &HireRow,
    step: &NewHireRecordedStep,
) -> Option<NewHireStep> {
    let key = step.kind.as_str();
    let live = evidence.live.get(&(row.id, key))?;
    let result = evidence.results.get(&(row.id, key));
    let confirmation = evidence.confirmations.get(&(row.id, key.to_owned()));
    let given = evidence.given.get(&(row.id, key.to_owned()));
    // A step the workspace starts to track later is asked of those still in their first weeks.
    let asked_now = step.tracked
        && row.dismissed_on.is_none()
        && (!row.settled(evidence.today) || evidence.is_new(row.id));
    if given.is_none() && result.is_none() && confirmation.is_none() && !asked_now {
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
        questions_passed: evidence.passed(&live.training_completion_ids),
        confirmable: false,
        evidence_required: true,
        confirmation: confirmation.map(ConfirmationRow::view),
        removal: None,
    };
    if let Some((given, removal)) = given.and_then(|given| Some((given, given.removal()?))) {
        item.deadline_on = given.deadline_on.unwrap_or(item.deadline_on);
        item.state = NewHireStepState::NotRequired;
        item.evidence = NewHireEvidence::Removed;
        item.detail = None;
        item.questions_passed.clear();
        item.removal = Some(removal);
        return Some(item);
    }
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
        item.questions_passed = evidence.passed(&result.training_completion_ids);
    } else if row.dismissed_on.is_some() && completed.is_some() {
        // Done since they were taken off the list, which their checklist does not follow.
        completed = None;
        item.evidence = NewHireEvidence::NotRecorded;
        item.done = 0;
        item.questions_passed.clear();
    } else if step.kind == NewHireStepKind::Device
        && let Some((day, _)) = completed
    {
        // The device was set up when it was first seen, not at the latest read.
        let first = result.map_or(day, |result| day.min(result.completed_on));
        completed = Some((
            first,
            device_on_time(
                first,
                item.deadline_on,
                given.and_then(|given| given.missing_seen_on),
            ),
        ));
    }
    if let Some(confirmation) = confirmation
        && completed.is_none_or(|(day, _)| confirmation.completed_on < day)
    {
        completed = Some((
            confirmation.completed_on,
            Some(confirmation.completed_on <= item.deadline_on),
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
        item.questions_passed.clear();
        return Some(item);
    }
    if completed.is_none() && step.kind == NewHireStepKind::Screening && evidence.exempt(row) {
        item.state = NewHireStepState::NotRequired;
        item.evidence = NewHireEvidence::Exempt;
        return Some(item);
    }
    item.completed_on = completed.map(|(day, _)| day);
    item.state = step_state(
        completed.map(|(_, on_time)| on_time),
        item.deadline_on,
        row.dismissed_on.unwrap_or(evidence.today),
        row.left_on.is_some(),
    );
    item.confirmable =
        step.kind.confirmable() && !item.state.is_done() && row.dismissed_on.is_none();
    Some(item)
}

fn team_step(evidence: &Evidence, row: &HireRow, step: &TeamStepRow) -> Option<NewHireStep> {
    let key = format!("step:{}", step.id);
    let confirmation = evidence.confirmations.get(&(row.id, key.clone()));
    let given = evidence.given.get(&(row.id, key.clone()));
    if given.is_none() && confirmation.is_none() && !step.applies(row) {
        return None;
    }
    let deadline = given
        .and_then(|given| given.deadline_on)
        .unwrap_or_else(|| deadline_on(row.start_on, step.due_offset_days));
    let completed_on = confirmation.map(|row| row.completed_on);
    let removal = given.and_then(GivenRow::removal);
    let state = if removal.is_some() {
        NewHireStepState::NotRequired
    } else {
        step_state(
            completed_on.map(|day| Some(day <= deadline)),
            deadline,
            row.dismissed_on.unwrap_or(evidence.today),
            row.left_on.is_some(),
        )
    };
    Some(NewHireStep {
        key,
        kind: NewHireStepKind::Team,
        name: step.name.clone(),
        owner: Some(step.owner.clone()),
        owner_eligible: Some(step.owner_eligible),
        deadline_on: deadline,
        state,
        evidence: if removal.is_some() {
            NewHireEvidence::Removed
        } else if confirmation.is_some() {
            NewHireEvidence::Confirmed
        } else {
            NewHireEvidence::NotRecorded
        },
        completed_on,
        done: i64::from(confirmation.is_some()),
        total: 1,
        detail: None,
        questions_passed: Vec::new(),
        confirmable: !state.is_done() && removal.is_none() && row.dismissed_on.is_none(),
        evidence_required: step.evidence_required,
        confirmation: confirmation.map(ConfirmationRow::view),
        removal,
    })
}

/// Where a whole checklist stands. One without a step is not complete: nothing was asked. One whose
/// every step turned out not to be required has nothing left to do.
fn record_state(steps: &[NewHireStep]) -> NewHireState {
    let any = |state: NewHireStepState| steps.iter().any(|step| step.state == state);
    if any(NewHireStepState::LeftOpen) {
        NewHireState::Left
    } else if any(NewHireStepState::Overdue) {
        NewHireState::Overdue
    } else if any(NewHireStepState::Open) || steps.is_empty() {
        NewHireState::InProgress
    } else if any(NewHireStepState::Late) || steps.iter().any(NewHireStep::removed_overdue) {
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
        dismissed: row.dismissed_on.is_some(),
        dismissals: evidence
            .dismissals
            .iter()
            .filter(|dismissal| dismissal.new_hire_id == row.id)
            .map(|dismissal| NewHireDismissal {
                dismissed_by: dismissal.dismissed_by.clone(),
                dismissed_at: dismissal.dismissed_at,
                reason: dismissal.reason.clone(),
            })
            .collect(),
        date_changes: evidence
            .date_changes
            .iter()
            .filter(|change| change.new_hire_id == row.id)
            .map(|change| NewHireDateChange {
                step_key: change.step_key.clone(),
                from_day: change.from_day,
                to_day: change.to_day,
                changed_by: change.changed_by.clone(),
                changed_at: change.changed_at,
            })
            .collect(),
    }
}

/// Keeps every step these people are asked for with the due date they were given, and the latest
/// day a read showed their device missing.
async fn keep_given(
    connection: &mut PgConnection,
    workspace: &str,
    evidence: &Evidence,
    rows: &[HireRow],
    records: &[NewHireRecord],
) -> Result<(), AppError> {
    let (mut hires, mut keys, mut deadlines, mut missing, mut exempt) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (row, record) in rows.iter().zip(records) {
        let hire = row.id;
        for step in record.steps.iter().filter(|step| step.removal.is_none()) {
            hires.push(hire);
            keys.push(step.key.clone());
            deadlines.push(step.kind.confirmable().then_some(step.deadline_on));
            missing.push(
                evidence
                    .live
                    .get(&(hire, step.kind.as_str()))
                    .and_then(|live| live.missing_on),
            );
            exempt.push(step.kind == NewHireStepKind::Screening && evidence.exempt(row));
        }
    }
    sqlx::query(
        "INSERT INTO new_hire_checklist_steps
             (workspace_id, new_hire_id, step_key, deadline_on, missing_seen_on, exempt)
         SELECT $1, given.*
         FROM unnest($2::bigint[], $3::text[], $4::date[], $5::date[], $6::boolean[]) AS given
         ON CONFLICT (workspace_id, new_hire_id, step_key) DO UPDATE
         SET missing_seen_on = GREATEST(new_hire_checklist_steps.missing_seen_on,
                                        EXCLUDED.missing_seen_on),
             exempt = EXCLUDED.exempt
         WHERE EXCLUDED.missing_seen_on IS NOT NULL
            OR new_hire_checklist_steps.exempt <> EXCLUDED.exempt",
    )
    .bind(workspace)
    .bind(&hires)
    .bind(&keys)
    .bind(&deadlines)
    .bind(&missing)
    .bind(&exempt)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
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
            // Nobody is asked for it here, or it was removed before it was done.
            if recorded_step(evidence, row, step).is_none_or(|item| item.removal.is_some()) {
                continue;
            }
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
            let (completed_on, on_time) = if step.kind == NewHireStepKind::Device {
                let day = known.map_or(completed_on, |first| completed_on.min(first.completed_on));
                let missing = evidence
                    .given
                    .get(&(row.id, key.to_owned()))
                    .and_then(|given| given.missing_seen_on);
                (day, device_on_time(day, live.deadline_on, missing))
            } else {
                (completed_on, on_time)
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
        && (step.kind.confirmable()
            || matches!(
                step.evidence,
                NewHireEvidence::NothingAssigned | NewHireEvidence::BeforeStart
            ))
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
    keep_given(&mut *connection, workspace, &evidence, rows, &records).await?;
    keep_results(&mut *connection, workspace, &evidence, rows).await?;
    sync_open_steps(connection, workspace, evidence.today, &records).await?;
    Ok((evidence, records))
}

/// Finds new hires and brings every checklist of a workspace up to date. It locks the records
/// before it reads them, as a confirmation does, so the two take turns.
async fn refresh(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(Evidence, Vec<NewHireRecord>), AppError> {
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
    let (first, rest) = rows.split_at(rows.len().min(CHECKLIST_BATCH));
    let (evidence, mut records) = settle(&mut *connection, workspace, first).await?;
    for batch in rest.chunks(CHECKLIST_BATCH) {
        records.extend(settle(&mut *connection, workspace, batch).await?.1);
    }
    Ok((evidence, records))
}

/// The checklists of a period, newest start date first, with how each step is tracked. Refuses a
/// period whose file holds more than `rows_max` rows, before it reads on.
async fn checklists(
    connection: &mut PgConnection,
    workspace: &str,
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
    rows_max: Option<usize>,
) -> Result<(Evidence, Vec<NewHireRecord>), AppError> {
    let rows_of = |records: &[NewHireRecord]| -> usize {
        records.iter().map(|record| record.steps.len().max(1)).sum()
    };
    let too_many = |rows| rows_max.is_some_and(|most| rows > most);
    find_new_hires(&mut *connection, workspace).await?;
    let rows = hires(&mut *connection, workspace, from, to).await?;
    let (first, rest) = rows.split_at(rows.len().min(CHECKLIST_BATCH));
    let of_first = evidence(&mut *connection, workspace, first).await?;
    let mut records: Vec<NewHireRecord> = first.iter().map(|row| build(&of_first, row)).collect();
    let mut file_rows = rows_of(&records);
    refuse_more(too_many(file_rows))?;
    for batch in rest.chunks(CHECKLIST_BATCH) {
        let evidence = evidence(&mut *connection, workspace, batch).await?;
        let read = records.len();
        records.extend(batch.iter().map(|row| build(&evidence, row)));
        file_rows += rows_of(&records[read..]);
        refuse_more(too_many(file_rows))?;
    }
    Ok((of_first, records))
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
    let (evidence, all) =
        checklists(&mut tx, &member.workspace_id, query.from, query.to, None).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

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
    let mut records: Vec<_> = matching.into_iter().skip(start).take(PAGE_SIZE).collect();
    names_as_seen_by(&member, &mut records);
    Ok(Json(NewHirePage {
        access: member,
        team_steps: evidence.team.iter().map(TeamStepRow::view).collect(),
        recorded_steps: evidence.recorded,
        records,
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
    let mut record = build(&evidence, &rows[0]);
    names_as_seen_by(&member, [&mut record]);
    Ok(Json(NewHireResponse {
        access: member,
        record,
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
    let left_since = left_between_sql("known", "$3");
    let id = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO new_hires (workspace_id, person_id, start_on, added_by_member_id)
         SELECT $1, $2, $3, $4
         WHERE NOT EXISTS (
             SELECT 1 FROM new_hires known
             WHERE known.workspace_id = $1 AND known.person_id = $2 AND known.dismissed_at IS NULL
               AND NOT {left_since}
         )
         ON CONFLICT DO NOTHING
         RETURNING id"
    )))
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
    let mut record = settle_one(&mut tx, &member.workspace_id, row).await?;
    names_as_seen_by(&member, [&mut record]);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(NewHireResponse {
            access: member,
            record,
        }),
    ))
}

/// Records in Activity what the member did to a new hire's checklist.
async fn new_hire_event(
    connection: &mut PgConnection,
    actor: &Member,
    kind: &str,
    id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(kind)
    .bind(id.to_string())
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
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
    request_body = DismissNewHire,
    responses(
        (status = 200, description = "The person is not a new hire. The checklist is kept as it stands, with who said so, when and why; an audit that samples the person still opens it, and a source of people does not bring it back", body = NewHireDismissed),
        (status = 400, description = "Invalid ID, or no reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required, or the new hire removing their own checklist (new_hire_own_checklist)", body = ApiError),
        (status = 404, description = "New hire unavailable in this scope", body = ApiError),
        (status = 500, description = "New hire could not be dismissed", body = ApiError)
    )
)]
pub async fn dismiss(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<DismissNewHire>, JsonRejection>,
) -> Result<Json<NewHireDismissed>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let reason = validation::single_line_text(&input.reason, DISMISS_REASON_MAX)
        .ok_or_else(errors::invalid)?;
    let row = lock_hire(&mut tx, &member.workspace_id, id).await?;
    if is_person(
        &mut tx,
        &member,
        row.member_id.as_deref(),
        row.email.as_deref(),
    )
    .await?
    {
        return Err(errors::forbidden(ErrorCode::NewHireOwnChecklist));
    }
    // The checklist is kept as it stands now.
    settle_one(&mut tx, &member.workspace_id, row).await?;
    sqlx::query(
        "UPDATE new_hires
         SET dismissed_at = statement_timestamp(), dismissed_by_member_id = $3,
             dismissed_reason = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&reason)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    sqlx::query("DELETE FROM new_hire_open_steps WHERE workspace_id = $1 AND new_hire_id = $2")
        .bind(&member.workspace_id)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    new_hire_event(&mut tx, &member, "new_hire_dismissed", id).await?;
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
    new_hire_event(&mut tx, &member, "new_hire_step_confirmed", id).await?;
    let mut record = settle_one(&mut tx, &member.workspace_id, row).await?;
    names_as_seen_by(&member, [&mut record]);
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
    new_hire_event(&mut tx, &member, "new_hire_step_withdrawn", id).await?;
    let mut record = settle_one(&mut tx, &member.workspace_id, row).await?;
    names_as_seen_by(&member, [&mut record]);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(NewHireResponse {
        access: member,
        record,
    }))
}

/// Closes a step that was turned off or archived wherever it is not done. It stays on those
/// checklists with who removed it and the due date it had; whoever left before it was done keeps
/// it as it is.
async fn remove_open_step(
    connection: &mut PgConnection,
    member: &Member,
    records: &[NewHireRecord],
    key: &str,
) -> Result<(), AppError> {
    let (mut hires, mut deadlines) = (Vec::new(), Vec::new());
    for record in records {
        if let Some(step) = record.steps.iter().find(|step| {
            step.key == key
                && step.removal.is_none()
                && !step.state.is_done()
                && step.state != NewHireStepState::LeftOpen
        }) && let Ok(hire) = record.id.parse::<i64>()
        {
            hires.push(hire);
            deadlines.push(step.deadline_on);
        }
    }
    sqlx::query(
        "UPDATE new_hire_checklist_steps step
         SET removed_at = statement_timestamp(), removed_by_member_id = $5,
             deadline_on = open.deadline_on
         FROM unnest($2::bigint[], $3::date[]) AS open(new_hire_id, deadline_on)
         WHERE step.workspace_id = $1 AND step.new_hire_id = open.new_hire_id
           AND step.step_key = $4",
    )
    .bind(&member.workspace_id)
    .bind(&hires)
    .bind(&deadlines)
    .bind(key)
    .bind(&member.member_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Gives a step's new due date to whoever still has it open and in time. A step already done or
/// overdue keeps the date it had, so a changed setting never turns a late one into one in time.
async fn move_due_dates(
    connection: &mut PgConnection,
    member: &Member,
    records: &[NewHireRecord],
    key: &str,
    due_days: i32,
) -> Result<(), AppError> {
    let (mut hires, mut from, mut to) = (Vec::new(), Vec::new(), Vec::new());
    for record in records {
        let day = deadline_on(record.start_on, due_days);
        if let Some(step) = record.steps.iter().find(|step| {
            step.key == key && step.state == NewHireStepState::Open && step.deadline_on != day
        }) && let Ok(hire) = record.id.parse::<i64>()
        {
            hires.push(hire);
            from.push(step.deadline_on);
            to.push(day);
        }
    }
    sqlx::query(
        "WITH moved AS (
             UPDATE new_hire_checklist_steps step SET deadline_on = changed.to_day
             FROM unnest($2::bigint[], $4::date[]) AS changed(new_hire_id, to_day)
             WHERE step.workspace_id = $1 AND step.new_hire_id = changed.new_hire_id
               AND step.step_key = $5
         )
         INSERT INTO new_hire_date_changes
             (workspace_id, new_hire_id, step_key, from_day, to_day, changed_by_member_id)
         SELECT $1, changed.new_hire_id, $5, changed.from_day, changed.to_day, $6
         FROM unnest($2::bigint[], $3::date[], $4::date[])
              AS changed(new_hire_id, from_day, to_day)",
    )
    .bind(&member.workspace_id)
    .bind(&hires)
    .bind(&from)
    .bind(&to)
    .bind(key)
    .bind(&member.member_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Brings every checklist in line with changed steps and answers with the steps.
async fn steps_response(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    member: Member,
) -> Result<NewHireStepsResponse, AppError> {
    let (evidence, _) = refresh(&mut tx, &member.workspace_id).await?;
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
        (status = 200, description = "How the step is tracked from now on. Turned off, it closes where it is not done and stays on those checklists with who removed it. Turned on, it is asked of everyone in their first weeks. New due days reach the steps that are open and in time; the change is listed with each checklist", body = NewHireStepsResponse),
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
    // What everyone was asked before the change, with the due dates they were given.
    let (_, records) = refresh(&mut tx, &member.workspace_id).await?;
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
    if !input.tracked {
        remove_open_step(&mut tx, &member, &records, kind.as_str()).await?;
    } else {
        // Turned on again, it is open where it was closed before it was done.
        sqlx::query(
            "UPDATE new_hire_checklist_steps step
             SET removed_at = NULL, removed_by_member_id = NULL,
                 deadline_on = CASE WHEN $3 THEN step.deadline_on END
             FROM new_hires hire
             WHERE step.workspace_id = $1 AND step.step_key = $2 AND step.removed_at IS NOT NULL
               AND (hire.workspace_id, hire.id) = (step.workspace_id, step.new_hire_id)
               AND hire.dismissed_at IS NULL",
        )
        .bind(&member.workspace_id)
        .bind(kind.as_str())
        .bind(kind.confirmable())
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        let tolerance = if kind == NewHireStepKind::Screening {
            screening_tolerance(&mut tx, &member.workspace_id).await?
        } else {
            None
        };
        if let Some(days) = input
            .due_offset_days
            .or(tolerance)
            .or(kind.default_due_days())
        {
            move_due_dates(&mut tx, &member, &records, kind.as_str(), days).await?;
        }
    }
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
        (status = 200, description = "The step applies to nobody new. It closes where it is not done and stays on those checklists with who removed it", body = NewHireStepsResponse),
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
    let (_, records) = refresh(&mut tx, &member.workspace_id).await?;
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
    remove_open_step(&mut tx, &member, &records, &format!("step:{id}")).await?;
    Ok(Json(steps_response(tx, member).await?))
}

/// The checklist of the person a sampled row of a "people who joined" population names, one taken
/// off the list too when no other stands.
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
        "{} AND hire.person_id = $2 AND abs(hire.start_on - $3) <= $4
         ORDER BY hire.dismissed_at IS NOT NULL, abs(hire.start_on - $3), hire.id DESC LIMIT 1",
        hire_select()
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
             WHERE hire.workspace_id = r.workspace_id
               AND 'person:' || hire.person_id = r.item_key
               AND abs((r.facts->>'date')::date - hire.start_on) <= {SAMPLE_START_TOLERANCE_DAYS})"
    )
}

/// Why a person who joined has no new hire checklist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum NewHireGap {
    /// No source of people lists them: they were added by hand or are a workspace member.
    NotFromSource,
    /// They started by the day the source of people was first read in full.
    BeforeSource,
    /// The source names no day they started.
    StartUnknown,
    /// They left.
    Left,
    /// They are excluded from policies and trainings, or are an outside reviewer or tester.
    NotWorkforce,
    /// They started more than 90 days before anyone could be found as a new hire.
    FoundLate,
}

/// SQL: the [`NewHireGap`] of population row `r` of a "people who joined" population.
pub fn gap_sql() -> String {
    let first_day = known_start_sql("person");
    format!(
        "(SELECT CASE
                 WHEN person.external_ref IS NULL OR person.external_ref !~ '{ROSTER_REF_PATTERN}'
                     THEN 'not_from_source'
                 WHEN source.first_read_on IS NULL OR COALESCE({first_day}, person.joined_on) <= source.first_read_on
                     THEN 'before_source'
                 WHEN {first_day} IS NULL THEN 'start_unknown'
                 WHEN NOT person.active THEN 'left'
                 WHEN account.role NOT IN ('operator', 'participant') OR EXISTS (
                     SELECT 1 FROM policy_directory_exclusions exclusion
                     WHERE (exclusion.workspace_id, exclusion.person_id)
                           = (person.workspace_id, person.id)
                       AND exclusion.policy_id IS NULL AND exclusion.ended_at IS NULL
                 ) THEN 'not_workforce'
                 ELSE 'found_late'
             END
          FROM policy_directory_people person
          LEFT JOIN people_source_first_reads source
            ON source.workspace_id = person.workspace_id
           AND source.provider = split_part(person.external_ref, ':', 1)
          LEFT JOIN workspace_members account
            ON (account.workspace_id, account.member_id) = (person.workspace_id, person.member_id)
          WHERE person.workspace_id = r.workspace_id AND 'person:' || person.id = r.item_key)"
    )
}

/// The reason a checklist is closed with when the source of people corrects the start date to one
/// before it was connected.
const STARTED_BEFORE_REASON: &str =
    "The corrected start date is before the source of people was connected";

/// The reason a checklist is closed with when its account turns out to be no person.
const NOT_A_PERSON_REASON: &str = "The account is not a person";

/// Takes the checklists of an account that is no person out of the way, so the account can leave
/// the directory. One that a member confirmed a step on or an audit sampled is kept and dismissed.
pub(crate) async fn forget_person(
    connection: &mut PgConnection,
    workspace: &str,
    person: i64,
    member_id: &str,
) -> Result<(), AppError> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM new_hires WHERE workspace_id = $1 AND person_id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(person)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "DELETE FROM new_hire_open_steps WHERE workspace_id = $1 AND new_hire_id = ANY($2)",
    )
    .bind(workspace)
    .bind(&ids)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let sampled = samples(&mut *connection, workspace, &ids).await?;
    let confirmed: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT new_hire_id FROM new_hire_confirmations
         WHERE workspace_id = $1 AND new_hire_id = ANY($2)",
    )
    .bind(workspace)
    .bind(&ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let (kept, untouched): (Vec<i64>, Vec<i64>) = ids.into_iter().partition(|id| {
        confirmed.contains(id) || sampled.iter().any(|sample| sample.new_hire_id == *id)
    });
    sqlx::query(
        "UPDATE new_hires
         SET dismissed_at = statement_timestamp(), dismissed_by_member_id = $3,
             dismissed_reason = $4
         WHERE workspace_id = $1 AND id = ANY($2) AND dismissed_at IS NULL",
    )
    .bind(workspace)
    .bind(&kept)
    .bind(member_id)
    .bind(NOT_A_PERSON_REASON)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    for statement in [
        "DELETE FROM new_hire_step_results WHERE workspace_id = $1 AND new_hire_id = ANY($2)",
        "DELETE FROM new_hire_date_changes WHERE workspace_id = $1 AND new_hire_id = ANY($2)",
        "DELETE FROM new_hire_checklist_steps WHERE workspace_id = $1 AND new_hire_id = ANY($2)",
        "DELETE FROM new_hires WHERE workspace_id = $1 AND id = ANY($2)",
    ] {
        sqlx::query(statement)
            .bind(workspace)
            .bind(&untouched)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
    }
    Ok(())
}

/// Puts back the checklists [`forget_person`] dismissed, when the account is a person after all.
pub(crate) async fn restore_person(
    connection: &mut PgConnection,
    workspace: &str,
    person: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE new_hires hire
         SET dismissed_at = NULL, dismissed_by_member_id = NULL, dismissed_reason = NULL
         WHERE hire.workspace_id = $1 AND hire.person_id = $2 AND hire.dismissed_reason = $3
           AND NOT EXISTS (
               SELECT 1 FROM new_hires other
               WHERE (other.workspace_id, other.person_id) = (hire.workspace_id, hire.person_id)
                 AND other.dismissed_at IS NULL
           )",
    )
    .bind(workspace)
    .bind(person)
    .bind(NOT_A_PERSON_REASON)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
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
        NewHireStepState::Done => "Done, not shown whether on time",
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
        NewHireEvidence::NotAccepted => "Screening outcome not accepted".to_owned(),
        NewHireEvidence::OutcomesNotSet => {
            "Screened; the accepted outcomes are not set in the screening test".to_owned()
        }
        NewHireEvidence::NotDecided => "The screening records do not settle it".to_owned(),
        NewHireEvidence::BeforeStart => "Acknowledged before this start, not since".to_owned(),
        NewHireEvidence::Removed => step.removal.as_ref().map_or_else(String::new, |removal| {
            format!(
                "Step removed by {} on {}{}",
                if removal.removed_by.display_name.is_empty() {
                    &removal.removed_by.id
                } else {
                    &removal.removed_by.display_name
                },
                removal.removed_at.format("%Y-%m-%d %H:%M UTC"),
                if step.removed_overdue() {
                    ", when it was overdue"
                } else {
                    ""
                }
            )
        }),
        NewHireEvidence::NeedsAttention => step.detail.as_ref().map_or_else(
            || "Device settings not met".to_owned(),
            |detail| format!("Device settings not met: {detail}"),
        ),
        NewHireEvidence::NothingAssigned => "Nothing assigned to them".to_owned(),
        NewHireEvidence::Unreadable => "The last read of the source was incomplete".to_owned(),
        NewHireEvidence::NotSetUp => "No source connected".to_owned(),
        NewHireEvidence::Exempt => "Exempt in the background check test".to_owned(),
        NewHireEvidence::Excluded => "Excluded from policies and trainings".to_owned(),
    }
}

/// The new hires of a period as CSV, one row per person and step (one row with no step for a
/// person without any).
fn render_csv(records: &[NewHireRecord], separator: CsvSeparator) -> Vec<u8> {
    let mut file = RegisterCsv::new(
        separator,
        &[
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
        ],
    );
    for record in records {
        let person = [
            record.person.display_name.clone(),
            record.person.email.clone().unwrap_or_default(),
            record.person.department.clone().unwrap_or_default(),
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
            file.row(&row);
        }
        for step in &record.steps {
            let mut row = person.to_vec();
            row.extend([
                step.name.clone(),
                step_state_label(step.state).to_owned(),
                step.deadline_on.to_string(),
                step.completed_on
                    .map(|day| day.to_string())
                    .unwrap_or_default(),
                std::iter::once(evidence_text(step))
                    .chain(step.questions_passed.iter().map(|passed| {
                        format!(
                            "{}: questions passed, version {}",
                            passed.training, passed.question_version
                        )
                    }))
                    .collect::<Vec<_>>()
                    .join("; "),
                step.owner
                    .as_ref()
                    .map(|owner| owner.name_or_not_set().to_owned())
                    .unwrap_or_default(),
            ]);
            file.row(&row);
        }
    }
    file.into_bytes()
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
        (status = 409, description = "Another download of the member is being prepared (`download_in_progress`)", body = ApiError),
        (status = 422, description = "The file would hold more than 50,000 rows (`export_too_large`)", body = ApiError),
        (status = 500, description = "New hires could not be read", body = ApiError),
        (status = 503, description = "Other downloads are being put together (`server_busy`); try again shortly", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<NewHireExportQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let turn = file_turns::large_download(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    period(query.from, query.to, ErrorCode::NewHirePeriodInvalid)?;
    let (_, records) = checklists(
        &mut tx,
        &member.workspace_id,
        query.from,
        query.to,
        Some(EXPORT_ROWS_MAX),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let separator = query.separator;
    let bytes = write_file(turn, move || render_csv(&records, separator)).await?;
    let name = match (query.from, query.to) {
        (Some(from), Some(to)) => format!("new-hires-{from}-to-{to}.csv"),
        (Some(from), None) => format!("new-hires-from-{from}.csv"),
        (None, Some(to)) => format!("new-hires-to-{to}.csv"),
        (None, None) => "new-hires.csv".to_owned(),
    };
    Ok(open_compliance_core::attachment::response(
        "text/csv; charset=utf-8",
        &name,
        bytes,
    ))
}
