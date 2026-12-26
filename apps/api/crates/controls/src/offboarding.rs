//! Offboarding access evidence (IAN-107): for every person who left, when their access to each
//! in-scope system ended and whether that was within the time the access policy allows.
//!
//! A leaver is a departure of the people directory, with its end date. The systems that apply to
//! it are
//!
//! - every connector leaver rule that has recorded a
//!   run in the workspace, one system per rule and target. Its proof is the first complete run on
//!   or after the end date that lists the person as having no account or an inactive one, read
//!   from the run's own `who-left-<order>-<person>` observation. A partial or unknown run proves
//!   nothing, and a run that does not list the person one by one proves nothing either;
//! - every system and shared account tracked by hand that was not archived before the end date.
//!   A named member confirms each removal with the day and a reference, and a leaver never
//!   confirms their own. A connected system the connector could not prove may be confirmed the
//!   same way.
//! - every recorded vendor a member put on this leaver's list, a system tracked by hand that
//!   applies to nobody else (`vendors`);
//! - workspace checklist tasks, each with its own owner and due offset. A member confirms
//!   completion with the same audit trail. Only explicitly optional tasks can omit a reference.
//! - every service account of the workspace that the leaver answered for on the end date and that
//!   still worked then. The leaver is the person's member or, for a person linked to none, a
//!   member whose contact email is the leaver's email. The account ends when it is revoked, when
//!   its credential expires, or when an administrator hands it to another member, all of which
//!   the workspace records itself, so nobody confirms it by hand.
//!
//! A confirmation can name evidence documents of the workspace as its proof (a screenshot, an
//! export from the system's admin console). They are ordinary evidence documents, so the file
//! keeps their access checks, hashing and retention.
//!
//! An item that is overdue is work: `offboarding_overdue_items` lists the overdue items of every
//! leaver for the work queue, kept in step by a background sweep and by every confirmation and
//! withdrawal, and an item that becomes overdue is told once to its owner (a checklist task) or to
//! program management (access removals).
//!
//! An audit engagement samples leavers from its "people who left" population. A sampled leaver's
//! record is the sample's evidence: the audit team reads it through the engagement, and the record
//! names the engagements that sampled it.
//!
//! Access is due to be removed by the end of the end date plus the removal days (UTC), a workspace
//! setting that mirrors the access policy, 1 day by default. Each system is then removed on time,
//! late (removed after the deadline, which stays late), overdue (not removed and the deadline has
//! passed) or open (not removed yet, still in time). Everything is derived when it is read, so
//! the record of a leaver always follows the evidence the workspace holds.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

use axum::{
    Json,
    extract::{Path, Query, State, rejection::JsonRejection, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::{DateTime, Datelike, Days, NaiveDate, NaiveTime, Utc};
use open_compliance_connectors::people_source;
use open_compliance_core::{
    file_turns,
    register_csv_export::{CsvSeparator, RegisterCsv, refuse_more, write_file},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, PgPool};
use utoipa::{IntoParams, ToSchema};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    capabilities::Capability,
    connector_contract::{Provider, health::provider_display_name, leavers::leaver_key},
    control_register::policies::audience::ensure_workspace_members_present_in_tx,
    errors,
    evidence_documents::{NamesDocuments, names_as_seen_by},
    limits::{EXPORT_ROWS_MAX, TITLE_MAX},
    notification_events::{
        self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
    },
    people::{NamesPeople, PersonRef, person_sql},
    people_register::departures::{AppMembership, ClosedRole, closed_role_sql, membership_sql},
    program_activity::{self, ProgramRecord},
    route_guard::MANAGE_PROGRAM,
    test_catalog, validation,
};

pub mod vendors;

/// Days after the end date by which access is removed when the workspace has not set its own.
pub const DEFAULT_REMOVAL_DAYS: i32 = 1;
/// The most removal days the setting accepts.
pub const MAX_REMOVAL_DAYS: i32 = 30;
/// The most systems a workspace tracks by hand at once.
pub const MAX_ACTIVE_SYSTEMS: i64 = 100;
/// Leavers read at a time, with their evidence. Lists, exports and the sweep read batch after batch
/// until none is left, so no leaver is cut off.
const LEAVER_BATCH: usize = 2000;
const PAGE_SIZE: usize = 50;
const REFERENCE_MAX: usize = 300;
const LEAVER_SETTING: &str = "leaver_grace_days";
/// The most evidence documents one confirmation names.
pub const MAX_CONFIRMATION_DOCUMENTS: usize = 5;
/// An item that became overdue longer ago than this is listed as work but no longer announced:
/// the first sweep of a workspace must not send a notice for every old leaver.
pub const ANNOUNCE_WITHIN_DAYS: u64 = 7;
const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);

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
    /// No system or task applies to the leaver, so nothing shows whether their access was removed.
    /// Only a whole record stands here, never an item.
    NothingToCheck,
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
    NothingToCheck,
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
    /// A workspace service account the leaver answered for on the end date. It ends when it is
    /// revoked, expires or is handed to another member; nobody confirms it by hand.
    ServiceAccount,
}

/// How a service account stopped being the leaver's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OffboardingServiceAccountEnd {
    Revoked,
    Expired,
    /// An administrator named another member as responsible for it.
    HandedOver,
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
    /// The workspace recorded that the service account was revoked, expired or handed over.
    Recorded,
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

/// An evidence document a confirmation names as its proof.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingDocument {
    /// The evidence document's ID.
    pub id: String,
    /// Absent when the member may not open the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub title: Option<String>,
}

impl NamesDocuments for OffboardingRecord {
    fn document_names(&mut self) -> Vec<&mut Option<String>> {
        self.items
            .iter_mut()
            .filter_map(|item| item.confirmation.as_mut())
            .flat_map(|confirmation| &mut confirmation.documents)
            .map(|document| &mut document.title)
            .collect()
    }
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
    /// The proof attached when it was confirmed. The audit team sees the documents the
    /// engagement shares with it.
    pub documents: Vec<OffboardingDocument>,
}

/// An audit engagement that sampled the leaver.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingSample {
    pub engagement_id: String,
    pub engagement_title: String,
    /// When the leaver was first drawn into a sample of the engagement.
    pub sampled_at: DateTime<Utc>,
}

/// One access removal or checklist task for a leaver.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingItem {
    /// `connector:<provider/rule/target>`, `system:<id>` or `service-account:<id>`.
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
    /// For a recorded vendor on this leaver's list: the vendor's ID. Null for an audit team's
    /// sample.
    #[schema(required = true)]
    pub vendor_id: Option<String>,
    /// For a service account: its ID.
    #[schema(required = true)]
    pub service_account_id: Option<String>,
    /// For a service account that is no longer the leaver's: how it ended.
    #[schema(required = true)]
    pub service_account_end: Option<OffboardingServiceAccountEnd>,
    /// The member who owns a checklist task, or who answers for a service account. For one the
    /// leaver handed over: the member who took it over.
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
    /// Why the person left the directory, as recorded. Empty for an audit team's sample.
    pub reason: String,
    /// The last day access may still be in place (UTC).
    pub deadline_on: NaiveDate,
    /// The worst state of its systems; nothing to check when no system applies.
    pub state: OffboardingState,
    pub counts: OffboardingCounts,
    pub items: Vec<OffboardingItem>,
    /// The recorded vendors that were put on this list, also those taken off again, the latest
    /// change first.
    pub vendor_changes: Vec<OffboardingVendorChange>,
    /// The connected systems left out of `items` because their first run ever already found the
    /// access closed. They need no vendor on the list either.
    #[serde(skip)]
    pub(crate) closed_before: Vec<Provider>,
    /// The audit engagements that sampled this leaver, oldest sample first.
    pub samples: Vec<OffboardingSample>,
    /// Whether the departure still stands, so a mistaken one can be undone.
    pub undoable: bool,
    /// The person's app membership. Null when they have none, for a departure they came back
    /// from, and for an audit team's sample.
    #[schema(required = true)]
    pub app_membership: Option<AppMembership>,
    /// The role the membership opens again with when the departure is undone, or null when it does not.
    #[schema(required = true)]
    pub closed_role: Option<ClosedRole>,
}

/// A recorded vendor that was put on a leaver's list or taken off it.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffboardingVendorChange {
    /// The name the vendor had when it was put on the list.
    pub name: String,
    pub added: bool,
    pub by: PersonRef,
    pub at: DateTime<Utc>,
}

impl NamesPeople for OffboardingRecord {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = Vec::new();
        for item in &mut self.items {
            people.extend(item.owner.as_mut());
            if let Some(confirmation) = &mut item.confirmation {
                people.push(&mut confirmation.confirmed_by);
            }
        }
        people.extend(self.vendor_changes.iter_mut().map(|change| &mut change.by));
        people
    }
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
    /// Leavers no system or task applies to.
    pub nothing_to_check: i64,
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
    /// What stands between the cells: comma (default) or semicolon.
    #[serde(default)]
    #[param(inline, required = false)]
    pub separator: CsvSeparator,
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
    /// The item's key: `system:<id>` or `connector:<provider/rule/target>`. A service account
    /// ends when it is revoked, expires or is handed over, and is never confirmed by hand.
    pub item_key: String,
    /// The day access was removed or the item completed (UTC), not in the future.
    pub removed_on: NaiveDate,
    /// A ticket number, link or other reference. Optional only when the checklist permits it.
    #[serde(default)]
    pub reference: String,
    /// Up to 5 evidence documents of the workspace that prove it, for example a screenshot or an
    /// export from the system's admin console.
    #[serde(default)]
    pub document_ids: Vec<String>,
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

pub(crate) fn bound_to_session(
    workspace_id: &str,
    member_id: &str,
    member: &Member,
) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(errors::not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

/// Include connectors that configure grace days on the connector instead of in the test catalogue.
fn leaver_rules() -> Vec<String> {
    let rules: BTreeSet<&str> = test_catalog::rule_parameters()
        .filter(|rule| {
            rule.parameters
                .iter()
                .any(|parameter| parameter.key == LEAVER_SETTING)
        })
        .map(|rule| rule.rule_id)
        .chain(["mongodb-atlas-leavers-removed", "render-leavers-removed"])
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

impl DepartureRow {
    /// The IDs the person can appear under in a run: the namespaced `provider:id` of a composed
    /// roster, the bare ID of a single-source one, and the account the identity provider lists
    /// for someone who left under an earlier source.
    fn roster_ids(&self) -> BTreeSet<String> {
        let mut ids: BTreeSet<String> = self.account_ids.iter().cloned().collect();
        if let Some(external_ref) = &self.external_ref {
            ids.insert(external_ref.clone());
            if let Some((provider, id)) = external_ref.split_once(':')
                && (matches!(
                    provider,
                    "rippling" | "bamboohr" | "deel" | "personio" | "hibob"
                ) || Provider::parse(provider).is_some_and(people_source::is_provider))
                && !id.is_empty()
            {
                ids.insert(id.to_owned());
            }
        }
        ids
    }
}

#[derive(FromRow)]
struct ConnectorRow {
    provider: String,
    rule_id: String,
    target_id: String,
    target_name: String,
    first_run_at: DateTime<Utc>,
    last_run_at: DateTime<Utc>,
}

struct Connector {
    key: String,
    rule_id: String,
    target_id: String,
    /// The first run of its test on any account, also one whose evidence retention deleted.
    first_run_at: DateTime<Utc>,
    view: OffboardingConnector,
}

impl Connector {
    /// Whether a confirmation recorded under `key` is for this system. AWS is one system per
    /// connection, so one recorded while its settings named another account still counts.
    fn confirmed_by(&self, key: &str) -> bool {
        key == self.key
            || (self.view.provider == Provider::Aws
                && key.rsplit_once('/').is_some_and(|(system, _)| {
                    self.key
                        .rsplit_once('/')
                        .is_some_and(|(own, _)| own == system)
                }))
    }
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
    owner_eligible: Option<bool>,
    due_offset_days: Option<i32>,
    evidence_required: bool,
    created_at: DateTime<Utc>,
    archived_at: Option<DateTime<Utc>>,
    /// The one departure a recorded vendor was put on the list of. None for a system that applies
    /// to everybody who leaves.
    departure_id: Option<i64>,
    vendor_id: Option<i64>,
    #[sqlx(json)]
    created_by: PersonRef,
    #[sqlx(json(nullable))]
    archived_by: Option<PersonRef>,
}

impl From<SystemRow> for OffboardingSystem {
    fn from(row: SystemRow) -> Self {
        Self {
            id: row.id.to_string(),
            owner_eligible: row.owner_eligible,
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

fn system_columns() -> String {
    let eligible = MANAGE_PROGRAM.member_sql("m");
    let owner = person_sql!(
        "offboarding_systems.workspace_id",
        "offboarding_systems.owner_member_id"
    );
    let created_by = person_sql!(
        "offboarding_systems.workspace_id",
        "offboarding_systems.created_by_member_id"
    );
    let archived_by = person_sql!(
        "offboarding_systems.workspace_id",
        "offboarding_systems.archived_by_member_id"
    );
    format!(
        "id, name, kind, created_at, archived_at, due_offset_days, evidence_required,
         departure_id, vendor_id,
         {owner} AS owner, {created_by} AS created_by, {archived_by} AS archived_by,
         CASE WHEN owner_member_id IS NOT NULL THEN EXISTS (
             SELECT 1 FROM workspace_members m
             WHERE (m.workspace_id, m.member_id) =
                   (offboarding_systems.workspace_id, offboarding_systems.owner_member_id)
               AND {eligible}
         ) END AS owner_eligible"
    )
}

/// The systems that apply to everybody who leaves, and the vendors on the lists of `departures`.
async fn systems(
    connection: &mut PgConnection,
    workspace: &str,
    departures: &[i64],
) -> Result<Vec<SystemRow>, AppError> {
    sqlx::query_as::<_, SystemRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {}
         FROM offboarding_systems
         WHERE workspace_id = $1 AND (departure_id IS NULL OR departure_id = ANY($2))
         ORDER BY archived_at IS NOT NULL, lower(name), id",
        system_columns()
    )))
    .bind(workspace)
    .bind(departures)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The connected systems a leaver's access is followed in. AWS is one system per connection, under
/// the account in its settings: a member confirms a removal there for every account it reads, so an
/// added account asks for nothing more and its name stays out of the records shared with auditors.
/// Once the settings name another account, the results of the earlier one add no second system.
async fn connectors(
    connection: &mut PgConnection,
    workspace: &str,
    rules: &[String],
) -> Result<Vec<Connector>, AppError> {
    let rows = sqlx::query_as::<_, ConnectorRow>(
        "WITH deleted AS MATERIALIZED (
             SELECT gone.rule_id, min(run.checked_at) AS first_run_at
             FROM deleted_connector_results gone
             JOIN checks run ON (run.workspace_id, run.id) = (gone.workspace_id, gone.check_id)
             WHERE gone.workspace_id = $1 AND (gone.rule_id = ANY($2) OR gone.rule_id IS NULL)
             GROUP BY gone.rule_id
         )
         SELECT record.provider, record.rule_id, record.target_id,
                (array_agg(record.target_name ORDER BY run.checked_at DESC))[1] AS target_name,
                LEAST(min(min(run.checked_at)) OVER (PARTITION BY record.rule_id), (
                    -- The oldest deleted results do not say which test they are of: any may be.
                    SELECT min(deleted.first_run_at) FROM deleted
                    WHERE deleted.rule_id = record.rule_id OR deleted.rule_id IS NULL
                )) AS first_run_at,
                max(run.checked_at) AS last_run_at
         FROM connector_check_records record
         JOIN checks run ON (run.workspace_id, run.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.rule_id = ANY($2)
           AND NOT (record.provider = 'aws' AND EXISTS (
               SELECT 1 FROM aws_accounts added
               WHERE (added.workspace_id, added.account_id) = (record.workspace_id, record.target_id)))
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
                first_run_at: row.first_run_at,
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
    connectors.sort_by_key(|connector| Reverse(connector.view.last_run_at));
    let mut aws_rules = BTreeSet::new();
    connectors.retain(|connector| {
        connector.view.provider != Provider::Aws || aws_rules.insert(connector.rule_id.clone())
    });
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

#[derive(Clone, FromRow)]
struct DepartureRow {
    id: i64,
    person_id: i64,
    member_id: Option<String>,
    /// The reference the person had when they left.
    external_ref: Option<String>,
    /// The accounts the identity provider the people come from lists for a person who left under
    /// another source, by ID.
    account_ids: Vec<String>,
    display_name: String,
    email: Option<String>,
    department: Option<String>,
    left_on: NaiveDate,
    left_at: DateTime<Utc>,
    reason: String,
    undoable: bool,
    app_membership: Option<AppMembership>,
    #[sqlx(json(nullable))]
    closed_role: Option<ClosedRole>,
}

fn departure_select() -> String {
    format!(
        "SELECT departure.id, departure.person_id, person.member_id,
            COALESCE(departure.roster_ref, person.external_ref) AS external_ref,
            person.display_name, person.email, person.department,
            ARRAY(SELECT account.account_id FROM people_source_accounts account
                  WHERE account.workspace_id = person.workspace_id
                    AND lower(account.email) = lower(person.email)
                    -- Not an account of someone who had the address before or was given it since.
                    AND NOT starts_with(
                        COALESCE(departure.roster_ref, person.external_ref, ''),
                        account.provider || ':')
                    AND (account.created_on IS NULL OR account.created_on <= departure.left_on)
                    AND NOT EXISTS (
                        SELECT 1 FROM policy_directory_people other
                        WHERE other.workspace_id = person.workspace_id AND other.id <> person.id
                          AND other.external_ref = account.provider || ':' || account.account_id)
                 ) AS account_ids,
            departure.left_on, departure.left_at, departure.reason,
            departure.rejoined_at IS NULL AS undoable,
            CASE WHEN departure.rejoined_at IS NULL THEN {} END AS app_membership,
            CASE WHEN departure.rejoined_at IS NULL THEN {} END AS closed_role
     FROM policy_directory_person_departures departure
     JOIN policy_directory_people person
       ON (person.workspace_id, person.id) = (departure.workspace_id, departure.person_id)
     WHERE departure.workspace_id = $1",
        membership_sql("person"),
        closed_role_sql("person"),
    )
}

/// Up to [`LEAVER_BATCH`] departures of a period, the latest end date first, after the departure
/// `after` (its end date and ID).
async fn departures(
    connection: &mut PgConnection,
    workspace: &str,
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
    after: Option<(NaiveDate, i64)>,
) -> Result<Vec<DepartureRow>, AppError> {
    sqlx::query_as::<_, DepartureRow>(sqlx::AssertSqlSafe(format!(
        "{}
           AND departure.undone_at IS NULL
           AND ($2::date IS NULL OR departure.left_on >= $2)
           AND ($3::date IS NULL OR departure.left_on <= $3)
           AND ($5::date IS NULL OR (departure.left_on, departure.id) < ($5, $6))
         ORDER BY departure.left_on DESC, departure.id DESC
         LIMIT $4",
        departure_select()
    )))
    .bind(workspace)
    .bind(from)
    .bind(to)
    .bind(LEAVER_BATCH as i64)
    .bind(after.map(|(left_on, _)| left_on))
    .bind(after.map(|(_, id)| id))
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The record of every leaver of a period, the latest end date first, and the evidence of the
/// last batch, whose settings, systems and connectors are the workspace's. Refuses a period whose
/// file holds more than `rows_max` rows, before it reads on.
async fn records(
    connection: &mut PgConnection,
    workspace: &str,
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
    rows_max: Option<usize>,
) -> Result<(Evidence, Vec<OffboardingRecord>), AppError> {
    let mut records: Vec<OffboardingRecord> = Vec::new();
    let mut rows = 0;
    let mut after = None;
    loop {
        let batch = departures(&mut *connection, workspace, from, to, after).await?;
        let evidence = evidence(&mut *connection, workspace, &batch).await?;
        for departure in &batch {
            let record = build(&evidence, departure);
            rows += record.items.len().max(1);
            records.push(record);
        }
        refuse_more(rows_max.is_some_and(|most| rows > most))?;
        match batch.last() {
            Some(last) if batch.len() == LEAVER_BATCH => after = Some((last.left_on, last.id)),
            _ => return Ok((evidence, records)),
        }
    }
}

async fn departure(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Option<DepartureRow>, AppError> {
    sqlx::query_as::<_, DepartureRow>(sqlx::AssertSqlSafe(format!(
        "{} AND departure.id = $2 AND departure.undone_at IS NULL",
        departure_select()
    )))
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[derive(FromRow)]
struct ServiceAccountRow {
    departure_id: i64,
    id: i64,
    name: String,
    /// The member who took the account over from the leaver, or who answers for it now.
    #[sqlx(json)]
    responsible: PersonRef,
    revoked_at: Option<DateTime<Utc>>,
    expired_at: Option<DateTime<Utc>>,
    /// When an administrator handed the account from the leaver to another member, ending the
    /// last stretch the leaver answered for it that reached into the end date. Later hand-overs
    /// do not change what the record says about the leaver.
    handed_over_at: Option<DateTime<Utc>>,
}

impl ServiceAccountRow {
    /// When and how the account stopped being the leaver's: the first of its revocation, the
    /// expiry of its credential and its hand-over.
    fn ended(&self) -> Option<(DateTime<Utc>, OffboardingServiceAccountEnd)> {
        [
            (self.revoked_at, OffboardingServiceAccountEnd::Revoked),
            (self.expired_at, OffboardingServiceAccountEnd::Expired),
            (
                self.handed_over_at,
                OffboardingServiceAccountEnd::HandedOver,
            ),
        ]
        .into_iter()
        .filter_map(|(at, how)| at.map(|at| (at, how)))
        .min_by_key(|(at, _)| *at)
    }
}

/// The service accounts each leaver answered for at any moment of their end date. Whoever creates
/// an account answers for it until an administrator hands it over, and each hand-over is in the
/// activity log, so each stretch of time up to a hand-over belongs to the member it names as
/// `from`, and the stretch after the last one to the current member. An account handed to the
/// leaver and away again within the end date is theirs too, and one handed away and back that
/// day is still theirs at its end.
///
/// The leaver is the person's member. A person linked to no member is matched by contact email;
/// with a link the email would only add another member's accounts.
async fn service_accounts(
    connection: &mut PgConnection,
    workspace: &str,
    departures: &[DepartureRow],
) -> Result<Vec<ServiceAccountRow>, AppError> {
    if departures.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<i64> = departures.iter().map(|departure| departure.id).collect();
    let members: Vec<Option<String>> = departures
        .iter()
        .map(|departure| departure.member_id.clone())
        .collect();
    let emails: Vec<Option<String>> = departures
        .iter()
        .map(|departure| departure.email.clone())
        .collect();
    let starts: Vec<DateTime<Utc>> = departures
        .iter()
        .map(|departure| day_start(departure.left_on))
        .collect();
    let responsible = person_sql!(
        "account.workspace_id",
        "COALESCE(handed.to_member, account.responsible)"
    );
    sqlx::query_as::<_, ServiceAccountRow>(sqlx::AssertSqlSafe(format!(
        "WITH leaver AS (
             SELECT departure.id AS departure_id,
                    tstzrange(departure.day_start, departure.day_start + interval '24 hours')
                        AS end_day,
                    array_agg(DISTINCT matched.member_id) AS members
             FROM unnest($2::bigint[], $3::text[], $4::text[], $5::timestamptz[])
                 AS departure(id, member_id, email, day_start)
             CROSS JOIN LATERAL (
                 SELECT departure.member_id WHERE departure.member_id IS NOT NULL
                 UNION
                 SELECT profile.member_id FROM workspace_member_profiles profile
                 WHERE profile.workspace_id = $1 AND departure.member_id IS NULL
                   AND lower(btrim(profile.contact_email)) = lower(btrim(departure.email))
             ) AS matched(member_id)
             GROUP BY departure.id, departure.day_start
         ),
         hand_over AS (
             SELECT event.id, event.api_token_id AS account_id, event.occurred_at,
                    event.service_responsibility->>'from' AS from_member,
                    event.service_responsibility->>'to' AS to_member,
                    lag(event.occurred_at) OVER (
                        PARTITION BY event.api_token_id ORDER BY event.occurred_at, event.id
                    ) AS previous_at
             FROM access_events event
             WHERE event.workspace_id = $1 AND event.kind = 'service_account_reassigned'
         ),
         account AS (
             SELECT service.workspace_id, service.id, service.name, first.created_at,
                    COALESCE(service.responsible_member_id, first.created_by_member_id)
                        AS responsible,
                    credential.revoked_at,
                    CASE WHEN credential.expires_at <= statement_timestamp()
                         THEN credential.expires_at END AS expired_at
             FROM service_accounts service
             JOIN api_tokens first
               ON (first.workspace_id, first.id) = (service.workspace_id, service.id)
             JOIN api_tokens credential
               ON credential.workspace_id = service.workspace_id
              AND credential.service_account_id = service.id
              AND NOT credential.replaced
             WHERE service.workspace_id = $1
         ),
         holding AS (
             SELECT hand_over.account_id, hand_over.from_member AS member_id,
                    tstzrange(hand_over.previous_at, hand_over.occurred_at) AS during
             FROM hand_over
             UNION ALL
             SELECT account.id, account.responsible, tstzrange(last.occurred_at, NULL)
             FROM account
             LEFT JOIN (
                 SELECT hand_over.account_id, max(hand_over.occurred_at) AS occurred_at
                 FROM hand_over
                 GROUP BY hand_over.account_id
             ) AS last ON last.account_id = account.id
         ),
         held AS (
             SELECT DISTINCT ON (leaver.departure_id, holding.account_id)
                    leaver.departure_id, leaver.members, leaver.end_day, holding.account_id,
                    lower(holding.during) AS since
             FROM leaver
             JOIN holding
               ON holding.member_id = ANY(leaver.members) AND holding.during && leaver.end_day
             ORDER BY leaver.departure_id, holding.account_id, lower(holding.during) DESC NULLS LAST
         )
         SELECT held.departure_id, account.id, account.name, {responsible} AS responsible,
                account.revoked_at, account.expired_at, handed.occurred_at AS handed_over_at
         FROM held
         JOIN account
           ON account.id = held.account_id AND account.created_at < upper(held.end_day)
         LEFT JOIN LATERAL (
             SELECT hand_over.occurred_at, hand_over.to_member
             FROM hand_over
             WHERE hand_over.account_id = account.id
               AND (held.since IS NULL OR hand_over.occurred_at >= held.since)
               AND hand_over.from_member = ANY(held.members)
               AND hand_over.to_member <> ALL(held.members)
             ORDER BY hand_over.occurred_at, hand_over.id
             LIMIT 1
         ) AS handed ON true
         ORDER BY held.departure_id, lower(account.name), account.id"
    )))
    .bind(workspace)
    .bind(&ids)
    .bind(&members)
    .bind(&emails)
    .bind(&starts)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[derive(FromRow)]
struct HitRow {
    rule_id: String,
    target_id: String,
    key: String,
    since: DateTime<Utc>,
    /// Whether the runs read everything.
    complete: bool,
    first_at: DateTime<Utc>,
    first_check: String,
    last_at: DateTime<Utc>,
}

/// What the connectors' runs on or after each end date say, per rule, target and leaver key, apart
/// for runs that read everything and runs that did not. A removal counts only when no later run
/// finds the account active. Matches historical observations without rewriting the
/// content-addressed checks.
async fn hits(
    connection: &mut PgConnection,
    workspace: &str,
    rules: &[String],
    departures: &[DepartureRow],
) -> Result<Vec<HitRow>, AppError> {
    let mut keys = Vec::new();
    let mut since = Vec::new();
    for departure in departures {
        let start = day_start(departure.left_on);
        for id in departure.roster_ids() {
            for order in 0..=3 {
                keys.push(leaver_key(order, &id));
                since.push(start);
            }
        }
    }
    let Some(earliest) = since.iter().min().copied() else {
        return Ok(Vec::new());
    };
    sqlx::query_as::<_, HitRow>(include_str!("offboarding/hits.sql"))
        .bind(workspace)
        .bind(&keys)
        .bind(&since)
        .bind(rules)
        .bind(earliest)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// A person whose HR records contradict each other in a run, so the run could not judge them.
#[derive(FromRow)]
struct ConflictRow {
    departure_id: i64,
    rule_id: String,
    target_id: String,
}

/// The runs on or after each end date that name the person only as an HR conflict. Such a fact holds
/// no person ID and starts with the work email address; a person whose address is no longer known
/// could be any of them.
async fn conflicts(
    connection: &mut PgConnection,
    workspace: &str,
    rules: &[String],
    departures: &[DepartureRow],
) -> Result<Vec<ConflictRow>, AppError> {
    let since: Vec<DateTime<Utc>> = departures
        .iter()
        .map(|departure| day_start(departure.left_on))
        .collect();
    let Some(earliest) = since.iter().min().copied() else {
        return Ok(Vec::new());
    };
    let ids: Vec<i64> = departures.iter().map(|departure| departure.id).collect();
    let emails: Vec<Option<&str>> = departures
        .iter()
        .map(|departure| departure.email.as_deref())
        .collect();
    sqlx::query_as::<_, ConflictRow>(
        "WITH named AS MATERIALIZED (
             SELECT record.rule_id, record.target_id,
                    lower(split_part(fact.detail, ' ', 1)) AS email,
                    max(run.checked_at) AS last_at
             FROM connector_check_records record
             JOIN checks run ON (run.workspace_id, run.id) = (record.workspace_id, record.check_id)
             JOIN observations fact
               ON (fact.workspace_id, fact.check_id) = (record.workspace_id, record.check_id)
             WHERE record.workspace_id = $1 AND record.rule_id = ANY($2)
               AND run.checked_at >= $3
               AND starts_with(fact.id, record.check_id || ':hr-roster-conflict-')
             GROUP BY 1, 2, 3
         )
         SELECT DISTINCT departure.id AS departure_id, named.rule_id, named.target_id
         FROM unnest($4::bigint[], $5::text[], $6::timestamptz[]) AS departure(id, email, since)
         JOIN named
           ON named.last_at >= departure.since
          AND (departure.email IS NULL OR lower(trim(departure.email)) = named.email)",
    )
    .bind(workspace)
    .bind(rules)
    .bind(earliest)
    .bind(&ids)
    .bind(&emails)
    .bind(&since)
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
    #[sqlx(json)]
    documents: Vec<OffboardingDocument>,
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
        " AS confirmed_by, confirmation.confirmed_at,
                COALESCE((
                    SELECT jsonb_agg(jsonb_build_object('id', document.id::text, 'title', document.title)
                                     ORDER BY document.id)
                    FROM offboarding_confirmation_documents link
                    JOIN evidence_documents document
                      ON (document.workspace_id, document.id) = (link.workspace_id, link.document_id)
                    WHERE (link.workspace_id, link.confirmation_id)
                        = (confirmation.workspace_id, confirmation.id)
                ), '[]'::jsonb) AS documents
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

pub(crate) async fn today_utc(connection: &mut PgConnection) -> Result<NaiveDate, AppError> {
    sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// What a connector found for one leaver on or after their end date.
#[derive(Default)]
struct Found {
    /// The first run without an active account, per person ID the leaver has.
    removed: Vec<(DateTime<Utc>, String)>,
    last_active: Option<DateTime<Utc>>,
    /// Whether any run, also one that did not read everything, found the account open or could
    /// not judge it.
    unsettled: bool,
}

/// Everything a set of records is built from.
struct Evidence {
    settings: OffboardingSettings,
    today: NaiveDate,
    systems: Vec<SystemRow>,
    connectors: Vec<Connector>,
    found: BTreeMap<(i64, String), Found>,
    confirmations: Vec<ConfirmationRow>,
    samples: Vec<SampleRow>,
    service_accounts: Vec<ServiceAccountRow>,
}

#[derive(FromRow)]
struct SampleRow {
    departure_id: i64,
    engagement_id: String,
    engagement_title: String,
    sampled_at: DateTime<Utc>,
}

/// The audit engagements whose "people who left" population sampled each leaver. A population row
/// names the person and their last day, which is the departure it stands for.
async fn samples(
    connection: &mut PgConnection,
    workspace: &str,
    departures: &[i64],
) -> Result<Vec<SampleRow>, AppError> {
    sqlx::query_as::<_, SampleRow>(
        "SELECT departure.id AS departure_id, engagement.id AS engagement_id,
                engagement.title AS engagement_title, min(draw.drawn_at) AS sampled_at
         FROM policy_directory_person_departures departure
         JOIN audit_engagement_population_rows item
           ON item.workspace_id = departure.workspace_id
          AND item.item_key = 'person:' || departure.person_id
          AND item.facts->>'date' = departure.left_on::text
         JOIN audit_engagement_populations population
           ON (population.workspace_id, population.id) = (item.workspace_id, item.population_id)
          AND population.kind = 'people_left'
         JOIN audit_engagement_population_samples sample
           ON (sample.workspace_id, sample.population_id, sample.ordinal)
            = (item.workspace_id, item.population_id, item.ordinal)
         JOIN audit_engagement_population_draws draw
           ON (draw.workspace_id, draw.id) = (sample.workspace_id, sample.draw_id)
         JOIN audit_engagements engagement
           ON (engagement.workspace_id, engagement.id)
            = (population.workspace_id, population.engagement_id)
         WHERE departure.workspace_id = $1 AND departure.id = ANY($2)
         GROUP BY departure.id, engagement.id, engagement.title
         ORDER BY min(draw.drawn_at), engagement.id",
    )
    .bind(workspace)
    .bind(departures)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn evidence(
    connection: &mut PgConnection,
    workspace: &str,
    departures: &[DepartureRow],
) -> Result<Evidence, AppError> {
    let settings = settings(&mut *connection, workspace).await?;
    let today = today_utc(&mut *connection).await?;
    let rules = leaver_rules();
    let connectors = connectors(&mut *connection, workspace, &rules).await?;
    let hits = hits(&mut *connection, workspace, &rules, departures).await?;
    let conflicts = conflicts(&mut *connection, workspace, &rules, departures).await?;
    let ids: Vec<i64> = departures.iter().map(|departure| departure.id).collect();
    let systems = systems(&mut *connection, workspace, &ids).await?;
    let confirmations = confirmations(&mut *connection, workspace, &ids).await?;
    let samples = samples(&mut *connection, workspace, &ids).await?;
    let service_accounts = service_accounts(&mut *connection, workspace, departures).await?;

    // Which departure each looked-up key belongs to.
    let mut owners: BTreeMap<(String, DateTime<Utc>), Vec<i64>> = BTreeMap::new();
    for departure in departures {
        for id in departure.roster_ids() {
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
            entry.unsettled |= order != 3;
            // Only a run that read everything says when the account was closed or open.
            if !hit.complete {
                continue;
            }
            match order {
                3 => entry.removed.push((hit.first_at, hit.first_check.clone())),
                0 | 2 => {
                    entry.last_active = entry.last_active.max(Some(hit.last_at));
                }
                _ => {}
            }
        }
    }
    for row in &conflicts {
        if let Some(connector) = connector_of.get(&(row.rule_id.as_str(), row.target_id.as_str())) {
            found
                .entry((row.departure_id, (*connector).to_owned()))
                .or_default()
                .unsettled = true;
        }
    }
    Ok(Evidence {
        settings,
        today,
        systems,
        connectors,
        found,
        confirmations,
        samples,
        service_accounts,
    })
}

fn confirmation_view(row: &ConfirmationRow) -> OffboardingConfirmation {
    OffboardingConfirmation {
        id: row.id.to_string(),
        removed_on: row.removed_on,
        reference: row.reference.clone(),
        confirmed_by: row.confirmed_by.clone(),
        confirmed_at: row.confirmed_at,
        documents: row.documents.clone(),
    }
}

/// Checklist tasks start with new departures. A backdated HR import must not
/// create an obligation before the task existed, even if recorded later.
fn system_applies(system: &SystemRow, departure: &DepartureRow) -> bool {
    if let Some(only) = system.departure_id {
        return only == departure.id && system.archived_at.is_none();
    }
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

/// When an item's system came to the record, and when its removal was settled there.
struct Timing {
    since: Option<DateTime<Utc>>,
    settled_at: Option<DateTime<Utc>>,
    /// Whether any run found the account open or could not judge it.
    unsettled: bool,
}

/// Leaves out a connected system whose test first ran after the record was finished and whose
/// very first run already found the account closed, as did every later run that names the person:
/// the removal reads as late only because the test came later. Whatever is not proven that way
/// stays on the record. The second list names the systems left out.
fn without_later_tests(
    items: Vec<(OffboardingItem, Timing)>,
) -> (Vec<OffboardingItem>, Vec<Provider>) {
    let keep: Vec<bool> = items
        .iter()
        .map(|(item, timing)| {
            let Some(first_run_at) = timing.since else {
                return true;
            };
            if item.kind != OffboardingSystemKind::Connector
                || item.state != OffboardingState::Late
                || item.confirmation.is_some()
                || timing.unsettled
                || item.observed_at != Some(first_run_at)
            {
                return true;
            }
            let mut earlier = items
                .iter()
                .filter(|(_, other)| other.since.is_none_or(|since| since < first_run_at))
                .peekable();
            let was_finished = earlier.peek().is_some()
                && earlier.all(|(_, other)| other.settled_at.is_some_and(|at| at < first_run_at));
            !was_finished
        })
        .collect();
    let (kept, left_out): (Vec<_>, Vec<_>) = items
        .into_iter()
        .zip(keep)
        .partition(|(_, is_kept)| *is_kept);
    (
        kept.into_iter().map(|((item, _), _)| item).collect(),
        left_out
            .into_iter()
            .filter_map(|((item, _), _)| item.provider)
            .collect(),
    )
}

/// Who put which vendor on a leaver's list and who took one off, the latest first.
fn vendor_changes(systems: &[SystemRow], departure: &DepartureRow) -> Vec<OffboardingVendorChange> {
    let mut changes: Vec<_> = systems
        .iter()
        .filter(|system| system.departure_id == Some(departure.id))
        .flat_map(|system| {
            let change = |added, by: &PersonRef, at| OffboardingVendorChange {
                name: system.name.clone(),
                added,
                by: by.clone(),
                at,
            };
            [
                Some(change(true, &system.created_by, system.created_at)),
                system
                    .archived_by
                    .as_ref()
                    .zip(system.archived_at)
                    .map(|(by, at)| change(false, by, at)),
            ]
        })
        .flatten()
        .collect();
    changes.sort_by(|a, b| (b.at, &a.name).cmp(&(a.at, &b.name)));
    changes
}

fn build(evidence: &Evidence, departure: &DepartureRow) -> OffboardingRecord {
    let deadline = deadline_on(departure.left_on, evidence.settings.removal_days);
    let today = evidence.today;
    let mut items = Vec::new();
    for connector in &evidence.connectors {
        let found = evidence.found.get(&(departure.id, connector.key.clone()));
        let confirmation = evidence.confirmations.iter().find(|row| {
            row.departure_id == departure.id
                && row
                    .connector_key
                    .as_deref()
                    .is_some_and(|key| connector.confirmed_by(key))
        });
        let last_active = found.and_then(|found| found.last_active);
        // A later run that finds the account active overrules both kinds of evidence.
        let observed = found.and_then(|found| {
            found
                .removed
                .iter()
                .filter(|(at, _)| last_active.is_none_or(|active| active < *at))
                .min()
                .cloned()
        });
        let observed_on = observed.as_ref().map(|(at, _)| at.date_naive());
        let confirmed_on = confirmation
            .filter(|row| {
                last_active.is_none_or(|active| {
                    active < row.confirmed_at && active.date_naive() <= row.removed_on
                })
            })
            .map(|row| row.removed_on);
        // The earlier of what the connector proves and what a member confirmed.
        let (evidence_kind, removed_on) = match (observed_on, confirmed_on) {
            (Some(seen), Some(confirmed)) if confirmed < seen => {
                (OffboardingEvidence::Confirmed, Some(confirmed))
            }
            (Some(seen), _) => (OffboardingEvidence::Observed, Some(seen)),
            (None, Some(confirmed)) => (OffboardingEvidence::Confirmed, Some(confirmed)),
            (None, None) if last_active.is_some() => (OffboardingEvidence::StillActive, None),
            (None, None) => (OffboardingEvidence::NotVerified, None),
        };
        let timing = Timing {
            since: Some(connector.first_run_at),
            // The first of the two that settled it: a later confirmation moves nothing.
            settled_at: [
                observed.as_ref().map(|(at, _)| *at),
                confirmed_on.and(confirmation).map(|row| row.confirmed_at),
            ]
            .into_iter()
            .flatten()
            .min(),
            unsettled: found.is_some_and(|found| found.unsettled),
        };
        let item = OffboardingItem {
            key: format!("connector:{}", connector.key),
            kind: OffboardingSystemKind::Connector,
            name: connector.view.name.clone(),
            target_name: Some(connector.view.target_name.clone()),
            provider: Some(connector.view.provider),
            system_id: None,
            vendor_id: None,
            service_account_id: None,
            service_account_end: None,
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
            last_active_at: last_active,
            confirmation: confirmation.map(confirmation_view),
        };
        items.push((item, timing));
    }
    for system in evidence.systems.iter().filter(|system| {
        system
            .departure_id
            .is_none_or(|departure_id| departure_id == departure.id)
    }) {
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
        let timing = Timing {
            since: Some(system.created_at),
            settled_at: confirmation.map(|row| row.confirmed_at),
            unsettled: false,
        };
        let item = OffboardingItem {
            key: format!("system:{}", system.id),
            kind: system.kind,
            name: system.name.clone(),
            target_name: None,
            provider: None,
            system_id: Some(system.id.to_string()),
            vendor_id: system.vendor_id.map(|id| id.to_string()),
            service_account_id: None,
            service_account_end: None,
            owner: system.owner.clone(),
            owner_eligible: system.owner_eligible,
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
        };
        items.push((item, timing));
    }
    let left = day_start(departure.left_on);
    for account in evidence
        .service_accounts
        .iter()
        .filter(|account| account.departure_id == departure.id)
    {
        let ended = account.ended();
        // An account that no longer worked before the end date is not theirs to hand over.
        if ended.is_some_and(|(at, _)| at < left) {
            continue;
        }
        let removed_on = ended.map(|(at, _)| at.date_naive());
        let timing = Timing {
            since: None,
            settled_at: ended.map(|(at, _)| at),
            unsettled: false,
        };
        let item = OffboardingItem {
            key: format!("service-account:{}", account.id),
            kind: OffboardingSystemKind::ServiceAccount,
            name: account.name.clone(),
            target_name: None,
            provider: None,
            system_id: None,
            vendor_id: None,
            service_account_id: Some(account.id.to_string()),
            service_account_end: ended.map(|(_, how)| how),
            owner: Some(account.responsible.clone()),
            owner_eligible: None,
            due_offset_days: None,
            evidence_required: false,
            deadline_on: deadline,
            state: item_state(removed_on, deadline, today),
            evidence: if ended.is_some() {
                OffboardingEvidence::Recorded
            } else {
                OffboardingEvidence::NotVerified
            },
            removed_on,
            observed_at: None,
            observed_check_id: None,
            last_active_at: None,
            confirmation: None,
        };
        items.push((item, timing));
    }
    let (items, closed_before) = without_later_tests(items);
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
            OffboardingState::NothingToCheck => {}
        }
    }
    let state = items
        .iter()
        .map(|item| item.state)
        .min()
        .unwrap_or(OffboardingState::NothingToCheck);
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
        vendor_changes: vendor_changes(&evidence.systems, departure),
        closed_before,
        samples: evidence
            .samples
            .iter()
            .filter(|sample| sample.departure_id == departure.id)
            .map(|sample| OffboardingSample {
                engagement_id: sample.engagement_id.clone(),
                engagement_title: sample.engagement_title.clone(),
                sampled_at: sample.sampled_at,
            })
            .collect(),
        undoable: departure.undoable,
        app_membership: departure.app_membership,
        closed_role: departure.closed_role.clone(),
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
        Some(OffboardingStateFilter::NothingToCheck) => state == OffboardingState::NothingToCheck,
    }
}

/// Refuses a period whose days are out of range or, with `code`, in the wrong order.
pub(crate) fn period(
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
    code: ErrorCode,
) -> Result<(), AppError> {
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
        return Err(errors::invalid_code(code));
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
    period(query.from, query.to, ErrorCode::OffboardingPeriodInvalid)?;
    let page = match query.page.as_deref() {
        None => 1,
        Some(raw) => validation::positive_id(raw)?,
    };
    if page > 100_000 {
        return Err(errors::invalid());
    }
    ensure_workspace_members_present_in_tx(&mut tx, &member.workspace_id).await?;
    let (evidence, all) =
        records(&mut tx, &member.workspace_id, query.from, query.to, None).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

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
            OffboardingState::NothingToCheck => summary.nothing_to_check += 1,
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
    let mut records: Vec<_> = matching.into_iter().skip(start).take(PAGE_SIZE).collect();
    names_as_seen_by(&member, &mut records);
    let Evidence {
        settings,
        systems,
        connectors,
        ..
    } = evidence;
    Ok(Json(OffboardingPage {
        access: member,
        settings,
        systems: systems
            .into_iter()
            .filter(|system| system.departure_id.is_none())
            .map(OffboardingSystem::from)
            .collect(),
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
    let mut record = record_of(&mut tx, &member.workspace_id, row).await?;
    names_as_seen_by(&member, [&mut record]);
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
    let previous: Option<i32> = sqlx::query_scalar(
        "SELECT removal_days FROM offboarding_settings WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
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
    // The deadline counts for everybody who left, earlier leavers included.
    let previous = previous.unwrap_or(DEFAULT_REMOVAL_DAYS);
    if previous != input.removal_days {
        program_activity::program_record(
            &mut tx,
            &member,
            "offboarding_removal_days_changed",
            ProgramRecord::Setting {
                id: "removal_days",
                previous_name: previous.to_string(),
                current_name: input.removal_days.to_string(),
            },
        )
        .await?;
    }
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
            access::require_admitted_member(&mut tx, &member.workspace_id, owner, &MANAGE_PROGRAM)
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
         WHERE workspace_id = $1 AND archived_at IS NULL AND departure_id IS NULL",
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
         RETURNING {}",
        system_columns()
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
         WHERE workspace_id = $1 AND id = $2 AND archived_at IS NULL AND departure_id IS NULL
         RETURNING {}",
        system_columns()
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

pub(crate) fn completion_reference(value: &str, required: bool) -> Result<String, AppError> {
    if !required && value.trim().is_empty() {
        return Ok(String::new());
    }
    validation::single_line_text(value, REFERENCE_MAX).ok_or_else(errors::invalid)
}

/// The evidence documents a confirmation names, checked: at most five, each a document of the
/// workspace, and only from a member who reads uploaded documents. A document of another
/// workspace reads exactly like a missing one. A training completion checks its proof here too.
pub(crate) async fn proof_documents(
    connection: &mut PgConnection,
    member: &Member,
    raw: &[String],
) -> Result<Vec<i64>, AppError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.len() > MAX_CONFIRMATION_DOCUMENTS {
        return Err(errors::invalid());
    }
    let mut ids = BTreeSet::new();
    for id in raw {
        ids.insert(validation::positive_id(id)?);
    }
    if !member.reads_uploaded_documents() {
        return Err(errors::not_found());
    }
    let ids: Vec<i64> = ids.into_iter().collect();
    let known = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM evidence_documents WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(&member.workspace_id)
    .bind(&ids)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if known != ids.len() as i64 {
        return Err(errors::not_found());
    }
    Ok(ids)
}

/// A short stable name for an item in a notification's dedupe key, whose length is bounded.
fn item_digest(key: &str) -> String {
    Sha256::digest(key.as_bytes())
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn overdue_name(item: &OffboardingItem) -> String {
    let name = match &item.target_name {
        Some(target) => format!("{} ({target})", item.name),
        None => item.name.clone(),
    };
    name.chars().take(400).collect()
}

/// Brings the overdue items of these leavers in line with their records, and announces each item
/// that has just become overdue: a checklist task to its owner while they may still own it, access
/// removals to program management, one notice per leaver. A notice is sent once: its dedupe key
/// outlives the row, so an item that is confirmed and withdrawn again is not announced twice.
async fn sync_overdue(
    connection: &mut PgConnection,
    workspace: &str,
    records: &[OffboardingRecord],
) -> Result<(), AppError> {
    let mut departures = Vec::new();
    let (mut ids, mut keys, mut names, mut owners, mut deadlines) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for record in records {
        let Ok(departure) = record.id.parse::<i64>() else {
            continue;
        };
        departures.push(departure);
        for item in &record.items {
            if item.state != OffboardingState::Overdue {
                continue;
            }
            ids.push(departure);
            keys.push(item.key.clone());
            names.push(overdue_name(item));
            owners.push(
                item.owner
                    .as_ref()
                    .filter(|_| item.owner_eligible == Some(true))
                    .map(|owner| owner.id.clone()),
            );
            deadlines.push(item.deadline_on);
        }
    }
    if departures.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "DELETE FROM offboarding_overdue_items item
         WHERE item.workspace_id = $1 AND item.departure_id = ANY($2)
           AND NOT EXISTS (
               SELECT 1 FROM unnest($3::bigint[], $4::text[]) AS kept(departure_id, item_key)
               WHERE (kept.departure_id, kept.item_key) = (item.departure_id, item.item_key)
           )",
    )
    .bind(workspace)
    .bind(&departures)
    .bind(&ids)
    .bind(&keys)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let fresh: Vec<(i64, String)> = sqlx::query_as(
        "INSERT INTO offboarding_overdue_items
             (workspace_id, departure_id, item_key, item_name, owner_member_id, deadline_on)
         SELECT $1, row.departure_id, row.item_key, row.item_name, row.owner_member_id, row.deadline_on
         FROM unnest($2::bigint[], $3::text[], $4::text[], $5::text[], $6::date[])
              AS row(departure_id, item_key, item_name, owner_member_id, deadline_on)
         ON CONFLICT (workspace_id, departure_id, item_key) DO UPDATE
             SET item_name = EXCLUDED.item_name, owner_member_id = EXCLUDED.owner_member_id,
                 deadline_on = EXCLUDED.deadline_on
         RETURNING departure_id, CASE WHEN xmax = 0 THEN item_key ELSE '' END",
    )
    .bind(workspace)
    .bind(&ids)
    .bind(&keys)
    .bind(&names)
    .bind(&owners)
    .bind(&deadlines)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    // The demo workspace sends no notifications.
    if workspace == "demo" {
        return Ok(());
    }
    let today = today_utc(&mut *connection).await?;
    let announce_from = today
        .checked_sub_days(Days::new(ANNOUNCE_WITHIN_DAYS))
        .unwrap_or(NaiveDate::MIN);
    for record in records {
        let Ok(departure) = record.id.parse::<i64>() else {
            continue;
        };
        let link = format!("/people?tab=leavers&peek={departure}");
        let mut unowned = 0_usize;
        for item in &record.items {
            let is_fresh = fresh
                .iter()
                .any(|(id, key)| *id == departure && *key == item.key);
            if !is_fresh || item.deadline_on < announce_from {
                continue;
            }
            let owner = item
                .owner
                .as_ref()
                .filter(|_| item.owner_eligible == Some(true));
            let Some(owner) = owner else {
                unowned += 1;
                continue;
            };
            let title: String = format!("{}: {}", record.person.display_name, item.name)
                .chars()
                .take(TITLE_MAX)
                .collect();
            let event = NewNotificationEvent::new(
                workspace,
                NotificationEventKind::OffboardingOverdue,
                format!("offboarding-overdue:{departure}:{}", item_digest(&item.key)),
                NotificationTarget::new("offboarding", departure.to_string(), title, link.clone()),
                RecipientScope::members([owner.id.clone()]),
            );
            notification_events::emit_in_connection(&mut *connection, event)
                .await
                .map_err(errors::database_unavailable)?;
        }
        if unowned > 0 {
            let event = NewNotificationEvent::new(
                workspace,
                NotificationEventKind::OffboardingOverdue,
                format!("offboarding-overdue:{departure}:access"),
                NotificationTarget::new(
                    "offboarding",
                    departure.to_string(),
                    record.person.display_name.clone(),
                    link.clone(),
                ),
                RecipientScope::capability(Capability::ProgramManagement),
            );
            notification_events::emit_in_connection(&mut *connection, event)
                .await
                .map_err(errors::database_unavailable)?;
        }
    }
    Ok(())
}

/// Keeps the overdue items of every workspace in step with its leavers' records, every ten
/// minutes: a connector run or the passing of a deadline changes a record without any request.
pub async fn run_overdue_sweep(pool: PgPool) {
    let mut tick = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        tick.tick().await;
        if let Err(error) = sweep_overdue(&pool).await {
            tracing::warn!(code = ?error.code(), "Overdue offboarding items could not be refreshed");
        }
    }
}

/// One pass of [`run_overdue_sweep`]: every workspace with a leaver, each in its own transaction.
/// A workspace that fails is logged and tried again on the next pass; the others go on.
async fn sweep_overdue(pool: &PgPool) -> Result<(), AppError> {
    let workspaces: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT workspace_id FROM policy_directory_person_departures ORDER BY workspace_id",
    )
    .fetch_all(pool)
    .await
    .map_err(errors::database_unavailable)?;
    for workspace in workspaces {
        if let Err(error) = sweep_workspace(pool, &workspace).await {
            tracing::warn!(
                workspace,
                code = ?error.code(),
                "Overdue offboarding items of a workspace could not be refreshed"
            );
        }
    }
    Ok(())
}

/// Brings one workspace's overdue items in line with its leavers' records. It locks the departures
/// before it reads them, as a confirmation does, so the two take turns: neither waits for the
/// other's overdue rows, and the sweep never puts back an item a confirmation just settled.
pub async fn sweep_workspace(pool: &PgPool, workspace: &str) -> Result<(), AppError> {
    let mut tx = pool.begin().await.map_err(errors::database_unavailable)?;
    sqlx::query(
        "SELECT 1 FROM policy_directory_person_departures
         WHERE workspace_id = $1 ORDER BY id FOR NO KEY UPDATE",
    )
    .bind(workspace)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (_, records) = records(&mut tx, workspace, None, None, None).await?;
    sync_overdue(&mut tx, workspace, &records).await?;
    tx.commit().await.map_err(errors::database_unavailable)
}

/// The record of the leaver a sampled row of an audit population stands for: the person and their
/// last day. `shared_with` names the engagement when the reader is on its audit team: the record
/// then keeps only what that engagement shares, the proof documents it selected and its own
/// sample, and leaves out the leaver's email.
pub async fn sampled_record(
    connection: &mut PgConnection,
    workspace: &str,
    person_id: i64,
    left_on: NaiveDate,
    shared_with: Option<&str>,
) -> Result<Option<OffboardingRecord>, AppError> {
    let row = sqlx::query_as::<_, DepartureRow>(sqlx::AssertSqlSafe(format!(
        "{} AND departure.person_id = $2 AND departure.left_on = $3
           AND departure.undone_at IS NULL
         ORDER BY departure.id DESC LIMIT 1",
        departure_select()
    )))
    .bind(workspace)
    .bind(person_id)
    .bind(left_on)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let mut record = record_of(&mut *connection, workspace, row).await?;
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
        // Free text the operator typed about the person; the sample needs only the end date.
        record.reason = String::new();
        record.undoable = false;
        record.app_membership = None;
        record.closed_role = None;
        // What was put on the list by mistake, and by whom, is not part of the sample.
        record.vendor_changes.clear();
        record
            .samples
            .retain(|sample| sample.engagement_id == engagement);
        for item in &mut record.items {
            // The audit team sees the vendor's name, as of every system, but not its ID in the register.
            item.vendor_id = None;
            if let Some(confirmation) = &mut item.confirmation {
                confirmation
                    .documents
                    .retain(|document| selected.contains(&document.id));
            }
        }
    }
    Ok(Some(record))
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

/// Whether `day` lies before the leaver had anything to remove: before their first day, where one is
/// known, or before their end date when they withdrew earlier than that. The day somebody was only
/// added to the directory is not their first day.
async fn removed_before_start(
    connection: &mut PgConnection,
    workspace: &str,
    departure: &DepartureRow,
    day: NaiveDate,
) -> Result<bool, AppError> {
    let first_day: Option<NaiveDate> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM policy_directory_people person
         WHERE person.workspace_id = $1 AND person.id = $2",
        crate::new_hires::known_start_sql("person"),
    )))
    .bind(workspace)
    .bind(departure.person_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(first_day.is_some_and(|first| day < first.min(departure.left_on)))
}

/// Whether the signed-in member is a person of the directory: the same member, or a member whose
/// contact email is the person's email.
pub(crate) async fn is_person(
    connection: &mut PgConnection,
    member: &Member,
    person_member_id: Option<&str>,
    person_email: Option<&str>,
) -> Result<bool, AppError> {
    if person_member_id == Some(member.member_id.as_str()) {
        return Ok(true);
    }
    let Some(email) = person_email else {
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
        (status = 400, description = "Invalid item, reference, a day in the future or before 2000 (offboarding_removal_date_invalid), or a day before the person started (offboarding_removal_before_start)", body = ApiError),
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
    if is_person(
        &mut tx,
        &member,
        row.member_id.as_deref(),
        row.email.as_deref(),
    )
    .await?
    {
        return Err(errors::forbidden(ErrorCode::OffboardingSelfConfirmation));
    }
    if removed_before_start(&mut tx, &member.workspace_id, &row, input.removed_on).await? {
        return Err(errors::invalid_code(
            ErrorCode::OffboardingRemovalBeforeStart,
        ));
    }
    let (system_id, connector_key, evidence_required) =
        if let Some(raw) = input.item_key.strip_prefix("system:") {
            let system = validation::positive_id(raw)?;
            let definition = systems(&mut tx, &member.workspace_id, &[id])
                .await?
                .into_iter()
                .find(|candidate| candidate.id == system && system_applies(candidate, &row))
                .ok_or_else(errors::not_found)?;
            (Some(system), None, definition.evidence_required)
        } else if let Some(key) = input.item_key.strip_prefix("connector:") {
            let connector = connectors(&mut tx, &member.workspace_id, &leaver_rules())
                .await?
                .into_iter()
                .find(|connector| connector.key == key)
                .ok_or_else(errors::not_found)?;
            // The unique index sees only the same key. The locked departure keeps this check true.
            let confirmed = confirmations(&mut tx, &member.workspace_id, &[id])
                .await?
                .iter()
                .filter_map(|row| row.connector_key.as_deref())
                .any(|key| connector.confirmed_by(key));
            if confirmed {
                return Err(errors::conflict(ErrorCode::OffboardingAlreadyConfirmed));
            }
            (None, Some(key.to_owned()), true)
        } else {
            return Err(errors::invalid());
        };
    let reference = completion_reference(&input.reference, evidence_required)?;
    let documents = proof_documents(&mut tx, &member, &input.document_ids).await?;
    let inserted = sqlx::query_scalar::<_, i64>(
        "INSERT INTO offboarding_confirmations
             (workspace_id, departure_id, system_id, connector_key, removed_on, reference,
              confirmed_by_member_id, evidence_required)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(system_id)
    .bind(&connector_key)
    .bind(input.removed_on)
    .bind(&reference)
    .bind(&member.member_id)
    .bind(evidence_required)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let Some(confirmation) = inserted else {
        return Err(errors::conflict(ErrorCode::OffboardingAlreadyConfirmed));
    };
    if !documents.is_empty() {
        sqlx::query(
            "INSERT INTO offboarding_confirmation_documents (workspace_id, confirmation_id, document_id)
             SELECT $1, $2, unnest($3::bigint[])",
        )
        .bind(&member.workspace_id)
        .bind(confirmation)
        .bind(&documents)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    let mut record = record_of(&mut tx, &member.workspace_id, row).await?;
    names_as_seen_by(&member, [&mut record]);
    sync_overdue(&mut tx, &member.workspace_id, std::slice::from_ref(&record)).await?;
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
    let mut record = record_of(&mut tx, &member.workspace_id, row).await?;
    names_as_seen_by(&member, [&mut record]);
    sync_overdue(&mut tx, &member.workspace_id, std::slice::from_ref(&record)).await?;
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
        OffboardingState::NothingToCheck => "Nothing tracked",
    }
}

fn kind_label(kind: OffboardingSystemKind) -> &'static str {
    match kind {
        OffboardingSystemKind::Checklist => "Checklist item",
        OffboardingSystemKind::Connector => "Connected system",
        OffboardingSystemKind::System => "System tracked by hand",
        OffboardingSystemKind::SharedAccount => "Shared account (rotate credentials)",
        OffboardingSystemKind::ServiceAccount => "Service account (hand over or revoke)",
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
        OffboardingEvidence::Recorded => match item.service_account_end {
            Some(OffboardingServiceAccountEnd::Revoked) => "Service account revoked".to_owned(),
            Some(OffboardingServiceAccountEnd::Expired) => {
                "Service account token expired".to_owned()
            }
            Some(OffboardingServiceAccountEnd::HandedOver) => {
                let to = item.owner.as_ref().map_or("another member", |owner| {
                    if owner.display_name.is_empty() {
                        owner.id.as_str()
                    } else {
                        owner.display_name.as_str()
                    }
                });
                format!("Service account handed to {to}")
            }
            None => String::new(),
        },
        OffboardingEvidence::NotVerified => "Not verified".to_owned(),
    }
}

/// The leaver population of a period as CSV, one row per leaver and system (one row with no system
/// for a leaver no system applies to).
pub fn render_csv(
    records: &[OffboardingRecord],
    removal_days: i32,
    separator: CsvSeparator,
) -> Vec<u8> {
    let mut file = RegisterCsv::new(
        separator,
        &[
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
        ],
    );
    for record in records {
        let checklist = record
            .items
            .iter()
            .any(|item| item.kind == OffboardingSystemKind::Checklist);
        let leaver = |deadline: NaiveDate, days: i32| {
            vec![
                record.person.display_name.clone(),
                record.person.email.clone().unwrap_or_default(),
                record.person.department.clone().unwrap_or_default(),
                record.left_on.to_string(),
                deadline.to_string(),
                days.to_string(),
                state_label(record.state, checklist).to_owned(),
            ]
        };
        if record.items.is_empty() {
            let mut row = leaver(record.deadline_on, removal_days);
            row.extend(["", "", "", "", "", "No system applies", "", ""].map(str::to_owned));
            file.row(&row);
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
                name,
                kind_label(item.kind).to_owned(),
                state_label(item.state, item.kind == OffboardingSystemKind::Checklist).to_owned(),
                item.removed_on
                    .map(|day| day.to_string())
                    .unwrap_or_default(),
                item.observed_at
                    .map(|at| at.format("%Y-%m-%dT%H:%M:%SZ").to_string())
                    .unwrap_or_default(),
                evidence_text(item),
                item.owner
                    .as_ref()
                    .map(|owner| owner.name_or_not_set().to_owned())
                    .unwrap_or_default(),
                item.evidence_required.to_string(),
            ]);
            file.row(&row);
        }
    }
    file.into_bytes()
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
        (status = 409, description = "Another download of the member is being prepared (`download_in_progress`)", body = ApiError),
        (status = 422, description = "The file would hold more than 50,000 rows (`export_too_large`)", body = ApiError),
        (status = 500, description = "Leavers could not be read", body = ApiError),
        (status = 503, description = "Other downloads are being put together (`server_busy`); try again shortly", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<OffboardingExportQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let turn = file_turns::large_download(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    period(query.from, query.to, ErrorCode::OffboardingPeriodInvalid)?;
    ensure_workspace_members_present_in_tx(&mut tx, &member.workspace_id).await?;
    let (evidence, records) = records(
        &mut tx,
        &member.workspace_id,
        query.from,
        query.to,
        Some(EXPORT_ROWS_MAX),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let (removal_days, separator) = (evidence.settings.removal_days, query.separator);
    let bytes = write_file(turn, move || render_csv(&records, removal_days, separator)).await?;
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
