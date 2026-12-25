//! Policy distribution settings, target audience rules, acknowledgement rounds,
//! automatic material-revision reissue, periodic renewal, reassignment, and exports (IAN-63).

use open_compliance_core::canonical_json::hex_lower;
use std::collections::{HashMap, HashSet};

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
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, types::Json as SqlJson};
use utoipa::{IntoParams, ToSchema};

use super::{
    MAX_BATCH_IDS,
    acknowledgements::revision_digest,
    audience::{
        active_exclusion_for_person_in_tx, resolve_person_ids_in_tx, resolve_single_person_in_tx,
    },
    bind_actor, record_event, record_event_for_actor, record_optional_policy_event, require_policy,
    roster::{
        PolicyExportFormat, PolicyExportResponse, PolicyRecipientState, PolicyRosterSourceKind,
        RosterCounts, export_response, snapshot_for_round_live,
    },
    second_text::{SecondText, second_text_sql},
    validate_calendar_date,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    control_register::{PAGE_SIZE, invalid, not_found, positive_id, text},
    errors, limits,
    people::{PersonRef, person_sql},
};
use open_compliance_core::csv_export::CsvSeparator;

const MIN_DUE_DAYS: i32 = 1;
const MIN_RENEWAL_MONTHS: i32 = 1;

/// What caused a distribution round to be issued.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum PolicyDistributionTrigger {
    Initial,
    MaterialRevision,
    Renewal,
    Reissue,
}

impl PolicyDistributionTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::MaterialRevision => "material_revision",
            Self::Renewal => "renewal",
            Self::Reissue => "reissue",
        }
    }
}

/// Operator-initiated distribution round triggers accepted by `POST .../distribution/rounds`.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDistributionManualTrigger {
    Initial,
    Renewal,
    Reissue,
}

impl From<PolicyDistributionManualTrigger> for PolicyDistributionTrigger {
    fn from(value: PolicyDistributionManualTrigger) -> Self {
        match value {
            PolicyDistributionManualTrigger::Initial => Self::Initial,
            PolicyDistributionManualTrigger::Renewal => Self::Renewal,
            PolicyDistributionManualTrigger::Reissue => Self::Reissue,
        }
    }
}

/// How a recipient row entered a distribution round.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum PolicyRecipientAddedReason {
    InitialSnapshot,
    JoinerAdded,
    ManualAddition,
    Reassignment,
}

/// Kind of event in a round's immutable snapshot history.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum PolicyDistributionEventKind {
    RoundIssued,
    JoinerAdded,
    LeaverClosed,
    RecipientExcluded,
    ExclusionLifted,
    RecipientReassigned,
    RecipientReminded,
    RecipientAcknowledged,
}

/// Policy-level distribution configuration.
#[derive(Clone, Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDistributionSettings {
    #[schema(required = true)]
    pub due_days: Option<i32>,
    #[schema(required = true)]
    pub renewal_interval_months: Option<i32>,
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub updated_by_member_id: Option<String>,
    #[schema(required = true)]
    pub updated_by: Option<PersonRef>,
}

#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAudienceRuleGroup {
    pub id: String,
    pub name: String,
    pub member_count: i64,
}

#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAudienceRulePerson {
    pub id: String,
    #[schema(required = true)]
    pub member_id: Option<String>,
    pub display_name: String,
    #[schema(required = true)]
    pub email: Option<String>,
    pub active: bool,
}

#[derive(Clone, Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAudienceRules {
    pub groups: Vec<PolicyAudienceRuleGroup>,
    pub people: Vec<PolicyAudienceRulePerson>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDistributionRoundSummary {
    pub id: String,
    pub policy_id: String,
    pub revision: i32,
    pub round_number: i32,
    pub trigger: PolicyDistributionTrigger,
    pub revision_digest: String,
    #[schema(required = true)]
    pub due_days: Option<i32>,
    pub due_on: NaiveDate,
    #[schema(required = true)]
    pub next_renewal_on: Option<NaiveDate>,
    pub issued_at: DateTime<Utc>,
    pub issued_by_member_id: String,
    pub issued_by: PersonRef,
    #[schema(required = true)]
    pub closed_at: Option<DateTime<Utc>>,
    pub renewal_due: bool,
    pub counts: RosterCounts,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct GetPolicyDistributionQuery {
    /// Cursor for paginating `rounds`; use `nextBefore` from the preceding page.
    pub before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDistributionOverview {
    pub access: Member,
    pub policy_id: String,
    #[schema(required = true)]
    pub in_force_revision: Option<i32>,
    pub settings: PolicyDistributionSettings,
    pub audience_rules: PolicyAudienceRules,
    pub rounds: Vec<PolicyDistributionRoundSummary>,
    #[schema(required = true)]
    pub next_before: Option<String>,
    #[schema(required = true)]
    pub latest_open_round_id: Option<String>,
    #[schema(required = true)]
    pub latest_open_counts: Option<RosterCounts>,
    #[schema(required = true)]
    pub renewal_due_on: Option<NaiveDate>,
    pub legacy_assignments_count: i64,
    pub legacy_acknowledged_count: i64,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdatePolicyDistributionSettings {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    /// Number of calendar days after issue until acknowledgement is due (`>= 1`).
    #[serde(default)]
    pub due_days: Option<i32>,
    /// Optional periodic renewal cadence in months (`>= 1`).
    #[serde(default)]
    pub renewal_interval_months: Option<i32>,
    /// When present, replaces the policy's active targeted audience groups.
    #[serde(default)]
    pub group_ids: Option<Vec<String>>,
    /// When present, replaces the policy's active direct directory people.
    #[serde(default)]
    pub person_ids: Option<Vec<String>>,
    /// Optional workspace member IDs combined with `personIds` when updating direct rules.
    #[serde(default)]
    pub member_ids: Option<Vec<String>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreatePolicyDistributionRound {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    pub trigger: PolicyDistributionManualTrigger,
    #[serde(default)]
    pub group_ids: Vec<String>,
    #[serde(default)]
    pub person_ids: Vec<String>,
    #[serde(default)]
    pub member_ids: Vec<String>,
    /// Due window in days (`>= 1`). Used when `dueOn` is omitted.
    #[serde(default)]
    pub due_days: Option<i32>,
    /// Explicit UTC due date. Overrides `dueDays` for this round.
    #[serde(default)]
    pub due_on: Option<NaiveDate>,
    /// Optional periodic renewal cadence in months (`>= 1`).
    #[serde(default)]
    pub renewal_interval_months: Option<i32>,
    /// Whether to save the supplied audience, due window, and renewal cadence as policy defaults.
    /// Defaults to `true` for `initial` rounds and `false` otherwise.
    #[serde(default)]
    pub save_as_policy_defaults: Option<bool>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct PolicyDistributionRoundQuery {
    #[param(inline)]
    pub status: Option<PolicyRecipientState>,
    pub q: Option<String>,
    pub before: Option<String>,
    /// Cursor for paginating `snapshotHistory`; use `nextHistoryBefore` from the preceding page.
    pub history_before: Option<String>,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct PolicyDistributionRoundExportQuery {
    #[param(inline)]
    pub format: PolicyExportFormat,
    /// What stands between the cells of a CSV file: comma (default) or semicolon.
    #[serde(default)]
    #[param(inline, required = false)]
    pub separator: CsvSeparator,
}

#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDistributionRecipient {
    pub id: String,
    pub person_id: String,
    #[schema(required = true)]
    pub member_id: Option<String>,
    pub display_name: String,
    #[schema(required = true)]
    pub email: Option<String>,
    pub source_kind: PolicyRosterSourceKind,
    #[schema(required = true)]
    pub source_group_id: Option<String>,
    #[schema(required = true)]
    pub source_group_name: Option<String>,
    pub added_at: DateTime<Utc>,
    pub added_reason: PolicyRecipientAddedReason,
    pub due_on: NaiveDate,
    pub state: PolicyRecipientState,
    #[schema(required = true)]
    pub assignment_id: Option<String>,
    #[schema(required = true)]
    pub acknowledged_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub acknowledged_revision_digest: Option<String>,
    /// The language of the text this person read; absent when the policy had one text and when no
    /// language was recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acknowledged_language: Option<String>,
    #[schema(required = true)]
    pub closed_reason: Option<String>,
    #[schema(required = true)]
    pub closed_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub last_reminded_at: Option<DateTime<Utc>>,
    pub reminder_count: i32,
}

#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDistributionEvent {
    pub id: String,
    pub round_id: String,
    #[schema(required = true)]
    pub recipient_id: Option<String>,
    pub kind: PolicyDistributionEventKind,
    #[schema(required = true)]
    pub detail: Option<String>,
    #[schema(required = true)]
    pub actor_member_id: Option<String>,
    #[sqlx(json)]
    #[schema(required = true)]
    pub actor: Option<PersonRef>,
    pub recorded_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDistributionRoundDetail {
    pub access: Member,
    pub policy_id: String,
    pub policy_title: String,
    pub round: PolicyDistributionRoundSummary,
    pub counts: RosterCounts,
    pub recipients: Vec<PolicyDistributionRecipient>,
    #[schema(required = true)]
    pub next_before: Option<String>,
    pub snapshot_history: Vec<PolicyDistributionEvent>,
    #[schema(required = true)]
    pub next_history_before: Option<String>,
    pub snapshot_history_total: i64,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddPolicyRoundRecipients {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    #[serde(default)]
    pub person_ids: Vec<String>,
    #[serde(default)]
    pub member_ids: Vec<String>,
    #[serde(default)]
    pub due_on: Option<NaiveDate>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReassignPolicyRecipient {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    pub due_on: NaiveDate,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub replacement_person_id: Option<String>,
    #[serde(default)]
    pub replacement_member_id: Option<String>,
}

/// Recipient metadata loaded by `views::policy_reminders` to send IAN-83 reminder notifications.
#[derive(Clone, Debug)]
pub struct RemindableRecipient {
    pub id: i64,
    pub person_id: i64,
    pub member_id: Option<String>,
    pub display_name: String,
    pub due_on: NaiveDate,
    pub overdue: bool,
    pub assignment_id: Option<i64>,
    pub last_reminded_at: Option<DateTime<Utc>>,
    pub open: bool,
}

/// Open distribution round metadata loaded by `views::policy_reminders`.
#[derive(Clone, Debug)]
pub struct RemindableRound {
    pub round_id: i64,
    pub policy_id: i64,
    pub policy_title: String,
    pub revision: i32,
    pub round_number: i32,
    pub today_utc: NaiveDate,
    pub recipients: Vec<RemindableRecipient>,
}

#[derive(FromRow)]
struct SettingsRow {
    due_days: Option<i32>,
    renewal_interval_months: Option<i32>,
    updated_at: DateTime<Utc>,
    updated_by_member_id: String,
    #[sqlx(json)]
    updated_by: PersonRef,
}

#[derive(FromRow)]
struct RoundSummaryRow {
    id: i64,
    policy_id: i64,
    revision: i32,
    round_number: i32,
    trigger: PolicyDistributionTrigger,
    revision_digest: String,
    due_days: Option<i32>,
    due_on: NaiveDate,
    next_renewal_on: Option<NaiveDate>,
    issued_at: DateTime<Utc>,
    issued_by_member_id: String,
    #[sqlx(json)]
    issued_by: PersonRef,
    closed_at: Option<DateTime<Utc>>,
    renewal_due: bool,
    acknowledged: i64,
    pending: i64,
    overdue: i64,
    excluded: i64,
    not_required: i64,
}

impl From<RoundSummaryRow> for PolicyDistributionRoundSummary {
    fn from(row: RoundSummaryRow) -> Self {
        let required_total = row.acknowledged + row.pending + row.overdue;
        let total = required_total + row.excluded + row.not_required;
        Self {
            id: row.id.to_string(),
            policy_id: row.policy_id.to_string(),
            revision: row.revision,
            round_number: row.round_number,
            trigger: row.trigger,
            revision_digest: row.revision_digest,
            due_days: row.due_days,
            due_on: row.due_on,
            next_renewal_on: row.next_renewal_on,
            issued_at: row.issued_at,
            issued_by_member_id: row.issued_by_member_id,
            issued_by: row.issued_by,
            closed_at: row.closed_at,
            renewal_due: row.renewal_due,
            counts: RosterCounts {
                total,
                required_total,
                acknowledged: row.acknowledged,
                pending: row.pending,
                overdue: row.overdue,
                excluded: row.excluded,
                not_required: row.not_required,
            },
        }
    }
}

#[derive(FromRow)]
struct InForceRevisionRow {
    revision: i32,
    title: String,
    content: String,
    #[sqlx(json(nullable))]
    second_text: Option<SecondText>,
}

#[derive(Clone)]
struct ResolvedTarget {
    person_id: i64,
    member_id: Option<String>,
    display_name: String,
    email: Option<String>,
    source_kind: PolicyRosterSourceKind,
    source_group_id: Option<i64>,
    source_group_name: Option<String>,
}

#[derive(FromRow)]
struct GroupTargetRow {
    group_id: i64,
    group_name: String,
    person_id: i64,
    member_id: Option<String>,
    display_name: String,
    email: Option<String>,
}

#[derive(FromRow)]
struct DirectTargetRow {
    person_id: i64,
    member_id: Option<String>,
    display_name: String,
    email: Option<String>,
}

#[derive(FromRow)]
struct DueMaterialCandidate {
    workspace_id: String,
    policy_id: i64,
    revision: i32,
    published_by_member_id: String,
    effective_from: NaiveDate,
}

#[derive(FromRow)]
struct DueRenewalCandidate {
    workspace_id: String,
    policy_id: i64,
    next_renewal_on: NaiveDate,
    owner_member_id: String,
}

#[derive(FromRow)]
struct OpenGroupRoundRow {
    round_id: i64,
    policy_id: i64,
    revision: i32,
    active_revision: i32,
    revision_digest: String,
    effective_due_days: Option<i32>,
    round_due_on: NaiveDate,
    today: NaiveDate,
}

#[derive(FromRow)]
struct ExistingRecipientReopenRow {
    id: i64,
    person_id: i64,
    due_on: NaiveDate,
    assignment_id: Option<i64>,
    acknowledged_at: Option<DateTime<Utc>>,
    closed_state: Option<String>,
    closed_cause: Option<String>,
    closed_reason: Option<String>,
    closed_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct ActiveRejoinerRecipientRow {
    recipient_id: i64,
    round_id: i64,
    policy_id: i64,
    round_revision: i32,
    active_revision: i32,
    round_revision_digest: String,
    person_id: i64,
    member_id: Option<String>,
    prior_due_on: NaiveDate,
    effective_due_days: Option<i32>,
    round_due_on: NaiveDate,
    today: NaiveDate,
    prior_closed_state: String,
    prior_closed_reason: String,
    prior_closed_at: DateTime<Utc>,
    existing_assignment_id: Option<i64>,
    /// Every departure since the entry was closed was undone.
    never_left: bool,
}

pub(crate) struct ReopenRecipientSpec<'a> {
    pub recipient_id: i64,
    pub round_id: i64,
    pub policy_id: i64,
    pub round_revision: i32,
    pub active_revision: i32,
    pub round_revision_digest: &'a str,
    pub person_id: i64,
    pub member_id: Option<&'a str>,
    pub prior_due_on: NaiveDate,
    pub new_due_on: NaiveDate,
    pub prior_closed_state: &'a str,
    pub prior_closed_reason: &'a str,
    pub prior_closed_at: DateTime<Utc>,
    pub existing_assignment_id: Option<i64>,
    pub event_detail: &'a str,
}

#[derive(FromRow)]
struct RemindableRoundHeaderRow {
    revision: i32,
    round_number: i32,
    policy_title: String,
    closed_at: Option<DateTime<Utc>>,
    today_utc: NaiveDate,
    in_force: bool,
}

#[derive(FromRow)]
struct OpenRoundLockRow {
    revision: i32,
    active_revision: i32,
    revision_digest: String,
    due_days: Option<i32>,
    due_on: NaiveDate,
    closed_at: Option<DateTime<Utc>>,
    today: NaiveDate,
    in_force: bool,
}

#[derive(FromRow)]
struct ReassignRoundLockRow {
    revision: i32,
    active_revision: i32,
    revision_digest: String,
    closed_at: Option<DateTime<Utc>>,
    today: NaiveDate,
    in_force: bool,
}

#[derive(FromRow)]
struct LockedRecipientRow {
    person_id: i64,
    member_id: Option<String>,
    assignment_id: Option<i64>,
    acknowledged_at: Option<DateTime<Utc>>,
    closed_state: Option<String>,
}

#[derive(FromRow)]
struct ExistingReplacementRow {
    id: i64,
    assignment_id: Option<i64>,
    acknowledged_at: Option<DateTime<Utc>>,
    closed_state: Option<String>,
}

#[derive(FromRow)]
struct RemindableRecipientRow {
    id: i64,
    person_id: i64,
    member_id: Option<String>,
    display_name: String,
    due_on: NaiveDate,
    overdue: bool,
    assignment_id: Option<i64>,
    last_reminded_at: Option<DateTime<Utc>>,
    open: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateRoundFingerprint<'a> {
    trigger: PolicyDistributionTrigger,
    group_ids: Vec<&'a str>,
    person_ids: Vec<&'a str>,
    member_ids: Vec<&'a str>,
    due_days: Option<i32>,
    due_on: Option<NaiveDate>,
    renewal_interval_months: Option<i32>,
    save_as_policy_defaults: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AddRoundRecipientsFingerprint<'a> {
    policy_id: i64,
    round_id: i64,
    person_ids: Vec<&'a str>,
    member_ids: Vec<&'a str>,
    due_on: Option<NaiveDate>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReassignFingerprint<'a> {
    policy_id: i64,
    round_id: i64,
    recipient_id: i64,
    due_on: NaiveDate,
    reason: Option<&'a str>,
    replacement_person_id: Option<&'a str>,
    replacement_member_id: Option<&'a str>,
}

struct RoundCreationSpec<'a> {
    workspace_id: &'a str,
    actor_member_id: &'a str,
    policy_id: i64,
    revision: i32,
    revision_digest: &'a str,
    trigger: PolicyDistributionTrigger,
    request_id: &'a str,
    request_fingerprint: Option<&'a str>,
    due_days: Option<i32>,
    due_on: NaiveDate,
    renewal_interval_months: Option<i32>,
    targets: &'a [ResolvedTarget],
}

/// Computes a deterministic domain-separated `sha256:<hex>` fingerprint for request idempotency.
pub fn request_fingerprint<T: Serialize>(domain: &str, payload: &T) -> Result<String, AppError> {
    let bytes = serde_json::to_vec(payload)
        .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    hasher.update(bytes);
    Ok(format!("sha256:{}", hex_lower(hasher.finalize())))
}

/// Serializes concurrent requests sharing the same `(workspace_id, actor_member_id, scope_kind,
/// request_id)` within the caller's transaction so identical double-submits wait for the winner to
/// commit and replay `200 OK` instead of racing on unique indexes or idempotency inserts.
pub async fn lock_idempotent_request_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: &str,
    scope_kind: &str,
    request_id: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array(
                 'policy-distribution-request'::text,
                 $1::text, $2::text, $3::text, $4::text
             )::text, 0))",
    )
    .bind(workspace_id)
    .bind(actor_member_id)
    .bind(scope_kind)
    .bind(request_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Checks `policy_distribution_requests` for a prior request under `(workspace_id, actor_member_id,
/// scope_kind, request_id)`. Returns `Ok(Some(response_json))` on exact fingerprint match,
/// `Err(409 request_id_reused)` on mismatch, or `Ok(None)` when the request ID has not been seen.
pub async fn check_idempotent_request_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: &str,
    scope_kind: &str,
    request_id: &str,
    fingerprint: &str,
) -> Result<Option<serde_json::Value>, AppError> {
    lock_idempotent_request_in_tx(
        &mut *connection,
        workspace_id,
        actor_member_id,
        scope_kind,
        request_id,
    )
    .await?;

    let saved: Option<(String, serde_json::Value)> = sqlx::query_as(
        "SELECT request_fingerprint, response_json
         FROM policy_distribution_requests
         WHERE workspace_id = $1
           AND actor_member_id = $2
           AND scope_kind = $3
           AND request_id = $4",
    )
    .bind(workspace_id)
    .bind(actor_member_id)
    .bind(scope_kind)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;

    match saved {
        Some((saved_fp, response_json)) => {
            if saved_fp != fingerprint {
                return Err(errors::conflict(ErrorCode::RequestIdReused));
            }
            Ok(Some(response_json))
        }
        None => Ok(None),
    }
}

/// Persists an idempotent request fingerprint and response payload in `policy_distribution_requests`.
#[allow(clippy::too_many_arguments)]
pub async fn save_idempotent_request_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: &str,
    scope_kind: &str,
    request_id: &str,
    fingerprint: &str,
    response_json: &serde_json::Value,
) -> Result<(), AppError> {
    let inserted: Option<String> = sqlx::query_scalar(
        "INSERT INTO policy_distribution_requests
             (workspace_id, actor_member_id, scope_kind, request_id, request_fingerprint, response_json)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (workspace_id, actor_member_id, scope_kind, request_id) DO NOTHING
         RETURNING request_fingerprint",
    )
    .bind(workspace_id)
    .bind(actor_member_id)
    .bind(scope_kind)
    .bind(request_id)
    .bind(fingerprint)
    .bind(response_json)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_input)?;
    if inserted.is_none() {
        return Err(errors::conflict(ErrorCode::RequestIdReused));
    }
    Ok(())
}

pub(crate) fn sorted_unique_refs(values: &[String]) -> Vec<&str> {
    let mut out: Vec<&str> = values.iter().map(String::as_str).collect();
    out.sort_unstable();
    out.dedup();
    out
}

fn validate_due_days(days: Option<i32>) -> Result<Option<i32>, AppError> {
    if let Some(d) = days
        && d < MIN_DUE_DAYS
    {
        return Err(invalid());
    }
    Ok(days)
}

fn validate_renewal_months(months: Option<i32>) -> Result<Option<i32>, AppError> {
    if let Some(m) = months
        && m < MIN_RENEWAL_MONTHS
    {
        return Err(invalid());
    }
    Ok(months)
}

fn add_due_days(base: NaiveDate, days: i32) -> Result<NaiveDate, AppError> {
    let days = u64::try_from(days).map_err(|_| invalid())?;
    let date = base
        .checked_add_days(chrono::Days::new(days))
        .ok_or_else(invalid)?;
    validate_calendar_date(date)
}

fn add_renewal_months(base: NaiveDate, months: i32) -> Result<NaiveDate, AppError> {
    let months = u32::try_from(months).map_err(|_| invalid())?;
    let date = base
        .checked_add_months(chrono::Months::new(months))
        .ok_or_else(invalid)?;
    validate_calendar_date(date)
}

/// Computes the canonical `revisionDigest` for `active_revision` (reusing `round_digest` when
/// `active_revision == round_revision`).
pub(crate) async fn active_revision_digest_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
    round_revision: i32,
    active_revision: i32,
    round_digest: &str,
) -> Result<String, AppError> {
    if active_revision == round_revision {
        return Ok(round_digest.to_owned());
    }
    let (title, content, second): (String, String, Option<SqlJson<SecondText>>) =
        sqlx::query_as(concat!(
            "SELECT title, content, ",
            second_text_sql!("draft"),
            " AS second_text FROM program_policy_revisions draft
             WHERE workspace_id = $1 AND policy_id = $2 AND revision = $3"
        ))
        .bind(workspace_id)
        .bind(policy_id)
        .bind(active_revision)
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)?;
    revision_digest(
        workspace_id,
        policy_id,
        active_revision,
        &title,
        &content,
        second.as_deref(),
    )
}

/// Deletes ONLY an unacknowledged round grant for `assignment_id`, never touching
/// `policy_acknowledgement_assignments` or `policy_acknowledgements`.
pub(crate) async fn delete_unacknowledged_grant_for_assignment_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    assignment_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "DELETE FROM policy_acknowledgement_grants g
         WHERE g.workspace_id = $1
           AND g.assignment_id = $2
           AND g.round_id IS NOT NULL
           AND NOT EXISTS (
               SELECT 1 FROM policy_acknowledgements ack
               WHERE (ack.workspace_id, ack.assignment_id) = (g.workspace_id, g.assignment_id)
           )",
    )
    .bind(workspace_id)
    .bind(assignment_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

async fn delete_unacknowledged_grants_for_rounds_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    closed_ids: &[i64],
) -> Result<(), AppError> {
    if closed_ids.is_empty() {
        return Ok(());
    }
    // Lock `policy_distribution_recipients` before `policy_acknowledgement_grants` to match the
    // canonical lock order across acknowledgement, exclusion, leaver, and reassignment paths.
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM policy_distribution_recipients
         WHERE workspace_id = $1
           AND round_id = ANY($2::bigint[])
           AND acknowledged_at IS NULL
           AND closed_state IS NULL
         ORDER BY id
         FOR UPDATE",
    )
    .bind(workspace_id)
    .bind(closed_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    sqlx::query(
        "DELETE FROM policy_acknowledgement_grants g
         WHERE g.workspace_id = $1
           AND g.round_id = ANY($2::bigint[])
           AND NOT EXISTS (
               SELECT 1 FROM policy_acknowledgements ack
               WHERE (ack.workspace_id, ack.assignment_id) = (g.workspace_id, g.assignment_id)
           )",
    )
    .bind(workspace_id)
    .bind(closed_ids)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Closes every open distribution round (`closed_at IS NULL`) for `policy_id` and removes ONLY
/// unacknowledged round `policy_acknowledgement_grants` rows (never touching
/// `policy_acknowledgement_assignments`, `policy_acknowledgements`, or legacy `round_id IS NULL`
/// grants).
pub async fn close_open_rounds_for_policy_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
) -> Result<usize, AppError> {
    let closed_ids: Vec<i64> = sqlx::query_scalar(
        "UPDATE policy_distribution_rounds
         SET closed_at = statement_timestamp()
         WHERE workspace_id = $1 AND policy_id = $2 AND closed_at IS NULL
         RETURNING id",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    delete_unacknowledged_grants_for_rounds_in_tx(connection, workspace_id, &closed_ids).await?;
    Ok(closed_ids.len())
}

/// Closes open distribution rounds belonging to superseded revisions (`revision <> current_revision`)
/// of `policy_id`, removing ONLY unacknowledged round grants.
pub(crate) async fn close_superseded_open_rounds_for_policy_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
    current_revision: i32,
) -> Result<usize, AppError> {
    let closed_ids: Vec<i64> = sqlx::query_scalar(
        "UPDATE policy_distribution_rounds
         SET closed_at = statement_timestamp()
         WHERE workspace_id = $1
           AND policy_id = $2
           AND revision <> $3
           AND closed_at IS NULL
         RETURNING id",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .bind(current_revision)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    delete_unacknowledged_grants_for_rounds_in_tx(connection, workspace_id, &closed_ids).await?;
    Ok(closed_ids.len())
}

/// Ensures an active workspace member (of any role) has a `policy_acknowledgement_assignments`
/// and `policy_acknowledgement_grants` row linked to `recipient_id`. Non-member directory staff
/// are tracked on `policy_distribution_recipients` without receiving workspace-member grants.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn ensure_participant_assignment_for_recipient_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: &str,
    round_id: i64,
    policy_id: i64,
    revision: i32,
    revision_digest: &str,
    recipient_id: i64,
    member_id: Option<&str>,
    due_on: NaiveDate,
    existing_assignment_id: Option<i64>,
) -> Result<Option<i64>, AppError> {
    let Some(member_id) = member_id else {
        return Ok(existing_assignment_id);
    };

    let is_active_member: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM workspace_members
             WHERE workspace_id = $1 AND member_id = $2
         )",
    )
    .bind(workspace_id)
    .bind(member_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    if !is_active_member {
        return Ok(existing_assignment_id);
    }

    if let Some(aid) = existing_assignment_id {
        let existing_rev: Option<i32> = sqlx::query_scalar(
            "SELECT revision FROM policy_acknowledgement_assignments
             WHERE workspace_id = $1 AND id = $2 AND recipient_member_id = $3",
        )
        .bind(workspace_id)
        .bind(aid)
        .bind(member_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if let Some(existing_rev) = existing_rev {
            sqlx::query(
                "UPDATE policy_acknowledgement_assignments
                 SET due_on = $3
                 WHERE workspace_id = $1
                   AND id = $2
                   AND round_id IS NOT NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM policy_acknowledgements ack
                       WHERE ack.workspace_id = $1 AND ack.assignment_id = $2
                   )",
            )
            .bind(workspace_id)
            .bind(aid)
            .bind(due_on)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;

            sqlx::query(
                "INSERT INTO policy_acknowledgement_grants
                     (workspace_id, assignment_id, policy_id, revision, recipient_member_id, round_id)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT DO NOTHING",
            )
            .bind(workspace_id)
            .bind(aid)
            .bind(policy_id)
            .bind(existing_rev)
            .bind(member_id)
            .bind(round_id)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
            return Ok(Some(aid));
        }
    }

    let request_id = if existing_assignment_id.is_some() {
        format!("round:{round_id}:recipient:{recipient_id}:m:{member_id}")
    } else {
        format!("round:{round_id}:recipient:{recipient_id}")
    };

    let assignment_id: i64 = sqlx::query_scalar(
        "INSERT INTO policy_acknowledgement_assignments
             (workspace_id, policy_id, revision, recipient_member_id, revision_digest,
              assigned_by_member_id, request_id, round_id, due_on)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .bind(revision)
    .bind(member_id)
    .bind(revision_digest)
    .bind(actor_member_id)
    .bind(&request_id)
    .bind(round_id)
    .bind(due_on)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    sqlx::query(
        "INSERT INTO policy_acknowledgement_grants
             (workspace_id, assignment_id, policy_id, revision, recipient_member_id, round_id)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace_id)
    .bind(assignment_id)
    .bind(policy_id)
    .bind(revision)
    .bind(member_id)
    .bind(round_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    sqlx::query(
        "UPDATE policy_distribution_recipients
         SET assignment_id = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace_id)
    .bind(recipient_id)
    .bind(assignment_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    Ok(Some(assignment_id))
}

async fn resolve_group_ids_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    raw_ids: &[String],
) -> Result<Vec<i64>, AppError> {
    let mut parsed = Vec::with_capacity(raw_ids.len());
    let mut seen = HashSet::new();
    for raw in raw_ids {
        let id = positive_id(raw)?;
        if seen.insert(id) {
            parsed.push(id);
        }
    }
    if parsed.is_empty() {
        return Ok(parsed);
    }
    let existing: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM policy_audience_groups
         WHERE workspace_id = $1 AND id = ANY($2::bigint[]) AND archived_at IS NULL",
    )
    .bind(workspace_id)
    .bind(&parsed)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if existing.len() != parsed.len() {
        return Err(not_found());
    }
    Ok(parsed)
}

async fn resolve_audience_targets_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    group_ids: &[i64],
    person_ids: &[i64],
) -> Result<Vec<ResolvedTarget>, AppError> {
    let mut targets = Vec::new();
    let mut seen = HashSet::new();

    if !group_ids.is_empty() {
        let rows = sqlx::query_as::<_, GroupTargetRow>(
            "SELECT g.id AS group_id, g.name AS group_name,
                    p.id AS person_id, p.member_id, p.display_name, p.email
             FROM policy_audience_groups g
             JOIN policy_audience_group_members gm
               ON (gm.workspace_id, gm.group_id) = (g.workspace_id, g.id)
             JOIN policy_directory_people p
               ON (p.workspace_id, p.id) = (gm.workspace_id, gm.person_id)
             WHERE g.workspace_id = $1
               AND g.id = ANY($2::bigint[])
               AND g.archived_at IS NULL
               AND gm.removed_at IS NULL
               AND p.active = true
             ORDER BY lower(g.name), g.id, lower(p.display_name), p.id",
        )
        .bind(workspace_id)
        .bind(group_ids)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

        for r in rows {
            if seen.insert(r.person_id) {
                targets.push(ResolvedTarget {
                    person_id: r.person_id,
                    member_id: r.member_id,
                    display_name: r.display_name,
                    email: r.email,
                    source_kind: PolicyRosterSourceKind::Group,
                    source_group_id: Some(r.group_id),
                    source_group_name: Some(r.group_name),
                });
            }
        }
    }

    if !person_ids.is_empty() {
        let rows = sqlx::query_as::<_, DirectTargetRow>(
            "SELECT id AS person_id, member_id, display_name, email
             FROM policy_directory_people
             WHERE workspace_id = $1 AND id = ANY($2::bigint[]) AND active = true
             ORDER BY lower(display_name), id",
        )
        .bind(workspace_id)
        .bind(person_ids)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

        for r in rows {
            if seen.insert(r.person_id) {
                targets.push(ResolvedTarget {
                    person_id: r.person_id,
                    member_id: r.member_id,
                    display_name: r.display_name,
                    email: r.email,
                    source_kind: PolicyRosterSourceKind::Direct,
                    source_group_id: None,
                    source_group_name: None,
                });
            }
        }
    }

    Ok(targets)
}

async fn load_saved_audience_rule_ids_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
) -> Result<(Vec<i64>, Vec<i64>), AppError> {
    let rows: Vec<(String, Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT target_kind, group_id, person_id
         FROM policy_audience_rules
         WHERE workspace_id = $1 AND policy_id = $2 AND removed_at IS NULL
         ORDER BY id",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut groups = Vec::new();
    let mut people = Vec::new();
    for (kind, gid, pid) in rows {
        match (kind.as_str(), gid, pid) {
            ("group", Some(id), _) => groups.push(id),
            ("person", _, Some(id)) => people.push(id),
            _ => {}
        }
    }
    Ok((groups, people))
}

async fn sync_policy_audience_rules_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
    actor_member_id: &str,
    group_ids: Option<&[i64]>,
    person_ids: Option<&[i64]>,
) -> Result<(), AppError> {
    if let Some(groups) = group_ids {
        sqlx::query(
            "UPDATE policy_audience_rules
             SET removed_at = statement_timestamp(),
                 removed_by_member_id = $3
             WHERE workspace_id = $1
               AND policy_id = $2
               AND target_kind = 'group'
               AND removed_at IS NULL
               AND NOT (group_id = ANY($4::bigint[]))",
        )
        .bind(workspace_id)
        .bind(policy_id)
        .bind(actor_member_id)
        .bind(groups)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

        for &gid in groups {
            sqlx::query(
                "INSERT INTO policy_audience_rules
                     (workspace_id, policy_id, target_kind, group_id, added_by_member_id)
                 VALUES ($1, $2, 'group', $3, $4)
                 ON CONFLICT (workspace_id, policy_id, group_id)
                     WHERE group_id IS NOT NULL AND removed_at IS NULL
                 DO NOTHING",
            )
            .bind(workspace_id)
            .bind(policy_id)
            .bind(gid)
            .bind(actor_member_id)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_input)?;
        }
    }

    if let Some(people) = person_ids {
        sqlx::query(
            "UPDATE policy_audience_rules
             SET removed_at = statement_timestamp(),
                 removed_by_member_id = $3
             WHERE workspace_id = $1
               AND policy_id = $2
               AND target_kind = 'person'
               AND removed_at IS NULL
               AND NOT (person_id = ANY($4::bigint[]))",
        )
        .bind(workspace_id)
        .bind(policy_id)
        .bind(actor_member_id)
        .bind(people)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

        for &pid in people {
            sqlx::query(
                "INSERT INTO policy_audience_rules
                     (workspace_id, policy_id, target_kind, person_id, added_by_member_id)
                 VALUES ($1, $2, 'person', $3, $4)
                 ON CONFLICT (workspace_id, policy_id, person_id)
                     WHERE person_id IS NOT NULL AND removed_at IS NULL
                 DO NOTHING",
            )
            .bind(workspace_id)
            .bind(policy_id)
            .bind(pid)
            .bind(actor_member_id)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_input)?;
        }
    }

    Ok(())
}

async fn create_round_internal_in_tx(
    connection: &mut PgConnection,
    spec: RoundCreationSpec<'_>,
) -> Result<i64, AppError> {
    close_open_rounds_for_policy_in_tx(connection, spec.workspace_id, spec.policy_id).await?;

    let next_round_number: i32 = sqlx::query_scalar(
        "SELECT COALESCE(max(round_number), 0) + 1
         FROM policy_distribution_rounds
         WHERE workspace_id = $1 AND policy_id = $2",
    )
    .bind(spec.workspace_id)
    .bind(spec.policy_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let next_renewal_on: Option<NaiveDate> = if let Some(months) = spec.renewal_interval_months {
        Some(
            sqlx::query_scalar(
                "SELECT ((statement_timestamp() AT TIME ZONE 'UTC')::date + make_interval(months => $1))::date",
            )
            .bind(months)
            .fetch_one(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?,
        )
    } else {
        None
    };

    let (round_id, issued_at): (i64, DateTime<Utc>) = sqlx::query_as(
        "INSERT INTO policy_distribution_rounds
             (workspace_id, policy_id, revision, round_number, trigger, revision_digest,
              due_days, due_on, next_renewal_on, issued_by_member_id, request_id,
              request_fingerprint)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         RETURNING id, issued_at",
    )
    .bind(spec.workspace_id)
    .bind(spec.policy_id)
    .bind(spec.revision)
    .bind(next_round_number)
    .bind(spec.trigger.as_str())
    .bind(spec.revision_digest)
    .bind(spec.due_days)
    .bind(spec.due_on)
    .bind(next_renewal_on)
    .bind(spec.actor_member_id)
    .bind(spec.request_id)
    .bind(spec.request_fingerprint)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    for target in spec.targets {
        let exclusion = active_exclusion_for_person_in_tx(
            connection,
            spec.workspace_id,
            target.person_id,
            spec.policy_id,
        )
        .await?;

        let (closed_state, closed_reason, closed_at, closed_by) = match exclusion {
            Some((reason, excluded_by)) => (
                Some("excluded"),
                Some(reason),
                Some(issued_at),
                Some(excluded_by),
            ),
            None => (None, None, None, None),
        };

        let recipient_id: i64 = sqlx::query_scalar(
            "INSERT INTO policy_distribution_recipients
                 (workspace_id, round_id, policy_id, revision, person_id, member_id,
                  person_display_name, person_email, source_kind, source_group_id, source_group_name,
                  added_at, added_reason, due_on, closed_state, closed_cause, closed_reason,
                  closed_at, closed_by_member_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'initial_snapshot', $13,
                     $14, $14, $15, $16, $17)
             RETURNING id",
        )
        .bind(spec.workspace_id)
        .bind(round_id)
        .bind(spec.policy_id)
        .bind(spec.revision)
        .bind(target.person_id)
        .bind(&target.member_id)
        .bind(&target.display_name)
        .bind(&target.email)
        .bind(target.source_kind)
        .bind(target.source_group_id)
        .bind(&target.source_group_name)
        .bind(issued_at)
        .bind(spec.due_on)
        .bind(closed_state)
        .bind(&closed_reason)
        .bind(closed_at)
        .bind(&closed_by)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_input)?;

        if closed_state.is_none() {
            ensure_participant_assignment_for_recipient_in_tx(
                connection,
                spec.workspace_id,
                spec.actor_member_id,
                round_id,
                spec.policy_id,
                spec.revision,
                spec.revision_digest,
                recipient_id,
                target.member_id.as_deref(),
                spec.due_on,
                None,
            )
            .await?;
        }
    }

    let detail = format!(
        "Issued round {} for revision {} ({} {})",
        next_round_number,
        spec.revision,
        spec.targets.len(),
        if spec.targets.len() == 1 {
            "recipient"
        } else {
            "recipients"
        }
    );
    sqlx::query(
        "INSERT INTO policy_distribution_events
             (workspace_id, round_id, kind, detail, actor_member_id, recorded_at)
         VALUES ($1, $2, 'round_issued', $3, $4, $5)",
    )
    .bind(spec.workspace_id)
    .bind(round_id)
    .bind(&detail)
    .bind(spec.actor_member_id)
    .bind(issued_at)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    record_event_for_actor(
        connection,
        spec.workspace_id,
        spec.actor_member_id,
        spec.policy_id,
        spec.revision,
        "policy_distribution_round_created",
    )
    .await?;

    Ok(round_id)
}

async fn resolve_due_days_and_renewal_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
) -> Result<(Option<i32>, Option<i32>), AppError> {
    let settings: Option<(Option<i32>, Option<i32>)> = sqlx::query_as(
        "SELECT due_days, renewal_interval_months
         FROM policy_distribution_settings
         WHERE workspace_id = $1 AND policy_id = $2",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let (mut due_days, renewal_months) = settings.unwrap_or((None, None));
    if due_days.is_none() {
        due_days = sqlx::query_scalar::<_, Option<i32>>(
            "SELECT due_days FROM policy_distribution_rounds
             WHERE workspace_id = $1 AND policy_id = $2 AND due_days IS NOT NULL
             ORDER BY round_number DESC LIMIT 1",
        )
        .bind(workspace_id)
        .bind(policy_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .flatten();
    }
    Ok((due_days, renewal_months))
}

async fn resolve_fallback_due_days_from_prior_round_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
) -> Result<Option<i32>, AppError> {
    let prior: Option<(NaiveDate, NaiveDate)> = sqlx::query_as(
        "SELECT due_on, (issued_at AT TIME ZONE 'UTC')::date
         FROM policy_distribution_rounds
         WHERE workspace_id = $1 AND policy_id = $2
         ORDER BY round_number DESC
         LIMIT 1",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    Ok(prior.and_then(|(due_on, issued_day)| {
        let delta = (due_on - issued_day).num_days().max(0);
        i32::try_from(delta).ok()
    }))
}

/// Opens a `material_revision` distribution round inside the caller's transaction if `policy_id`
/// has active audience rules, a resolvable `due_days`, and no round yet for `revision`.
/// Returns `Ok(true)` if a new round was opened, `Ok(false)` if skipped or already present.
pub(crate) async fn auto_reissue_material_revision_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: &str,
    policy_id: i64,
    revision: i32,
    effective_from: NaiveDate,
) -> Result<bool, AppError> {
    let already_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM policy_distribution_rounds
             WHERE workspace_id = $1 AND policy_id = $2 AND revision = $3
         )",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .bind(revision)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if already_exists {
        return Ok(false);
    }

    let (group_ids, person_ids) =
        load_saved_audience_rule_ids_in_tx(connection, workspace_id, policy_id).await?;
    if group_ids.is_empty() && person_ids.is_empty() {
        return Ok(false);
    }

    let (due_days, renewal_months) =
        resolve_due_days_and_renewal_in_tx(connection, workspace_id, policy_id).await?;
    let due_days = match due_days {
        Some(days) => Some(days),
        None => {
            resolve_fallback_due_days_from_prior_round_in_tx(connection, workspace_id, policy_id)
                .await?
        }
    };
    let Some(due_days) = due_days else {
        return Ok(false);
    };

    let targets =
        resolve_audience_targets_in_tx(connection, workspace_id, &group_ids, &person_ids).await?;
    if targets.is_empty() {
        return Ok(false);
    }

    let (title, content, second): (String, String, Option<SqlJson<SecondText>>) =
        sqlx::query_as(concat!(
            "SELECT title, content, ",
            second_text_sql!("draft"),
            " AS second_text FROM program_policy_revisions draft
             WHERE workspace_id = $1 AND policy_id = $2 AND revision = $3"
        ))
        .bind(workspace_id)
        .bind(policy_id)
        .bind(revision)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

    let digest = revision_digest(
        workspace_id,
        policy_id,
        revision,
        &title,
        &content,
        second.as_deref(),
    )?;
    let due_on = add_due_days(effective_from, due_days)?;
    let stored_due_days = (due_days > 0).then_some(due_days);
    let request_id = format!("auto-material:{policy_id}:{revision}");

    create_round_internal_in_tx(
        connection,
        RoundCreationSpec {
            workspace_id,
            actor_member_id,
            policy_id,
            revision,
            revision_digest: &digest,
            trigger: PolicyDistributionTrigger::MaterialRevision,
            request_id: &request_id,
            request_fingerprint: None,
            due_days: stored_due_days,
            due_on,
            renewal_interval_months: renewal_months,
            targets: &targets,
        },
    )
    .await?;

    Ok(true)
}

/// Returns whether `(workspace_id, policy_id)` has an effective, un-distributed material (or
/// post-round non-minor) revision in `(COALESCE(max(round.revision), 0), in_force_revision]` on
/// `today`.
pub(crate) async fn has_undistributed_material_revision_on_day_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
    in_force_revision: i32,
    today: NaiveDate,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1
             FROM program_policy_publications mp
             JOIN program_policy_revisions md
               ON (md.workspace_id, md.policy_id, md.revision)
                  = (mp.workspace_id, mp.policy_id, mp.revision)
             WHERE mp.workspace_id = $1
               AND mp.policy_id = $2
               AND mp.revision <= $3
               AND mp.effective_from <= $4
               AND mp.revision > COALESCE((
                   SELECT max(r.revision)
                   FROM policy_distribution_rounds r
                   WHERE (r.workspace_id, r.policy_id) = ($1, $2)
               ), 0)
               AND (
                   md.change_class = 'material'
                   OR (
                       EXISTS (
                           SELECT 1 FROM policy_distribution_rounds r0
                           WHERE (r0.workspace_id, r0.policy_id) = ($1, $2)
                       )
                       AND md.change_class IS DISTINCT FROM 'minor'
                   )
               )
         )",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .bind(in_force_revision)
    .bind(today)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Idempotently activates any published due un-distributed material revision up to the currently
/// `in_force` revision on `today`, closing prior open rounds and opening a fresh
/// `material_revision` round on the `in_force` revision when active audience rules and a due
/// window exist.
pub async fn activate_due_material_revisions_on_day_in_tx(
    connection: &mut PgConnection,
    workspace_id: Option<&str>,
    policy_id: Option<i64>,
    today: NaiveDate,
) -> Result<usize, AppError> {
    let candidates = sqlx::query_as::<_, DueMaterialCandidate>(
        "SELECT pub.workspace_id, pub.policy_id, pub.revision,
                pub.published_by_member_id, pub.effective_from
         FROM program_policy_publications pub
         JOIN program_policies policy
           ON (policy.workspace_id, policy.id) = (pub.workspace_id, pub.policy_id)
         JOIN program_policy_revision_lifecycle_on($3, 'infinity'::timestamptz) lifecycle
           ON (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
              = (pub.workspace_id, pub.policy_id, pub.revision)
         WHERE ($1::text IS NULL OR pub.workspace_id = $1)
           AND ($2::bigint IS NULL OR pub.policy_id = $2)
           AND policy.retired_at IS NULL
           AND lifecycle.state = 'in_force'
           AND pub.effective_from <= $3
           AND NOT EXISTS (
               SELECT 1 FROM policy_distribution_rounds r
               WHERE (r.workspace_id, r.policy_id, r.revision)
                     = (pub.workspace_id, pub.policy_id, pub.revision)
           )
           AND EXISTS (
               SELECT 1
               FROM program_policy_publications mp
               JOIN program_policy_revisions md
                 ON (md.workspace_id, md.policy_id, md.revision)
                    = (mp.workspace_id, mp.policy_id, mp.revision)
               WHERE mp.workspace_id = pub.workspace_id
                 AND mp.policy_id = pub.policy_id
                 AND mp.revision <= pub.revision
                 AND mp.effective_from <= $3
                 AND mp.revision > COALESCE((
                     SELECT max(r.revision)
                     FROM policy_distribution_rounds r
                     WHERE (r.workspace_id, r.policy_id) = (pub.workspace_id, pub.policy_id)
                 ), 0)
                 AND (
                     md.change_class = 'material'
                     OR (
                         EXISTS (
                             SELECT 1 FROM policy_distribution_rounds r0
                             WHERE (r0.workspace_id, r0.policy_id) = (pub.workspace_id, pub.policy_id)
                         )
                         AND md.change_class IS DISTINCT FROM 'minor'
                     )
                 )
           )
           AND (
               EXISTS (
                   SELECT 1 FROM policy_audience_rules ar
                   WHERE (ar.workspace_id, ar.policy_id) = (pub.workspace_id, pub.policy_id)
                     AND ar.removed_at IS NULL
               )
               OR EXISTS (
                   SELECT 1 FROM policy_distribution_rounds old_r
                   WHERE (old_r.workspace_id, old_r.policy_id) = (pub.workspace_id, pub.policy_id)
                     AND old_r.revision <> pub.revision
                     AND old_r.closed_at IS NULL
               )
           )
         ORDER BY pub.workspace_id, pub.policy_id, pub.revision",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .bind(today)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut opened = 0usize;
    for c in candidates {
        // Lock policy row so concurrent readers / workers serialize cleanly.
        let retired: Option<bool> = sqlx::query_scalar(
            "SELECT retired_at IS NOT NULL FROM program_policies
             WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(&c.workspace_id)
        .bind(c.policy_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if retired != Some(false) {
            continue;
        }
        let still_in_force: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM program_policy_revision_lifecycle_on($4, 'infinity'::timestamptz)
                 WHERE workspace_id = $1 AND policy_id = $2 AND revision = $3 AND state = 'in_force'
             )",
        )
        .bind(&c.workspace_id)
        .bind(c.policy_id)
        .bind(c.revision)
        .bind(today)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if !still_in_force {
            continue;
        }
        if !has_undistributed_material_revision_on_day_in_tx(
            connection,
            &c.workspace_id,
            c.policy_id,
            c.revision,
            today,
        )
        .await?
        {
            continue;
        }
        if auto_reissue_material_revision_in_tx(
            connection,
            &c.workspace_id,
            &c.published_by_member_id,
            c.policy_id,
            c.revision,
            c.effective_from,
        )
        .await?
        {
            opened += 1;
        } else {
            close_superseded_open_rounds_for_policy_in_tx(
                connection,
                &c.workspace_id,
                c.policy_id,
                c.revision,
            )
            .await?;
        }
    }
    Ok(opened)
}

/// Idempotently activates any published future-dated `material` revisions whose `effective_from`
/// has now reached `TODAY_UTC`, closing their prior open round and opening a fresh
/// `material_revision` round when active audience rules and a due window exist.
pub async fn activate_due_material_revisions_in_tx(
    connection: &mut PgConnection,
    workspace_id: Option<&str>,
    policy_id: Option<i64>,
) -> Result<usize, AppError> {
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
    activate_due_material_revisions_on_day_in_tx(connection, workspace_id, policy_id, today).await
}

/// Idempotently opens periodic `renewal` rounds on `in_force` policies whose latest open round
/// has reached `next_renewal_on <= today`, skipping any policy with an un-distributed effective
/// material revision between its latest round and the currently `in_force` revision.
pub async fn open_due_renewals_on_day_in_tx(
    connection: &mut PgConnection,
    workspace_id: Option<&str>,
    today: NaiveDate,
) -> Result<usize, AppError> {
    let candidates = sqlx::query_as::<_, DueRenewalCandidate>(
        "SELECT r.workspace_id, r.policy_id, r.next_renewal_on, policy.owner_member_id
         FROM policy_distribution_rounds r
         JOIN program_policies policy
           ON (policy.workspace_id, policy.id) = (r.workspace_id, r.policy_id)
         JOIN program_policy_revision_lifecycle_on($2, 'infinity'::timestamptz) lifecycle
           ON (lifecycle.workspace_id, lifecycle.policy_id) = (r.workspace_id, r.policy_id)
          AND lifecycle.state = 'in_force'
         JOIN program_policy_publications pub
           ON (pub.workspace_id, pub.policy_id, pub.revision)
              = (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
         WHERE ($1::text IS NULL OR r.workspace_id = $1)
           AND r.closed_at IS NULL
           AND r.next_renewal_on IS NOT NULL
           AND r.next_renewal_on <= $2
           AND policy.retired_at IS NULL
           AND pub.effective_from <= $2
           AND NOT EXISTS (
               SELECT 1
               FROM program_policy_publications mp
               JOIN program_policy_revisions md
                 ON (md.workspace_id, md.policy_id, md.revision)
                    = (mp.workspace_id, mp.policy_id, mp.revision)
               WHERE mp.workspace_id = r.workspace_id
                 AND mp.policy_id = r.policy_id
                 AND mp.revision <= lifecycle.revision
                 AND mp.effective_from <= $2
                 AND mp.revision > COALESCE((
                     SELECT max(existing.revision)
                     FROM policy_distribution_rounds existing
                     WHERE (existing.workspace_id, existing.policy_id) = (r.workspace_id, r.policy_id)
                 ), 0)
                 AND md.change_class IS DISTINCT FROM 'minor'
           )
           AND EXISTS (
               SELECT 1 FROM policy_audience_rules ar
               WHERE (ar.workspace_id, ar.policy_id) = (r.workspace_id, r.policy_id)
                 AND ar.removed_at IS NULL
           )
         ORDER BY r.workspace_id, r.policy_id, r.id",
    )
    .bind(workspace_id)
    .bind(today)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut opened = 0usize;
    for c in candidates {
        let retired: Option<bool> = sqlx::query_scalar(
            "SELECT retired_at IS NOT NULL FROM program_policies
             WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(&c.workspace_id)
        .bind(c.policy_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if retired != Some(false) {
            continue;
        }

        let in_force_revision: Option<i32> = sqlx::query_scalar(
            "SELECT lifecycle.revision
             FROM program_policy_revision_lifecycle_on($3, 'infinity'::timestamptz) lifecycle
             JOIN program_policy_publications pub
               ON (pub.workspace_id, pub.policy_id, pub.revision)
                  = (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
             WHERE lifecycle.workspace_id = $1
               AND lifecycle.policy_id = $2
               AND lifecycle.state = 'in_force'
               AND pub.effective_from <= $3
             ORDER BY lifecycle.revision DESC
             LIMIT 1",
        )
        .bind(&c.workspace_id)
        .bind(c.policy_id)
        .bind(today)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        let Some(in_force_revision) = in_force_revision else {
            continue;
        };

        if has_undistributed_material_revision_on_day_in_tx(
            connection,
            &c.workspace_id,
            c.policy_id,
            in_force_revision,
            today,
        )
        .await?
        {
            continue;
        }

        let request_id = format!(
            "auto-renewal:{}:{}:{}",
            c.policy_id,
            in_force_revision,
            c.next_renewal_on.format("%Y-%m-%d")
        );
        let already_created: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM policy_distribution_rounds
                 WHERE workspace_id = $1 AND policy_id = $2
                   AND issued_by_member_id = $3 AND request_id = $4
             )",
        )
        .bind(&c.workspace_id)
        .bind(c.policy_id)
        .bind(&c.owner_member_id)
        .bind(&request_id)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if already_created {
            continue;
        }

        let still_due: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM policy_distribution_rounds
                 WHERE workspace_id = $1 AND policy_id = $2
                   AND closed_at IS NULL
                   AND next_renewal_on IS NOT NULL
                   AND next_renewal_on <= $3
             )",
        )
        .bind(&c.workspace_id)
        .bind(c.policy_id)
        .bind(today)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if !still_due {
            continue;
        }

        let (group_ids, person_ids) =
            load_saved_audience_rule_ids_in_tx(connection, &c.workspace_id, c.policy_id).await?;
        let targets =
            resolve_audience_targets_in_tx(connection, &c.workspace_id, &group_ids, &person_ids)
                .await?;
        if targets.is_empty() {
            continue;
        }

        let (due_days, renewal_months) =
            resolve_due_days_and_renewal_in_tx(connection, &c.workspace_id, c.policy_id).await?;
        let due_days = match due_days {
            Some(days) => Some(days),
            None => {
                resolve_fallback_due_days_from_prior_round_in_tx(
                    connection,
                    &c.workspace_id,
                    c.policy_id,
                )
                .await?
            }
        };
        let Some(due_days) = due_days else {
            continue;
        };

        let (title, content, second): (String, String, Option<SqlJson<SecondText>>) =
            sqlx::query_as(concat!(
                "SELECT title, content, ",
                second_text_sql!("draft"),
                " AS second_text
                 FROM program_policy_revisions draft
                 WHERE workspace_id = $1 AND policy_id = $2 AND revision = $3"
            ))
            .bind(&c.workspace_id)
            .bind(c.policy_id)
            .bind(in_force_revision)
            .fetch_one(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;

        let digest = revision_digest(
            &c.workspace_id,
            c.policy_id,
            in_force_revision,
            &title,
            &content,
            second.as_deref(),
        )?;
        let due_on = add_due_days(today, due_days)?;
        let stored_due_days = (due_days > 0).then_some(due_days);

        create_round_internal_in_tx(
            connection,
            RoundCreationSpec {
                workspace_id: &c.workspace_id,
                actor_member_id: &c.owner_member_id,
                policy_id: c.policy_id,
                revision: in_force_revision,
                revision_digest: &digest,
                trigger: PolicyDistributionTrigger::Renewal,
                request_id: &request_id,
                request_fingerprint: None,
                due_days: stored_due_days,
                due_on,
                renewal_interval_months: renewal_months,
                targets: &targets,
            },
        )
        .await?;
        opened += 1;
    }

    Ok(opened)
}

/// Idempotently opens periodic `renewal` rounds on `in_force` policies whose latest open round
/// has reached `next_renewal_on <= TODAY_UTC`.
pub async fn open_due_renewals_in_tx(
    connection: &mut PgConnection,
    workspace_id: Option<&str>,
) -> Result<usize, AppError> {
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
    open_due_renewals_on_day_in_tx(connection, workspace_id, today).await
}

/// Executes one serialized, idempotent policy distribution scheduling tick using a single shared
/// UTC date: activates due future-dated material revisions first, then opens due periodic
/// renewals. Returns `(material_rounds_opened, renewal_rounds_opened)`.
///
/// All workspaces go in one pass. When it fails, each workspace gets a pass of its own, so one
/// workspace's error does not keep the others' policies from going out.
pub async fn run_once(
    pool: &sqlx::PgPool,
    workspace_id: Option<&str>,
) -> Result<(usize, usize), sqlx::Error> {
    if open_compliance_core::installation_identity::is_paused(pool).await? {
        return Ok((0, 0));
    }
    let failed = match run_pass(pool, workspace_id).await {
        Err(error) if workspace_id.is_none() => error,
        done => return done,
    };
    let workspaces: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT workspace_id FROM program_policies
         WHERE retired_at IS NULL ORDER BY workspace_id",
    )
    .fetch_all(pool)
    .await?;
    if workspaces.len() < 2 {
        return Err(failed);
    }
    let (mut activated, mut renewed) = (0, 0);
    for workspace in workspaces {
        match run_pass(pool, Some(&workspace)).await {
            Ok((material, renewals)) => {
                activated += material;
                renewed += renewals;
            }
            Err(error) => tracing::warn!(
                %error,
                workspace,
                "A workspace's due policies could not be sent out"
            ),
        }
    }
    Ok((activated, renewed))
}

/// One transaction of [`run_once`], for one workspace when it is given. Every pass takes the same
/// lock, so a pass over all workspaces never overlaps one over a single workspace.
async fn run_pass(
    pool: &sqlx::PgPool,
    workspace_id: Option<&str>,
) -> Result<(usize, usize), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT pg_advisory_xact_lock(
             hashtext('oc:policy_distribution_schedule'),
             hashtext('*')
         )",
    )
    .execute(&mut *tx)
    .await?;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&mut *tx)
            .await?;
    let activated =
        activate_due_material_revisions_on_day_in_tx(&mut tx, workspace_id, None, today)
            .await
            .map_err(|error| {
                tracing::warn!(
                    code = error.code().as_str(),
                    "Could not activate due material policy revisions"
                );
                sqlx::Error::Protocol(error.code().as_str().to_owned())
            })?;
    let renewed = open_due_renewals_on_day_in_tx(&mut tx, workspace_id, today)
        .await
        .map_err(|error| {
            tracing::warn!(
                code = error.code().as_str(),
                "Could not open due policy acknowledgement renewals"
            );
            sqlx::Error::Protocol(error.code().as_str().to_owned())
        })?;
    tx.commit().await?;
    Ok((activated, renewed))
}

/// Reopens a locked `not_required` unacknowledged recipient row on an open active round, recording
/// its pre-reopen due date and closure metadata in `policy_distribution_recipient_reopenings` so
/// historical rosters and digests stay immutable, keeping `person_display_name` and `person_email`
/// immutable, and restoring participant grants unless an active exclusion applies.
pub(crate) async fn reopen_leaver_recipient_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: &str,
    spec: ReopenRecipientSpec<'_>,
) -> Result<(), AppError> {
    let reopened_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO policy_distribution_recipient_reopenings
             (workspace_id, recipient_id, prior_due_on, new_due_on,
              prior_closed_state, prior_closed_reason, prior_closed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING reopened_at",
    )
    .bind(workspace_id)
    .bind(spec.recipient_id)
    .bind(spec.prior_due_on)
    .bind(spec.new_due_on)
    .bind(spec.prior_closed_state)
    .bind(spec.prior_closed_reason)
    .bind(spec.prior_closed_at)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    let exclusion =
        active_exclusion_for_person_in_tx(connection, workspace_id, spec.person_id, spec.policy_id)
            .await?;

    match exclusion {
        Some((excl_reason, excl_by)) => {
            sqlx::query(
                "UPDATE policy_distribution_recipients
                 SET closed_state = 'excluded',
                     closed_cause = 'excluded',
                     closed_reason = $3,
                     closed_at = $4,
                     closed_by_member_id = $5,
                     due_on = $6,
                     member_id = COALESCE($7, member_id)
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace_id)
            .bind(spec.recipient_id)
            .bind(&excl_reason)
            .bind(reopened_at)
            .bind(&excl_by)
            .bind(spec.new_due_on)
            .bind(spec.member_id)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
        }
        None => {
            sqlx::query(
                "UPDATE policy_distribution_recipients
                 SET closed_state = NULL,
                     closed_cause = NULL,
                     closed_reason = NULL,
                     closed_at = NULL,
                     closed_by_member_id = NULL,
                     due_on = $3,
                     member_id = COALESCE($4, member_id)
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace_id)
            .bind(spec.recipient_id)
            .bind(spec.new_due_on)
            .bind(spec.member_id)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;

            let active_digest = active_revision_digest_in_tx(
                connection,
                workspace_id,
                spec.policy_id,
                spec.round_revision,
                spec.active_revision,
                spec.round_revision_digest,
            )
            .await?;
            ensure_participant_assignment_for_recipient_in_tx(
                connection,
                workspace_id,
                actor_member_id,
                spec.round_id,
                spec.policy_id,
                spec.active_revision,
                &active_digest,
                spec.recipient_id,
                spec.member_id,
                spec.new_due_on,
                spec.existing_assignment_id,
            )
            .await?;
        }
    }

    sqlx::query(
        "INSERT INTO policy_distribution_events
             (workspace_id, round_id, recipient_id, kind, detail, actor_member_id, recorded_at)
         VALUES ($1, $2, $3, 'joiner_added', $4, $5, $6)",
    )
    .bind(workspace_id)
    .bind(spec.round_id)
    .bind(spec.recipient_id)
    .bind(spec.event_detail)
    .bind(actor_member_id)
    .bind(reopened_at)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    Ok(())
}

/// Re-enrolls every currently active directory person whose recipient row on an open active round
/// was previously closed as a leaver (`closed_cause = 'leaver'`), leaving inactive leavers,
/// acknowledged rows, excluded rows, reassigned-away rows, and group-sourced rows whose person was
/// removed from `source_group_id` or whose source group was archived untouched. Someone who came back
/// gets a new due date; someone whose departure was undone never left and keeps the one they had.
pub(crate) async fn reopen_active_rejoiners_in_open_rounds_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: &str,
) -> Result<usize, AppError> {
    let rows = sqlx::query_as::<_, ActiveRejoinerRecipientRow>(
        "SELECT r.id AS recipient_id,
                r.round_id,
                r.policy_id,
                r.revision AS round_revision,
                active.active_revision,
                rd.revision_digest AS round_revision_digest,
                r.person_id,
                p.member_id,
                r.due_on AS prior_due_on,
                COALESCE(rd.due_days, settings.due_days) AS effective_due_days,
                rd.due_on AS round_due_on,
                (statement_timestamp() AT TIME ZONE 'UTC')::date AS today,
                r.closed_state AS prior_closed_state,
                r.closed_reason AS prior_closed_reason,
                r.closed_at AS prior_closed_at,
                r.assignment_id AS existing_assignment_id,
                COALESCE((SELECT bool_and(departure.undone_at IS NOT NULL)
                          FROM policy_directory_person_departures departure
                          WHERE (departure.workspace_id, departure.person_id)
                                = (p.workspace_id, p.id)
                            AND COALESCE(departure.rejoined_at, 'infinity') >= r.closed_at),
                         false) AS never_left
         FROM policy_distribution_recipients r
         JOIN policy_distribution_rounds rd
           ON (rd.workspace_id, rd.id) = (r.workspace_id, r.round_id)
         JOIN policy_distribution_active_rounds active
           ON (active.workspace_id, active.round_id) = (rd.workspace_id, rd.id)
         JOIN policy_directory_people p
           ON (p.workspace_id, p.id) = (r.workspace_id, r.person_id)
         LEFT JOIN policy_distribution_settings settings
           ON (settings.workspace_id, settings.policy_id) = (rd.workspace_id, rd.policy_id)
         WHERE r.workspace_id = $1
           AND p.active = true
           AND r.acknowledged_at IS NULL
           AND r.closed_state = 'not_required'
           AND r.closed_cause = 'leaver'
           AND (
               r.source_kind = 'direct'
               OR (
                   r.source_kind = 'group'
                   AND r.source_group_id IS NOT NULL
                   AND EXISTS (
                       SELECT 1
                       FROM policy_audience_groups g
                       JOIN policy_audience_group_members gm
                         ON (gm.workspace_id, gm.group_id) = (g.workspace_id, g.id)
                       WHERE g.workspace_id = r.workspace_id
                         AND g.id = r.source_group_id
                         AND g.archived_at IS NULL
                         AND gm.person_id = r.person_id
                         AND gm.removed_at IS NULL
                   )
               )
           )
         ORDER BY r.id
         FOR UPDATE OF r",
    )
    .bind(workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut reopened = 0usize;
    for row in rows {
        let new_due_on = if row.never_left {
            row.prior_due_on
        } else if let Some(days) = row.effective_due_days {
            add_due_days(row.today, days)?
        } else {
            row.round_due_on.max(row.today)
        };
        let detail = format!(
            "{} (due {})",
            if row.never_left {
                "Asked again after the departure was undone"
            } else {
                "Re-enrolled after returning to workspace"
            },
            new_due_on.format("%Y-%m-%d")
        );
        reopen_leaver_recipient_in_tx(
            connection,
            workspace_id,
            actor_member_id,
            ReopenRecipientSpec {
                recipient_id: row.recipient_id,
                round_id: row.round_id,
                policy_id: row.policy_id,
                round_revision: row.round_revision,
                active_revision: row.active_revision,
                round_revision_digest: &row.round_revision_digest,
                person_id: row.person_id,
                member_id: row.member_id.as_deref(),
                prior_due_on: row.prior_due_on,
                new_due_on,
                prior_closed_state: &row.prior_closed_state,
                prior_closed_reason: &row.prior_closed_reason,
                prior_closed_at: row.prior_closed_at,
                existing_assignment_id: row.existing_assignment_id,
                event_detail: &detail,
            },
        )
        .await?;
        reopened += 1;
    }
    Ok(reopened)
}

/// Propagates an active person who joined `group_id` into every open distribution round of an
/// `in_force` policy targeting `group_id`, assigning a fresh due date and logging `joiner_added`
/// (reopening prior leaver-closed rows without touching acknowledged, excluded, or reassigned rows).
pub(crate) async fn propagate_group_joiner_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: &str,
    group_id: i64,
    group_name: &str,
    person_id: i64,
) -> Result<usize, AppError> {
    let person: Option<(Option<String>, String, Option<String>, bool)> = sqlx::query_as(
        "SELECT member_id, display_name, email, active
         FROM policy_directory_people
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace_id)
    .bind(person_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let Some((member_id, display_name, email, true)) = person else {
        return Ok(0);
    };

    let open_rounds = sqlx::query_as::<_, OpenGroupRoundRow>(
        "SELECT rd.id AS round_id, rd.policy_id, rd.revision, active.active_revision,
                rd.revision_digest,
                COALESCE(rd.due_days, settings.due_days) AS effective_due_days,
                rd.due_on AS round_due_on,
                (statement_timestamp() AT TIME ZONE 'UTC')::date AS today
         FROM policy_distribution_rounds rd
         JOIN policy_distribution_active_rounds active
           ON (active.workspace_id, active.round_id) = (rd.workspace_id, rd.id)
         LEFT JOIN policy_distribution_settings settings
           ON (settings.workspace_id, settings.policy_id) = (rd.workspace_id, rd.policy_id)
         WHERE rd.workspace_id = $1
           AND EXISTS (
               SELECT 1 FROM policy_audience_rules ar
               WHERE ar.workspace_id = rd.workspace_id
                 AND ar.policy_id = rd.policy_id
                 AND ar.target_kind = 'group'
                 AND ar.group_id = $2
                 AND ar.removed_at IS NULL
           )
           AND NOT EXISTS (
               SELECT 1 FROM policy_distribution_recipients existing
               WHERE existing.workspace_id = rd.workspace_id
                 AND existing.round_id = rd.id
                 AND existing.person_id = $3
                 AND (
                     existing.acknowledged_at IS NOT NULL
                     OR existing.closed_state IS DISTINCT FROM 'not_required'
                     OR existing.closed_cause IS DISTINCT FROM 'leaver'
                 )
           )
         ORDER BY rd.policy_id, rd.id",
    )
    .bind(workspace_id)
    .bind(group_id)
    .bind(person_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut added = 0usize;
    for rd in open_rounds {
        let computed_due_on = if let Some(days) = rd.effective_due_days {
            add_due_days(rd.today, days)?
        } else {
            rd.round_due_on.max(rd.today)
        };

        let existing = sqlx::query_as::<_, ExistingRecipientReopenRow>(
            "SELECT id, person_id, due_on, assignment_id, acknowledged_at,
                    closed_state, closed_cause, closed_reason, closed_at
             FROM policy_distribution_recipients
             WHERE workspace_id = $1 AND round_id = $2 AND person_id = $3
             FOR UPDATE",
        )
        .bind(workspace_id)
        .bind(rd.round_id)
        .bind(person_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

        if let Some(existing) = existing {
            if existing.acknowledged_at.is_none()
                && existing.closed_state.as_deref() == Some("not_required")
                && existing.closed_cause.as_deref() == Some("leaver")
                && let (Some(prior_closed_reason), Some(prior_closed_at)) =
                    (existing.closed_reason.as_deref(), existing.closed_at)
            {
                let detail = format!(
                    "Re-enrolled via group {} (due {})",
                    group_name,
                    computed_due_on.format("%Y-%m-%d")
                );
                reopen_leaver_recipient_in_tx(
                    connection,
                    workspace_id,
                    actor_member_id,
                    ReopenRecipientSpec {
                        recipient_id: existing.id,
                        round_id: rd.round_id,
                        policy_id: rd.policy_id,
                        round_revision: rd.revision,
                        active_revision: rd.active_revision,
                        round_revision_digest: &rd.revision_digest,
                        person_id,
                        member_id: member_id.as_deref(),
                        prior_due_on: existing.due_on,
                        new_due_on: computed_due_on,
                        prior_closed_state: "not_required",
                        prior_closed_reason,
                        prior_closed_at,
                        existing_assignment_id: existing.assignment_id,
                        event_detail: &detail,
                    },
                )
                .await?;
                added += 1;
            }
            continue;
        }

        let exclusion =
            active_exclusion_for_person_in_tx(connection, workspace_id, person_id, rd.policy_id)
                .await?;

        let (closed_state, closed_reason, closed_by): (
            Option<&str>,
            Option<String>,
            Option<String>,
        ) = match exclusion {
            Some((reason, by)) => (Some("excluded"), Some(reason), Some(by)),
            None => (None, None, None),
        };

        let inserted: Option<(i64, DateTime<Utc>)> = sqlx::query_as(
            "INSERT INTO policy_distribution_recipients
                 (workspace_id, round_id, policy_id, revision, person_id, member_id,
                  person_display_name, person_email, source_kind, source_group_id, source_group_name,
                  added_reason, due_on, closed_state, closed_cause, closed_reason, closed_at,
                  closed_by_member_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'group', $9, $10, 'joiner_added', $11,
                     $12, $12, $13, CASE WHEN $12 IS NOT NULL THEN statement_timestamp() ELSE NULL END, $14)
             ON CONFLICT (workspace_id, round_id, person_id) DO NOTHING
             RETURNING id, added_at",
        )
        .bind(workspace_id)
        .bind(rd.round_id)
        .bind(rd.policy_id)
        .bind(rd.revision)
        .bind(person_id)
        .bind(&member_id)
        .bind(&display_name)
        .bind(&email)
        .bind(group_id)
        .bind(group_name)
        .bind(computed_due_on)
        .bind(closed_state)
        .bind(&closed_reason)
        .bind(&closed_by)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_input)?;

        if let Some((recipient_id, added_at)) = inserted {
            if closed_state.is_none() {
                let active_digest = active_revision_digest_in_tx(
                    connection,
                    workspace_id,
                    rd.policy_id,
                    rd.revision,
                    rd.active_revision,
                    &rd.revision_digest,
                )
                .await?;
                ensure_participant_assignment_for_recipient_in_tx(
                    connection,
                    workspace_id,
                    actor_member_id,
                    rd.round_id,
                    rd.policy_id,
                    rd.active_revision,
                    &active_digest,
                    recipient_id,
                    member_id.as_deref(),
                    computed_due_on,
                    None,
                )
                .await?;
            }
            let detail = format!(
                "Added via group {} (due {})",
                group_name,
                computed_due_on.format("%Y-%m-%d")
            );
            sqlx::query(
                "INSERT INTO policy_distribution_events
                     (workspace_id, round_id, recipient_id, kind, detail, actor_member_id, recorded_at)
                 VALUES ($1, $2, $3, 'joiner_added', $4, $5, $6)",
            )
            .bind(workspace_id)
            .bind(rd.round_id)
            .bind(recipient_id)
            .bind(&detail)
            .bind(actor_member_id)
            .bind(added_at)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
            added += 1;
        }
    }
    Ok(added)
}

/// Loads an open distribution round and its recipients for `views::policy_reminders`.
pub async fn load_remindable_round_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
    round_id: i64,
    recipient_ids: Option<&[i64]>,
) -> Result<RemindableRound, AppError> {
    if recipient_ids.is_some_and(|ids| ids.len() > MAX_BATCH_IDS) {
        return Err(invalid());
    }
    let header = sqlx::query_as::<_, RemindableRoundHeaderRow>(
        "SELECT COALESCE(active.active_revision, rd.revision) AS revision,
                rd.round_number,
                draft.title AS policy_title,
                rd.closed_at,
                (statement_timestamp() AT TIME ZONE 'UTC')::date AS today_utc,
                (active.round_id IS NOT NULL) AS in_force
         FROM policy_distribution_rounds rd
         LEFT JOIN policy_distribution_active_rounds active
           ON (active.workspace_id, active.round_id) = (rd.workspace_id, rd.id)
         JOIN program_policy_revisions draft
           ON (draft.workspace_id, draft.policy_id, draft.revision)
              = (rd.workspace_id, rd.policy_id, COALESCE(active.active_revision, rd.revision))
         WHERE rd.workspace_id = $1 AND rd.policy_id = $2 AND rd.id = $3
         FOR NO KEY UPDATE OF rd",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .bind(round_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if header.closed_at.is_some() {
        return Err(errors::conflict(ErrorCode::PolicyRecipientClosed));
    }
    if !header.in_force {
        return Err(errors::conflict(ErrorCode::PolicyRevisionNotInForce));
    }
    let RemindableRoundHeaderRow {
        revision,
        round_number,
        policy_title,
        today_utc,
        ..
    } = header;

    let filter_ids = recipient_ids.map(|slice| slice.to_vec());
    let rows = sqlx::query_as::<_, RemindableRecipientRow>(
        "SELECT r.id, r.person_id, r.member_id, r.person_display_name AS display_name,
                r.due_on,
                (r.due_on < (statement_timestamp() AT TIME ZONE 'UTC')::date) AS overdue,
                r.assignment_id, r.last_reminded_at,
                (r.acknowledged_at IS NULL AND r.closed_state IS NULL) AS open
         FROM policy_distribution_recipients r
         WHERE r.workspace_id = $1
           AND r.round_id = $2
           AND ($3::bigint[] IS NULL OR r.id = ANY($3))
         ORDER BY r.id ASC",
    )
    .bind(workspace_id)
    .bind(round_id)
    .bind(&filter_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    if let Some(requested) = recipient_ids {
        let found_ids: HashSet<i64> = rows.iter().map(|r| r.id).collect();
        if requested.iter().any(|id| !found_ids.contains(id)) {
            return Err(not_found());
        }
    }

    Ok(RemindableRound {
        round_id,
        policy_id,
        policy_title,
        revision,
        round_number,
        today_utc,
        recipients: rows
            .into_iter()
            .map(|r| RemindableRecipient {
                id: r.id,
                person_id: r.person_id,
                member_id: r.member_id,
                display_name: r.display_name,
                due_on: r.due_on,
                overdue: r.overdue,
                assignment_id: r.assignment_id,
                last_reminded_at: r.last_reminded_at,
                open: r.open,
            })
            .collect(),
    })
}

/// Records that a reminder was dispatched for one recipient in an open round.
pub async fn record_recipient_reminded_in_tx(
    connection: &mut PgConnection,
    workspace_id: &str,
    round_id: i64,
    recipient_id: i64,
    actor_member_id: &str,
    detail: &str,
) -> Result<(), AppError> {
    let reminded_at: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE policy_distribution_recipients
         SET last_reminded_at = statement_timestamp(),
             reminder_count = reminder_count + 1
         WHERE workspace_id = $1 AND round_id = $2 AND id = $3
         RETURNING last_reminded_at",
    )
    .bind(workspace_id)
    .bind(round_id)
    .bind(recipient_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    sqlx::query(
        "INSERT INTO policy_distribution_events
             (workspace_id, round_id, recipient_id, kind, detail, actor_member_id, recorded_at)
         VALUES ($1, $2, $3, 'recipient_reminded', $4, $5, $6)",
    )
    .bind(workspace_id)
    .bind(round_id)
    .bind(recipient_id)
    .bind(detail)
    .bind(actor_member_id)
    .bind(reminded_at)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Records one `policy_acknowledgement_reminded` Workspace Activity event for a reminder action.
pub async fn record_round_reminded_access_event_in_tx(
    connection: &mut PgConnection,
    member: &Member,
    policy_id: i64,
    revision: i32,
) -> Result<(), AppError> {
    record_event(
        connection,
        member,
        policy_id,
        revision,
        "policy_acknowledgement_reminded",
    )
    .await
}

const ROUND_SUMMARY_SELECT: &str = concat!(
    "SELECT rd.id, rd.policy_id, rd.revision, rd.round_number, rd.trigger, rd.revision_digest,
        rd.due_days, rd.due_on, rd.next_renewal_on, rd.issued_at, rd.issued_by_member_id, ",
    person_sql!("rd.workspace_id", "rd.issued_by_member_id"),
    " AS issued_by,
        rd.closed_at,
        (rd.closed_at IS NULL AND rd.next_renewal_on IS NOT NULL
         AND rd.next_renewal_on <= (statement_timestamp() AT TIME ZONE 'UTC')::date) AS renewal_due,
        COALESCE(c.acknowledged, 0)::bigint AS acknowledged,
        COALESCE(c.pending, 0)::bigint AS pending,
        COALESCE(c.overdue, 0)::bigint AS overdue,
        COALESCE(c.excluded, 0)::bigint AS excluded,
        COALESCE(c.not_required, 0)::bigint AS not_required
     FROM policy_distribution_rounds rd
     LEFT JOIN LATERAL (
         SELECT
             count(*) FILTER (WHERE r.acknowledged_at IS NOT NULL) AS acknowledged,
             count(*) FILTER (WHERE r.acknowledged_at IS NULL AND r.closed_state = 'excluded') AS excluded,
             count(*) FILTER (WHERE r.acknowledged_at IS NULL AND r.closed_state = 'not_required') AS not_required,
             count(*) FILTER (
                 WHERE r.acknowledged_at IS NULL AND r.closed_state IS NULL
                   AND r.due_on < COALESCE((rd.closed_at AT TIME ZONE 'UTC')::date,
                                           (statement_timestamp() AT TIME ZONE 'UTC')::date)
             ) AS overdue,
             count(*) FILTER (
                 WHERE r.acknowledged_at IS NULL AND r.closed_state IS NULL
                   AND r.due_on >= COALESCE((rd.closed_at AT TIME ZONE 'UTC')::date,
                                            (statement_timestamp() AT TIME ZONE 'UTC')::date)
             ) AS pending
         FROM policy_distribution_recipients r
         WHERE (r.workspace_id, r.round_id) = (rd.workspace_id, rd.id)
     ) c ON TRUE
     WHERE rd.workspace_id = $1 AND rd.policy_id = $2"
);

async fn load_overview_in_tx(
    connection: &mut PgConnection,
    member: &Member,
    policy_id: i64,
    before: Option<i64>,
) -> Result<PolicyDistributionOverview, AppError> {
    let in_force_revision: Option<i32> = sqlx::query_scalar(
        "SELECT revision FROM program_policy_revision_lifecycle
         WHERE workspace_id = $1 AND policy_id = $2 AND state = 'in_force'
         ORDER BY revision DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(policy_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let settings = sqlx::query_as::<_, SettingsRow>(sqlx::AssertSqlSafe(format!(
        "SELECT s.due_days, s.renewal_interval_months, s.updated_at, s.updated_by_member_id,
                {} AS updated_by
         FROM policy_distribution_settings s
         WHERE s.workspace_id = $1 AND s.policy_id = $2",
        person_sql!("s.workspace_id", "s.updated_by_member_id")
    )))
    .bind(&member.workspace_id)
    .bind(policy_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .map(|row| PolicyDistributionSettings {
        due_days: row.due_days,
        renewal_interval_months: row.renewal_interval_months,
        updated_at: Some(row.updated_at),
        updated_by_member_id: Some(row.updated_by_member_id),
        updated_by: Some(row.updated_by),
    })
    .unwrap_or_default();

    let rule_groups = sqlx::query_as::<_, PolicyAudienceRuleGroup>(
        "SELECT g.id::text AS id, g.name,
                (SELECT count(*)::bigint
                 FROM policy_audience_group_members gm
                 JOIN policy_directory_people p
                   ON (p.workspace_id, p.id) = (gm.workspace_id, gm.person_id)
                 WHERE gm.workspace_id = g.workspace_id
                   AND gm.group_id = g.id
                   AND gm.removed_at IS NULL
                   AND p.active = true) AS member_count
         FROM policy_audience_rules ar
         JOIN policy_audience_groups g
           ON (g.workspace_id, g.id) = (ar.workspace_id, ar.group_id)
         WHERE ar.workspace_id = $1
           AND ar.policy_id = $2
           AND ar.target_kind = 'group'
           AND ar.removed_at IS NULL
           AND g.archived_at IS NULL
         ORDER BY lower(g.name), g.id",
    )
    .bind(&member.workspace_id)
    .bind(policy_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let rule_people = sqlx::query_as::<_, PolicyAudienceRulePerson>(
        "SELECT p.id::text AS id, p.member_id, p.display_name, p.email, p.active
         FROM policy_audience_rules ar
         JOIN policy_directory_people p
           ON (p.workspace_id, p.id) = (ar.workspace_id, ar.person_id)
         WHERE ar.workspace_id = $1
           AND ar.policy_id = $2
           AND ar.target_kind = 'person'
           AND ar.removed_at IS NULL
         ORDER BY lower(p.display_name), p.id",
    )
    .bind(&member.workspace_id)
    .bind(policy_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut round_rows = sqlx::query_as::<_, RoundSummaryRow>(sqlx::AssertSqlSafe(format!(
        "{ROUND_SUMMARY_SELECT}
         AND ($3::bigint IS NULL OR rd.id < $3)
         ORDER BY rd.round_number DESC, rd.id DESC
         LIMIT $4"
    )))
    .bind(&member.workspace_id)
    .bind(policy_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let next_before = if round_rows.len() > PAGE_SIZE {
        round_rows.truncate(PAGE_SIZE);
        round_rows.last().map(|r| r.id.to_string())
    } else {
        None
    };

    let rounds: Vec<PolicyDistributionRoundSummary> =
        round_rows.into_iter().map(Into::into).collect();

    let latest_open: Option<PolicyDistributionRoundSummary> =
        sqlx::query_as::<_, RoundSummaryRow>(sqlx::AssertSqlSafe(format!(
            "{ROUND_SUMMARY_SELECT}
             AND rd.closed_at IS NULL
             ORDER BY rd.round_number DESC, rd.id DESC
             LIMIT 1"
        )))
        .bind(&member.workspace_id)
        .bind(policy_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .map(Into::into);
    let latest_open_round_id = latest_open.as_ref().map(|r| r.id.clone());
    let latest_open_counts = latest_open.as_ref().map(|r| r.counts);
    let renewal_due_on = latest_open.and_then(|r| r.next_renewal_on);

    let (legacy_assignments_count, legacy_acknowledged_count): (i64, i64) = sqlx::query_as(
        "SELECT count(*)::bigint, count(ack.assignment_id)::bigint
         FROM policy_acknowledgement_assignments a
         LEFT JOIN policy_acknowledgements ack
           ON (ack.workspace_id, ack.assignment_id) = (a.workspace_id, a.id)
         WHERE a.workspace_id = $1 AND a.policy_id = $2 AND a.round_id IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(policy_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    Ok(PolicyDistributionOverview {
        access: member.clone(),
        policy_id: policy_id.to_string(),
        in_force_revision,
        settings,
        audience_rules: PolicyAudienceRules {
            groups: rule_groups,
            people: rule_people,
        },
        rounds,
        next_before,
        latest_open_round_id,
        latest_open_counts,
        renewal_due_on,
        legacy_assignments_count,
        legacy_acknowledged_count,
    })
}

#[derive(Default)]
struct RoundDetailFilter<'a> {
    status: Option<PolicyRecipientState>,
    search: Option<&'a str>,
    before: Option<i64>,
    history_before: Option<i64>,
}

async fn load_round_detail_in_tx(
    connection: &mut PgConnection,
    member: &Member,
    policy_id: i64,
    round_id: i64,
    filter: RoundDetailFilter<'_>,
) -> Result<PolicyDistributionRoundDetail, AppError> {
    let summary_row = sqlx::query_as::<_, RoundSummaryRow>(sqlx::AssertSqlSafe(format!(
        "{ROUND_SUMMARY_SELECT} AND rd.id = $3"
    )))
    .bind(&member.workspace_id)
    .bind(policy_id)
    .bind(round_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let policy_title: String = sqlx::query_scalar(
        "SELECT draft.title
         FROM policy_distribution_rounds rd
         LEFT JOIN policy_distribution_active_rounds active
           ON (active.workspace_id, active.round_id) = (rd.workspace_id, rd.id)
         JOIN program_policy_revisions draft
           ON (draft.workspace_id, draft.policy_id, draft.revision)
              = (rd.workspace_id, rd.policy_id, COALESCE(active.active_revision, rd.revision))
         WHERE rd.workspace_id = $1 AND rd.policy_id = $2 AND rd.id = $3",
    )
    .bind(&member.workspace_id)
    .bind(policy_id)
    .bind(round_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let round: PolicyDistributionRoundSummary = summary_row.into();
    let counts = round.counts;
    let pattern = filter
        .search
        .map(|term| format!("%{}%", term.to_lowercase()));
    let status_filter = filter.status.map(PolicyRecipientState::as_str);

    let mut recipients = sqlx::query_as::<_, PolicyDistributionRecipient>(
        "WITH evaluated AS (
             SELECT r.id,
                    r.person_id::text AS person_id,
                    r.member_id,
                    r.person_display_name AS display_name,
                    r.person_email AS email,
                    r.source_kind,
                    r.source_group_id::text AS source_group_id,
                    r.source_group_name,
                    r.added_at,
                    r.added_reason,
                    r.due_on,
                    CASE
                        WHEN r.acknowledged_at IS NOT NULL THEN 'acknowledged'
                        WHEN r.closed_state = 'excluded' THEN 'excluded'
                        WHEN r.closed_state = 'not_required' THEN 'not_required'
                        WHEN r.due_on < COALESCE((rd.closed_at AT TIME ZONE 'UTC')::date,
                                                 (statement_timestamp() AT TIME ZONE 'UTC')::date)
                        THEN 'overdue'
                        ELSE 'pending'
                    END AS state,
                    r.assignment_id::text AS assignment_id,
                    r.acknowledged_at,
                    r.acknowledged_revision_digest,
                    r.acknowledged_language,
                    r.closed_reason,
                    r.closed_at,
                    r.last_reminded_at,
                    r.reminder_count
             FROM policy_distribution_recipients r
             JOIN policy_distribution_rounds rd
               ON (rd.workspace_id, rd.id) = (r.workspace_id, r.round_id)
             WHERE r.workspace_id = $1 AND r.round_id = $2
         )
         SELECT evaluated.id::text AS id, person_id, member_id, display_name, email,
                source_kind, source_group_id, source_group_name, added_at, added_reason,
                due_on, state, assignment_id, acknowledged_at, acknowledged_revision_digest,
                acknowledged_language, closed_reason, closed_at, last_reminded_at, reminder_count
         FROM evaluated
         WHERE ($3::text IS NULL OR state = $3)
           AND ($4::text IS NULL
                OR lower(display_name) LIKE $4
                OR lower(COALESCE(email, '')) LIKE $4
                OR lower(COALESCE(source_group_name, '')) LIKE $4
                OR lower(COALESCE(member_id, '')) LIKE $4)
           AND ($5::bigint IS NULL OR evaluated.id < $5)
         ORDER BY evaluated.id DESC
         LIMIT $6",
    )
    .bind(&member.workspace_id)
    .bind(round_id)
    .bind(status_filter)
    .bind(pattern)
    .bind(filter.before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let next_before = if recipients.len() > PAGE_SIZE {
        recipients.truncate(PAGE_SIZE);
        recipients.last().map(|r| r.id.clone())
    } else {
        None
    };

    let snapshot_history_total: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM policy_distribution_events
         WHERE workspace_id = $1 AND round_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(round_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut snapshot_history =
        sqlx::query_as::<_, PolicyDistributionEvent>(sqlx::AssertSqlSafe(format!(
            "SELECT e.id::text AS id,
                e.round_id::text AS round_id,
                e.recipient_id::text AS recipient_id,
                e.kind,
                e.detail,
                e.actor_member_id,
                CASE WHEN e.actor_member_id IS NULL THEN 'null'::jsonb
                     ELSE {}
                END AS actor,
                e.recorded_at
         FROM policy_distribution_events e
         WHERE e.workspace_id = $1 AND e.round_id = $2
           AND ($3::bigint IS NULL OR e.id < $3)
         ORDER BY e.id DESC
         LIMIT $4",
            person_sql!("e.workspace_id", "e.actor_member_id")
        )))
        .bind(&member.workspace_id)
        .bind(round_id)
        .bind(filter.history_before)
        .bind((PAGE_SIZE + 1) as i64)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

    let next_history_before = if snapshot_history.len() > PAGE_SIZE {
        snapshot_history.truncate(PAGE_SIZE);
        snapshot_history.last().map(|event| event.id.clone())
    } else {
        None
    };

    Ok(PolicyDistributionRoundDetail {
        access: member.clone(),
        policy_id: policy_id.to_string(),
        policy_title,
        round,
        counts,
        recipients,
        next_before,
        snapshot_history,
        next_history_before,
        snapshot_history_total,
    })
}

#[utoipa::path(
    get,
    path = "/api/program/policies/{id}/distribution",
    operation_id = "getPolicyDistribution",
    params(
        ("id" = String, Path, description = "Policy ID"),
        GetPolicyDistributionQuery
    ),
    responses(
        (status = 200, description = "Distribution settings, audience rules, and paginated round summaries for the policy", body = PolicyDistributionOverview),
        (status = 400, description = "Invalid policy ID or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Policy unavailable in this scope", body = ApiError),
        (status = 500, description = "Policy distribution could not be read", body = ApiError)
    )
)]
pub async fn get_overview(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<GetPolicyDistributionQuery>, QueryRejection>,
) -> Result<Json<PolicyDistributionOverview>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    activate_due_material_revisions_in_tx(&mut tx, Some(&member.workspace_id), Some(id)).await?;
    require_policy(&mut tx, &member, id, false).await?;
    let overview = load_overview_in_tx(&mut tx, &member, id, before).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(overview))
}

#[utoipa::path(
    put,
    path = "/api/program/policies/{id}/distribution/settings",
    operation_id = "updatePolicyDistributionSettings",
    params(("id" = String, Path, description = "Policy ID")),
    request_body = UpdatePolicyDistributionSettings,
    responses(
        (status = 200, description = "Policy distribution settings and target audience rules updated", body = PolicyDistributionOverview),
        (status = 400, description = "Invalid due window, renewal interval, or target IDs", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Policy, group, or person unavailable in this scope", body = ApiError),
        (status = 409, description = "Policy is retired", body = ApiError),
        (status = 500, description = "Distribution settings could not be saved", body = ApiError)
    )
)]
pub async fn update_settings(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdatePolicyDistributionSettings>, JsonRejection>,
) -> Result<Json<PolicyDistributionOverview>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let due_days = validate_due_days(input.due_days)?;
    let renewal_months = validate_renewal_months(input.renewal_interval_months)?;
    let batch_len = input.group_ids.as_deref().map_or(0, <[String]>::len)
        + input.person_ids.as_deref().map_or(0, <[String]>::len)
        + input.member_ids.as_deref().map_or(0, <[String]>::len);
    if batch_len > MAX_BATCH_IDS {
        return Err(invalid());
    }
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    if let Some(days) = due_days {
        add_due_days(today, days)?;
    }
    if let Some(months) = renewal_months {
        add_renewal_months(today, months)?;
    }

    require_policy(&mut tx, &member, id, true).await?;

    let resolved_groups = match input.group_ids.as_deref() {
        Some(raw) => Some(resolve_group_ids_in_tx(&mut tx, &member.workspace_id, raw).await?),
        None => None,
    };
    let resolved_people = if input.person_ids.is_some() || input.member_ids.is_some() {
        let p_ids = input.person_ids.as_deref().unwrap_or(&[]);
        let m_ids = input.member_ids.as_deref().unwrap_or(&[]);
        Some(resolve_person_ids_in_tx(&mut tx, &member.workspace_id, p_ids, m_ids).await?)
    } else {
        None
    };

    sqlx::query(
        "INSERT INTO policy_distribution_settings
             (workspace_id, policy_id, due_days, renewal_interval_months, updated_by_member_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, policy_id) DO UPDATE
         SET due_days = EXCLUDED.due_days,
             renewal_interval_months = EXCLUDED.renewal_interval_months,
             updated_at = statement_timestamp(),
             updated_by_member_id = EXCLUDED.updated_by_member_id",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(due_days)
    .bind(renewal_months)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    if let Some(months) = renewal_months {
        sqlx::query(
            "UPDATE policy_distribution_rounds
             SET next_renewal_on = ((issued_at AT TIME ZONE 'UTC')::date
                                    + make_interval(months => $3))::date
             WHERE workspace_id = $1 AND policy_id = $2 AND closed_at IS NULL",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(months)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    } else {
        sqlx::query(
            "UPDATE policy_distribution_rounds
             SET next_renewal_on = NULL
             WHERE workspace_id = $1 AND policy_id = $2 AND closed_at IS NULL",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }

    sync_policy_audience_rules_in_tx(
        &mut tx,
        &member.workspace_id,
        id,
        &member.member_id,
        resolved_groups.as_deref(),
        resolved_people.as_deref(),
    )
    .await?;

    record_optional_policy_event(
        &mut tx,
        &member,
        Some(id),
        "policy_distribution_settings_updated",
    )
    .await?;

    let overview = load_overview_in_tx(&mut tx, &member, id, None).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(overview))
}

#[utoipa::path(
    post,
    path = "/api/program/policies/{id}/distribution/rounds",
    operation_id = "createPolicyDistributionRound",
    params(("id" = String, Path, description = "Policy ID")),
    request_body = CreatePolicyDistributionRound,
    responses(
        (status = 200, description = "Existing round returned for an exact retry", body = PolicyDistributionRoundDetail),
        (status = 201, description = "Distribution round issued with audience snapshot", body = PolicyDistributionRoundDetail),
        (status = 400, description = "Missing audience, missing due date/window, or invalid fields", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Policy, group, or person unavailable in this scope", body = ApiError),
        (status = 409, description = "Policy has no in-force revision, is retired, or requestId conflict", body = ApiError),
        (status = 500, description = "Distribution round could not be issued", body = ApiError)
    )
)]
pub async fn create_round(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreatePolicyDistributionRound>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyDistributionRoundDetail>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let input_due_days = validate_due_days(input.due_days)?;
    let input_renewal_months = validate_renewal_months(input.renewal_interval_months)?;
    let input_due_on = input.due_on.map(validate_calendar_date).transpose()?;
    if input.group_ids.len() + input.person_ids.len() + input.member_ids.len() > MAX_BATCH_IDS {
        return Err(invalid());
    }

    require_policy(&mut tx, &member, id, true).await?;

    let trigger: PolicyDistributionTrigger = input.trigger.into();
    let fingerprint = request_fingerprint(
        "oc-policy-create-round-v1",
        &CreateRoundFingerprint {
            trigger,
            group_ids: sorted_unique_refs(&input.group_ids),
            person_ids: sorted_unique_refs(&input.person_ids),
            member_ids: sorted_unique_refs(&input.member_ids),
            due_days: input_due_days,
            due_on: input_due_on,
            renewal_interval_months: input_renewal_months,
            save_as_policy_defaults: input.save_as_policy_defaults,
        },
    )?;

    // Idempotency check on (workspace_id, policy_id, issued_by_member_id, request_id).
    let existing_round: Option<(i64, PolicyDistributionTrigger, Option<String>)> = sqlx::query_as(
        "SELECT id, trigger, request_fingerprint FROM policy_distribution_rounds
         WHERE workspace_id = $1 AND policy_id = $2
           AND issued_by_member_id = $3 AND request_id = $4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    if let Some((round_id, saved_trigger, saved_fingerprint)) = existing_round {
        if saved_trigger != trigger || saved_fingerprint.as_deref() != Some(fingerprint.as_str()) {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        let detail =
            load_round_detail_in_tx(&mut tx, &member, id, round_id, RoundDetailFilter::default())
                .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, Json(detail)));
    }

    let in_force = sqlx::query_as::<_, InForceRevisionRow>(concat!(
        "SELECT draft.revision, draft.title, draft.content, ",
        second_text_sql!("draft"),
        " AS second_text
         FROM program_policy_revision_lifecycle lifecycle
         JOIN program_policy_revisions draft
           ON (draft.workspace_id, draft.policy_id, draft.revision)
              = (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
         JOIN program_policy_publications pub
           ON (pub.workspace_id, pub.policy_id, pub.revision)
              = (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
         WHERE lifecycle.workspace_id = $1
           AND lifecycle.policy_id = $2
           AND lifecycle.state = 'in_force'
           AND pub.effective_from <= (statement_timestamp() AT TIME ZONE 'UTC')::date
         ORDER BY draft.revision DESC
         LIMIT 1"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(|| errors::conflict(ErrorCode::PolicyRevisionNotInForce))?;

    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;

    let (saved_due_days, saved_renewal_months) =
        resolve_due_days_and_renewal_in_tx(&mut tx, &member.workspace_id, id).await?;

    let resolved_due_days = input_due_days.or(saved_due_days);
    let resolved_due_on = if let Some(explicit_due) = input_due_on {
        if explicit_due < today {
            return Err(errors::invalid_code(ErrorCode::InvalidDueDate));
        }
        explicit_due
    } else if let Some(days) = resolved_due_days {
        add_due_days(today, days)?
    } else {
        return Err(errors::invalid_code(
            ErrorCode::PolicyDistributionDueDateRequired,
        ));
    };

    let explicit_audience =
        !input.group_ids.is_empty() || !input.person_ids.is_empty() || !input.member_ids.is_empty();
    let (group_ids, person_ids) = if explicit_audience {
        let g = resolve_group_ids_in_tx(&mut tx, &member.workspace_id, &input.group_ids).await?;
        let p = resolve_person_ids_in_tx(
            &mut tx,
            &member.workspace_id,
            &input.person_ids,
            &input.member_ids,
        )
        .await?;
        (g, p)
    } else {
        load_saved_audience_rule_ids_in_tx(&mut tx, &member.workspace_id, id).await?
    };

    let targets =
        resolve_audience_targets_in_tx(&mut tx, &member.workspace_id, &group_ids, &person_ids)
            .await?;
    if targets.is_empty() {
        return Err(errors::invalid_code(ErrorCode::PolicyAudienceRequired));
    }

    let save_defaults = input
        .save_as_policy_defaults
        .unwrap_or(input.trigger == PolicyDistributionManualTrigger::Initial);
    let effective_renewal_months = input_renewal_months.or(saved_renewal_months);
    if let Some(months) = effective_renewal_months {
        add_renewal_months(today, months)?;
    }

    if save_defaults {
        sqlx::query(
            "INSERT INTO policy_distribution_settings
                 (workspace_id, policy_id, due_days, renewal_interval_months, updated_by_member_id)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (workspace_id, policy_id) DO UPDATE
             SET due_days = COALESCE(EXCLUDED.due_days, policy_distribution_settings.due_days),
                 renewal_interval_months = COALESCE(
                     EXCLUDED.renewal_interval_months,
                     policy_distribution_settings.renewal_interval_months
                 ),
                 updated_at = statement_timestamp(),
                 updated_by_member_id = EXCLUDED.updated_by_member_id",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(resolved_due_days)
        .bind(effective_renewal_months)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;

        if explicit_audience {
            sync_policy_audience_rules_in_tx(
                &mut tx,
                &member.workspace_id,
                id,
                &member.member_id,
                Some(&group_ids),
                Some(&person_ids),
            )
            .await?;
        }
    }

    let rev_digest = revision_digest(
        &member.workspace_id,
        id,
        in_force.revision,
        &in_force.title,
        &in_force.content,
        in_force.second_text.as_ref(),
    )?;

    let round_id = create_round_internal_in_tx(
        &mut tx,
        RoundCreationSpec {
            workspace_id: &member.workspace_id,
            actor_member_id: &member.member_id,
            policy_id: id,
            revision: in_force.revision,
            revision_digest: &rev_digest,
            trigger,
            request_id: &input.request_id,
            request_fingerprint: Some(&fingerprint),
            due_days: resolved_due_days,
            due_on: resolved_due_on,
            renewal_interval_months: effective_renewal_months,
            targets: &targets,
        },
    )
    .await?;

    let detail =
        load_round_detail_in_tx(&mut tx, &member, id, round_id, RoundDetailFilter::default())
            .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, Json(detail)))
}

#[utoipa::path(
    get,
    path = "/api/program/policies/{id}/distribution/rounds/{round_id}",
    operation_id = "getPolicyDistributionRound",
    params(
        ("id" = String, Path, description = "Policy ID"),
        ("round_id" = String, Path, description = "Distribution round ID"),
        PolicyDistributionRoundQuery
    ),
    responses(
        (status = 200, description = "Distribution round counts, paginated recipients, and snapshot history", body = PolicyDistributionRoundDetail),
        (status = 400, description = "Invalid policy ID, round ID, or filter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Policy or round unavailable in this scope", body = ApiError),
        (status = 500, description = "Distribution round could not be read", body = ApiError)
    )
)]
pub async fn get_round(
    State(state): State<AppState>,
    Path((id, round_id)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<PolicyDistributionRoundQuery>, QueryRejection>,
) -> Result<Json<PolicyDistributionRoundDetail>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let round_id = positive_id(&round_id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let history_before = query
        .history_before
        .as_deref()
        .map(positive_id)
        .transpose()?;
    let search = match query.q.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(value) => Some(text(value, limits::TITLE_MAX)?),
    };
    require_policy(&mut tx, &member, id, false).await?;
    let detail = load_round_detail_in_tx(
        &mut tx,
        &member,
        id,
        round_id,
        RoundDetailFilter {
            status: query.status,
            search: search.as_deref(),
            before,
            history_before,
        },
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post,
    path = "/api/program/policies/{id}/distribution/rounds/{round_id}/recipients",
    operation_id = "addPolicyDistributionRoundRecipients",
    params(
        ("id" = String, Path, description = "Policy ID"),
        ("round_id" = String, Path, description = "Open distribution round ID")
    ),
    request_body = AddPolicyRoundRecipients,
    responses(
        (status = 200, description = "Additional direct recipients added to open round (or replayed for an identical requestId)", body = PolicyDistributionRoundDetail),
        (status = 400, description = "Invalid IDs, empty recipient list, or past due date", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Policy, round, or person unavailable in this scope", body = ApiError),
        (status = 409, description = "Round is closed, policy is retired, revision is not in force, or requestId was reused", body = ApiError),
        (status = 500, description = "Recipients could not be added", body = ApiError)
    )
)]
pub async fn add_round_recipients(
    State(state): State<AppState>,
    Path((id, round_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<AddPolicyRoundRecipients>, JsonRejection>,
) -> Result<Json<PolicyDistributionRoundDetail>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let round_id = positive_id(&round_id)?;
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
    let input_due_on = input.due_on.map(validate_calendar_date).transpose()?;

    require_policy(&mut tx, &member, id, true).await?;

    let fingerprint = request_fingerprint(
        "oc-policy-add-round-recipients-v1",
        &AddRoundRecipientsFingerprint {
            policy_id: id,
            round_id,
            person_ids: sorted_unique_refs(&input.person_ids),
            member_ids: sorted_unique_refs(&input.member_ids),
            due_on: input_due_on,
        },
    )?;

    let round = sqlx::query_as::<_, OpenRoundLockRow>(
        "SELECT rd.revision,
                COALESCE(active.active_revision, rd.revision) AS active_revision,
                rd.revision_digest,
                rd.due_days,
                rd.due_on,
                rd.closed_at,
                (statement_timestamp() AT TIME ZONE 'UTC')::date AS today,
                (active.round_id IS NOT NULL) AS in_force
         FROM policy_distribution_rounds rd
         LEFT JOIN policy_distribution_active_rounds active
           ON (active.workspace_id, active.round_id) = (rd.workspace_id, rd.id)
         WHERE rd.workspace_id = $1 AND rd.policy_id = $2 AND rd.id = $3
         FOR NO KEY UPDATE OF rd",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(round_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if check_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "add_round_recipients",
        &input.request_id,
        &fingerprint,
    )
    .await?
    .is_some()
    {
        let detail =
            load_round_detail_in_tx(&mut tx, &member, id, round_id, RoundDetailFilter::default())
                .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(detail));
    }

    if round.closed_at.is_some() {
        return Err(errors::conflict(ErrorCode::PolicyRecipientClosed));
    }
    if !round.in_force {
        return Err(errors::conflict(ErrorCode::PolicyRevisionNotInForce));
    }
    let OpenRoundLockRow {
        revision,
        active_revision,
        revision_digest: rev_digest,
        due_days: round_due_days,
        due_on: round_due_on,
        today,
        ..
    } = round;

    let due_on = if let Some(explicit) = input_due_on {
        if explicit < today {
            return Err(errors::invalid_code(ErrorCode::InvalidDueDate));
        }
        explicit
    } else if let Some(days) = round_due_days {
        add_due_days(today, days)?
    } else {
        round_due_on.max(today)
    };

    let active_digest = active_revision_digest_in_tx(
        &mut tx,
        &member.workspace_id,
        id,
        revision,
        active_revision,
        &rev_digest,
    )
    .await?;

    let person_ids = resolve_person_ids_in_tx(
        &mut tx,
        &member.workspace_id,
        &input.person_ids,
        &input.member_ids,
    )
    .await?;
    let targets =
        resolve_audience_targets_in_tx(&mut tx, &member.workspace_id, &[], &person_ids).await?;
    if targets.is_empty() {
        return Err(errors::invalid_code(ErrorCode::PolicyAudienceRequired));
    }

    // Pre-lock all existing recipient rows in ascending `id` order to match
    // `reopen_active_rejoiners_in_open_rounds_in_tx` and eliminate AB-BA deadlocks.
    let target_person_ids: Vec<i64> = targets.iter().map(|t| t.person_id).collect();
    let existing_rows = sqlx::query_as::<_, ExistingRecipientReopenRow>(
        "SELECT id, person_id, due_on, assignment_id, acknowledged_at,
                closed_state, closed_cause, closed_reason, closed_at
         FROM policy_distribution_recipients
         WHERE workspace_id = $1 AND round_id = $2 AND person_id = ANY($3::bigint[])
         ORDER BY id
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(round_id)
    .bind(&target_person_ids)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut existing_by_person: HashMap<i64, ExistingRecipientReopenRow> = existing_rows
        .into_iter()
        .map(|row| (row.person_id, row))
        .collect();

    for target in targets {
        if let Some(existing) = existing_by_person.remove(&target.person_id) {
            if existing.acknowledged_at.is_none()
                && existing.closed_state.as_deref() == Some("not_required")
                && let (Some(prior_closed_reason), Some(prior_closed_at)) =
                    (existing.closed_reason.as_deref(), existing.closed_at)
            {
                let detail = format!(
                    "Added directly to round (due {})",
                    due_on.format("%Y-%m-%d")
                );
                reopen_leaver_recipient_in_tx(
                    &mut tx,
                    &member.workspace_id,
                    &member.member_id,
                    ReopenRecipientSpec {
                        recipient_id: existing.id,
                        round_id,
                        policy_id: id,
                        round_revision: revision,
                        active_revision,
                        round_revision_digest: &rev_digest,
                        person_id: target.person_id,
                        member_id: target.member_id.as_deref(),
                        prior_due_on: existing.due_on,
                        new_due_on: due_on,
                        prior_closed_state: "not_required",
                        prior_closed_reason,
                        prior_closed_at,
                        existing_assignment_id: existing.assignment_id,
                        event_detail: &detail,
                    },
                )
                .await?;
            }
            continue;
        }

        let exclusion =
            active_exclusion_for_person_in_tx(&mut tx, &member.workspace_id, target.person_id, id)
                .await?;
        let (closed_state, closed_reason, closed_by): (
            Option<&str>,
            Option<String>,
            Option<String>,
        ) = match exclusion {
            Some((reason, by)) => (Some("excluded"), Some(reason), Some(by)),
            None => (None, None, None),
        };

        let inserted: Option<(i64, DateTime<Utc>)> = sqlx::query_as(
            "INSERT INTO policy_distribution_recipients
                 (workspace_id, round_id, policy_id, revision, person_id, member_id,
                  person_display_name, person_email, source_kind, added_reason, due_on,
                  closed_state, closed_cause, closed_reason, closed_at, closed_by_member_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'direct', 'manual_addition', $9,
                     $10, $10, $11, CASE WHEN $10 IS NOT NULL THEN statement_timestamp() ELSE NULL END, $12)
             ON CONFLICT (workspace_id, round_id, person_id) DO NOTHING
             RETURNING id, added_at",
        )
        .bind(&member.workspace_id)
        .bind(round_id)
        .bind(id)
        .bind(revision)
        .bind(target.person_id)
        .bind(&target.member_id)
        .bind(&target.display_name)
        .bind(&target.email)
        .bind(due_on)
        .bind(closed_state)
        .bind(&closed_reason)
        .bind(&closed_by)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_input)?;

        if let Some((recipient_id, added_at)) = inserted {
            if closed_state.is_none() {
                ensure_participant_assignment_for_recipient_in_tx(
                    &mut tx,
                    &member.workspace_id,
                    &member.member_id,
                    round_id,
                    id,
                    active_revision,
                    &active_digest,
                    recipient_id,
                    target.member_id.as_deref(),
                    due_on,
                    None,
                )
                .await?;
            }
            let detail = format!(
                "Added directly to round (due {})",
                due_on.format("%Y-%m-%d")
            );
            sqlx::query(
                "INSERT INTO policy_distribution_events
                     (workspace_id, round_id, recipient_id, kind, detail, actor_member_id, recorded_at)
                 VALUES ($1, $2, $3, 'joiner_added', $4, $5, $6)",
            )
            .bind(&member.workspace_id)
            .bind(round_id)
            .bind(recipient_id)
            .bind(&detail)
            .bind(&member.member_id)
            .bind(added_at)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        }
    }

    save_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "add_round_recipients",
        &input.request_id,
        &fingerprint,
        &serde_json::json!({ "policyId": id, "roundId": round_id }),
    )
    .await?;

    let detail =
        load_round_detail_in_tx(&mut tx, &member, id, round_id, RoundDetailFilter::default())
            .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post,
    path = "/api/program/policies/{id}/distribution/rounds/{round_id}/recipients/{recipient_id}/reassign",
    operation_id = "reassignPolicyDistributionRecipient",
    params(
        ("id" = String, Path, description = "Policy ID"),
        ("round_id" = String, Path, description = "Open distribution round ID"),
        ("recipient_id" = String, Path, description = "Open recipient row ID")
    ),
    request_body = ReassignPolicyRecipient,
    responses(
        (status = 200, description = "Recipient due date updated or reassigned to replacement person", body = PolicyDistributionRoundDetail),
        (status = 400, description = "Invalid IDs, past due date, or inactive replacement person", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Policy, round, recipient, or replacement person unavailable in this scope", body = ApiError),
        (status = 409, description = "Recipient or round already closed, or replacement already acknowledged", body = ApiError),
        (status = 500, description = "Reassignment could not be saved", body = ApiError)
    )
)]
pub async fn reassign_recipient(
    State(state): State<AppState>,
    Path((id, round_id, recipient_id)): Path<(String, String, String)>,
    headers: HeaderMap,
    payload: Result<Json<ReassignPolicyRecipient>, JsonRejection>,
) -> Result<Json<PolicyDistributionRoundDetail>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let round_id = positive_id(&round_id)?;
    let recipient_id = positive_id(&recipient_id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let due_on = validate_calendar_date(input.due_on)?;
    let reason = match input.reason.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(value) => Some(text(value, limits::TEXT_MAX)?),
    };
    if input.replacement_person_id.is_some() && input.replacement_member_id.is_some() {
        return Err(invalid());
    }

    require_policy(&mut tx, &member, id, true).await?;

    let fingerprint = request_fingerprint(
        "oc-policy-reassign-v1",
        &ReassignFingerprint {
            policy_id: id,
            round_id,
            recipient_id,
            due_on,
            reason: reason.as_deref(),
            replacement_person_id: input.replacement_person_id.as_deref(),
            replacement_member_id: input.replacement_member_id.as_deref(),
        },
    )?;

    if check_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "reassign",
        &input.request_id,
        &fingerprint,
    )
    .await?
    .is_some()
    {
        let detail =
            load_round_detail_in_tx(&mut tx, &member, id, round_id, RoundDetailFilter::default())
                .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(detail));
    }

    let round = sqlx::query_as::<_, ReassignRoundLockRow>(
        "SELECT rd.revision,
                COALESCE(active.active_revision, rd.revision) AS active_revision,
                rd.revision_digest,
                rd.closed_at,
                (statement_timestamp() AT TIME ZONE 'UTC')::date AS today,
                (active.round_id IS NOT NULL) AS in_force
         FROM policy_distribution_rounds rd
         LEFT JOIN policy_distribution_active_rounds active
           ON (active.workspace_id, active.round_id) = (rd.workspace_id, rd.id)
         WHERE rd.workspace_id = $1 AND rd.policy_id = $2 AND rd.id = $3
         FOR NO KEY UPDATE OF rd",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(round_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if round.closed_at.is_some() {
        return Err(errors::conflict(ErrorCode::PolicyRecipientClosed));
    }
    if !round.in_force {
        return Err(errors::conflict(ErrorCode::PolicyRevisionNotInForce));
    }
    let ReassignRoundLockRow {
        revision,
        active_revision,
        revision_digest: rev_digest,
        today,
        ..
    } = round;
    if due_on < today {
        return Err(errors::invalid_code(ErrorCode::InvalidDueDate));
    }
    let active_digest = active_revision_digest_in_tx(
        &mut tx,
        &member.workspace_id,
        id,
        revision,
        active_revision,
        &rev_digest,
    )
    .await?;

    let current = sqlx::query_as::<_, LockedRecipientRow>(
        "SELECT person_id, member_id, assignment_id, acknowledged_at, closed_state
         FROM policy_distribution_recipients
         WHERE workspace_id = $1 AND round_id = $2 AND id = $3
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(round_id)
    .bind(recipient_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if current.acknowledged_at.is_some() || current.closed_state.is_some() {
        return Err(errors::conflict(ErrorCode::PolicyRecipientClosed));
    }
    let LockedRecipientRow {
        person_id: current_person_id,
        member_id: current_member_id,
        assignment_id: current_assignment_id,
        ..
    } = current;

    let replacement_person_id =
        if input.replacement_person_id.is_some() || input.replacement_member_id.is_some() {
            Some(
                resolve_single_person_in_tx(
                    &mut tx,
                    &member.workspace_id,
                    input.replacement_person_id.as_deref(),
                    input.replacement_member_id.as_deref(),
                )
                .await?,
            )
        } else {
            None
        };

    match replacement_person_id {
        None => {
            sqlx::query(
                "UPDATE policy_distribution_recipients
                 SET due_on = $3
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(recipient_id)
            .bind(due_on)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;

            let latest_member_id: Option<String> = sqlx::query_scalar(
                "SELECT member_id FROM policy_directory_people
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(current_person_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            let effective_member_id = latest_member_id.or(current_member_id);

            if let Some(ref mid) = effective_member_id {
                sqlx::query(
                    "UPDATE policy_distribution_recipients
                     SET member_id = $3
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(&member.workspace_id)
                .bind(recipient_id)
                .bind(mid)
                .execute(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?;
            }

            if let Some(aid) = current_assignment_id {
                sqlx::query(
                    "UPDATE policy_acknowledgement_assignments
                     SET due_on = $3
                     WHERE workspace_id = $1
                       AND id = $2
                       AND round_id IS NOT NULL
                       AND NOT EXISTS (
                           SELECT 1 FROM policy_acknowledgements ack
                           WHERE ack.workspace_id = $1 AND ack.assignment_id = $2
                       )",
                )
                .bind(&member.workspace_id)
                .bind(aid)
                .bind(due_on)
                .execute(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?;
            } else {
                ensure_participant_assignment_for_recipient_in_tx(
                    &mut tx,
                    &member.workspace_id,
                    &member.member_id,
                    round_id,
                    id,
                    active_revision,
                    &active_digest,
                    recipient_id,
                    effective_member_id.as_deref(),
                    due_on,
                    None,
                )
                .await?;
            }

            let detail = reason
                .unwrap_or_else(|| format!("Due date updated to {}", due_on.format("%Y-%m-%d")));
            sqlx::query(
                "INSERT INTO policy_distribution_events
                     (workspace_id, round_id, recipient_id, kind, detail, actor_member_id)
                 VALUES ($1, $2, $3, 'recipient_reassigned', $4, $5)",
            )
            .bind(&member.workspace_id)
            .bind(round_id)
            .bind(recipient_id)
            .bind(&detail)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        }
        Some(target_pid) if target_pid == current_person_id => {
            sqlx::query(
                "UPDATE policy_distribution_recipients
                 SET due_on = $3
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(recipient_id)
            .bind(due_on)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;

            let latest_member_id: Option<String> = sqlx::query_scalar(
                "SELECT member_id FROM policy_directory_people
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(current_person_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            let effective_member_id = latest_member_id.or(current_member_id);

            if let Some(ref mid) = effective_member_id {
                sqlx::query(
                    "UPDATE policy_distribution_recipients
                     SET member_id = $3
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(&member.workspace_id)
                .bind(recipient_id)
                .bind(mid)
                .execute(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?;
            }

            ensure_participant_assignment_for_recipient_in_tx(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                round_id,
                id,
                active_revision,
                &active_digest,
                recipient_id,
                effective_member_id.as_deref(),
                due_on,
                current_assignment_id,
            )
            .await?;

            let detail = reason
                .unwrap_or_else(|| format!("Due date updated to {}", due_on.format("%Y-%m-%d")));
            sqlx::query(
                "INSERT INTO policy_distribution_events
                     (workspace_id, round_id, recipient_id, kind, detail, actor_member_id)
                 VALUES ($1, $2, $3, 'recipient_reassigned', $4, $5)",
            )
            .bind(&member.workspace_id)
            .bind(round_id)
            .bind(recipient_id)
            .bind(&detail)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        }
        Some(replacement_pid) => {
            let replacement: (Option<String>, String, Option<String>, bool) = sqlx::query_as(
                "SELECT member_id, display_name, email, active
                 FROM policy_directory_people
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(replacement_pid)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(not_found)?;
            let (rep_member_id, rep_name, rep_email, rep_active) = replacement;
            if !rep_active {
                return Err(invalid());
            }

            // Check if replacement already exists in this round before closing the old row.
            let existing_rep = sqlx::query_as::<_, ExistingReplacementRow>(
                "SELECT id, assignment_id, acknowledged_at, closed_state
                 FROM policy_distribution_recipients
                 WHERE workspace_id = $1 AND round_id = $2 AND person_id = $3
                 FOR UPDATE",
            )
            .bind(&member.workspace_id)
            .bind(round_id)
            .bind(replacement_pid)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;

            if existing_rep
                .as_ref()
                .is_some_and(|rep| rep.acknowledged_at.is_some())
            {
                return Err(errors::conflict(ErrorCode::PolicyAlreadyAcknowledged));
            }
            if existing_rep
                .as_ref()
                .is_some_and(|rep| rep.closed_state.is_some())
            {
                return Err(errors::conflict(ErrorCode::PolicyRecipientClosed));
            }

            let close_reason = reason
                .clone()
                .unwrap_or_else(|| format!("Reassigned to {rep_name}"));
            sqlx::query(
                "UPDATE policy_distribution_recipients
                 SET closed_state = 'not_required',
                     closed_cause = 'reassigned',
                     closed_reason = $3,
                     closed_at = statement_timestamp(),
                     closed_by_member_id = $4
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(recipient_id)
            .bind(&close_reason)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;

            if let Some(old_aid) = current_assignment_id {
                delete_unacknowledged_grant_for_assignment_in_tx(
                    &mut tx,
                    &member.workspace_id,
                    old_aid,
                )
                .await?;
            }

            let exclusion = active_exclusion_for_person_in_tx(
                &mut tx,
                &member.workspace_id,
                replacement_pid,
                id,
            )
            .await?;

            let new_recipient_id = if let Some(rep) = existing_rep {
                let rep_rec_id = rep.id;
                let rep_aid = rep.assignment_id;
                match exclusion {
                    Some((excl_reason, excl_by)) => {
                        sqlx::query(
                            "UPDATE policy_distribution_recipients
                             SET due_on = $3,
                                 member_id = COALESCE($4, member_id),
                                 closed_state = 'excluded',
                                 closed_cause = 'excluded',
                                 closed_reason = $5,
                                 closed_at = COALESCE(closed_at, statement_timestamp()),
                                 closed_by_member_id = $6
                             WHERE workspace_id = $1 AND id = $2",
                        )
                        .bind(&member.workspace_id)
                        .bind(rep_rec_id)
                        .bind(due_on)
                        .bind(&rep_member_id)
                        .bind(&excl_reason)
                        .bind(&excl_by)
                        .execute(&mut *tx)
                        .await
                        .map_err(errors::database_unavailable)?;

                        if let Some(aid) = rep_aid {
                            delete_unacknowledged_grant_for_assignment_in_tx(
                                &mut tx,
                                &member.workspace_id,
                                aid,
                            )
                            .await?;
                        }
                    }
                    None => {
                        sqlx::query(
                            "UPDATE policy_distribution_recipients
                             SET due_on = $3,
                                 member_id = COALESCE($4, member_id)
                             WHERE workspace_id = $1 AND id = $2",
                        )
                        .bind(&member.workspace_id)
                        .bind(rep_rec_id)
                        .bind(due_on)
                        .bind(&rep_member_id)
                        .execute(&mut *tx)
                        .await
                        .map_err(errors::database_unavailable)?;

                        ensure_participant_assignment_for_recipient_in_tx(
                            &mut tx,
                            &member.workspace_id,
                            &member.member_id,
                            round_id,
                            id,
                            active_revision,
                            &active_digest,
                            rep_rec_id,
                            rep_member_id.as_deref(),
                            due_on,
                            rep_aid,
                        )
                        .await?;
                    }
                }
                rep_rec_id
            } else {
                let (c_state, c_reason, c_by): (Option<&str>, Option<String>, Option<String>) =
                    match exclusion {
                        Some((r, by)) => (Some("excluded"), Some(r), Some(by)),
                        None => (None, None, None),
                    };

                let created_id: i64 = sqlx::query_scalar(
                    "INSERT INTO policy_distribution_recipients
                         (workspace_id, round_id, policy_id, revision, person_id, member_id,
                          person_display_name, person_email, source_kind, added_reason, due_on,
                          closed_state, closed_cause, closed_reason, closed_at, closed_by_member_id)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'direct', 'reassignment', $9,
                             $10, $10, $11, CASE WHEN $10 IS NOT NULL THEN statement_timestamp() ELSE NULL END, $12)
                     RETURNING id",
                )
                .bind(&member.workspace_id)
                .bind(round_id)
                .bind(id)
                .bind(revision)
                .bind(replacement_pid)
                .bind(&rep_member_id)
                .bind(&rep_name)
                .bind(&rep_email)
                .bind(due_on)
                .bind(c_state)
                .bind(&c_reason)
                .bind(&c_by)
                .fetch_one(&mut *tx)
                .await
                .map_err(errors::database_input)?;

                if c_state.is_none() {
                    ensure_participant_assignment_for_recipient_in_tx(
                        &mut tx,
                        &member.workspace_id,
                        &member.member_id,
                        round_id,
                        id,
                        active_revision,
                        &active_digest,
                        created_id,
                        rep_member_id.as_deref(),
                        due_on,
                        None,
                    )
                    .await?;
                }
                created_id
            };

            sqlx::query(
                "INSERT INTO policy_distribution_events
                     (workspace_id, round_id, recipient_id, kind, detail, actor_member_id)
                 VALUES ($1, $2, $3, 'recipient_reassigned', $4, $5)",
            )
            .bind(&member.workspace_id)
            .bind(round_id)
            .bind(new_recipient_id)
            .bind(&close_reason)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        }
    }

    record_event(
        &mut tx,
        &member,
        id,
        active_revision,
        "policy_acknowledgement_reassigned",
    )
    .await?;

    save_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "reassign",
        &input.request_id,
        &fingerprint,
        &serde_json::json!({ "policyId": id, "roundId": round_id }),
    )
    .await?;

    let detail =
        load_round_detail_in_tx(&mut tx, &member, id, round_id, RoundDetailFilter::default())
            .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    get,
    path = "/api/program/policies/{id}/distribution/rounds/{round_id}/export",
    operation_id = "exportPolicyDistributionRound",
    params(
        ("id" = String, Path, description = "Policy ID"),
        ("round_id" = String, Path, description = "Distribution round ID"),
        PolicyDistributionRoundExportQuery
    ),
    responses(
        (status = 200, description = "Deterministic CSV or JSON export for the distribution round", body = String),
        (status = 400, description = "Invalid policy ID, round ID, or export format", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Policy or round unavailable in this scope", body = ApiError),
        (status = 500, description = "Round export could not be generated", body = ApiError)
    )
)]
pub async fn export_round(
    State(state): State<AppState>,
    Path((id, round_id)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<PolicyDistributionRoundExportQuery>, QueryRejection>,
) -> Result<PolicyExportResponse, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let round_id = positive_id(&round_id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    require_policy(&mut tx, &member, id, false).await?;
    let snapshot = snapshot_for_round_live(&mut tx, &member.workspace_id, id, round_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let round_number = snapshot.round_number.unwrap_or(1);
    let stem = format!("policy-{id}-r{}-round-{round_number}", snapshot.revision);
    export_response(query.format, query.separator, &stem, &snapshot)
}
