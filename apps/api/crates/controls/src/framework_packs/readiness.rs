//! How ready an active framework is: one figure, requirements met out of those that apply, with
//! its parts (controls with current evidence, checks passing, policies in force, evidence
//! documents collected) and what each part is missing. Every surface that shows readiness reads
//! it from [`compute`], so the framework list, the framework page, Home and an audit engagement
//! show the same number.
//!
//! The rule, judged on the server's UTC date, or as of the last day of a closed audit period of
//! the framework (an engagement judged against it whose period has ended). As of a day, only the
//! records made by the end of that day count: mappings, control revisions, evidence, check
//! results, evidence documents, policy links and policy states recorded later do not change it.
//! - A requirement is **met** when it has at least one applicable mapped control, every
//!   applicable mapped control has current evidence, every check pinned to those controls'
//!   current revisions passed (a passed check whose custom rule is not reported does not), and
//!   every policy it needs is in force.
//! - A control has current evidence when the evidence-freshness rule says current or due soon
//!   and none of its active required evidence documents is missing or stale.
//! - The policies it needs are the framework's required policies that list it, each judged by
//!   the policies linked to the starter control that carries it (as the Policies screen judges
//!   them; a `required_when_applicable` one drops out while that control is excluded), and every
//!   policy linked to any other applicable mapped control.
//! - It is **due soon** when it is met and some of that evidence, or a required document, is due
//!   soon. It counts as met and is also counted on its own.
//! - It is **not met** otherwise: no control is mapped, a control has never had evidence or only
//!   stale evidence, a required document is missing or stale, a pinned check failed or lacked
//!   evidence, a pinned check's custom rule is not reported (no result within its cadence), or a
//!   policy it needs is not in force.
//! - It is **not applicable** when every control mapped to it is excluded, as the Statement of
//!   Applicability records it. It leaves the denominator.
//!
//! The percentage is the met requirements out of those that apply, rounded down, so 100 means
//! every one of them is met. It is never shown without its count.

use std::collections::{BTreeSet, HashMap, HashSet};

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::HeaderMap,
};
use chrono::{DateTime, Days, NaiveDate, NaiveTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    Origin, PackPath, REQUIREMENT_IS_SECTION, active_pack,
    catalogue::{self, PolicyNeed},
    packs,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    checks::{CheckStatus, SelfReportedSource, self_reported_json},
    config::DueSoonWindow,
    control_register::{
        ORIGINAL_DEFINITION, TODAY_UTC,
        evidence_items::{
            EvidenceItemDefinition, EvidenceItemState, EvidenceItemStatus,
            current_control_revision_join_sql, item_state_with_fallback,
            latest_covering_evidence_on_sql, parse_interval,
        },
        evidence_schedule::{
            Freshness, FreshnessState, OnDay, freshness_join_on, period_answer_on,
        },
        policies::links::{self as policy_links, PolicyStanding},
    },
    custom_rules::check_not_reported,
    errors::{database_unavailable, invalid, not_found, not_found_code},
    people::{PersonRef, person_json},
    valid_id,
};

/// Where a requirement stands under the readiness rule.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RequirementReadiness {
    /// Every applicable mapped control has current evidence, its pinned checks pass and every
    /// policy it needs is in force.
    Met,
    /// Met, with evidence or a required document due soon. Counted as met.
    DueSoon,
    /// No control, evidence never provided or stale, a required document missing or stale, a
    /// pinned check failed or lacked evidence, a pinned check's custom rule is not reported, or a
    /// policy it needs is not in force.
    NotMet,
    /// Every mapped control is excluded. Left out of the figure.
    NotApplicable,
}

/// The one readiness figure of a framework: requirements met out of those that apply.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessFigure {
    /// Requirements met, those due soon included.
    pub met: i64,
    /// Requirements that apply: every requirement except sections and those not applicable.
    pub applicable: i64,
    /// `met` out of `applicable` as a whole percentage, rounded down; absent when none applies.
    #[schema(required = true)]
    pub percent: Option<i64>,
    /// Met requirements whose evidence or a required document is due soon; part of `met`.
    pub due_soon: i64,
    pub not_met: i64,
    /// Requirements left out of `applicable` because every control mapped to them is excluded.
    pub not_applicable: i64,
}

/// A mapped control's evidence today: its freshness, its pinned checks' outcomes and its
/// required documents not collected.
#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlEvidence {
    freshness: Freshness,
    /// Checks pinned to the control's current revision, each once, by its worst saved outcome.
    checks: CheckCounts,
    /// Active required evidence documents that are missing or stale.
    documents_not_collected: i64,
    /// True when an applicable control has zero active evidence items, zero pinned checks, and
    /// no evidence ever provided.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    pub(crate) evidence_not_defined: bool,
}

#[derive(Clone, Copy, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckCounts {
    passed: i64,
    failed: i64,
    insufficient_evidence: i64,
    /// Passed, but the custom rule behind it has no result within its cadence: not counted as
    /// passed.
    not_reported: i64,
}

/// A pinned check on one control revision, by its worst saved outcome (failed, then
/// insufficient evidence, then passed), with the title and time of the newest receipt that has
/// that outcome.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PinnedCheck {
    check_id: String,
    title: String,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    /// The custom rule and token behind a check a script reported; absent for a connector's.
    self_reported: Option<SelfReportedSource>,
    /// The custom rule behind it had no result within its cadence on the judged day.
    #[serde(default)]
    not_reported: bool,
}

impl PinnedCheck {
    /// Whether it keeps its control's requirements from being met: it failed or lacked
    /// evidence, or it passed for a custom rule that is not reported. A check that was not
    /// applicable never does.
    fn holds_back(&self) -> bool {
        match self.result {
            CheckStatus::Failed | CheckStatus::InsufficientEvidence => true,
            CheckStatus::Passed => self.not_reported,
            CheckStatus::NotApplicable => false,
        }
    }
}

#[derive(Clone, FromRow)]
struct ControlRow {
    id: i64,
    title: String,
    #[sqlx(json(nullable))]
    owner: Option<PersonRef>,
    excluded: bool,
    evidence_interval: Option<String>,
    freshness: DbJson<Freshness>,
    checks: DbJson<Vec<PinnedCheck>>,
}

#[derive(Clone, FromRow)]
struct ItemRow {
    control_id: i64,
    id: String,
    definition: DbJson<EvidenceItemDefinition>,
    latest_on: Option<NaiveDate>,
}

/// The adopted control that carries a required policy.
#[derive(Clone, FromRow)]
struct CarrierRow {
    library_entry_id: String,
    id: i64,
    title: String,
    excluded: bool,
}

/// A policy the framework requires, with the adopted control that carries it, if any.
struct RequiredRead {
    title: String,
    need: PolicyNeed,
    requirements: Vec<String>,
    carrier: Option<CarrierRow>,
}

/// A control in a missing list, by title.
#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlName {
    control_id: String,
    title: String,
}

/// An applicable control without current evidence.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlGap {
    control_id: String,
    title: String,
    #[schema(required = true)]
    owner: Option<PersonRef>,
    freshness: Freshness,
    /// Active required evidence documents that are missing or stale.
    documents_not_collected: i64,
    /// Identifiers of the requirements the control is mapped to, in pack order.
    requirements: Vec<String>,
    /// True when the applicable control has zero active evidence items, zero pinned checks, and
    /// no evidence ever provided.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    pub(crate) evidence_not_defined: bool,
}

/// A check pinned to an applicable control that failed or lacked evidence, or that passed while
/// its custom rule is not reported (`notReported`).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckGap {
    control_id: String,
    control_title: String,
    check_id: String,
    title: String,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    requirements: Vec<String>,
    /// Present when a script reported the check for a custom rule through an API token: the
    /// result is self-reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    self_reported: Option<SelfReportedSource>,
    /// The custom rule behind the check had no result within its cadence on the judged day, so
    /// even a passed result does not count.
    not_reported: bool,
}

/// Why a policy the readiness counts is not in force.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PolicyGapState {
    /// The starter control that carries the required policy is not adopted.
    ControlNotAdopted,
    /// No policy is linked to the control that carries the required policy.
    NoPolicyLinked,
    /// Linked, but no linked policy has a revision in force.
    NotInForce,
}

/// A policy the readiness counts that is not in force: one the framework requires, or one
/// linked to an applicable mapped control.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyGap {
    /// The framework's name for a required policy, or the linked policy's own title.
    title: String,
    /// True when the framework lists it among its required policies.
    required: bool,
    state: PolicyGapState,
    /// The linked policy the state comes from; absent when none is linked.
    #[schema(required = true)]
    policy: Option<PolicyStanding>,
    /// The control that carries a required policy, or the applicable controls a policy is
    /// linked to.
    controls: Vec<ControlName>,
    /// Requirements it holds back, in pack order.
    requirements: Vec<String>,
}

/// A required evidence item of an applicable control with no current document.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DocumentGap {
    control_id: String,
    control_title: String,
    item_id: String,
    name: String,
    /// `missing` or `stale`.
    state: EvidenceItemState,
    /// The date the newest linked document is evidence for; absent while none is linked.
    #[schema(required = true)]
    evidence_on: Option<NaiveDate>,
    /// When a periodic item was due again; absent for a missing or one-off item.
    #[schema(required = true)]
    due_on: Option<NaiveDate>,
    requirements: Vec<String>,
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

/// A requirement that applies and is not met.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequirementGap {
    identifier: String,
    title: String,
    state: RequirementReadiness,
    /// Number of retired controls still mapped to this requirement when no active control covers it.
    #[serde(default, skip_serializing_if = "is_zero")]
    #[schema(required = false)]
    retired_control_count: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlPart {
    /// Applicable mapped controls whose evidence is current (due soon included).
    met: i64,
    /// Applicable controls mapped to the framework's requirements.
    total: i64,
    missing: Vec<ControlGap>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckPart {
    /// Pinned checks that passed, without those whose custom rule is not reported.
    met: i64,
    /// Checks pinned to applicable mapped controls' current revisions, each once per control,
    /// without those that were not applicable.
    total: i64,
    missing: Vec<CheckGap>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyPart {
    /// Counted policies in force.
    met: i64,
    /// The framework's required policies, and each policy linked to another applicable mapped
    /// control, each once.
    total: i64,
    missing: Vec<PolicyGap>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DocumentPart {
    /// Required evidence items with a current document (due soon included).
    met: i64,
    /// Required, active evidence items of applicable mapped controls.
    total: i64,
    missing: Vec<DocumentGap>,
}

/// An active framework's readiness: the figure, its parts and what each is missing.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrameworkReadiness {
    /// When the server read it.
    as_of: DateTime<Utc>,
    /// The UTC day the rule is applied on: today, or the last day of the closed audit period
    /// asked for. As of a past day, only the records made by its end count.
    judged_on: NaiveDate,
    figure: ReadinessFigure,
    controls: ControlPart,
    checks: CheckPart,
    policies: PolicyPart,
    evidence_documents: DocumentPart,
    /// Requirements that apply and are not met, in pack order.
    requirements: Vec<RequirementGap>,
}

impl FrameworkReadiness {
    /// The headline figure, as the framework list and Home show it.
    pub fn figure(&self) -> &ReadinessFigure {
        &self.figure
    }

    /// When the figure was read.
    pub fn as_of(&self) -> DateTime<Utc> {
        self.as_of
    }

    /// The UTC day the figure is judged on, so a surface that shows the figure states it beside
    /// the figure: today, or the last day of a closed audit period.
    pub fn judged_on(&self) -> NaiveDate {
        self.judged_on
    }

    /// The policies part as a count: policies in force out of those it counts.
    pub fn policies_in_force(&self) -> (i64, i64) {
        (self.policies.met, self.policies.total)
    }

    /// The evidence documents part as a count: required evidence items with a current document
    /// out of the required items of applicable mapped controls.
    pub fn documents_collected(&self) -> (i64, i64) {
        (self.evidence_documents.met, self.evidence_documents.total)
    }
}

/// Everything [`compute`] judged: the report, and each requirement's and control's standing for
/// the requirement view.
pub(crate) struct Judged {
    pub(crate) report: FrameworkReadiness,
    /// By requirement row ID; sections have none.
    pub(crate) requirements: HashMap<i64, RequirementReadiness>,
    /// By requirement identifier; sections have none.
    pub(crate) requirements_by_identifier: HashMap<String, RequirementReadiness>,
    /// By control ID: owner and evidence of every mapped control.
    pub(crate) controls: HashMap<i64, (Option<PersonRef>, ControlEvidence)>,
    /// Policies currently linked to controls read during judgement, by control ID.
    pub(crate) policies_by_control: HashMap<i64, Vec<PolicyStanding>>,
    /// The applicable mapped controls, by title.
    applicable: Vec<ControlName>,
}

/// One active pack to judge inside a batched readiness pass.
pub(crate) struct PackTarget<'a> {
    pub(crate) id: i64,
    pub(crate) path: &'a PackPath,
}

/// Pack requirements and control mappings already read by a caller (such as the gap view),
/// reused so readiness does not query them a second time.
pub(crate) struct PreloadedPack {
    /// `(requirement_id, identifier, title, is_section)` in `r.position` order.
    pub(crate) requirements: Vec<(i64, String, String, bool)>,
    /// `(requirement_id, control_id)` in `m.id` order (active controls only).
    pub(crate) mappings: Vec<(i64, i64)>,
    /// Count of retired controls still mapped to each requirement.
    pub(crate) retired_controls: HashMap<i64, i64>,
}

/// Public summary of a control gap for cross-crate consumers (`open-compliance-views`).
#[derive(Clone, Debug)]
pub struct ControlGapSummary {
    pub control_id: String,
    pub title: String,
    pub owner: Option<PersonRef>,
    pub freshness_state: &'static str,
    pub documents_not_collected: i64,
    pub evidence_not_defined: bool,
    pub requirements: Vec<String>,
}

/// Public summary of a check gap for cross-crate consumers (`open-compliance-views`).
#[derive(Clone, Debug)]
pub struct CheckGapSummary {
    pub control_id: String,
    pub control_title: String,
    pub check_id: String,
    pub title: String,
    pub result: CheckStatus,
    pub checked_at: DateTime<Utc>,
    pub not_reported: bool,
    pub requirements: Vec<String>,
}

/// Public summary of a policy gap for cross-crate consumers (`open-compliance-views`).
#[derive(Clone, Debug)]
pub struct PolicyGapSummary {
    pub title: String,
    pub required: bool,
    pub state: &'static str,
    pub policy_id: Option<String>,
    pub control_ids: Vec<String>,
    pub requirements: Vec<String>,
}

/// Public summary of a document gap for cross-crate consumers (`open-compliance-views`).
#[derive(Clone, Debug)]
pub struct DocumentGapSummary {
    pub control_id: String,
    pub control_title: String,
    pub item_id: String,
    pub name: String,
    pub state: &'static str,
    pub evidence_on: Option<NaiveDate>,
    pub due_on: Option<NaiveDate>,
    pub requirements: Vec<String>,
}

/// Canonical readiness judgement exposed to cross-crate views so every surface shows the exact
/// same figure and gap classification computed by [`compute`].
pub struct ComputedReadiness {
    pub report: FrameworkReadiness,
    pub requirements_by_identifier: HashMap<String, RequirementReadiness>,
    pub evidence_not_defined_count: i64,
    pub evidence_not_defined_controls: HashSet<i64>,
    pub control_gaps: Vec<ControlGapSummary>,
    pub check_gaps: Vec<CheckGapSummary>,
    pub policy_gaps: Vec<PolicyGapSummary>,
    pub document_gaps: Vec<DocumentGapSummary>,
}

fn freshness_state_str(state: FreshnessState) -> &'static str {
    match state {
        FreshnessState::Current => "current",
        FreshnessState::DueSoon => "due_soon",
        FreshnessState::Stale => "stale",
        FreshnessState::NeverProvided => "never_provided",
    }
}

fn policy_gap_state_str(state: PolicyGapState) -> &'static str {
    match state {
        PolicyGapState::ControlNotAdopted => "control_not_adopted",
        PolicyGapState::NoPolicyLinked => "no_policy_linked",
        PolicyGapState::NotInForce => "not_in_force",
    }
}

fn item_state_str(state: EvidenceItemState) -> &'static str {
    match state {
        EvidenceItemState::Current => "current",
        EvidenceItemState::DueSoon => "due_soon",
        EvidenceItemState::Missing => "missing",
        EvidenceItemState::Stale => "stale",
        EvidenceItemState::NotApplicable => "not_applicable",
    }
}

/// The moment records must have been made before to count as of `day`: the start of the next UTC
/// day. `None` when the day is the last one a date can hold.
fn recorded_before(day: NaiveDate) -> Option<DateTime<Utc>> {
    day.checked_add_days(Days::new(1))
        .map(|next| next.and_time(NaiveTime::MIN).and_utc())
}

/// SQL: the newest revision of control `c` recorded before `before` (a `timestamptz` expression;
/// every revision when it is null), as `latest`.
fn control_revision_then(before: &str) -> String {
    format!(
        "LEFT JOIN LATERAL (
             SELECT r.definition, r.revision FROM program_control_revisions r
             WHERE (r.workspace_id,r.control_id) = (c.workspace_id,c.id)
               AND ({before} IS NULL OR r.revised_at < {before})
             ORDER BY r.revision DESC LIMIT 1
         ) latest ON TRUE"
    )
}

/// Judges the readiness of pack `pack` (its row ID, at `path`) in the member's workspace, today,
/// or as of the end of `on` from the records made by then. `window` is the deployment's due-soon
/// window for evidence documents.
pub(crate) async fn compute(
    connection: &mut PgConnection,
    member: &Member,
    pack: i64,
    path: &PackPath,
    window: Option<DueSoonWindow>,
    on: Option<NaiveDate>,
) -> Result<Judged, AppError> {
    let target = [PackTarget { id: pack, path }];
    compute_many(connection, member, &target, window, on)
        .await?
        .remove(&pack)
        .ok_or_else(|| database_unavailable(sqlx::Error::RowNotFound))
}

/// Judges the readiness of every pack in `targets` in one batched database pass, today, or as of
/// the end of `on` from the records made by then.
pub(crate) async fn compute_many(
    connection: &mut PgConnection,
    member: &Member,
    targets: &[PackTarget<'_>],
    window: Option<DueSoonWindow>,
    on: Option<NaiveDate>,
) -> Result<HashMap<i64, Judged>, AppError> {
    if targets.is_empty() {
        return Ok(HashMap::new());
    }
    let workspace = &member.workspace_id;
    // As of a day, records made from the start of the next one are left out. The cut-off is null
    // for today, which keeps every record.
    let before = match on {
        Some(day) => Some(recorded_before(day).ok_or_else(invalid)?),
        None => None,
    };
    let (as_of, today): (DateTime<Utc>, NaiveDate) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT statement_timestamp(), COALESCE($1::date, {TODAY_UTC})"
    )))
    .bind(on)
    .fetch_one(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let pack_ids: Vec<i64> = targets
        .iter()
        .map(|target| target.id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let requirement_rows =
        sqlx::query_as::<_, (i64, i64, String, String, bool)>(sqlx::AssertSqlSafe(format!(
            "SELECT r.pack_id, r.id, r.identifier, r.title, {REQUIREMENT_IS_SECTION}
         FROM framework_pack_requirements r
         WHERE r.workspace_id = $1 AND r.pack_id = ANY($2)
         ORDER BY r.pack_id, r.position"
        )))
        .bind(workspace)
        .bind(&pack_ids)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?;
    let mut requirements_by_pack: HashMap<i64, Vec<(i64, String, String, bool)>> = HashMap::new();
    for (pack_id, id, identifier, title, is_section) in requirement_rows {
        requirements_by_pack
            .entry(pack_id)
            .or_default()
            .push((id, identifier, title, is_section));
    }
    let mapping_rows = sqlx::query_as::<_, (i64, i64, i64, bool)>(
        "SELECT r.pack_id, m.requirement_id, m.control_id,
                (c.retired_at IS NOT NULL AND ($3::timestamptz IS NULL OR c.retired_at < $3)) AS retired
         FROM framework_requirement_mappings m
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         JOIN program_controls c ON (c.workspace_id, c.id) = (m.workspace_id, m.control_id)
         WHERE m.workspace_id = $1 AND r.pack_id = ANY($2)
           AND ($3::timestamptz IS NULL OR c.created_at < $3)
           AND (($3::timestamptz IS NULL AND m.unmapped_at IS NULL)
                OR ($3::timestamptz IS NOT NULL AND m.mapped_at < $3
                    AND (m.unmapped_at IS NULL OR m.unmapped_at >= $3)))
         ORDER BY m.id",
    )
    .bind(workspace)
    .bind(&pack_ids)
    .bind(before)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let mut mappings_by_pack: HashMap<i64, Vec<(i64, i64)>> = HashMap::new();
    let mut retired_by_pack: HashMap<i64, HashMap<i64, i64>> = HashMap::new();
    for (pack_id, requirement_id, control_id, retired) in mapping_rows {
        if retired {
            *retired_by_pack
                .entry(pack_id)
                .or_default()
                .entry(requirement_id)
                .or_default() += 1;
        } else {
            mappings_by_pack
                .entry(pack_id)
                .or_default()
                .push((requirement_id, control_id));
        }
    }
    finish_batch(
        connection,
        member,
        BatchInput {
            targets,
            as_of,
            today,
            on,
            before,
            window,
            requirements_by_pack,
            mappings_by_pack,
            retired_by_pack,
            include_excluded_policies: false,
        },
    )
    .await
}

/// Judges today's readiness of pack `pack` using requirements and mappings the caller already
/// read. When `include_excluded_policies` is true, policies linked to excluded mapped controls
/// are also loaded into [`Judged::policies_by_control`] without changing the readiness judgement.
pub(crate) async fn compute_with_preloaded(
    connection: &mut PgConnection,
    member: &Member,
    pack: i64,
    path: &PackPath,
    window: Option<DueSoonWindow>,
    preloaded: PreloadedPack,
    include_excluded_policies: bool,
) -> Result<Judged, AppError> {
    let (as_of, today): (DateTime<Utc>, NaiveDate) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT statement_timestamp(), {TODAY_UTC}"
    )))
    .fetch_one(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let target = [PackTarget { id: pack, path }];
    let requirements_by_pack = HashMap::from([(pack, preloaded.requirements)]);
    let mappings_by_pack = HashMap::from([(pack, preloaded.mappings)]);
    let retired_by_pack = HashMap::from([(pack, preloaded.retired_controls)]);
    finish_batch(
        connection,
        member,
        BatchInput {
            targets: &target,
            as_of,
            today,
            on: None,
            before: None,
            window,
            requirements_by_pack,
            mappings_by_pack,
            retired_by_pack,
            include_excluded_policies,
        },
    )
    .await?
    .remove(&pack)
    .ok_or_else(|| database_unavailable(sqlx::Error::RowNotFound))
}

struct BatchInput<'a> {
    targets: &'a [PackTarget<'a>],
    as_of: DateTime<Utc>,
    today: NaiveDate,
    on: Option<NaiveDate>,
    before: Option<DateTime<Utc>>,
    window: Option<DueSoonWindow>,
    requirements_by_pack: HashMap<i64, Vec<(i64, String, String, bool)>>,
    mappings_by_pack: HashMap<i64, Vec<(i64, i64)>>,
    retired_by_pack: HashMap<i64, HashMap<i64, i64>>,
    include_excluded_policies: bool,
}

async fn finish_batch(
    connection: &mut PgConnection,
    member: &Member,
    input: BatchInput<'_>,
) -> Result<HashMap<i64, Judged>, AppError> {
    let BatchInput {
        targets,
        as_of,
        today,
        on,
        before,
        window,
        mut requirements_by_pack,
        mut mappings_by_pack,
        mut retired_by_pack,
        include_excluded_policies,
    } = input;
    let workspace = &member.workspace_id;
    let mapped_all: Vec<i64> = mappings_by_pack
        .values()
        .flat_map(|mappings| mappings.iter().map(|(_, control)| *control))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let controls_by_id: HashMap<i64, ControlRow> = if mapped_all.is_empty() {
        HashMap::new()
    } else {
        let day = format!("COALESCE($3::date, {TODAY_UTC})");
        let on_day = OnDay {
            day: &day,
            recorded_before: Some("$4::timestamptz"),
        };
        sqlx::query_as::<_, ControlRow>(sqlx::AssertSqlSafe(format!(
            "SELECT c.id, COALESCE(latest.definition->>'title', c.title) AS title,
                    {owner} AS owner,
                    COALESCE(latest.definition->>'applicability', c.applicability::text) = 'excluded' AS excluded,
                    CASE WHEN latest.definition IS NOT NULL THEN latest.definition->>'evidenceInterval'
                         ELSE c.evidence_interval::text END AS evidence_interval,
                    jsonb_build_object('state', freshness.freshness, 'date', freshness.freshness_on) AS freshness,
                    COALESCE((
                        SELECT jsonb_agg(jsonb_build_object('checkId', pinned.check_id, 'title', pinned.check_title,
                                                            'result', pinned.result, 'checkedAt', pinned.checked_at,
                                                            'selfReported', pinned.self_reported,
                                                            'notReported', pinned.not_reported)
                                         ORDER BY pinned.check_id)
                        FROM (
                            SELECT DISTINCT ON (link.check_id)
                                   link.check_id, link.check_title, link.result::text AS result, link.checked_at,
                                   {self_reported} AS self_reported,
                                   {not_reported} AS not_reported
                            FROM control_evidence_links link
                            WHERE (link.workspace_id, link.control_id, link.control_revision)
                                = (c.workspace_id, c.id, COALESCE(latest.revision, 1))
                              AND ($4::timestamptz IS NULL OR link.linked_at < $4)
                            ORDER BY link.check_id,
                                     CASE link.result WHEN 'failed' THEN 0 WHEN 'insufficient_evidence' THEN 1
                                                      WHEN 'passed' THEN 2 ELSE 3 END,
                                     link.checked_at DESC, link.id DESC
                        ) pinned
                    ), '[]'::jsonb) AS checks
             FROM program_controls c
             {revision}
             {freshness}
             WHERE c.workspace_id = $1 AND c.id = ANY($2)
               AND ($4::timestamptz IS NULL OR c.created_at < $4)
               AND (c.retired_at IS NULL OR ($4::timestamptz IS NOT NULL AND c.retired_at >= $4))",
            revision = control_revision_then("$4::timestamptz"),
            owner = person_json(
                "c.workspace_id",
                "COALESCE(latest.definition->>'ownerMemberId', c.owner_member_id)"
            ),
            freshness = freshness_join_on(
                "c.workspace_id",
                "c.id",
                "COALESCE(latest.revision, 1)",
                &format!("COALESCE(latest.definition, {ORIGINAL_DEFINITION})"),
                on_day,
            ),
            self_reported = self_reported_json("link.workspace_id", "link.check_id"),
            not_reported = check_not_reported(
                "link.workspace_id",
                "link.check_id",
                "COALESCE($4::timestamptz, statement_timestamp())",
                Some("$4::timestamptz"),
            ),
        )))
        .bind(workspace)
        .bind(&mapped_all)
        .bind(on)
        .bind(before)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?
        .into_iter()
        .map(|control| (control.id, control))
        .collect()
    };
    let applicable_all: Vec<i64> = controls_by_id
        .values()
        .filter(|control| !control.excluded)
        .map(|control| control.id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let entries_all: Vec<&str> = targets
        .iter()
        .filter(|target| target.path.origin == Origin::Shipped)
        .flat_map(|target| {
            catalogue::required_policies(&target.path.framework, &target.path.edition)
        })
        .map(|item| item.starter_control.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let carriers = if entries_all.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as::<_, CarrierRow>(sqlx::AssertSqlSafe(format!(
            "SELECT entry.library_entry_id, c.id, COALESCE(latest.definition->>'title', c.title) AS title,
                    COALESCE(latest.definition->>'applicability', c.applicability::text) = 'excluded' AS excluded
             FROM control_adoption_entries entry
             JOIN control_adoptions adoption
               ON (adoption.workspace_id, adoption.id) = (entry.workspace_id, entry.adoption_id)
             JOIN program_controls c ON (c.workspace_id, c.id) = (entry.workspace_id, entry.control_id)
             {revision}
             WHERE entry.workspace_id = $1 AND entry.library_entry_id = ANY($2)
               AND ($3::timestamptz IS NULL OR (adoption.recorded_at < $3 AND c.created_at < $3))
               AND (c.retired_at IS NULL OR ($3::timestamptz IS NOT NULL AND c.retired_at >= $3))
             ORDER BY c.id",
            revision = control_revision_then("$3::timestamptz"),
        )))
        .bind(workspace)
        .bind(&entries_all)
        .bind(before)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?
    };
    let policy_controls = if include_excluded_policies {
        &mapped_all
    } else {
        &applicable_all
    };
    let linked_all: Vec<i64> = policy_controls
        .iter()
        .copied()
        .chain(carriers.iter().map(|carrier| carrier.id))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let policies_all = match (on, before) {
        (Some(day), Some(before)) => {
            policy_links::for_controls_on(connection, member, &linked_all, day, before).await?
        }
        _ => policy_links::for_controls(connection, member, &linked_all).await?,
    };
    let mut items_by_control: HashMap<i64, Vec<ItemRow>> = HashMap::new();
    if !applicable_all.is_empty() {
        let current_rev = current_control_revision_join_sql("i", Some("$3::timestamptz"));
        let latest_on = latest_covering_evidence_on_sql(
            "i",
            "latest.definition",
            "current_rev.revision",
            Some("$3::timestamptz"),
        );
        let items = sqlx::query_as::<_, ItemRow>(sqlx::AssertSqlSafe(format!(
            "SELECT i.control_id, i.id::text AS id, latest.definition,
                    {latest_on} AS latest_on
             FROM control_evidence_items i
             {current_rev}
             CROSS JOIN LATERAL (
                 SELECT r.definition, r.status FROM control_evidence_item_revisions r
                 WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
                   AND ($3::timestamptz IS NULL OR r.revised_at < $3)
                 ORDER BY r.revision DESC LIMIT 1
             ) latest
             WHERE i.workspace_id = $1 AND i.control_id = ANY($2)
               AND ($3::timestamptz IS NULL OR i.created_at < $3)
               AND latest.status = 'active' AND latest.definition->>'need' = 'required'
             ORDER BY i.control_id, i.id",
        )))
        .bind(workspace)
        .bind(&applicable_all)
        .bind(before)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?;
        for item in items {
            items_by_control
                .entry(item.control_id)
                .or_default()
                .push(item);
        }
    }
    let active_item_counts_all: HashMap<i64, i64> = if mapped_all.is_empty() {
        HashMap::new()
    } else {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT i.control_id, count(*)::bigint
             FROM control_evidence_items i
             CROSS JOIN LATERAL (
                 SELECT r.status FROM control_evidence_item_revisions r
                 WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
                   AND ($3::timestamptz IS NULL OR r.revised_at < $3)
                 ORDER BY r.revision DESC LIMIT 1
             ) latest
             WHERE i.workspace_id = $1 AND i.control_id = ANY($2)
               AND ($3::timestamptz IS NULL OR i.created_at < $3)
               AND latest.status = 'active'
             GROUP BY i.control_id",
        )
        .bind(workspace)
        .bind(&mapped_all)
        .bind(before)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?
        .into_iter()
        .collect()
    };

    let due_soon_days = window.map(DueSoonWindow::days);
    let mut results = HashMap::with_capacity(targets.len());
    for target in targets {
        if results.contains_key(&target.id) {
            continue;
        }
        let pack_requirements = requirements_by_pack.remove(&target.id).unwrap_or_default();
        let pack_mappings = mappings_by_pack.remove(&target.id).unwrap_or_default();
        let pack_retired_controls = retired_by_pack.remove(&target.id).unwrap_or_default();
        let pack_mapped_ids: HashSet<i64> =
            pack_mappings.iter().map(|(_, control)| *control).collect();
        let pack_controls: Vec<ControlRow> = pack_mapped_ids
            .iter()
            .filter_map(|id| controls_by_id.get(id))
            .cloned()
            .collect();
        let pack_applicable_ids: HashSet<i64> = pack_controls
            .iter()
            .filter(|control| !control.excluded)
            .map(|control| control.id)
            .collect();
        let pack_items: Vec<ItemRow> = pack_applicable_ids
            .iter()
            .filter_map(|id| items_by_control.get(id))
            .flatten()
            .cloned()
            .collect();
        let pack_active_item_counts: HashMap<i64, i64> = pack_mapped_ids
            .iter()
            .filter_map(|id| active_item_counts_all.get(id).map(|&count| (*id, count)))
            .collect();
        let listed = if target.path.origin == Origin::Shipped {
            catalogue::required_policies(&target.path.framework, &target.path.edition)
        } else {
            &[]
        };
        let pack_required: Vec<RequiredRead> = listed
            .iter()
            .map(|item| RequiredRead {
                title: item.title.clone(),
                need: item.need,
                requirements: item.requirements.clone(),
                carrier: carriers
                    .iter()
                    .find(|carrier| carrier.library_entry_id == item.starter_control)
                    .cloned(),
            })
            .collect();
        let pack_policy_ids = if include_excluded_policies {
            &pack_mapped_ids
        } else {
            &pack_applicable_ids
        };
        let pack_policies: HashMap<i64, Vec<PolicyStanding>> = pack_policy_ids
            .iter()
            .copied()
            .chain(
                pack_required
                    .iter()
                    .filter_map(|item| item.carrier.as_ref().map(|carrier| carrier.id)),
            )
            .collect::<HashSet<_>>()
            .into_iter()
            .filter_map(|id| policies_all.get(&id).map(|linked| (id, linked.clone())))
            .collect();
        results.insert(
            target.id,
            judge(Reads {
                as_of,
                today,
                due_soon_days,
                requirements: pack_requirements,
                mappings: pack_mappings,
                retired_controls: pack_retired_controls,
                controls: pack_controls,
                policies: pack_policies,
                items: pack_items,
                active_item_counts: pack_active_item_counts,
                required: pack_required,
            }),
        );
    }
    Ok(results)
}

/// What [`compute`] read, for [`judge`].
struct Reads {
    as_of: DateTime<Utc>,
    today: NaiveDate,
    due_soon_days: Option<u16>,
    requirements: Vec<(i64, String, String, bool)>,
    mappings: Vec<(i64, i64)>,
    retired_controls: HashMap<i64, i64>,
    controls: Vec<ControlRow>,
    /// By control ID: the policies linked to each applicable mapped control and each carrier.
    policies: HashMap<i64, Vec<PolicyStanding>>,
    items: Vec<ItemRow>,
    /// By control ID: count of active evidence items (both `required` and `suggested`).
    active_item_counts: HashMap<i64, i64>,
    required: Vec<RequiredRead>,
}

/// A control's evidence under the rule.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Standing {
    Current,
    DueSoon,
    Lacking,
}

/// Applies the rule to what [`compute`] read. Kept apart from the reads so the rule can be
/// tested without a database.
fn judge(reads: Reads) -> Judged {
    let Reads {
        as_of,
        today,
        due_soon_days,
        requirements,
        mappings,
        retired_controls,
        controls,
        policies,
        items,
        active_item_counts,
        required,
    } = reads;
    let controls: HashMap<i64, ControlRow> = controls
        .into_iter()
        .map(|control| (control.id, control))
        .collect();
    let mut by_requirement: HashMap<i64, Vec<i64>> = HashMap::new();
    for (requirement, control) in &mappings {
        by_requirement
            .entry(*requirement)
            .or_default()
            .push(*control);
    }
    let position: HashMap<&str, usize> = requirements
        .iter()
        .enumerate()
        .map(|(index, (_, identifier, ..))| (identifier.as_str(), index))
        .collect();
    let in_pack_order = |identifiers: &mut Vec<String>| {
        identifiers.sort_by_key(|identifier| {
            position
                .get(identifier.as_str())
                .copied()
                .unwrap_or(usize::MAX)
        });
    };

    // Required documents first: a missing or stale one keeps its control from current evidence.
    let mut documents: Vec<(&ControlRow, ItemRow, EvidenceItemState, Option<NaiveDate>)> = items
        .into_iter()
        .filter_map(|item| {
            let control = controls.get(&item.control_id)?;
            let fallback_interval = control
                .evidence_interval
                .as_deref()
                .and_then(parse_interval);
            let (state, due_on) = item_state_with_fallback(
                &item.definition.0,
                fallback_interval,
                EvidenceItemStatus::Active,
                item.latest_on,
                today,
                due_soon_days,
            );
            Some((control, item, state, due_on))
        })
        .collect();
    documents.sort_by(|(a, x, ..), (b, y, ..)| {
        a.title
            .cmp(&b.title)
            .then(a.id.cmp(&b.id))
            .then(x.definition.0.name.cmp(&y.definition.0.name))
            .then(x.id.cmp(&y.id))
    });
    let mut not_collected: HashMap<i64, i64> = HashMap::new();
    let mut documents_due_soon: HashSet<i64> = HashSet::new();
    for (control, _, state, _) in &documents {
        match state {
            EvidenceItemState::Missing | EvidenceItemState::Stale => {
                *not_collected.entry(control.id).or_default() += 1;
            }
            EvidenceItemState::DueSoon => {
                documents_due_soon.insert(control.id);
            }
            EvidenceItemState::Current | EvidenceItemState::NotApplicable => {}
        }
    }
    let standing = |control: &ControlRow| -> Standing {
        let uncollected = not_collected.get(&control.id).copied().unwrap_or(0);
        match control.freshness.0.state {
            FreshnessState::NeverProvided | FreshnessState::Stale => Standing::Lacking,
            _ if uncollected > 0 => Standing::Lacking,
            FreshnessState::DueSoon => Standing::DueSoon,
            FreshnessState::Current if documents_due_soon.contains(&control.id) => {
                Standing::DueSoon
            }
            FreshnessState::Current => Standing::Current,
        }
    };
    let checks_hold = |control: &ControlRow| control.checks.0.iter().any(PinnedCheck::holds_back);
    let evidence_not_defined = |control: &ControlRow| -> bool {
        !control.excluded
            && active_item_counts.get(&control.id).copied().unwrap_or(0) == 0
            && !control
                .checks
                .0
                .iter()
                .any(|check| check.result != CheckStatus::NotApplicable)
            && matches!(control.freshness.0.state, FreshnessState::NeverProvided)
    };

    // The framework's required policies, each judged by the policies linked to its carrier.
    let mut carried: HashSet<i64> = HashSet::new();
    let mut held: HashSet<&str> = HashSet::new();
    let mut policy_units: Vec<(String, Option<PolicyGap>)> = Vec::new();
    for need in &required {
        if need.need == PolicyNeed::RequiredWhenApplicable
            && need
                .carrier
                .as_ref()
                .is_some_and(|carrier| carrier.excluded)
        {
            continue;
        }
        let linked: &[PolicyStanding] = need
            .carrier
            .as_ref()
            .and_then(|carrier| policies.get(&carrier.id))
            .map_or(&[], Vec::as_slice);
        if let Some(carrier) = &need.carrier {
            carried.insert(carrier.id);
        }
        let state = match &need.carrier {
            None => Some(PolicyGapState::ControlNotAdopted),
            Some(_) if linked.is_empty() => Some(PolicyGapState::NoPolicyLinked),
            Some(_) if linked.iter().any(PolicyStanding::in_force) => None,
            Some(_) => Some(PolicyGapState::NotInForce),
        };
        let gap = state.map(|state| {
            held.extend(need.requirements.iter().map(String::as_str));
            let mut requirements = need.requirements.clone();
            in_pack_order(&mut requirements);
            PolicyGap {
                title: need.title.clone(),
                required: true,
                state,
                policy: linked
                    .iter()
                    .min_by(|a, b| {
                        a.title()
                            .cmp(b.title())
                            .then(a.policy_id().cmp(b.policy_id()))
                    })
                    .cloned(),
                controls: need
                    .carrier
                    .iter()
                    .map(|carrier| ControlName {
                        control_id: carrier.id.to_string(),
                        title: carrier.title.clone(),
                    })
                    .collect(),
                requirements,
            }
        });
        policy_units.push((need.title.clone(), gap));
    }
    // Every other applicable mapped control: each policy linked to it must be in force.
    let policies_hold = |control: i64| {
        !carried.contains(&control)
            && policies
                .get(&control)
                .is_some_and(|linked| linked.iter().any(|policy| !policy.in_force()))
    };

    let mut states = HashMap::new();
    let mut states_by_identifier = HashMap::new();
    let mut figure = ReadinessFigure {
        met: 0,
        applicable: 0,
        percent: None,
        due_soon: 0,
        not_met: 0,
        not_applicable: 0,
    };
    let mut gaps = Vec::new();
    // Identifiers of the requirements each control is mapped to, in pack order.
    let mut cited: HashMap<i64, Vec<String>> = HashMap::new();
    for (id, identifier, title, section) in &requirements {
        if *section {
            continue;
        }
        let mapped = by_requirement.get(id).map(Vec::as_slice).unwrap_or(&[]);
        for control in mapped {
            let cites = cited.entry(*control).or_default();
            if !cites.contains(identifier) {
                cites.push(identifier.clone());
            }
        }
        let mapped_controls: Vec<&ControlRow> = mapped
            .iter()
            .filter_map(|control| controls.get(control))
            .collect();
        let applicable: Vec<&ControlRow> = mapped_controls
            .iter()
            .copied()
            .filter(|control| !control.excluded)
            .collect();
        let state = if mapped_controls.is_empty() {
            RequirementReadiness::NotMet
        } else if applicable.is_empty() {
            RequirementReadiness::NotApplicable
        } else if held.contains(identifier.as_str())
            || applicable.iter().copied().any(|control| {
                standing(control) == Standing::Lacking
                    || checks_hold(control)
                    || policies_hold(control.id)
            })
        {
            RequirementReadiness::NotMet
        } else if applicable
            .iter()
            .copied()
            .any(|control| standing(control) == Standing::DueSoon)
        {
            RequirementReadiness::DueSoon
        } else {
            RequirementReadiness::Met
        };
        match state {
            RequirementReadiness::Met => figure.met += 1,
            RequirementReadiness::DueSoon => {
                figure.met += 1;
                figure.due_soon += 1;
            }
            RequirementReadiness::NotMet => {
                figure.not_met += 1;
                let retired_control_count = if mapped_controls.is_empty() {
                    retired_controls.get(id).copied().unwrap_or(0)
                } else {
                    0
                };
                gaps.push(RequirementGap {
                    identifier: identifier.clone(),
                    title: title.clone(),
                    state,
                    retired_control_count,
                });
            }
            RequirementReadiness::NotApplicable => figure.not_applicable += 1,
        }
        states.insert(*id, state);
        states_by_identifier.insert(identifier.clone(), state);
    }
    figure.applicable = figure.met + figure.not_met;
    figure.percent = (figure.applicable > 0).then(|| figure.met * 100 / figure.applicable);

    let cites = |control: i64| cited.get(&control).cloned().unwrap_or_default();
    let mut applicable: Vec<&ControlRow> = controls
        .values()
        .filter(|control| !control.excluded)
        .collect();
    applicable.sort_by(|a, b| a.title.cmp(&b.title).then(a.id.cmp(&b.id)));

    let mut control_part = ControlPart {
        met: 0,
        total: 0,
        missing: Vec::new(),
    };
    let mut check_part = CheckPart {
        met: 0,
        total: 0,
        missing: Vec::new(),
    };
    for control in applicable.iter().copied() {
        control_part.total += 1;
        if standing(control) == Standing::Lacking {
            control_part.missing.push(ControlGap {
                control_id: control.id.to_string(),
                title: control.title.clone(),
                owner: control.owner.clone(),
                freshness: control.freshness.0.clone(),
                documents_not_collected: not_collected.get(&control.id).copied().unwrap_or(0),
                requirements: cites(control.id),
                evidence_not_defined: evidence_not_defined(control),
            });
        } else {
            control_part.met += 1;
        }
        for check in &control.checks.0 {
            if check.result == CheckStatus::NotApplicable {
                continue;
            }
            check_part.total += 1;
            if !check.holds_back() {
                check_part.met += 1;
                continue;
            }
            check_part.missing.push(CheckGap {
                control_id: control.id.to_string(),
                control_title: control.title.clone(),
                check_id: check.check_id.clone(),
                title: check.title.clone(),
                result: check.result,
                checked_at: check.checked_at,
                requirements: cites(control.id),
                self_reported: check.self_reported.clone(),
                not_reported: check.not_reported,
            });
        }
    }

    // Each policy linked to another applicable mapped control once, with those controls.
    let mut linked: Vec<(PolicyStanding, Vec<&ControlRow>)> = Vec::new();
    for control in applicable.iter().copied() {
        if carried.contains(&control.id) {
            continue;
        }
        for policy in policies.get(&control.id).into_iter().flatten() {
            match linked
                .iter_mut()
                .find(|(known, _)| known.policy_id() == policy.policy_id())
            {
                Some((_, controls)) => controls.push(control),
                None => linked.push((policy.clone(), vec![control])),
            }
        }
    }
    for (policy, linked_controls) in linked {
        let gap = (!policy.in_force()).then(|| {
            let mut requirements: Vec<String> = Vec::new();
            for control in linked_controls.iter().copied() {
                for identifier in cites(control.id) {
                    if !requirements.contains(&identifier) {
                        requirements.push(identifier);
                    }
                }
            }
            in_pack_order(&mut requirements);
            PolicyGap {
                title: policy.title().to_owned(),
                required: false,
                state: PolicyGapState::NotInForce,
                controls: linked_controls
                    .iter()
                    .map(|control| ControlName {
                        control_id: control.id.to_string(),
                        title: control.title.clone(),
                    })
                    .collect(),
                requirements,
                policy: Some(policy.clone()),
            }
        });
        policy_units.push((
            format!("{}\u{0}{}", policy.title(), policy.policy_id()),
            gap,
        ));
    }
    policy_units.sort_by(|(a, _), (b, _)| a.cmp(b));
    let mut policy_part = PolicyPart {
        met: 0,
        total: 0,
        missing: Vec::new(),
    };
    for (_, gap) in policy_units {
        policy_part.total += 1;
        match gap {
            Some(gap) => policy_part.missing.push(gap),
            None => policy_part.met += 1,
        }
    }

    let mut document_part = DocumentPart {
        met: 0,
        total: 0,
        missing: Vec::new(),
    };
    for (control, item, state, due_on) in documents {
        document_part.total += 1;
        if matches!(
            state,
            EvidenceItemState::Current | EvidenceItemState::DueSoon
        ) {
            document_part.met += 1;
            continue;
        }
        document_part.missing.push(DocumentGap {
            control_id: control.id.to_string(),
            control_title: control.title.clone(),
            item_id: item.id,
            name: item.definition.0.name.clone(),
            state,
            evidence_on: item.latest_on,
            due_on,
            requirements: cites(control.id),
        });
    }

    let judged_controls = controls
        .iter()
        .map(|(id, control)| {
            let mut counts = CheckCounts::default();
            for check in &control.checks.0 {
                match check.result {
                    CheckStatus::Passed if check.not_reported => counts.not_reported += 1,
                    CheckStatus::Passed => counts.passed += 1,
                    CheckStatus::Failed => counts.failed += 1,
                    CheckStatus::InsufficientEvidence => counts.insufficient_evidence += 1,
                    CheckStatus::NotApplicable => {}
                }
            }
            (
                *id,
                (
                    control.owner.clone(),
                    ControlEvidence {
                        freshness: control.freshness.0.clone(),
                        checks: counts,
                        documents_not_collected: not_collected.get(id).copied().unwrap_or(0),
                        evidence_not_defined: evidence_not_defined(control),
                    },
                ),
            )
        })
        .collect();
    let applicable = applicable
        .iter()
        .map(|control| ControlName {
            control_id: control.id.to_string(),
            title: control.title.clone(),
        })
        .collect();
    Judged {
        applicable,
        report: FrameworkReadiness {
            as_of,
            judged_on: today,
            figure,
            controls: control_part,
            checks: check_part,
            policies: policy_part,
            evidence_documents: document_part,
            requirements: gaps,
        },
        requirements: states,
        requirements_by_identifier: states_by_identifier,
        controls: judged_controls,
        policies_by_control: policies,
    }
}

/// Computes the canonical readiness report and gap summaries for an active pack in the member's
/// workspace. Returns `None` when the pack is not recorded or not active.
pub async fn compute_for_pack(
    connection: &mut PgConnection,
    member: &Member,
    origin: Origin,
    framework: &str,
    edition: &str,
    window: Option<DueSoonWindow>,
    on: Option<NaiveDate>,
) -> Result<Option<ComputedReadiness>, AppError> {
    let path = PackPath {
        origin,
        framework: framework.to_owned(),
        edition: edition.to_owned(),
    };
    let Some(pack) = super::recorded_pack(connection, member, &path, false).await? else {
        return Ok(None);
    };
    if !pack.active {
        return Ok(None);
    }
    let judged = compute(connection, member, pack.id, &path, window, on).await?;
    let evidence_not_defined_controls: HashSet<i64> = judged
        .controls
        .iter()
        .filter_map(|(&id, (_, evidence))| evidence.evidence_not_defined.then_some(id))
        .collect();
    let evidence_not_defined_count = i64::try_from(
        judged
            .report
            .controls
            .missing
            .iter()
            .filter(|gap| gap.evidence_not_defined)
            .count(),
    )
    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    let control_gaps = judged
        .report
        .controls
        .missing
        .iter()
        .map(|gap| ControlGapSummary {
            control_id: gap.control_id.clone(),
            title: gap.title.clone(),
            owner: gap.owner.clone(),
            freshness_state: freshness_state_str(gap.freshness.state),
            documents_not_collected: gap.documents_not_collected,
            evidence_not_defined: gap.evidence_not_defined,
            requirements: gap.requirements.clone(),
        })
        .collect();
    let check_gaps = judged
        .report
        .checks
        .missing
        .iter()
        .map(|gap| CheckGapSummary {
            control_id: gap.control_id.clone(),
            control_title: gap.control_title.clone(),
            check_id: gap.check_id.clone(),
            title: gap.title.clone(),
            result: gap.result,
            checked_at: gap.checked_at,
            not_reported: gap.not_reported,
            requirements: gap.requirements.clone(),
        })
        .collect();
    let policy_gaps = judged
        .report
        .policies
        .missing
        .iter()
        .map(|gap| PolicyGapSummary {
            title: gap.title.clone(),
            required: gap.required,
            state: policy_gap_state_str(gap.state),
            policy_id: gap
                .policy
                .as_ref()
                .map(|standing| standing.policy_id().to_owned()),
            control_ids: gap
                .controls
                .iter()
                .map(|control| control.control_id.clone())
                .collect(),
            requirements: gap.requirements.clone(),
        })
        .collect();
    let document_gaps = judged
        .report
        .evidence_documents
        .missing
        .iter()
        .map(|gap| DocumentGapSummary {
            control_id: gap.control_id.clone(),
            control_title: gap.control_title.clone(),
            item_id: gap.item_id.clone(),
            name: gap.name.clone(),
            state: item_state_str(gap.state),
            evidence_on: gap.evidence_on,
            due_on: gap.due_on,
            requirements: gap.requirements.clone(),
        })
        .collect();

    Ok(Some(ComputedReadiness {
        report: judged.report,
        requirements_by_identifier: judged.requirements_by_identifier,
        evidence_not_defined_count,
        evidence_not_defined_controls,
        control_gaps,
        check_gaps,
        policy_gaps,
        document_gaps,
    }))
}

/// The readiness of an active framework in the member's workspace, the figure every surface
/// shows, with the day it was judged on ([`FrameworkReadiness::judged_on`]): today, or as of the
/// end of `on`, such as a closed audit period's last day, from the records made by then. `None`
/// when the workspace has not recorded the pack or it is not active. `window` is the
/// deployment's due-soon window, as the route handlers receive it. An audit engagement reads its
/// framework's figure through this.
pub async fn of_pack(
    connection: &mut PgConnection,
    member: &Member,
    origin: Origin,
    framework: &str,
    edition: &str,
    window: Option<DueSoonWindow>,
    on: Option<NaiveDate>,
) -> Result<Option<FrameworkReadiness>, AppError> {
    let path = PackPath {
        origin,
        framework: framework.to_owned(),
        edition: edition.to_owned(),
    };
    match super::recorded_pack(connection, member, &path, false).await? {
        Some(pack) if pack.active => Ok(Some(
            compute(connection, member, pack.id, &path, window, on)
                .await?
                .report,
        )),
        _ => Ok(None),
    }
}

/// A closed audit period of the framework: an engagement judged against its pack, not revoked,
/// whose period ended before today. The figure can be read as of its last day.
#[derive(Clone, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuditPeriod {
    /// The engagement's ID; send it as `period` to read the figure as of `lastDay`.
    engagement_id: String,
    title: String,
    /// The first day of an operating period (a Type 2 examination); absent for a point-in-time
    /// engagement, judged at `lastDay` only.
    #[schema(required = true)]
    starts_on: Option<NaiveDate>,
    /// The period's last day (UTC), or a point-in-time engagement's as-of date.
    last_day: NaiveDate,
}

/// The framework's closed audit periods, latest first ([`AuditPeriod`]).
async fn closed_periods(
    connection: &mut PgConnection,
    member: &Member,
    pack: i64,
) -> Result<Vec<AuditPeriod>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT e.id AS engagement_id, e.title,
                CASE WHEN e.as_of_on IS NULL THEN e.period_from END AS starts_on,
                e.period_until - 1 AS last_day
         FROM audit_engagements e
         WHERE e.workspace_id = $1 AND e.framework_pack_id = $2 AND e.revoked_at IS NULL
           AND e.period_until <= {TODAY_UTC}
         ORDER BY e.period_until DESC, e.period_from DESC, e.id"
    )))
    .bind(&member.workspace_id)
    .bind(pack)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

/// Whether a schedule period of a control had evidence, judged as of an audit period's last day.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PeriodEvidence {
    /// Evidence recorded by the audit period's last day counts for it.
    Covered,
    /// It ended by the audit period's last day with no evidence that counts for it.
    Gap,
    /// It was still under way on the audit period's last day, with no evidence yet.
    Open,
    /// The control revision it is judged by asked for no recurring evidence.
    NotRequired,
}

/// One calendar period of a control's evidence schedule inside an audit period.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SchedulePeriod {
    start: NaiveDate,
    /// Its last day.
    end: NaiveDate,
    state: PeriodEvidence,
}

/// An applicable mapped control with recurring evidence, and its schedule periods that overlap
/// the audit period.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlPeriods {
    control_id: String,
    title: String,
    periods: Vec<SchedulePeriod>,
}

/// For an operating period (a Type 2 examination), each applicable mapped control's schedule
/// periods from `starts_on` to `last_day`, with whether each had evidence, judged as of
/// `last_day` from the records made by its end, by the one period rule the control's own period
/// list follows. Its periods come from the control definitions recorded by then, so a schedule
/// set later adds none. Controls without recurring evidence in the period are left out.
async fn evidence_periods(
    connection: &mut PgConnection,
    member: &Member,
    controls: &[ControlName],
    starts_on: NaiveDate,
    last_day: NaiveDate,
) -> Result<Vec<ControlPeriods>, AppError> {
    let before = recorded_before(last_day).ok_or_else(invalid)?;
    let ids: Vec<i64> = controls
        .iter()
        .filter_map(|control| control.control_id.parse().ok())
        .collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let on = OnDay {
        day: "$3::date",
        recorded_before: Some("$5::timestamptz"),
    };
    let answer = period_answer_on("c.workspace_id", "c.id", "listed", on);
    let periods = on.schedule_periods("c.workspace_id", "c.id", "$3::date");
    let rows =
        sqlx::query_as::<_, (i64, DbJson<Vec<SchedulePeriod>>)>(sqlx::AssertSqlSafe(format!(
            "SELECT c.id, jsonb_agg(jsonb_build_object(
                    'start', lower(listed), 'end', upper(listed) - 1,
                    'state', CASE WHEN answer.value <> 'uncovered' THEN answer.value
                                  WHEN upper(listed) <= $3::date + 1 THEN 'gap' ELSE 'open' END
                ) ORDER BY lower(listed))
         FROM program_controls c
         CROSS JOIN LATERAL {periods} listed
         CROSS JOIN LATERAL (SELECT {answer} AS value) answer
         WHERE c.workspace_id = $1 AND c.id = ANY($2) AND upper(listed) > $4::date
         GROUP BY c.id"
        )))
        .bind(&member.workspace_id)
        .bind(&ids)
        .bind(last_day)
        .bind(starts_on)
        .bind(before)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?;
    let mut by_control: HashMap<i64, Vec<SchedulePeriod>> = rows
        .into_iter()
        .map(|(id, DbJson(periods))| (id, periods))
        .collect();
    Ok(controls
        .iter()
        .filter_map(|control| {
            let periods = by_control.remove(&control.control_id.parse().ok()?)?;
            Some(ControlPeriods {
                control_id: control.control_id.clone(),
                title: control.title.clone(),
                periods,
            })
        })
        .collect())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadinessQuery {
    /// A closed audit period's engagement ID: judge the figure as of its last day.
    period: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessView {
    access: Member,
    pack: packs::PackSummary,
    readiness: FrameworkReadiness,
    /// The closed audit period the figure is judged as of; absent for today's figure.
    #[schema(required = true)]
    period: Option<AuditPeriod>,
    /// Every closed audit period of the framework, latest first, to read the figure as of.
    periods: Vec<AuditPeriod>,
    /// For an operating period, each applicable mapped control with recurring evidence and its
    /// schedule periods inside it, with whether each had evidence by the period's last day.
    /// Empty for today's figure and for a point-in-time engagement.
    evidence_periods: Vec<ControlPeriods>,
}

#[utoipa::path(
    get, path = "/api/framework-packs/{origin}/{framework}/{edition}/readiness",
    operation_id = "readFrameworkReadiness",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "Pack edition"),
        ("period" = Option<String>, Query, description = "A closed audit period's engagement ID, from `periods`: the figure as of that period's last day, from the records made by its end. Today's figure without it")
    ),
    responses(
        (status = 200, description = "Requirements met out of those that apply, with controls with current evidence, checks passing, policies in force and evidence documents collected, each with what it is missing, judged today or as of a closed audit period's last day, and the framework's closed audit periods", body = ReadinessView),
        (status = 400, description = "Invalid query", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Pack unavailable in this scope, or `audit_period_unavailable`: the period is not a closed audit period of this framework", body = ApiError),
        (status = 409, description = "The pack is not active in this workspace", body = ApiError),
        (status = 500, description = "Readiness could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    path: Result<Path<PackPath>, PathRejection>,
    query: Result<Query<ReadinessQuery>, QueryRejection>,
) -> Result<Json<ReadinessView>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Path(path) = path.map_err(|_| not_found())?;
    let Query(query) = query.map_err(|_| invalid())?;
    if query
        .period
        .as_deref()
        .is_some_and(|period| !valid_id(period))
    {
        return Err(invalid());
    }
    let pack = active_pack(&mut tx, &member, &path, false).await?;
    let periods = closed_periods(&mut tx, &member, pack.id).await?;
    let period = match &query.period {
        Some(id) => Some(
            periods
                .iter()
                .find(|period| &period.engagement_id == id)
                .cloned()
                .ok_or_else(|| not_found_code(ErrorCode::AuditPeriodUnavailable))?,
        ),
        None => None,
    };
    let window = window.map(|Extension(window)| window);
    let on = period.as_ref().map(|period| period.last_day);
    let judged = compute(&mut tx, &member, pack.id, &path, window, on).await?;
    let evidence_periods = match &period {
        Some(AuditPeriod {
            starts_on: Some(starts_on),
            last_day,
            ..
        }) => evidence_periods(&mut tx, &member, &judged.applicable, *starts_on, *last_day).await?,
        _ => Vec::new(),
    };
    let readiness = judged.report;
    let summary = packs::bare_summary(&mut tx, &member, &path).await?;
    // The list's figure is today's; as of a period, it is read on its own.
    let today = match on {
        None => readiness.figure().clone(),
        Some(_) => compute(&mut tx, &member, pack.id, &path, window, None)
            .await?
            .report
            .figure()
            .clone(),
    };
    let pack = summary.with_readiness(Some(today));
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ReadinessView {
        access: member,
        pack,
        readiness,
        period,
        periods,
        evidence_periods,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn epoch() -> DateTime<Utc> {
        DateTime::from_timestamp(0, 0).unwrap()
    }

    fn today() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 12, 6).unwrap()
    }

    fn freshness(state: FreshnessState) -> DbJson<Freshness> {
        DbJson(Freshness { state, date: None })
    }

    fn control(
        id: i64,
        state: FreshnessState,
        excluded: bool,
        checks: &[CheckStatus],
    ) -> ControlRow {
        ControlRow {
            id,
            title: format!("Control {id}"),
            owner: None,
            excluded,
            evidence_interval: None,
            freshness: freshness(state),
            checks: DbJson(
                checks
                    .iter()
                    .enumerate()
                    .map(|(index, result)| PinnedCheck {
                        check_id: format!("check-{id}-{index}"),
                        title: format!("Check {index}"),
                        result: *result,
                        checked_at: epoch(),
                        self_reported: None,
                        not_reported: false,
                    })
                    .collect(),
            ),
        }
    }

    fn requirement(id: i64) -> (i64, String, String, bool) {
        (id, format!("R{id}"), format!("Requirement {id}"), false)
    }

    fn reads(
        requirements: Vec<(i64, String, String, bool)>,
        mappings: Vec<(i64, i64)>,
        controls: Vec<ControlRow>,
    ) -> Reads {
        Reads {
            as_of: epoch(),
            today: today(),
            due_soon_days: None,
            requirements,
            mappings,
            retired_controls: HashMap::new(),
            controls,
            policies: HashMap::new(),
            items: Vec::new(),
            active_item_counts: HashMap::new(),
            required: Vec::new(),
        }
    }

    /// A required, active, monthly evidence item of `control`, last evidenced on `latest_on`.
    fn item(control: i64, id: &str, latest_on: Option<NaiveDate>) -> ItemRow {
        ItemRow {
            control_id: control,
            id: id.to_owned(),
            definition: DbJson(
                serde_json::from_value(serde_json::json!({
                    "name": format!("Item {id}"), "description": "Synthetic item.",
                    "type": "recurring", "cadence": "periodic", "interval": "monthly",
                    "providingRole": "Engineering", "need": "required"
                }))
                .unwrap(),
            ),
            latest_on,
        }
    }

    fn carrier(id: i64, excluded: bool) -> Option<CarrierRow> {
        Some(CarrierRow {
            library_entry_id: format!("entry-{id}"),
            id,
            title: format!("Control {id}"),
            excluded,
        })
    }

    fn required(
        title: &str,
        need: PolicyNeed,
        requirements: &[&str],
        carrier: Option<CarrierRow>,
    ) -> RequiredRead {
        RequiredRead {
            title: title.to_owned(),
            need,
            requirements: requirements.iter().map(|code| (*code).to_owned()).collect(),
            carrier,
        }
    }

    #[test]
    fn each_state_follows_the_rule_and_not_applicable_leaves_the_denominator() {
        let requirements = vec![
            (0, "S".to_owned(), "Section".to_owned(), true),
            requirement(1),
            requirement(2),
            requirement(3),
            requirement(4),
            requirement(5),
            requirement(6),
            requirement(7),
            requirement(8),
        ];
        // 1 met; 2 due soon; 3 never provided; 4 failed check; 5 every control excluded;
        // 6 no control; 7 one excluded and one current control; 8 stale evidence.
        let mappings = vec![
            (1, 10),
            (2, 20),
            (3, 30),
            (4, 40),
            (5, 50),
            (7, 50),
            (7, 10),
            (8, 60),
        ];
        let controls = vec![
            control(10, FreshnessState::Current, false, &[CheckStatus::Passed]),
            control(20, FreshnessState::DueSoon, false, &[]),
            control(30, FreshnessState::NeverProvided, false, &[]),
            control(
                40,
                FreshnessState::Current,
                false,
                &[CheckStatus::Failed, CheckStatus::NotApplicable],
            ),
            control(50, FreshnessState::NeverProvided, true, &[]),
            control(60, FreshnessState::Stale, false, &[]),
        ];
        let judged = judge(reads(requirements, mappings, controls));
        let state = |id: i64| judged.requirements[&id];
        assert_eq!(state(1), RequirementReadiness::Met);
        assert_eq!(state(2), RequirementReadiness::DueSoon);
        assert_eq!(state(3), RequirementReadiness::NotMet);
        assert_eq!(state(4), RequirementReadiness::NotMet);
        assert_eq!(state(5), RequirementReadiness::NotApplicable);
        assert_eq!(state(6), RequirementReadiness::NotMet);
        assert_eq!(state(7), RequirementReadiness::Met);
        assert_eq!(state(8), RequirementReadiness::NotMet);
        assert!(!judged.requirements.contains_key(&0));
        // Due soon counts as met and is also counted on its own; stale is not met.
        assert_eq!(
            judged.report.figure,
            ReadinessFigure {
                met: 3,
                applicable: 7,
                percent: Some(42),
                due_soon: 1,
                not_met: 4,
                not_applicable: 1,
            }
        );
        let report = &judged.report;
        assert_eq!((report.controls.met, report.controls.total), (3, 5));
        let missing: Vec<&str> = report
            .controls
            .missing
            .iter()
            .map(|gap| gap.control_id.as_str())
            .collect();
        assert_eq!(missing, ["30", "60"]);
        assert_eq!((report.checks.met, report.checks.total), (1, 2));
        assert_eq!(report.checks.missing.len(), 1);
        assert_eq!(report.checks.missing[0].requirements, ["R4"]);
        let unmet: Vec<(&str, RequirementReadiness)> = report
            .requirements
            .iter()
            .map(|gap| (gap.identifier.as_str(), gap.state))
            .collect();
        assert_eq!(
            unmet,
            [
                ("R3", RequirementReadiness::NotMet),
                ("R4", RequirementReadiness::NotMet),
                ("R6", RequirementReadiness::NotMet),
                ("R8", RequirementReadiness::NotMet),
            ]
        );
    }

    #[test]
    fn a_missing_or_stale_required_document_holds_its_control_and_requirements_back() {
        let mut read = reads(
            (1..=4).map(requirement).collect(),
            vec![(1, 10), (2, 20), (3, 30), (4, 40)],
            vec![
                control(10, FreshnessState::Current, false, &[CheckStatus::Passed]),
                control(20, FreshnessState::Current, false, &[CheckStatus::Passed]),
                control(30, FreshnessState::Current, false, &[]),
                control(40, FreshnessState::Current, false, &[]),
            ],
        );
        read.due_soon_days = Some(14);
        read.items = vec![
            item(10, "1", NaiveDate::from_ymd_opt(2026, 12, 1)),
            item(20, "2", None),
            item(30, "3", NaiveDate::from_ymd_opt(2026, 9, 1)),
            item(40, "4", NaiveDate::from_ymd_opt(2026, 11, 11)),
        ];
        let judged = judge(read);
        assert_eq!(judged.requirements[&1], RequirementReadiness::Met);
        assert_eq!(judged.requirements[&2], RequirementReadiness::NotMet);
        assert_eq!(judged.requirements[&3], RequirementReadiness::NotMet);
        // A required document due again within the window counts as met, and due soon.
        assert_eq!(judged.requirements[&4], RequirementReadiness::DueSoon);
        let report = &judged.report;
        assert_eq!(
            (
                report.figure.met,
                report.figure.due_soon,
                report.figure.not_met
            ),
            (2, 1, 2)
        );
        let missing: Vec<(&str, i64)> = report
            .controls
            .missing
            .iter()
            .map(|gap| (gap.control_id.as_str(), gap.documents_not_collected))
            .collect();
        assert_eq!(missing, [("20", 1), ("30", 1)]);
        assert_eq!((report.controls.met, report.controls.total), (2, 4));
        assert_eq!(judged.controls[&20].1.documents_not_collected, 1);
        assert_eq!(judged.controls[&10].1.documents_not_collected, 0);
        assert_eq!(
            (
                report.evidence_documents.met,
                report.evidence_documents.total
            ),
            (2, 4)
        );
        let documents: Vec<(
            &str,
            EvidenceItemState,
            Option<NaiveDate>,
            Option<NaiveDate>,
        )> = report
            .evidence_documents
            .missing
            .iter()
            .map(|gap| (gap.item_id.as_str(), gap.state, gap.evidence_on, gap.due_on))
            .collect();
        assert_eq!(
            documents,
            [
                ("2", EvidenceItemState::Missing, None, None),
                (
                    "3",
                    EvidenceItemState::Stale,
                    NaiveDate::from_ymd_opt(2026, 9, 1),
                    NaiveDate::from_ymd_opt(2026, 10, 1)
                ),
            ]
        );
    }

    #[test]
    fn a_linked_policy_not_in_force_holds_a_requirement_back() {
        let mut read = reads(
            (1..=2).map(requirement).collect(),
            vec![(1, 10), (2, 20), (2, 10)],
            vec![
                control(10, FreshnessState::Current, false, &[]),
                control(20, FreshnessState::Current, false, &[]),
            ],
        );
        read.policies = HashMap::from([
            (
                10,
                vec![
                    policy_links::example_standing("1", "Access policy", true),
                    policy_links::example_standing("2", "Change policy", false),
                ],
            ),
            (
                20,
                vec![
                    policy_links::example_standing("1", "Access policy", true),
                    policy_links::example_standing("2", "Change policy", false),
                ],
            ),
        ]);
        let judged = judge(read);
        assert_eq!(judged.requirements[&1], RequirementReadiness::NotMet);
        assert_eq!(judged.requirements[&2], RequirementReadiness::NotMet);
        let report = &judged.report;
        assert_eq!((report.policies.met, report.policies.total), (1, 2));
        let gap = &report.policies.missing[0];
        assert_eq!(
            gap.policy.as_ref().map(PolicyStanding::policy_id),
            Some("2")
        );
        assert_eq!(
            (gap.required, gap.state),
            (false, PolicyGapState::NotInForce)
        );
        // Linked to two controls, it lists their requirements once each, in pack order.
        assert_eq!(gap.requirements, ["R1", "R2"]);
    }

    #[test]
    fn required_policies_hold_back_the_requirements_they_list_whether_linked_or_not() {
        let mut read = reads(
            (1..=6).map(requirement).collect(),
            vec![(1, 10), (2, 20), (3, 30), (4, 40), (5, 50), (6, 70)],
            vec![
                control(10, FreshnessState::Current, false, &[]),
                control(20, FreshnessState::Current, false, &[]),
                control(30, FreshnessState::Current, false, &[]),
                control(40, FreshnessState::Current, true, &[]),
                control(50, FreshnessState::Current, false, &[]),
                control(70, FreshnessState::Current, false, &[]),
            ],
        );
        read.policies = HashMap::from([
            (
                10,
                vec![
                    policy_links::example_standing("1", "Access policy v2", false),
                    policy_links::example_standing("2", "Access policy", true),
                ],
            ),
            (
                80,
                vec![policy_links::example_standing("3", "Draft policy", false)],
            ),
        ]);
        read.required = vec![
            required(
                "Access policy",
                PolicyNeed::Required,
                &["R1"],
                carrier(10, false),
            ),
            required(
                "Change policy",
                PolicyNeed::ExpectedByAuditors,
                &["R2"],
                None,
            ),
            required(
                "Backup policy",
                PolicyNeed::Required,
                &["R3"],
                carrier(60, false),
            ),
            required(
                "Supplier policy",
                PolicyNeed::RequiredWhenApplicable,
                &["R5"],
                carrier(40, true),
            ),
            required(
                "Draft policy",
                PolicyNeed::Required,
                &["R6", "R3"],
                carrier(80, false),
            ),
        ];
        let judged = judge(read);
        let state = |id: i64| judged.requirements[&id];
        // The carrier's draft is judged with the required policy it carries, which is in force.
        assert_eq!(state(1), RequirementReadiness::Met);
        assert_eq!(state(2), RequirementReadiness::NotMet);
        assert_eq!(state(3), RequirementReadiness::NotMet);
        assert_eq!(state(4), RequirementReadiness::NotApplicable);
        // A required-when-applicable policy whose control is excluded drops out.
        assert_eq!(state(5), RequirementReadiness::Met);
        assert_eq!(state(6), RequirementReadiness::NotMet);
        let report = &judged.report;
        assert_eq!((report.policies.met, report.policies.total), (1, 4));
        type Row<'a> = (
            &'a str,
            PolicyGapState,
            Option<&'a str>,
            Vec<&'a str>,
            &'a [String],
        );
        let missing: Vec<Row> = report
            .policies
            .missing
            .iter()
            .map(|gap| {
                assert!(gap.required);
                (
                    gap.title.as_str(),
                    gap.state,
                    gap.policy.as_ref().map(PolicyStanding::policy_id),
                    gap.controls
                        .iter()
                        .map(|control| control.control_id.as_str())
                        .collect(),
                    gap.requirements.as_slice(),
                )
            })
            .collect();
        assert_eq!(
            missing,
            [
                (
                    "Backup policy",
                    PolicyGapState::NoPolicyLinked,
                    None,
                    vec!["60"],
                    &["R3".to_owned()][..]
                ),
                (
                    "Change policy",
                    PolicyGapState::ControlNotAdopted,
                    None,
                    vec![],
                    &["R2".to_owned()][..]
                ),
                (
                    "Draft policy",
                    PolicyGapState::NotInForce,
                    Some("3"),
                    vec!["80"],
                    &["R3".to_owned(), "R6".to_owned()][..]
                ),
            ]
        );
    }

    #[test]
    fn a_percentage_is_rounded_down_and_absent_when_nothing_applies() {
        let requirements: Vec<_> = (1..=3).map(requirement).collect();
        let judged = judge(reads(
            requirements.clone(),
            vec![(1, 10), (2, 10), (3, 30)],
            vec![
                control(10, FreshnessState::Current, false, &[]),
                control(30, FreshnessState::Stale, false, &[]),
            ],
        ));
        assert_eq!(judged.report.figure.percent, Some(66));
        let judged = judge(reads(
            requirements[..1].to_vec(),
            vec![(1, 50)],
            vec![control(50, FreshnessState::Current, true, &[])],
        ));
        assert_eq!(judged.report.figure.percent, None);
        assert_eq!(judged.report.figure.not_applicable, 1);
    }

    #[test]
    fn a_passed_check_whose_custom_rule_is_not_reported_holds_its_requirement_back() {
        let mut stale = control(20, FreshnessState::Current, false, &[CheckStatus::Passed]);
        stale.checks.0[0].not_reported = true;
        let mut not_applicable = control(
            30,
            FreshnessState::Current,
            false,
            &[CheckStatus::NotApplicable],
        );
        not_applicable.checks.0[0].not_reported = true;
        let judged = judge(reads(
            (1..=3).map(requirement).collect(),
            vec![(1, 10), (2, 20), (3, 30)],
            vec![
                control(10, FreshnessState::Current, false, &[CheckStatus::Passed]),
                stale,
                not_applicable,
            ],
        ));
        assert_eq!(judged.requirements[&1], RequirementReadiness::Met);
        assert_eq!(judged.requirements[&2], RequirementReadiness::NotMet);
        // A result that was not applicable never counts, reported or not.
        assert_eq!(judged.requirements[&3], RequirementReadiness::Met);
        let report = &judged.report;
        assert_eq!((report.checks.met, report.checks.total), (1, 2));
        let gap = &report.checks.missing[0];
        assert_eq!(
            (
                gap.control_id.as_str(),
                gap.result,
                gap.not_reported,
                gap.requirements.as_slice()
            ),
            ("20", CheckStatus::Passed, true, &["R2".to_owned()][..])
        );
        let counts = judged.controls[&20].1.checks;
        assert_eq!((counts.passed, counts.not_reported), (0, 1));
    }

    #[test]
    fn evidence_not_defined_flags_only_applicable_controls_with_no_items_no_checks_and_no_evidence()
    {
        let mut read = reads(
            (1..=4).map(requirement).collect(),
            vec![(1, 10), (2, 20), (3, 30), (4, 40)],
            vec![
                // Custom control: 0 items, 0 checks, NeverProvided -> evidence_not_defined = true.
                control(10, FreshnessState::NeverProvided, false, &[]),
                // Adopted starter control: >= 1 active item, 0 checks, NeverProvided -> false, NotMet.
                control(20, FreshnessState::NeverProvided, false, &[]),
                // Custom control with manual evidence already provided -> false, Met.
                control(30, FreshnessState::Current, false, &[]),
                // Excluded control with 0 items -> false, NotApplicable.
                control(40, FreshnessState::NeverProvided, true, &[]),
            ],
        );
        read.active_item_counts.insert(20, 1);
        let judged = judge(read);

        assert_eq!(judged.requirements[&1], RequirementReadiness::NotMet);
        assert_eq!(judged.requirements[&2], RequirementReadiness::NotMet);
        assert_eq!(judged.requirements[&3], RequirementReadiness::Met);
        assert_eq!(judged.requirements[&4], RequirementReadiness::NotApplicable);

        assert!(judged.controls[&10].1.evidence_not_defined);
        assert!(!judged.controls[&20].1.evidence_not_defined);
        assert!(!judged.controls[&30].1.evidence_not_defined);
        assert!(!judged.controls[&40].1.evidence_not_defined);

        let gap_10 = judged
            .report
            .controls
            .missing
            .iter()
            .find(|gap| gap.control_id == "10")
            .unwrap();
        assert!(gap_10.evidence_not_defined);
        let gap_20 = judged
            .report
            .controls
            .missing
            .iter()
            .find(|gap| gap.control_id == "20")
            .unwrap();
        assert!(!gap_20.evidence_not_defined);
    }

    #[test]
    fn excluded_control_policies_are_returned_without_changing_readiness_judgement() {
        let mut read = reads(
            vec![requirement(1)],
            vec![(1, 10)],
            vec![control(10, FreshnessState::Current, true, &[])],
        );
        read.policies = HashMap::from([(
            10,
            vec![policy_links::example_standing("7", "Draft policy", false)],
        )]);
        let judged = judge(read);
        assert_eq!(judged.requirements[&1], RequirementReadiness::NotApplicable);
        let report = &judged.report;
        assert_eq!((report.policies.met, report.policies.total), (0, 0));
        assert!(report.policies.missing.is_empty());
        let ids: Vec<&str> = judged
            .policies_by_control
            .get(&10)
            .into_iter()
            .flatten()
            .map(PolicyStanding::policy_id)
            .collect();
        assert_eq!(ids, ["7"]);
    }
}
