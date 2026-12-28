//! How ready an active framework is: one figure, requirements met out of those that apply, with
//! its parts (controls with current evidence, checks passing, policies in force, evidence
//! documents collected) and what each part is missing. Every surface that shows readiness reads
//! it from [`compute`], so the framework list, the framework page, Home and an audit engagement
//! show the same number.
//!
//! The rule, judged on the server's UTC date, or as of the last day of a closed audit period of
//! the framework (an engagement judged against it whose period has ended), or of the moment an
//! engagement was closed when that came first. As of a day, only the
//! records made by the end of that day count: mappings, control revisions, evidence, check
//! results, evidence documents, policy links and policy states recorded later do not change it.
//! - A requirement is **met** when it has at least one applicable mapped control, every
//!   applicable mapped control has current evidence, every check pinned to those controls'
//!   current revisions passed (a passed check whose custom rule is not reported does not), each
//!   of those controls' own tests passes, and every policy it needs is in force.
//! - A control's own tests are the automated test of its definition, the connector tests of the
//!   starter entry it was adopted from and the rule of each active evidence item. A test passes
//!   when its latest run on every target it read passed, as the Tests page reads it (a pass more
//!   than 8 days old, from a connector that stopped running, no longer counts; a failure keeps
//!   counting until a later run replaces it); a test the
//!   workspace does not count is left out. A control without recurring manual evidence has
//!   current evidence while its own tests pass and none fails, without anyone attaching a
//!   result. As of a past day they have the results of that day ([`super::past_tests`]), so an
//!   audit's figure, the Trends report and today's figure follow one rule. Where such a result has
//!   been deleted since, the report says so.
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
//!   evidence, one of a control's own tests fails or lacks evidence, a pinned
//!   check's custom rule is not reported (no result within its cadence), or a policy it needs is
//!   not in force.
//! - A requirement that a later release added to a shipped pack does not exist on the days before, so
//!   a closed audit period keeps its requirements and its figure.
//! - A requirement that a later release divided (ISO/IEC 27001 clauses 4 to 10) is judged whole on
//!   the days before.
//! - It is **not applicable** when the workspace decided so, on its own or in the approved Statement
//!   of Applicability ([`super::applicability`]), whatever is mapped to it, and when every control
//!   mapped to it is excluded. It leaves the denominator and is never met. A control, a check, a
//!   policy or an evidence document that only requirements decided so need leaves its part too.
//! - It is **outside the level** when the workspace works towards a level of the framework that does
//!   not include it ([`super::levels`]). It leaves everything one decided as not applicable leaves.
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
use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    Origin, PackPath, active_pack, applicability,
    catalogue::{self, PolicyNeed},
    kept_figures::{self, DECIDED_BEFORE, KeptFigure},
    levels::{self, FrameworkLevel},
    packs, past_tests, requirement_was_section,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    checks::{
        CheckStatus, SelfReportedSource, erased_runs, linked_result_may_be_lost, self_reported_json,
    },
    config::DueSoonWindow,
    control_register::{
        ORIGINAL_DEFINITION, TODAY_UTC,
        evidence_items::{
            EvidenceItemDefinition, EvidenceItemState, EvidenceItemStatus,
            covering_evidence_recorded_sql, current_control_revision_join_sql, item_asked_sql,
            item_state_with_fallback, latest_covering_evidence_on_sql, parse_interval,
        },
        evidence_links::counted_link_join,
        evidence_schedule::{
            Freshness, FreshnessState, OnDay, already_said, control_test_rules, current_tests_cte,
            freshness_join_on, period_answer_on, recorded_test_results,
        },
        policies::links::{self as policy_links, PolicyStanding},
        standing_link,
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
    /// Decided as not applicable, or every mapped control is excluded. Left out of the figure.
    NotApplicable,
    /// Outside the level of the framework the workspace works towards. Left out of the figure.
    OutsideLevel,
}

impl RequirementReadiness {
    /// Where a group of requirements stands: not met while one of them is not, and not applicable
    /// or outside the level only when every one is. `None` for an empty group.
    pub fn of_group(states: impl IntoIterator<Item = Self>) -> Option<Self> {
        states.into_iter().max_by_key(|state| match state {
            Self::OutsideLevel => 0,
            Self::NotApplicable => 1,
            Self::Met => 2,
            Self::DueSoon => 3,
            Self::NotMet => 4,
        })
    }
}

/// The one readiness figure of a framework: requirements met out of those that apply.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessFigure {
    /// Requirements met, those due soon included.
    pub met: i64,
    /// Requirements that apply: every requirement except sections, those not applicable and those
    /// outside the level.
    pub applicable: i64,
    /// `met` out of `applicable` as a whole percentage, rounded down; absent when none applies.
    #[schema(required = true)]
    pub percent: Option<i64>,
    /// Met requirements whose evidence or a required document is due soon; part of `met`.
    pub due_soon: i64,
    pub not_met: i64,
    /// Requirements left out of `applicable`: decided as not applicable, or with every control
    /// mapped to them excluded.
    pub not_applicable: i64,
    /// Requirements left out of `applicable` because the level does not include them.
    #[serde(default, skip_serializing_if = "is_zero")]
    #[schema(required = false)]
    pub outside_level: i64,
    /// The level of the framework the figure counts; absent when it counts every requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub level: Option<FrameworkLevel>,
}

/// A mapped control's evidence today: its freshness, its pinned checks' outcomes and its
/// required documents not collected.
#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlEvidence {
    /// Outside the figure: excluded, or mapped only to requirements that do not count.
    #[serde(skip)]
    left_out: bool,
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

impl CheckCounts {
    /// Count a control once even if it maps to several packs in one family.
    pub(super) fn include(&mut self, judged: &Judged, seen: &mut HashSet<i64>) {
        for (id, (_, evidence)) in &judged.controls {
            if !evidence.left_out && seen.insert(*id) {
                self.passed += evidence.checks.passed;
                self.failed += evidence.checks.failed;
                self.insufficient_evidence += evidence.checks.insufficient_evidence;
                self.not_reported += evidence.checks.not_reported;
            }
        }
    }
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
    /// Whether a test result or an evidence document that counted on that past day has been deleted
    /// since: the figure can read too low without it, and too high where it was a failure.
    results_deleted: bool,
    /// Whether the framework was active on the day the figure is judged on: before it was added
    /// there is no figure, as in Trends.
    was_active: bool,
    figure: ReadinessFigure,
    controls: ControlPart,
    checks: CheckPart,
    policies: PolicyPart,
    evidence_documents: DocumentPart,
    /// Requirements that apply and are not met, in pack order.
    requirements: Vec<RequirementGap>,
    /// Set when the figure and the counts of its parts are the ones stored for the audit period.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    kept: Option<KeptReading>,
}

/// When an audit period's figure was stored, and whether what it is missing can still be listed.
#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KeptReading {
    kept_at: DateTime<Utc>,
    /// Whether the lists of what is missing still fit the figure. They are empty when they do not: some
    /// of the evidence was deleted since, or a choice that keeps no history was changed.
    lists_match: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
struct EvidenceCount {
    met: i64,
    total: i64,
}

/// The report's four counts without the underlying gap lists.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EvidenceProgress {
    controls: EvidenceCount,
    policies: EvidenceCount,
    evidence_documents: EvidenceCount,
    checks: EvidenceCount,
}

impl FrameworkReadiness {
    /// The report with the figure and the counts stored for its audit period, which stand whatever was
    /// deleted since. Its lists stay only while they still add up to that figure.
    fn with_kept(mut self, kept: KeptFigure) -> Self {
        let KeptFigure {
            figure,
            parts,
            kept_at,
        } = kept;
        let lists_match = self.was_active
            && !self.results_deleted
            && self.figure == figure.0
            && self.evidence_progress() == parts.0;
        if !lists_match {
            self.controls.missing.clear();
            self.checks.missing.clear();
            self.policies.missing.clear();
            self.evidence_documents.missing.clear();
            self.requirements.clear();
        }
        let EvidenceProgress {
            controls,
            policies,
            evidence_documents,
            checks,
        } = parts.0;
        (self.controls.met, self.controls.total) = (controls.met, controls.total);
        (self.checks.met, self.checks.total) = (checks.met, checks.total);
        (self.policies.met, self.policies.total) = (policies.met, policies.total);
        (self.evidence_documents.met, self.evidence_documents.total) =
            (evidence_documents.met, evidence_documents.total);
        self.figure = figure.0;
        self.results_deleted = false;
        self.was_active = true;
        self.kept = Some(KeptReading {
            kept_at,
            lists_match,
        });
        self
    }

    pub(super) fn evidence_progress(&self) -> EvidenceProgress {
        let count = |(met, total)| EvidenceCount { met, total };
        EvidenceProgress {
            controls: count((self.controls.met, self.controls.total)),
            policies: count(self.policies_in_force()),
            evidence_documents: count(self.documents_collected()),
            checks: count((self.checks.met, self.checks.total)),
        }
    }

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

    /// Whether the figure misses a test result deleted since.
    pub fn results_deleted(&self) -> bool {
        self.results_deleted
    }

    /// Whether the framework was active on the day the figure is judged on.
    pub fn was_active(&self) -> bool {
        self.was_active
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

/// The last UTC day that began before the moment `before`: the day a figure as of it is judged on.
pub(super) fn last_day(before: DateTime<Utc>) -> NaiveDate {
    (before - TimeDelta::microseconds(1)).date_naive()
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

/// SQL condition: the mapping `mapping` (`framework_requirement_mappings`) stood just before the moment
/// `before`, also where it was ended and taken back since.
fn mapped_then(mapping: &str, before: &str) -> String {
    format!(
        "({mapping}.mapped_at < {before}
          AND ({mapping}.unmapped_at IS NULL OR {mapping}.unmapped_at >= {before})
          AND NOT EXISTS (
              SELECT 1 FROM framework_requirement_mapping_gaps gap
              WHERE (gap.workspace_id, gap.mapping_id) = ({mapping}.workspace_id, {mapping}.id)
                AND gap.unmapped_at < {before} AND gap.mapped_at >= {before}))"
    )
}

/// The name of the relation [`recorded_tests_cte`] defines.
const RECORDED_TESTS: &str = "recorded_tests";

/// The name of the relation that holds today's results of the mapped controls' own tests
/// ([`OnDay::current_tests`]).
const CURRENT_TESTS: &str = "current_tests";

/// SQL: a `WITH` item holding the [`RecordedTest`]s of the JSON parameter `parameter`, for
/// [`OnDay::recorded_tests`].
fn recorded_tests_cte(parameter: &str) -> String {
    format!(
        "{RECORDED_TESTS} AS MATERIALIZED (
             SELECT * FROM jsonb_to_recordset({parameter}) AS t(
                 provider text, rule_id text, check_id text, result text,
                 checked_at timestamptz, latest_at timestamptz)
         )"
    )
}

/// Judges the readiness of pack `pack` (its row ID, at `path`) in the member's workspace, today,
/// or as of just before the past moment `before` from the records made and the test results in by
/// then. `window` is the deployment's due-soon window for evidence documents.
pub(crate) async fn compute(
    connection: &mut PgConnection,
    member: &Member,
    pack: i64,
    path: &PackPath,
    window: Option<DueSoonWindow>,
    before: Option<DateTime<Utc>>,
) -> Result<Judged, AppError> {
    let target = [PackTarget { id: pack, path }];
    compute_many(connection, member, &target, window, before)
        .await?
        .remove(&pack)
        .ok_or_else(|| database_unavailable(sqlx::Error::RowNotFound))
}

/// Judges the readiness of every pack in `targets` in one batched database pass, today, or as of
/// just before `before` from the records made and the test results in by then.
pub(crate) async fn compute_many(
    connection: &mut PgConnection,
    member: &Member,
    targets: &[PackTarget<'_>],
    window: Option<DueSoonWindow>,
    before: Option<DateTime<Utc>>,
) -> Result<HashMap<i64, Judged>, AppError> {
    let past = match before {
        Some(before) => {
            let packs: Vec<i64> = targets.iter().map(|target| target.id).collect();
            Some(past_tests::tests_before(connection, &member.workspace_id, &packs, before).await?)
        }
        None => None,
    };
    let mut judged = judge_packs(
        connection,
        member,
        targets,
        window,
        before,
        past.as_ref().map_or(&[], |past| past.tests.as_slice()),
        ControlReads::Evidence,
    )
    .await?;
    for pack in past.iter().flat_map(|past| &past.missing) {
        if let Some(reading) = judged.get_mut(pack) {
            reading.report.results_deleted = true;
        }
    }
    if let Some(before) = before {
        let active = active_just_before(connection, &member.workspace_id, targets, before).await?;
        for (pack, reading) in &mut judged {
            reading.report.was_active = active.contains(pack);
        }
    }
    Ok(judged)
}

/// The packs of `targets` that were active just before `before`.
async fn active_just_before(
    connection: &mut PgConnection,
    workspace: &str,
    targets: &[PackTarget<'_>],
    before: DateTime<Utc>,
) -> Result<HashSet<i64>, AppError> {
    let packs: Vec<i64> = targets.iter().map(|target| target.id).collect();
    let active: Vec<i64> = sqlx::query_scalar(
        "SELECT latest.pack_id FROM (
             SELECT DISTINCT ON (a.pack_id) a.pack_id, a.active FROM framework_pack_activations a
             WHERE a.workspace_id = $1 AND a.pack_id = ANY($2) AND a.recorded_at < $3
             ORDER BY a.pack_id, a.id DESC
         ) latest WHERE latest.active",
    )
    .bind(workspace)
    .bind(&packs)
    .bind(before)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(active.into_iter().collect())
}

/// What a judgement reads of each mapped control.
#[derive(Clone, Copy, Eq, PartialEq)]
enum ControlReads {
    /// Everything the report needs: its definition, freshness and checks.
    Evidence,
    /// Its definition alone, which is all the policies and evidence documents parts depend on.
    /// Every other part of the judgement is then meaningless and must not leave this module.
    Definition,
}

/// `recorded_tests` are the results every test had just before `before`; today's are read from the
/// tests themselves.
async fn judge_packs(
    connection: &mut PgConnection,
    member: &Member,
    targets: &[PackTarget<'_>],
    window: Option<DueSoonWindow>,
    before: Option<DateTime<Utc>>,
    recorded_tests: &[RecordedTest],
    control_reads: ControlReads,
) -> Result<HashMap<i64, Judged>, AppError> {
    if targets.is_empty() {
        return Ok(HashMap::new());
    }
    let workspace = &member.workspace_id;
    // As of a past moment, the day it falls on decides what was due; null for today.
    let on = before.map(last_day);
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
            "SELECT r.pack_id, r.id, r.identifier, r.title, {section}
         FROM framework_pack_requirements r
         WHERE r.workspace_id = $1 AND r.pack_id = ANY($2)
           AND ($3::timestamptz IS NULL OR r.added_at IS NULL OR r.added_at < $3)
         ORDER BY r.pack_id, r.position",
            section = requirement_was_section("$3::timestamptz"),
        )))
        .bind(workspace)
        .bind(&pack_ids)
        .bind(before)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?;
    let mut requirements_by_pack: HashMap<i64, Vec<(i64, String, String, bool)>> = HashMap::new();
    let mut sections: HashSet<i64> = HashSet::new();
    for (pack_id, id, identifier, title, is_section) in requirement_rows {
        if is_section {
            sections.insert(id);
        }
        requirements_by_pack
            .entry(pack_id)
            .or_default()
            .push((id, identifier, title, is_section));
    }
    let mapping_rows = sqlx::query_as::<_, (i64, i64, i64, bool)>(sqlx::AssertSqlSafe(format!(
        "SELECT r.pack_id, m.requirement_id, m.control_id,
                (c.retired_at IS NOT NULL AND ($3::timestamptz IS NULL OR c.retired_at < $3)) AS retired
         FROM framework_requirement_mappings m
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         JOIN program_controls c ON (c.workspace_id, c.id) = (m.workspace_id, m.control_id)
         WHERE m.workspace_id = $1 AND r.pack_id = ANY($2)
           AND ($3::timestamptz IS NULL OR c.created_at < $3)
           AND (($3::timestamptz IS NULL AND m.unmapped_at IS NULL)
                OR ($3::timestamptz IS NOT NULL AND {mapped}))
         ORDER BY m.id",
        mapped = mapped_then("m", "$3"),
    )))
    .bind(workspace)
    .bind(&pack_ids)
    .bind(before)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let mut mappings_by_pack: HashMap<i64, Vec<(i64, i64)>> = HashMap::new();
    let mut retired_by_pack: HashMap<i64, HashMap<i64, i64>> = HashMap::new();
    for (pack_id, requirement_id, control_id, retired) in mapping_rows {
        // A control left on a section counts for no requirement, so it is not judged either.
        if sections.contains(&requirement_id) {
            continue;
        }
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
            recorded_tests: before.map(|_| recorded_tests),
            control_reads,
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
            recorded_tests: None,
            control_reads: ControlReads::Evidence,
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
    /// Each test's result just before `before`; `None` for today.
    recorded_tests: Option<&'a [RecordedTest]>,
    control_reads: ControlReads,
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
        recorded_tests,
        control_reads,
    } = input;
    let workspace = &member.workspace_id;
    let left_out = applicability::left_out(connection, workspace, before).await?;
    let outside_level = levels::outside(connection, workspace, before).await?;
    let pack_ids: Vec<i64> = targets.iter().map(|target| target.id).collect();
    let mut chosen_levels = levels::chosen(connection, workspace, &pack_ids, before).await?;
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
            recorded_tests: recorded_tests.map(|_| RECORDED_TESTS),
            current_tests: Some(CURRENT_TESTS),
        };
        let own_results = match on_day.recorded_tests {
            None => on_day.own_test_results("c.workspace_id", "c.id"),
            Some(recorded) => recorded_test_results("c.workspace_id", "c.id", recorded, on_day),
        };
        let counted = |link: &str| counted_link_join(link, Some("$4::timestamptz"));
        let (control_freshness, freshness_join, checks) = match control_reads {
            ControlReads::Evidence => (
                "jsonb_build_object('state', freshness.freshness, 'date', freshness.freshness_on)",
                freshness_join_on(
                "c.workspace_id",
                "c.id",
                "COALESCE(latest.revision, 1)",
                &format!("COALESCE(latest.definition, {ORIGINAL_DEFINITION})"),
                on_day,
            ),
                format!(
                    "COALESCE((
                        SELECT jsonb_agg(jsonb_build_object('checkId', pinned.check_id, 'title', pinned.check_title,
                                                            'result', pinned.result, 'checkedAt', pinned.checked_at,
                                                            'selfReported', pinned.self_reported,
                                                            'notReported', pinned.not_reported)
                                         ORDER BY pinned.check_id)
                        FROM (
                            SELECT DISTINCT ON (counted.check_id)
                                   counted.check_id, link.check_title, counted.result::text AS result, counted.checked_at,
                                   {self_reported} AS self_reported,
                                   {not_reported} AS not_reported
                            FROM control_evidence_links link
                            {counted}
                            WHERE (link.workspace_id, link.control_id, link.control_revision)
                                = (c.workspace_id, c.id, COALESCE(latest.revision, 1))
                              AND ($4::timestamptz IS NULL OR link.linked_at < $4) AND {standing}
                            ORDER BY counted.check_id,
                                     CASE counted.result WHEN 'failed' THEN 0 WHEN 'insufficient_evidence' THEN 1
                                                      WHEN 'passed' THEN 2 ELSE 3 END,
                                     counted.checked_at DESC, link.id DESC
                        ) pinned
                    ), '[]'::jsonb)
                    || COALESCE((
                        SELECT jsonb_agg(jsonb_build_object('checkId', own.check_id, 'title', own.title,
                                                            'result', own.result, 'checkedAt', own.checked_at,
                                                            'selfReported', NULL, 'notReported', FALSE)
                                         ORDER BY own.check_id)
                        FROM ({own_results}) own
                        WHERE NOT EXISTS (
                              SELECT 1 FROM control_evidence_links linked
                              {counted_linked}
                              WHERE (linked.workspace_id, linked.control_id, linked.control_revision)
                                  = (c.workspace_id, c.id, COALESCE(latest.revision, 1))
                                AND ($4::timestamptz IS NULL OR linked.linked_at < $4) AND {standing_linked}
                                AND {already_said}
                          )
                    ), '[]'::jsonb)",
            counted = counted("link"),
            counted_linked = counted("linked"),
            standing = standing_link("link", Some("$4::timestamptz")),
            standing_linked = standing_link("linked", Some("$4::timestamptz")),
            already_said = already_said("own", "counted"),
            self_reported = self_reported_json("link.workspace_id", "counted.check_id"),
            not_reported = check_not_reported(
                "link.workspace_id",
                "counted.check_id",
                "COALESCE($4::timestamptz, statement_timestamp())",
                Some("$4::timestamptz"),
            ),
                ),
            ),
            ControlReads::Definition => (
                "jsonb_build_object('state', 'never_provided', 'date', NULL)",
                String::new(),
                "'[]'::jsonb".to_owned(),
            ),
        };
        sqlx::query_as::<_, ControlRow>(sqlx::AssertSqlSafe(format!(
            "WITH {tests}, {current_tests}
             SELECT c.id, COALESCE(latest.definition->>'title', c.title) AS title,
                    {owner} AS owner,
                    COALESCE(latest.definition->>'applicability', c.applicability::text) = 'excluded' AS excluded,
                    CASE WHEN latest.definition IS NOT NULL THEN latest.definition->>'evidenceInterval'
                         ELSE c.evidence_interval::text END AS evidence_interval,
                    {control_freshness} AS freshness,
                    {checks} AS checks
             FROM program_controls c
             {revision}
             {freshness_join}
             WHERE c.workspace_id = $1 AND c.id = ANY($2)
               AND ($4::timestamptz IS NULL OR c.created_at < $4)
               AND (c.retired_at IS NULL OR ($4::timestamptz IS NOT NULL AND c.retired_at >= $4))",
            tests = recorded_tests_cte("$5"),
            current_tests = current_tests_cte(CURRENT_TESTS, "$1", "$2"),
            revision = control_revision_then("$4::timestamptz"),
            owner = person_json(
                "c.workspace_id",
                "COALESCE(latest.definition->>'ownerMemberId', c.owner_member_id)"
            ),
        )))
        .bind(workspace)
        .bind(&mapped_all)
        .bind(on)
        .bind(before)
        .bind(DbJson(recorded_tests.unwrap_or_default()))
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
        let latest_on = match recorded_tests {
            None => latest_covering_evidence_on_sql(
                "i",
                "latest.definition",
                "current_rev.revision",
                Some("$3::timestamptz"),
            ),
            Some(_) => covering_evidence_recorded_sql(
                "i",
                "latest.definition",
                "current_rev.revision",
                "$3::timestamptz",
                RECORDED_TESTS,
            ),
        };
        let items = sqlx::query_as::<_, ItemRow>(sqlx::AssertSqlSafe(format!(
            "WITH {tests}
             SELECT i.control_id, i.id::text AS id, latest.definition,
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
               AND {asked}
             ORDER BY i.control_id, i.id",
            asked = item_asked_sql("i", Some("$3::timestamptz")),
            tests = recorded_tests_cte("$4"),
        )))
        .bind(workspace)
        .bind(&applicable_all)
        .bind(before)
        .bind(DbJson(recorded_tests.unwrap_or_default()))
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
        sqlx::query_as::<_, (i64, i64)>(sqlx::AssertSqlSafe(format!(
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
               AND {asked}
             GROUP BY i.control_id",
            asked = item_asked_sql("i", Some("$3::timestamptz")),
        )))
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
        let known: HashSet<&str> = pack_requirements
            .iter()
            .map(|(_, identifier, ..)| identifier.as_str())
            .collect();
        let pack_required: Vec<RequiredRead> = listed
            .iter()
            .map(|item| RequiredRead {
                title: item.title.clone(),
                need: item.need,
                requirements: requirements_then(target.path, &item.requirements, &known),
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
                left_out: pack_requirements
                    .iter()
                    .filter(|(_, _, _, section)| !section)
                    .filter_map(|(id, ..)| {
                        // Somebody gave a reason for the one, so it is named first.
                        if left_out.contains(id) {
                            Some((*id, RequirementReadiness::NotApplicable))
                        } else {
                            outside_level
                                .contains(id)
                                .then_some((*id, RequirementReadiness::OutsideLevel))
                        }
                    })
                    .collect(),
                level: chosen_levels.remove(&target.id).map(|chosen| chosen.level),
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

/// The requirements in `identifiers` as the pack stood on the judged day: one that a later release
/// divided out of another is that other requirement until then. `known` are the day's identifiers.
fn requirements_then(
    path: &PackPath,
    identifiers: &[String],
    known: &HashSet<&str>,
) -> Vec<String> {
    let pack = catalogue::find(&path.framework, &path.edition);
    let parent = |identifier: &str| {
        pack.and_then(|pack| {
            pack.file
                .requirements
                .iter()
                .find(|requirement| requirement.identifier == identifier)
                .and_then(|requirement| requirement.parent.as_deref())
        })
    };
    let mut then: Vec<String> = Vec::new();
    for identifier in identifiers {
        let mut current = identifier.as_str();
        while !known.contains(current) {
            let Some(above) = parent(current) else { break };
            current = above;
        }
        if !then.iter().any(|kept| kept == current) {
            then.push(current.to_owned());
        }
    }
    then
}

/// What [`compute`] read, for [`judge`].
struct Reads {
    as_of: DateTime<Utc>,
    today: NaiveDate,
    due_soon_days: Option<u16>,
    requirements: Vec<(i64, String, String, bool)>,
    /// The requirements that do not count: decided as not applicable, or outside the level.
    left_out: HashMap<i64, RequirementReadiness>,
    level: Option<FrameworkLevel>,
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
        left_out,
        level,
        mappings,
        retired_controls,
        controls,
        policies,
        items,
        active_item_counts,
        mut required,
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
    let left_out_identifiers: HashSet<&str> = requirements
        .iter()
        .filter(|(id, ..)| left_out.contains_key(id))
        .map(|(_, identifier, ..)| identifier.as_str())
        .collect();
    // The controls the figure counts: applicable, and mapped to a requirement that applies.
    let counted: HashSet<i64> = mappings
        .iter()
        .filter(|(requirement, control)| {
            !left_out.contains_key(requirement)
                && controls
                    .get(control)
                    .is_some_and(|control| !control.excluded)
        })
        .map(|(_, control)| *control)
        .collect();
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
    let mut held: HashSet<String> = HashSet::new();
    let mut policy_units: Vec<(String, Option<PolicyGap>)> = Vec::new();
    for need in &mut required {
        let listed = need.requirements.len();
        need.requirements
            .retain(|identifier| !left_out_identifiers.contains(identifier.as_str()));
        // Only requirements that do not apply need it.
        if need.requirements.is_empty() && listed > 0 {
            continue;
        }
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
            held.extend(need.requirements.iter().cloned());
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
        outside_level: 0,
        level,
    };
    let mut gaps = Vec::new();
    // Identifiers of the requirements each control is mapped to, in pack order.
    let mut cited: HashMap<i64, Vec<String>> = HashMap::new();
    for (id, identifier, title, section) in &requirements {
        if *section {
            continue;
        }
        if let Some(state) = left_out.get(id) {
            if *state == RequirementReadiness::OutsideLevel {
                figure.outside_level += 1;
            } else {
                figure.not_applicable += 1;
            }
            states.insert(*id, *state);
            states_by_identifier.insert(identifier.clone(), *state);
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
            RequirementReadiness::OutsideLevel => figure.outside_level += 1,
        }
        states.insert(*id, state);
        states_by_identifier.insert(identifier.clone(), state);
    }
    figure.applicable = figure.met + figure.not_met;
    figure.percent = (figure.applicable > 0).then(|| figure.met * 100 / figure.applicable);

    let cites = |control: i64| cited.get(&control).cloned().unwrap_or_default();
    let mut applicable: Vec<&ControlRow> = controls
        .values()
        .filter(|control| counted.contains(&control.id))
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
        if !counted.contains(&control.id) {
            continue;
        }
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
                        left_out: !counted.contains(id),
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
            results_deleted: false,
            was_active: true,
            figure,
            controls: control_part,
            checks: check_part,
            policies: policy_part,
            evidence_documents: document_part,
            requirements: gaps,
            kept: None,
        },
        requirements: states,
        requirements_by_identifier: states_by_identifier,
        controls: judged_controls,
        policies_by_control: policies,
    }
}

/// The result one test had at the end of a past day: the worst across the latest run on each of
/// its targets, by the rule of `evidence_schedule::control_test_results`.
#[derive(Clone, Debug, Serialize)]
pub struct RecordedTest {
    pub provider: String,
    pub rule_id: String,
    /// The run that decided the result.
    pub check_id: String,
    pub result: CheckStatus,
    pub checked_at: DateTime<Utc>,
    /// The time of the test's newest run by then.
    pub latest_at: DateTime<Utc>,
}

/// A recorded pack whose figure [`figures_before`] judges.
#[derive(Clone, Debug)]
pub struct RecordedPack {
    pub id: i64,
    pub origin: Origin,
    pub framework: String,
    pub edition: String,
}

/// Each pack's readiness figure just before the past moment `before`, or now when it is `None`, by the
/// same rule on every day: the records made by then, and for the controls' own tests the results
/// `tests` says they had then.
pub async fn figures_before(
    connection: &mut PgConnection,
    member: &Member,
    packs: &[RecordedPack],
    window: Option<DueSoonWindow>,
    before: Option<DateTime<Utc>>,
    tests: &[RecordedTest],
) -> Result<HashMap<i64, ReadinessFigure>, AppError> {
    let paths: Vec<PackPath> = packs
        .iter()
        .map(|pack| PackPath {
            origin: pack.origin,
            framework: pack.framework.clone(),
            edition: pack.edition.clone(),
        })
        .collect();
    let targets: Vec<PackTarget<'_>> = packs
        .iter()
        .zip(&paths)
        .map(|(pack, path)| PackTarget { id: pack.id, path })
        .collect();
    let judged = judge_packs(
        connection,
        member,
        &targets,
        window,
        before,
        tests,
        ControlReads::Evidence,
    )
    .await?;
    Ok(judged
        .into_iter()
        .map(|(id, reading)| (id, reading.report.figure))
        .collect())
}

/// The packs among `packs` with a control, mapped to it just before `before`, whose own tests then
/// included one of `rules`.
pub async fn packs_reading(
    connection: &mut PgConnection,
    workspace: &str,
    packs: &[i64],
    rules: &[&str],
    before: DateTime<Utc>,
) -> Result<HashSet<i64>, AppError> {
    let own = control_test_rules(
        "m.workspace_id",
        "m.control_id",
        OnDay {
            recorded_before: Some("$4::timestamptz"),
            ..OnDay::TODAY
        },
    );
    let read: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT DISTINCT r.pack_id
         FROM framework_requirement_mappings m
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         WHERE m.workspace_id = $1 AND r.pack_id = ANY($2) AND {mapped}
           AND EXISTS (SELECT 1 FROM ({own}) own WHERE own.rule_id = ANY($3))",
        mapped = mapped_then("m", "$4"),
    )))
    .bind(workspace)
    .bind(packs)
    .bind(rules)
    .bind(before)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(read.into_iter().collect())
}

/// How long after a control's definition changed its earlier evidence can still count: for the last
/// finished period of the longest schedule, a year.
const EARLIER_REVISION_COUNTS: &str = "interval '366 days'";

/// The packs among `packs` with a control, mapped to it just before `before`, whose attached evidence
/// of that moment has lost something since: an attached check result or document version was deleted,
/// or a run that may have changed what the attached result counted as
/// ([`linked_result_may_be_lost`]). What was deleted by then was gone for the reader of that day too.
/// Evidence of an earlier definition of the control counts for the periods of a schedule only.
pub async fn packs_with_lost_evidence(
    connection: &mut PgConnection,
    workspace: &str,
    packs: &[i64],
    before: DateTime<Utc>,
) -> Result<HashSet<i64>, AppError> {
    const BEFORE: &str = "$3::timestamptz";
    let counted = counted_link_join("link", Some(BEFORE));
    let lost = linked_result_may_be_lost("erased", "link", "counted", BEFORE);
    let applies = |evidence: &str| {
        format!(
            "({evidence}.workspace_id, {evidence}.control_id) = (c.workspace_id, c.id) AND {standing}
             AND ({evidence}.control_revision = COALESCE(latest.revision, 1)
                  OR (COALESCE(latest.definition->>'evidenceCadence', c.evidence_cadence::text) = 'periodic_manual'
                      AND EXISTS (
                          SELECT 1 FROM program_control_revisions next
                          WHERE (next.workspace_id, next.control_id) = (c.workspace_id, c.id)
                            AND next.revision > {evidence}.control_revision
                            AND next.revised_at < $3
                          HAVING min(next.revised_at) > $3 - {EARLIER_REVISION_COUNTS})))",
            standing = standing_link(evidence, Some(BEFORE)),
        )
    };
    let found: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "WITH erased AS MATERIALIZED ({erased}), affected AS MATERIALIZED (
             SELECT c.id
             FROM program_controls c
             {revision}
             WHERE c.workspace_id = $1
               AND (EXISTS (
                        SELECT 1 FROM control_document_pins pin
                        JOIN evidence_document_versions stored
                          ON (stored.workspace_id, stored.document_id, stored.version)
                           = (pin.workspace_id, pin.document_id, pin.document_version)
                        WHERE {pin_applies} AND pin.pinned_at < $3 AND stored.tombstoned_at >= $3
                          -- A document that says why nothing applies counts as no evidence.
                          AND NOT EXISTS (
                              SELECT 1 FROM evidence_forms form
                              WHERE (form.workspace_id, form.document_id, form.document_version)
                                  = (pin.workspace_id, pin.document_id, pin.document_version)
                                AND form.not_applicable))
                    OR EXISTS (
                        SELECT 1 FROM control_evidence_links link
                        JOIN checks attached ON (attached.workspace_id, attached.id) = (link.workspace_id, link.check_id)
                        WHERE {link_applies} AND link.linked_at < $3 AND attached.tombstoned_at >= $3)
                    -- Asked once: most workspaces have deleted no result.
                    OR (EXISTS (SELECT 1 FROM erased)
                        AND EXISTS (
                            SELECT 1 FROM control_evidence_links link
                            {counted}
                            WHERE {link_applies} AND link.linked_at < $3 AND {lost})))
         )
         SELECT DISTINCT r.pack_id
         FROM framework_requirement_mappings m
         JOIN affected ON affected.id = m.control_id
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         WHERE m.workspace_id = $1 AND r.pack_id = ANY($2) AND {mapped}",
        mapped = mapped_then("m", "$3"),
        erased = erased_runs("$1", BEFORE),
        revision = control_revision_then(BEFORE),
        pin_applies = applies("pin"),
        link_applies = applies("link"),
    )))
    .bind(workspace)
    .bind(packs)
    .bind(before)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(found.into_iter().collect())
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
    before: Option<DateTime<Utc>>,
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
    let judged = compute(connection, member, pack.id, &path, window, before).await?;
    let evidence_not_defined_controls: HashSet<i64> = judged
        .controls
        .iter()
        .filter_map(|(&id, (_, evidence))| {
            (evidence.evidence_not_defined && !evidence.left_out).then_some(id)
        })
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

/// The policies and evidence documents parts of today's readiness of an active framework, as
/// [`FrameworkReadiness::policies_in_force`] and [`FrameworkReadiness::documents_collected`] count
/// them, by the same rule. Neither part depends on a control's freshness or checks, so those, by
/// far the slowest reads, are left out. `None` when the workspace has not recorded the pack or it is not
/// active.
pub async fn policies_and_documents(
    connection: &mut PgConnection,
    member: &Member,
    origin: Origin,
    framework: &str,
    edition: &str,
    window: Option<DueSoonWindow>,
) -> Result<Option<PolicyAndDocumentCounts>, AppError> {
    let path = PackPath {
        origin,
        framework: framework.to_owned(),
        edition: edition.to_owned(),
    };
    let Some(pack) = super::recorded_pack(connection, member, &path, false)
        .await?
        .filter(|pack| pack.active)
    else {
        return Ok(None);
    };
    let target = [PackTarget {
        id: pack.id,
        path: &path,
    }];
    let judged = judge_packs(
        connection,
        member,
        &target,
        window,
        None,
        &[],
        ControlReads::Definition,
    )
    .await?
    .remove(&pack.id)
    .ok_or_else(|| database_unavailable(sqlx::Error::RowNotFound))?;
    Ok(Some((
        judged.report.policies_in_force(),
        judged.report.documents_collected(),
    )))
}

/// Policies in force and evidence documents collected, each out of its total.
pub type PolicyAndDocumentCounts = ((i64, i64), (i64, i64));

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
    /// The period's last day (UTC), or a point-in-time engagement's as-of date; the day the
    /// engagement was closed when that came first.
    last_day: NaiveDate,
    /// The moment the figure is read just before: the end of the period, or the closing.
    #[serde(skip)]
    before: DateTime<Utc>,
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
                ((stop.at - interval '1 microsecond') AT TIME ZONE 'UTC')::date AS last_day,
                stop.at AS before
         FROM audit_engagements e
         CROSS JOIN LATERAL (
             SELECT {DECIDED_BEFORE} AS at
         ) stop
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
    before: DateTime<Utc>,
) -> Result<Vec<ControlPeriods>, AppError> {
    let last_day = last_day(before);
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
        ..OnDay::TODAY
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
    let before = period.as_ref().map(|period| period.before);
    let judged = compute(&mut tx, &member, pack.id, &path, window, before).await?;
    let evidence_periods = match &period {
        Some(AuditPeriod {
            starts_on: Some(starts_on),
            before,
            ..
        }) => evidence_periods(&mut tx, &member, &judged.applicable, *starts_on, *before).await?,
        _ => Vec::new(),
    };
    let kept = match &period {
        Some(period) => {
            kept_figures::kept(
                &mut tx,
                &member.workspace_id,
                &period.engagement_id,
                pack.id,
                period.before,
            )
            .await?
        }
        None => None,
    };
    let readiness = match kept {
        Some(kept) => judged.report.with_kept(kept),
        None => judged.report,
    };
    let summary = packs::bare_summary(&mut tx, &member, &path).await?;
    // The list's figure is today's; as of a period, it is read on its own.
    let today = match before {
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
