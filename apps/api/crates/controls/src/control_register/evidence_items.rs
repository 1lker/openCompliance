//! The evidence a control asks for, item by item: what to collect, its type, how often, which
//! role usually provides it and whether it is required. Adoption attaches the shipped items of
//! the starter entry; operators add, change, mark not applicable or retire items, each change a
//! new revision. An item's state comes from the document versions and check revisions covering it.

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, Months, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    ControlActivity, PAGE_SIZE, TEXT_MAX, TITLE_MAX, TODAY_UTC, document_pins,
    evidence_links::{self, counted_link_join, link_is_evidence},
    evidence_schedule::{
        EvidenceInterval, OnDay, already_said, control_test_results, recorded_test_results,
    },
    record_activity,
    retirement::require_not_retired,
    revisions::{current_revision, require_control, require_own_control},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    check_review,
    checks::{CheckStatus, SelfReportedSource},
    config::DueSoonWindow,
    errors::{self, conflict, invalid, invalid_code, not_found},
    framework_packs::WriteBinding,
    people::{PersonRef, person_sql},
    validation::{positive_id, text},
};

pub mod records;
pub mod shipped;

use records::{LinkedEvidenceRecord, MatchScope, STATEMENT_ITEM};

/// What kind of evidence an item is.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceItemType {
    /// A written document, such as a procedure or a register.
    Document,
    /// A record kept as the work happens.
    Record,
    /// Evidence collected again and again.
    Recurring,
    /// The result of an automated test.
    Automated,
}

/// How often an item's evidence is collected.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceItemCadence {
    /// Each time the event happens.
    WhenItHappens,
    /// One record, kept up to date.
    KeptCurrent,
    /// An automated test reads it all the time.
    Continuous,
    /// At an interval the team sets; `interval` is absent until it does.
    Periodic,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceItemNeed {
    Required,
    Suggested,
}

/// What an item asks for. Shipped items and items the team writes share it.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceItemDefinition {
    pub(crate) name: String,
    /// One line on what the evidence shows.
    pub(crate) description: String,
    #[serde(rename = "type")]
    pub(crate) item_type: EvidenceItemType,
    pub(crate) cadence: EvidenceItemCadence,
    /// The collection interval of a periodic item, once the team sets one. Evidence older than
    /// one interval is stale.
    #[serde(default)]
    #[schema(required = true)]
    pub(crate) interval: Option<EvidenceInterval>,
    /// The role that usually provides the evidence, such as HR or Engineering.
    pub(crate) providing_role: String,
    pub(crate) need: EvidenceItemNeed,
    /// For a required item, the condition under which it is required.
    #[serde(default)]
    #[schema(required = true)]
    pub(crate) required_when: Option<String>,
    /// For an automated item, the test that provides it, with its version.
    #[serde(default)]
    #[schema(required = true)]
    pub(crate) rule: Option<String>,
}

impl EvidenceItemDefinition {
    /// Trims the text and refuses a field the item's type, cadence or need does not use.
    pub(crate) fn normalized(mut self) -> Result<Self, AppError> {
        self.name = text(&self.name, TITLE_MAX)?;
        self.description = text(&self.description, TEXT_MAX)?;
        self.providing_role = text(&self.providing_role, TITLE_MAX)?;
        self.required_when = self
            .required_when
            .as_deref()
            .map(|condition| text(condition, TEXT_MAX))
            .transpose()?;
        self.rule = self
            .rule
            .as_deref()
            .map(str::trim)
            .filter(|rule| !rule.is_empty())
            .map(str::to_owned);
        if (self.rule.is_some() && self.item_type != EvidenceItemType::Automated)
            || (self.interval.is_some() && self.cadence != EvidenceItemCadence::Periodic)
            || (self.required_when.is_some() && self.need != EvidenceItemNeed::Required)
        {
            return Err(invalid());
        }
        Ok(self)
    }

    /// The named test must be one this release knows.
    fn require_known_rule(&self) -> Result<(), AppError> {
        match self.rule.as_deref() {
            Some(rule) if crate::test_catalog::rule_of(rule).is_none() => {
                Err(invalid_code(ErrorCode::AutomatedRuleUnknown))
            }
            _ => Ok(()),
        }
    }
}

/// Whether an item is in force.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceItemStatus {
    Active,
    /// The item does not apply to this control; the revision keeps the reason.
    NotApplicable,
    /// The item no longer belongs to the control; its history stays.
    Retired,
}

impl EvidenceItemStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::NotApplicable => "not_applicable",
            Self::Retired => "retired",
        }
    }
}

/// What an item's evidence looks like today, on the server's clock.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceItemState {
    /// No document is linked yet.
    Missing,
    /// Linked evidence covers the item.
    Current,
    /// Periodic evidence that is due again within the deployment's due-soon window.
    DueSoon,
    /// Periodic evidence older than one interval.
    Stale,
    /// Marked not applicable; never counted as current.
    NotApplicable,
}

/// The one rule for an item's state: not applicable first, then missing without evidence. A
/// periodic item with an interval is stale once its newest evidence is older than one interval
/// and due soon when it falls due within `due_soon_days`; any other item with evidence is
/// current. A periodic item with no interval of its own yet takes `control_interval`. Returns the
/// state and, for periodic evidence, the date it falls due.
pub fn item_state_with_fallback(
    definition: &EvidenceItemDefinition,
    control_interval: Option<EvidenceInterval>,
    status: EvidenceItemStatus,
    latest_evidence_on: Option<NaiveDate>,
    today: NaiveDate,
    due_soon_days: Option<u16>,
) -> (EvidenceItemState, Option<NaiveDate>) {
    if status == EvidenceItemStatus::NotApplicable {
        return (EvidenceItemState::NotApplicable, None);
    }
    let Some(latest) = latest_evidence_on else {
        return (EvidenceItemState::Missing, None);
    };
    let interval = definition
        .interval
        .or(control_interval)
        .filter(|_| definition.cadence == EvidenceItemCadence::Periodic);
    let Some(due_on) =
        interval.and_then(|interval| latest.checked_add_months(Months::new(interval.months())))
    else {
        return (EvidenceItemState::Current, None);
    };
    let state = if due_on < today {
        EvidenceItemState::Stale
    } else if due_soon_days.is_some_and(|days| {
        today
            .checked_add_days(chrono::Days::new(u64::from(days)))
            .is_some_and(|horizon| due_on <= horizon)
    }) {
        EvidenceItemState::DueSoon
    } else {
        EvidenceItemState::Current
    };
    (state, Some(due_on))
}

pub fn parse_interval(value: &str) -> Option<EvidenceInterval> {
    match value {
        "monthly" => Some(EvidenceInterval::Monthly),
        "quarterly" => Some(EvidenceInterval::Quarterly),
        "half_yearly" => Some(EvidenceInterval::HalfYearly),
        "yearly" => Some(EvidenceInterval::Yearly),
        _ => None,
    }
}

/// The newest document linked to an item.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkedEvidenceDocument {
    /// The document's pin on the control, which `DELETE /api/controls/{id}/document-pins/{pin}` removes.
    pin_id: String,
    document_id: String,
    title: String,
    version: i32,
    /// The date the document is evidence for.
    evidence_on: NaiveDate,
    /// The control's current revision when its title, objective or scope changed since the document was linked or
    /// last confirmed; absent when nothing did. The document keeps counting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    changed_control_revision: Option<i32>,
    /// The name of the API token the linked version was uploaded through; absent when a member
    /// uploaded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    uploaded_through: Option<String>,
}

/// The newest check revision covering an item: either explicitly linked to the item, or pinned
/// to the control's current revision for the item's automated rule.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkedEvidenceCheck {
    link_id: String,
    check_id: String,
    check_title: String,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    evidence_revision_digest: String,
    /// Present when a script reported the linked check for a custom rule through an API token:
    /// the result is self-reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    self_reported: Option<SelfReportedSource>,
}

/// Today's result of one of the control's own connector tests that an automated item reads,
/// as the Tests page reads the test: its worst result across the latest run on each target.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorTestResult {
    check_id: String,
    check_title: String,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
}

/// One item of a control with its state.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceItem {
    pub(crate) id: String,
    /// The shipped item it was attached from; absent for items the team added.
    #[schema(required = true)]
    pub(crate) library_item_id: Option<String>,
    revision: i32,
    #[serde(flatten)]
    pub(crate) definition: EvidenceItemDefinition,
    status: EvidenceItemStatus,
    /// Why the item does not apply, while it is not applicable.
    #[schema(required = true)]
    not_applicable_reason: Option<String>,
    pub(crate) state: EvidenceItemState,
    /// When periodic evidence falls due again: the newest evidence date plus one interval.
    #[schema(required = true)]
    pub(crate) due_on: Option<NaiveDate>,
    #[schema(required = true)]
    latest_document: Option<LinkedEvidenceDocument>,
    /// Document versions linked to the item.
    document_count: i64,
    /// The approved policies and Statement of Applicability linked to the item. One with a version in
    /// force is evidence for the item.
    records: Vec<LinkedEvidenceRecord>,
    /// The newest linked check, with the result and time it counts with: a pass that a later failure
    /// replaced reads failed, at that failure's time.
    #[schema(required = true)]
    latest_check: Option<LinkedEvidenceCheck>,
    /// For an automated item, the worst of today's results of the control's own connector tests
    /// it reads (its rule's test, or every test the control names when it names no rule) that are
    /// not linked to the item. A passed or failed result is evidence for the item; an
    /// insufficient one is not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    test_result: Option<ConnectorTestResult>,
    /// Check revisions covering the item, and today's connector test results it reads.
    check_count: i64,
    /// Distinct covering checks whose pinned outcome is failed, and connector tests the item reads
    /// that fail today.
    #[serde(default)]
    failed_check_count: i64,
    /// Timestamp of the newest of those failing checks or test runs, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    latest_failed_check_at: Option<DateTime<Utc>>,
    /// Distinct covering checks whose pinned outcome is insufficient evidence or unreported custom
    /// rule, and connector tests the item reads whose result today is insufficient evidence.
    #[serde(default)]
    insufficient_check_count: i64,
    /// Distinct check IDs currently covering this item on the control's current revision.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    linked_check_ids: Vec<String>,
    /// Who recorded the item's current revision (for a not applicable item, who marked it).
    revised_by: PersonRef,
    revised_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct ItemRow {
    id: String,
    library_item_id: Option<String>,
    revision: i32,
    definition: DbJson<EvidenceItemDefinition>,
    status: DbJson<EvidenceItemStatus>,
    not_applicable_reason: Option<String>,
    revised_by: DbJson<PersonRef>,
    revised_at: DateTime<Utc>,
    latest_document: Option<DbJson<LinkedEvidenceDocument>>,
    document_count: i64,
    records: DbJson<Vec<LinkedEvidenceRecord>>,
    latest_check: Option<DbJson<LinkedEvidenceCheck>>,
    test_result: Option<DbJson<ConnectorTestResult>>,
    check_count: i64,
    failed_check_count: i64,
    latest_failed_check_at: Option<DateTime<Utc>>,
    insufficient_check_count: i64,
    linked_check_ids: Vec<String>,
    latest_evidence_on: Option<NaiveDate>,
    control_interval: Option<String>,
    today: NaiveDate,
}

impl ItemRow {
    fn into_item(self, due_soon_days: Option<u16>) -> EvidenceItem {
        let DbJson(definition) = self.definition;
        let DbJson(status) = self.status;
        let latest_document = self.latest_document.map(|DbJson(document)| document);
        let latest_check = self.latest_check.map(|DbJson(check)| check);
        let fallback_interval = self.control_interval.as_deref().and_then(parse_interval);
        let (state, due_on) = item_state_with_fallback(
            &definition,
            fallback_interval,
            status,
            self.latest_evidence_on,
            self.today,
            due_soon_days,
        );
        EvidenceItem {
            id: self.id,
            library_item_id: self.library_item_id,
            revision: self.revision,
            definition,
            status,
            not_applicable_reason: self.not_applicable_reason,
            state,
            due_on,
            latest_document,
            document_count: self.document_count,
            records: self.records.0,
            latest_check,
            test_result: self.test_result.map(|DbJson(result)| result),
            check_count: self.check_count,
            failed_check_count: self.failed_check_count,
            latest_failed_check_at: self.latest_failed_check_at,
            insufficient_check_count: self.insufficient_check_count,
            linked_check_ids: self.linked_check_ids,
            revised_by: self.revised_by.0,
            revised_at: self.revised_at,
        }
    }
}

/// SQL lateral join: yields `current_rev.revision`, the control's current revision for item
/// `item_alias` (`control_evidence_items`), optionally restricted to revisions recorded before
/// `before` (for `as_of` readiness reads).
pub fn current_control_revision_join_sql(item_alias: &str, before: Option<&str>) -> String {
    let rev_before = before.map_or_else(String::new, |cutoff| {
        format!("\n             AND ({cutoff} IS NULL OR r.revised_at < {cutoff})")
    });
    format!(
        "CROSS JOIN LATERAL (
             SELECT COALESCE(max(r.revision), 1) AS revision
             FROM program_control_revisions r
             WHERE (r.workspace_id, r.control_id) = ({item_alias}.workspace_id, {item_alias}.control_id){rev_before}
         ) current_rev"
    )
}

/// SQL: a join yielding `control_interval.value`, the collection interval of the control of evidence
/// item `i`, for a periodic item that sets none of its own. Follows
/// [`current_control_revision_join_sql`], whose revision it reads.
pub const CONTROL_INTERVAL_JOIN: &str = "LEFT JOIN LATERAL (
             SELECT CASE
                        WHEN ctrl_rev.definition IS NOT NULL THEN ctrl_rev.definition->>'evidenceInterval'
                        ELSE ctrl.evidence_interval::text
                    END AS value
             FROM program_controls ctrl
             LEFT JOIN program_control_revisions ctrl_rev
               ON (ctrl_rev.workspace_id, ctrl_rev.control_id, ctrl_rev.revision)
                = (ctrl.workspace_id, ctrl.id, current_rev.revision)
             WHERE (ctrl.workspace_id, ctrl.id) = (i.workspace_id, i.control_id)
         ) control_interval ON TRUE";

/// SQL predicate: the pinned check row `link_alias` (`control_evidence_links`) covers evidence
/// item `item_alias` (`control_evidence_items`) whose current definition is `definition_expr` on
/// the control's current revision `control_revision_expr`.
///
/// Covers both explicitly linked checks (`control_evidence_item_checks`) and rule-matched checks
/// (`connector_check_records` or `checks.rule`) on the current control revision only, excludes
/// `not_applicable` outcomes, and never counts a tombstoned check or receipt. When `before` is
/// supplied, only links recorded before that timestamp count.
fn covering_check_sql(
    item_alias: &str,
    definition_expr: &str,
    control_revision_expr: &str,
    link_alias: &str,
    before: Option<&str>,
) -> String {
    let link_before = before.map_or_else(String::new, |cutoff| {
        format!("\n        AND ({cutoff} IS NULL OR {link_alias}.linked_at < {cutoff})")
    });
    let standing = super::standing_link(link_alias, before);
    let item_link_before = before.map_or_else(String::new, |cutoff| {
        format!("\n                  AND ({cutoff} IS NULL OR ic.linked_at < {cutoff})")
    });
    format!(
        "({link_alias}.workspace_id, {link_alias}.control_id) = ({item_alias}.workspace_id, {item_alias}.control_id)
        AND {link_alias}.control_revision = {control_revision_expr} AND {standing}
        AND {link_alias}.result <> 'not_applicable'{link_before}
        AND NOT EXISTS (
            SELECT 1 FROM checks ch_t
            WHERE (ch_t.workspace_id, ch_t.id) = ({link_alias}.workspace_id, {link_alias}.check_id)
              AND ch_t.tombstoned_at IS NOT NULL
        )
        AND NOT EXISTS (
            SELECT 1 FROM review_evidence_receipts r_t
            WHERE (r_t.workspace_id, r_t.check_id, r_t.evidence_revision_digest)
                = ({link_alias}.workspace_id, {link_alias}.check_id, {link_alias}.evidence_revision_digest)
              AND r_t.tombstoned_at IS NOT NULL
        )
        AND (
            EXISTS (
                SELECT 1 FROM control_evidence_item_checks ic
                WHERE (ic.workspace_id, ic.control_id, ic.item_id, ic.link_id)
                    = ({item_alias}.workspace_id, {item_alias}.control_id, {item_alias}.id, {link_alias}.id){item_link_before}
            )
            OR (
                NULLIF({definition_expr}->>'rule', '') IS NOT NULL
                AND (
                    EXISTS (
                        SELECT 1 FROM connector_check_records cr
                        WHERE (cr.workspace_id, cr.check_id) = ({link_alias}.workspace_id, {link_alias}.check_id)
                          AND (cr.rule_version = {definition_expr}->>'rule'
                               OR cr.rule_id = split_part({definition_expr}->>'rule', '@', 1))
                    )
                    OR EXISTS (
                        SELECT 1 FROM checks ch
                        WHERE (ch.workspace_id, ch.id) = ({link_alias}.workspace_id, {link_alias}.check_id)
                          AND (ch.rule = {definition_expr}->>'rule'
                               OR split_part(ch.rule, '@', 1) = split_part({definition_expr}->>'rule', '@', 1))
                    )
                )
            )
        )"
    )
}

/// SQL: the results of the control's own connector tests in the relation `own` (today's from
/// [`control_test_results`], a past day's from [`recorded_test_results`]) that the automated item
/// whose current definition is `definition_expr` reads: the test of its rule, or every test the
/// control names when the item names no rule. Any other item type reads none. Columns as
/// [`control_test_results`] gives them.
fn item_results_of(own: &str, definition_expr: &str) -> String {
    format!(
        "SELECT own.* FROM ({own}) own
         WHERE {definition_expr}->>'type' = 'automated'
           AND (NULLIF({definition_expr}->>'rule', '') IS NULL
                OR own.rule_id = split_part({definition_expr}->>'rule', '@', 1))"
    )
}

/// [`item_results_of`] today's results for item `item_alias`.
fn item_test_results_sql(item_alias: &str, definition_expr: &str) -> String {
    let own = control_test_results(
        &format!("{item_alias}.workspace_id"),
        &format!("{item_alias}.control_id"),
    );
    item_results_of(&own, definition_expr)
}

/// SQL scalar expression (`date`): the newest covering evidence date for item `item_alias` across
/// pinned documents (`control_evidence_item_documents`), approved records in force
/// (`control_evidence_item_records`), explicitly linked checks
/// (`control_evidence_item_checks`), and rule-matched checks (`control_evidence_links`) on the
/// control's current revision `control_revision_expr`, excluding `not_applicable` and tombstoned
/// checks. Read for today (`before` is `None`), an automated item is also covered by the
/// connector tests it reads ([`item_test_results_sql`]) whose result is complete: a pass or a
/// failure, never an insufficient result. A past day (a non-NULL `before`) reads the linked
/// records alone, unless the caller hands the tests' results of that day
/// ([`covering_evidence_recorded_sql`]).
///
/// Every reader of evidence-item coverage (control page, framework readiness, ISO 27001 SoA live
/// readiness, ISO 27001 ISMS traceability, and My work setup) calls this helper so coverage rules
/// cannot drift.
pub fn latest_covering_evidence_on_sql(
    item_alias: &str,
    definition_expr: &str,
    control_revision_expr: &str,
    before: Option<&str>,
) -> String {
    // Today's read: `before` is absent, or a cut-off that is NULL when no past day is asked for.
    let today = before.map_or_else(|| "TRUE".to_owned(), |cutoff| format!("{cutoff} IS NULL"));
    covering_evidence_sql(
        item_alias,
        definition_expr,
        control_revision_expr,
        before,
        &link_is_evidence("l", before),
        &tests_on_sql(
            definition_expr,
            &today,
            &item_test_results_sql(item_alias, definition_expr),
        ),
    )
}

/// [`latest_covering_evidence_on_sql`] on the past day that ends at `before`, with the results the
/// tests had then in the relation `recorded` (`evidence_schedule::OnDay::recorded_tests`): an
/// automated item is covered by its test then as it is today.
pub(crate) fn covering_evidence_recorded_sql(
    item_alias: &str,
    definition_expr: &str,
    control_revision_expr: &str,
    before: &str,
    recorded: &str,
) -> String {
    let own = recorded_test_results(
        &format!("{item_alias}.workspace_id"),
        &format!("{item_alias}.control_id"),
        recorded,
        OnDay {
            recorded_before: Some(before),
            ..OnDay::TODAY
        },
    );
    covering_evidence_sql(
        item_alias,
        definition_expr,
        control_revision_expr,
        Some(before),
        &link_is_evidence("l", Some(before)),
        &tests_on_sql(
            definition_expr,
            "TRUE",
            &item_results_of(&own, definition_expr),
        ),
    )
}

/// SQL condition: a test's `result` is complete, so it covers the item that reads the test.
const COVERING_RESULT: &str = "own.result IN ('passed', 'failed')";
/// SQL: the day of the test result `own`.
const RESULT_ON: &str = "(own.checked_at AT TIME ZONE 'UTC')::date";

/// SQL scalar expression (`date`): the newest day of `results`, the test results an automated item
/// reads while the condition `reads_tests` holds.
fn tests_on_sql(definition_expr: &str, reads_tests: &str, results: &str) -> String {
    format!(
        "CASE WHEN {reads_tests} AND {definition_expr}->>'type' = 'automated' THEN (
                SELECT max({RESULT_ON})
                FROM ({results}) own
                WHERE {COVERING_RESULT}
            ) END"
    )
}

/// The expression every reader above shares: `is_evidence` says whether the linked check `l` still is
/// evidence ([`evidence_links::link_is_evidence`]), and `tests_on` is the newest day of the test results the
/// item reads ([`tests_on_sql`]).
fn covering_evidence_sql(
    item_alias: &str,
    definition_expr: &str,
    control_revision_expr: &str,
    before: Option<&str>,
    is_evidence: &str,
    tests_on: &str,
) -> String {
    let applicable_pin = super::APPLICABLE_PIN;
    let standing_pin = super::standing_link("pin", before);
    let doc_before = before.map_or_else(String::new, |cutoff| {
        format!(
            "\n             AND ({cutoff} IS NULL OR (l.linked_at < {cutoff} AND pin.pinned_at < {cutoff}))"
        )
    });
    let covering_check = covering_check_sql(
        item_alias,
        definition_expr,
        control_revision_expr,
        "l",
        before,
    );
    format!(
        "GREATEST(
            (SELECT max(pin.evidence_on)
             FROM control_evidence_item_documents l
             JOIN control_document_pins pin ON (pin.workspace_id, pin.id) = (l.workspace_id, l.pin_id)
             WHERE (l.workspace_id, l.item_id) = ({item_alias}.workspace_id, {item_alias}.id){doc_before}
               AND {standing_pin} AND {applicable_pin}),
            (SELECT max((l.checked_at AT TIME ZONE 'UTC')::date)
             FROM control_evidence_links l
             WHERE {covering_check} AND {is_evidence}),
            {records_on},
            {tests_on}
        )",
        records_on = records::record_evidence_on_sql(item_alias, before),
    )
}

/// The shipped frameworks that ask for a statement of applicability. HDS certifies on top of ISO/IEC 27001.
pub const STATEMENT_FRAMEWORKS: [&str; 4] =
    ["iso-iec-27001", "iso-iec-27701", "iso-iec-42001", "fr-hds"];

/// SQL predicate: the workspace may owe a Statement of Applicability. It owes none while no active
/// framework may ask for one, as with SOC 2 alone. As in the setup checklist, a custom framework may
/// ask for it and a workspace that has chosen no framework yet is not judged. One that keeps a
/// statement already goes on. `before` is as in [`latest_covering_evidence_on_sql`].
fn statement_asked_sql(workspace: &str, before: Option<&str>) -> String {
    let frameworks = STATEMENT_FRAMEWORKS
        .map(|framework| format!("'{framework}'"))
        .join(", ");
    let recorded = recorded_before("activation.recorded_at", before);
    let created = recorded_before("statement.created_at", before);
    // An edition the workspace left asks for nothing since then; no day is kept for one the editor replaced.
    let left = recorded_before("COALESCE(pack.moved_at, 'infinity')", before);
    let active = format!(
        "SELECT 1 FROM framework_packs pack
              WHERE pack.workspace_id = {workspace} AND NOT (pack.superseded AND {left})
                AND (SELECT activation.active FROM framework_pack_activations activation
                     WHERE (activation.workspace_id, activation.pack_id) = (pack.workspace_id, pack.id)
                       AND {recorded}
                     ORDER BY activation.id DESC LIMIT 1)"
    );
    format!(
        "(NOT EXISTS ({active})
          OR EXISTS ({active} AND (pack.origin = 'custom' OR pack.framework IN ({frameworks})))
          OR EXISTS (SELECT 1 FROM iso27001_soa_versions statement
              WHERE statement.workspace_id = {workspace} AND {created}))"
    )
}

/// SQL condition: `column` was recorded before the cut-off, or no past day is asked for.
fn recorded_before(column: &str, before: Option<&str>) -> String {
    before.map_or_else(
        || "TRUE".to_owned(),
        |cutoff| format!("({cutoff} IS NULL OR {column} < {cutoff})"),
    )
}

/// SQL predicate: the program asks for the evidence item `item`. Every item is, except the
/// Statement of Applicability in a workspace that owes none ([`statement_asked_sql`]). An item
/// somebody changed or linked evidence to stays.
pub fn item_asked_sql(item: &str, before: Option<&str>) -> String {
    let statement = statement_asked_sql(&format!("{item}.workspace_id"), before);
    let revised = recorded_before("changed.revised_at", before);
    let linked = recorded_before("linked.linked_at", before);
    let links = ["documents", "checks", "records"]
        .map(|kind| {
            format!(
                "
          OR EXISTS (SELECT 1 FROM control_evidence_item_{kind} linked
              WHERE (linked.workspace_id, linked.item_id) = ({item}.workspace_id, {item}.id)
                AND {linked})"
            )
        })
        .concat();
    format!(
        "({item}.library_item_id IS DISTINCT FROM '{STATEMENT_ITEM}'
          OR {statement}
          OR EXISTS (SELECT 1 FROM control_evidence_item_revisions changed
              WHERE (changed.workspace_id, changed.item_id) = ({item}.workspace_id, {item}.id)
                AND changed.revision > 1 AND {revised}){links})"
    )
}

/// SQL predicate: a required active item of the control is missing or stale today, judged as
/// [`item_state_with_fallback`] judges it. `interval` is the control's own collection interval.
pub(super) fn required_item_lacking_sql(
    workspace: &str,
    control: &str,
    revision: &str,
    interval: &str,
) -> String {
    let latest_on = latest_covering_evidence_on_sql("i", "item_latest.definition", revision, None);
    let asked = item_asked_sql("i", None);
    let months: String = [
        EvidenceInterval::Monthly,
        EvidenceInterval::Quarterly,
        EvidenceInterval::HalfYearly,
        EvidenceInterval::Yearly,
    ]
    .into_iter()
    .map(|interval| format!(" WHEN '{}' THEN {}", interval.as_str(), interval.months()))
    .collect();
    format!(
        "EXISTS (
            SELECT 1 FROM control_evidence_items i
            CROSS JOIN LATERAL (
                SELECT r.definition, r.status FROM control_evidence_item_revisions r
                WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
                ORDER BY r.revision DESC LIMIT 1
            ) item_latest
            CROSS JOIN LATERAL (SELECT {latest_on} AS latest_on) covered
            WHERE (i.workspace_id, i.control_id) = ({workspace}, {control})
              AND item_latest.status = 'active' AND item_latest.definition->>'need' = 'required'
              AND {asked}
              AND (covered.latest_on IS NULL
                   OR (item_latest.definition->>'cadence' = 'periodic'
                       AND (covered.latest_on + make_interval(months =>
                               CASE COALESCE(item_latest.definition->>'interval', {interval}){months} END
                           ))::date < {TODAY_UTC}))
        )"
    )
}

/// SQL: items of the control `$2` in workspace `$1` with their current revision, newest
/// linked document and newest covering check. Alias `i` is the item.
fn item_query(filter: &str) -> String {
    item_select("", &format!("i.control_id = $2 AND {filter}"))
}

/// The item read every list shares: `columns` adds output columns, `filter` narrows the
/// workspace's (`$1`) items.
fn item_select(columns: &str, filter: &str) -> String {
    let current_rev = current_control_revision_join_sql("i", None);
    let covering_check =
        covering_check_sql("i", "latest.definition", "current_rev.revision", "l", None);
    let changed_control = super::document_pins::changed_control_revision("p");
    // The tests are read once, for their counts and for the newest day they cover.
    let latest_evidence_on = covering_evidence_sql(
        "i",
        "latest.definition",
        "current_rev.revision",
        None,
        &link_is_evidence("l", None),
        "own_tests.latest_on",
    );
    let not_reported = crate::custom_rules::check_not_reported(
        "l.workspace_id",
        "counted.check_id",
        "statement_timestamp()",
        None,
    );
    format!(
        "SELECT i.id::text AS id, i.library_item_id, latest.revision, latest.definition,
                to_jsonb(latest.status) AS status, latest.not_applicable_reason,
                {revised_by} AS revised_by, latest.revised_at,
                newest.document AS latest_document, linked.count AS document_count,
                {records} AS records,
                newest_check.linked_check AS latest_check, own_tests.worst AS test_result,
                linked_checks.count + own_tests.count AS check_count,
                linked_checks.failed_count + own_tests.failed_count AS failed_check_count,
                GREATEST(linked_checks.latest_failed_check_at, own_tests.latest_failed_at)
                    AS latest_failed_check_at,
                linked_checks.insufficient_count + own_tests.insufficient_count
                    AS insufficient_check_count,
                linked_checks.check_ids AS linked_check_ids,
                {latest_evidence_on} AS latest_evidence_on,
                control_interval.value AS control_interval,
                {TODAY_UTC} AS today{columns}
         FROM control_evidence_items i
         {current_rev}
         {CONTROL_INTERVAL_JOIN}
         CROSS JOIN LATERAL (
             SELECT r.revision, r.definition, r.status, r.not_applicable_reason,
                    r.revised_by_member_id, r.revised_at
             FROM control_evidence_item_revisions r
             WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest
         CROSS JOIN LATERAL (
             SELECT count(*) AS count FROM control_evidence_item_documents l
             JOIN control_document_pins p ON (p.workspace_id, p.id) = (l.workspace_id, l.pin_id)
             WHERE (l.workspace_id, l.item_id) = (i.workspace_id, i.id) AND p.removed_at IS NULL
         ) linked
         LEFT JOIN LATERAL (
             SELECT jsonb_strip_nulls(jsonb_build_object(
                        'pinId', p.id::text, 'documentId', p.document_id::text, 'title', d.title,
                        'version', p.document_version, 'evidenceOn', p.evidence_on,
                        'changedControlRevision', {changed_control},
                        'uploadedThrough', (SELECT token.name FROM api_tokens token
                                            WHERE (token.workspace_id, token.id) = (v.workspace_id, v.api_token_id))
                    )) AS document
             FROM control_evidence_item_documents l
             JOIN control_document_pins p ON (p.workspace_id, p.id) = (l.workspace_id, l.pin_id)
             JOIN evidence_documents d ON (d.workspace_id, d.id) = (p.workspace_id, p.document_id)
             JOIN evidence_document_versions v
               ON (v.workspace_id, v.document_id, v.version) = (p.workspace_id, p.document_id, p.document_version)
             WHERE (l.workspace_id, l.item_id) = (i.workspace_id, i.id) AND p.removed_at IS NULL
             ORDER BY p.evidence_on DESC, p.id DESC LIMIT 1
         ) newest ON TRUE
         CROSS JOIN LATERAL (
             SELECT count(DISTINCT counted.check_id) FILTER (WHERE counted.result <> 'not_applicable') AS count,
                    count(DISTINCT counted.check_id) FILTER (WHERE counted.result = 'failed') AS failed_count,
                    max(counted.checked_at) FILTER (WHERE counted.result = 'failed') AS latest_failed_check_at,
                    count(DISTINCT counted.check_id) FILTER (
                        WHERE counted.result = 'insufficient_evidence'
                           OR (counted.result = 'passed' AND ({not_reported}))
                    ) AS insufficient_count,
                    COALESCE(array_agg(DISTINCT l.check_id ORDER BY l.check_id), ARRAY[]::text[]) AS check_ids
             FROM control_evidence_links l
             {counted}
             WHERE {covering_check}
         ) linked_checks
         LEFT JOIN LATERAL (
             SELECT jsonb_strip_nulls(jsonb_build_object(
                        'linkId', l.id::text,
                        'checkId', l.check_id,
                        'checkTitle', l.check_title,
                        'result', counted.result,
                        'checkedAt', counted.checked_at,
                        'evidenceRevisionDigest', l.evidence_revision_digest,
                        'selfReported', (
                            SELECT receipt.evidence->'selfReported'
                            FROM review_evidence_receipts receipt
                            WHERE (receipt.workspace_id, receipt.check_id, receipt.evidence_revision_digest)
                                = (l.workspace_id, l.check_id, l.evidence_revision_digest)
                        )
                    )) AS linked_check
             FROM control_evidence_links l
             {counted}
             WHERE {covering_check}
             ORDER BY counted.checked_at DESC, l.id DESC LIMIT 1
         ) newest_check ON TRUE
         CROSS JOIN LATERAL (
             SELECT count(*) FILTER (WHERE own.counted) AS count,
                    count(*) FILTER (WHERE own.counted AND own.result = 'failed') AS failed_count,
                    max(own.checked_at) FILTER (WHERE own.counted AND own.result = 'failed')
                        AS latest_failed_at,
                    count(*) FILTER (WHERE own.counted AND own.result = 'insufficient_evidence')
                        AS insufficient_count,
                    (array_agg(jsonb_build_object(
                        'checkId', own.check_id, 'checkTitle', own.title,
                        'result', own.result, 'checkedAt', own.checked_at
                     ) ORDER BY CASE own.result WHEN 'failed' THEN 0
                                                WHEN 'insufficient_evidence' THEN 1 ELSE 2 END,
                                own.checked_at DESC, own.check_id) FILTER (WHERE own.counted))[1] AS worst,
                    max({RESULT_ON}) FILTER (WHERE {COVERING_RESULT}) AS latest_on
             FROM (SELECT own.*, latest.status = 'active' AND NOT EXISTS (
                              SELECT 1 FROM control_evidence_links l
                              {counted}
                              WHERE {covering_check} AND {already_said}
                          ) AS counted
                   FROM ({own_tests}) own) own
         ) own_tests
         WHERE i.workspace_id = $1 AND {filter}",
        records = records::linked_records_sql("i"),
        counted = counted_link_join("l", None),
        revised_by = person_sql!("i.workspace_id", "latest.revised_by_member_id"),
        own_tests = item_test_results_sql("i", "latest.definition"),
        already_said = already_said("own", "counted"),
    )
}

async fn read_item(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    item_id: i64,
    due_soon_days: Option<u16>,
) -> Result<EvidenceItem, AppError> {
    sqlx::query_as::<_, ItemRow>(sqlx::AssertSqlSafe(&(item_query("i.id = $3"))[..]))
        .bind(&member.workspace_id)
        .bind(control_id)
        .bind(item_id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .map(|row| row.into_item(due_soon_days))
        .ok_or_else(not_found)
}

/// An item adopted from a shipped item, with the control that holds it.
pub(crate) struct AdoptedItem {
    pub item: EvidenceItem,
    pub control_id: String,
    pub control_title: String,
    /// False when the control's current revision marks it excluded.
    pub control_applicable: bool,
}

#[derive(FromRow)]
struct AdoptedItemRow {
    #[sqlx(flatten)]
    item: ItemRow,
    control_id: String,
    control_title: String,
    control_applicable: bool,
}

/// Every item of the workspace's controls still in use that was adopted from one of the
/// shipped items `library_ids`, in the order they were added. Retired items and items of
/// retired controls are left out.
pub(crate) async fn adopted_from_library(
    connection: &mut PgConnection,
    workspace_id: &str,
    library_ids: &[String],
    due_soon_days: Option<u16>,
) -> Result<Vec<AdoptedItem>, AppError> {
    let control = "SELECT {value} FROM program_controls c
                   LEFT JOIN program_control_revisions r
                     ON (r.workspace_id, r.control_id, r.revision)
                      = (c.workspace_id, c.id, current_rev.revision)
                   WHERE (c.workspace_id, c.id) = (i.workspace_id, i.control_id)";
    let columns = format!(
        ", i.control_id::text AS control_id, ({}) AS control_title, ({}) AS control_applicable",
        control.replace("{value}", "COALESCE(r.definition->>'title', c.title)"),
        control.replace(
            "{value}",
            "COALESCE(r.definition->>'applicability', c.applicability::text) = 'applicable'"
        ),
    );
    let rows = sqlx::query_as::<_, AdoptedItemRow>(sqlx::AssertSqlSafe(item_select(
        &columns,
        "i.library_item_id = ANY($2) AND latest.status <> 'retired'
         AND EXISTS (SELECT 1 FROM program_controls c
                     WHERE (c.workspace_id, c.id) = (i.workspace_id, i.control_id)
                       AND c.retired_at IS NULL)
         ORDER BY i.id",
    )))
    .bind(workspace_id)
    .bind(library_ids)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|row| AdoptedItem {
            item: row.item.into_item(due_soon_days),
            control_id: row.control_id,
            control_title: row.control_title,
            control_applicable: row.control_applicable,
        })
        .collect())
}

pub(crate) fn due_soon_days(window: Option<Extension<DueSoonWindow>>) -> Option<u16> {
    window.map(|Extension(window)| window.days())
}

/// Records a new item at revision 1. `library` names the shipped item and set version it comes
/// from. Returns `None` when the member already used the request ID.
async fn insert_item(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    library: Option<(&str, i32)>,
    definition: &EvidenceItemDefinition,
    request_id: &str,
) -> Result<Option<i64>, AppError> {
    let Some(item) = sqlx::query_scalar::<_, i64>(
        "INSERT INTO control_evidence_items
            (workspace_id, control_id, library_item_id, library_version, library_definition,
             created_by_member_id, request_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(library.map(|(id, _)| id))
    .bind(library.map(|(_, version)| version))
    .bind(library.map(|_| DbJson(definition)))
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_input)?
    else {
        return Ok(None);
    };
    insert_revision(
        connection,
        member,
        &NewRevision {
            item,
            revision: 1,
            definition,
            status: EvidenceItemStatus::Active,
            reason: None,
            library_version: library.map(|(_, version)| version),
            request_id,
        },
    )
    .await?;
    Ok(Some(item))
}

/// One revision to record: the item, its number, what it asks for and its status.
struct NewRevision<'a> {
    item: i64,
    revision: i32,
    definition: &'a EvidenceItemDefinition,
    status: EvidenceItemStatus,
    reason: Option<&'a str>,
    /// The shipped item set version a library change was taken from.
    library_version: Option<i32>,
    request_id: &'a str,
}

/// Records the revision. A request ID the member already used for another revision or item
/// answers `request_id_reused`, as every other writer answers it.
async fn insert_revision(
    connection: &mut PgConnection,
    member: &Member,
    revision: &NewRevision<'_>,
) -> Result<(), AppError> {
    let inserted = sqlx::query(
        "INSERT INTO control_evidence_item_revisions
            (workspace_id, item_id, revision, definition, status, not_applicable_reason,
             revised_by_member_id, request_id, library_version)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (workspace_id, revised_by_member_id, request_id) DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(revision.item)
    .bind(revision.revision)
    .bind(DbJson(revision.definition))
    .bind(revision.status.as_str())
    .bind(revision.reason)
    .bind(&member.member_id)
    .bind(revision.request_id)
    .bind(revision.library_version)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    if inserted.rows_affected() == 0 {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    Ok(())
}

/// Attaches the shipped items of starter entry `entry` to a control created from it. Each item
/// keeps its shipped ID, the set version and the definition it was attached from.
pub(crate) async fn attach_shipped(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    entry: &str,
    request_prefix: &str,
) -> Result<(), AppError> {
    let set = shipped::shipped()?;
    for (position, item) in set.of_entry(entry).enumerate() {
        insert_item(
            connection,
            member,
            control_id,
            Some((&item.id, set.version)),
            &item.definition(),
            &format!("{request_prefix}:item:{position}"),
        )
        .await?
        .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
    }
    records::match_templates(connection, member, MatchScope::Control(control_id)).await
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceItemPageQuery {
    /// Use nextAfter from the preceding page.
    after: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceItemPage {
    access: Member,
    /// Active and not applicable items, in the order they were added. Retired items stay in
    /// each item's history only.
    items: Vec<EvidenceItem>,
    #[schema(required = true)]
    next_after: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct EvidenceItemResponse {
    access: Member,
    item: EvidenceItem,
}

#[utoipa::path(
    get, path = "/api/controls/{id}/evidence-items", operation_id = "listControlEvidenceItems",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("after" = Option<String>, Query, description = "Use nextAfter from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 evidence items of the control with their state, in the order they were added", body = EvidenceItemPage),
        (status = 400, description = "Invalid control ID or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Items could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    query: Result<Query<EvidenceItemPageQuery>, QueryRejection>,
) -> Result<Json<EvidenceItemPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let after = query.after.as_deref().map(positive_id).transpose()?;
    require_control(&mut tx, &member, id, false).await?;
    let rows = sqlx::query_as::<_, ItemRow>(sqlx::AssertSqlSafe(format!(
        "{} ORDER BY i.id LIMIT $4",
        item_query(&format!(
            "latest.status <> 'retired' AND ($3::bigint IS NULL OR i.id > $3) AND {}",
            item_asked_sql("i", None)
        ))
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(after)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let days = due_soon_days(window);
    let mut items: Vec<EvidenceItem> = rows.into_iter().map(|row| row.into_item(days)).collect();
    let next_after = if items.len() > PAGE_SIZE {
        items.truncate(PAGE_SIZE);
        items.last().map(|item| item.id.clone())
    } else {
        None
    };
    Ok(Json(EvidenceItemPage {
        access: member,
        items,
        next_after,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AddEvidenceItem {
    #[serde(flatten)]
    binding: WriteBinding,
    #[serde(flatten)]
    definition: EvidenceItemDefinition,
}

#[utoipa::path(
    post, path = "/api/controls/{id}/evidence-items", operation_id = "addControlEvidenceItem",
    params(("id" = String, Path, description = "Control ID")), request_body = AddEvidenceItem,
    responses(
        (status = 200, description = "The item already added for this request ID", body = EvidenceItemResponse),
        (status = 201, description = "Item added to the control at revision 1", body = EvidenceItemResponse),
        (status = 400, description = "Invalid input or an unknown automated test", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID reused for a different item", body = ApiError),
        (status = 500, description = "The item could not be recorded", body = ApiError)
    )
)]
pub async fn add(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<AddEvidenceItem>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceItemResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    let definition = input.definition.normalized()?;
    definition.require_known_rule()?;
    require_control(&mut tx, &member, id, true).await?;
    require_own_control(&mut tx, &member, id).await?;
    let request_id = &input.binding.request_id;
    let existing_for_request = sqlx::query_as::<_, (i64, i64, DbJson<EvidenceItemDefinition>)>(
        "SELECT i.id, i.control_id, r.definition FROM control_evidence_items i
         JOIN control_evidence_item_revisions r
           ON (r.workspace_id, r.item_id, r.revision) = (i.workspace_id, i.id, 1)
         WHERE i.workspace_id = $1 AND i.created_by_member_id = $2 AND i.request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (status, item) = if let Some(recorded) = existing_for_request {
        if recorded.1 != id || recorded.2.0 != definition {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, recorded.0)
    } else {
        require_not_retired(&mut tx, &member, id).await?;
        let Some(item) = insert_item(&mut tx, &member, id, None, &definition, request_id).await?
        else {
            return Err(conflict(ErrorCode::RequestIdReused));
        };
        (StatusCode::CREATED, item)
    };
    let item = read_item(&mut tx, &member, id, item, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(EvidenceItemResponse {
            access: member,
            item,
        }),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReviseEvidenceItem {
    #[serde(flatten)]
    binding: WriteBinding,
    expected_revision: i32,
    status: EvidenceItemStatus,
    /// Required when the status is not applicable, and refused otherwise.
    #[serde(default)]
    not_applicable_reason: Option<String>,
    #[serde(flatten)]
    definition: EvidenceItemDefinition,
}

#[derive(Clone, Copy, Debug)]
pub struct ItemPath {
    id: i64,
    item: i64,
}

fn item_path(
    path: Result<Path<(String, String)>, axum::extract::rejection::PathRejection>,
) -> Result<ItemPath, AppError> {
    let Path((id, item)) = path.map_err(|_| not_found())?;
    Ok(ItemPath {
        id: positive_id(&id)?,
        item: positive_id(&item)?,
    })
}

/// Locks an item of the control and returns its current revision and whether it is retired.
async fn lock_item(
    connection: &mut PgConnection,
    member: &Member,
    path: ItemPath,
) -> Result<(i32, EvidenceItemStatus), AppError> {
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM control_evidence_items
         WHERE workspace_id = $1 AND control_id = $2 AND id = $3 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(path.id)
    .bind(path.item)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let (revision, DbJson(status)) = sqlx::query_as::<_, (i32, DbJson<EvidenceItemStatus>)>(
        "SELECT revision, to_jsonb(status) FROM control_evidence_item_revisions
         WHERE workspace_id = $1 AND item_id = $2 ORDER BY revision DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(path.item)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok((revision, status))
}

#[utoipa::path(
    post, path = "/api/controls/{id}/evidence-items/{item}/revisions",
    operation_id = "reviseControlEvidenceItem",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("item" = String, Path, description = "Evidence item ID")
    ),
    request_body = ReviseEvidenceItem,
    responses(
        (status = 200, description = "The revision already recorded for this request ID", body = EvidenceItemResponse),
        (status = 201, description = "New item revision recorded; earlier revisions stay as history", body = EvidenceItemResponse),
        (status = 400, description = "Invalid input, not applicable without a reason, or an unknown automated test", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control or item unavailable in this scope", body = ApiError),
        (status = 409, description = "The item changed since it was read, was retired, or the request ID was reused", body = ApiError),
        (status = 500, description = "The revision could not be recorded", body = ApiError)
    )
)]
pub async fn revise(
    State(state): State<AppState>,
    path: Result<Path<(String, String)>, axum::extract::rejection::PathRejection>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<ReviseEvidenceItem>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceItemResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let path = item_path(path)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    let definition = input.definition.normalized()?;
    definition.require_known_rule()?;
    let reason = input
        .not_applicable_reason
        .as_deref()
        .map(|reason| text(reason, TEXT_MAX))
        .transpose()?;
    if input.expected_revision < 1
        || (input.status == EvidenceItemStatus::NotApplicable) != reason.is_some()
    {
        return Err(invalid());
    }
    require_control(&mut tx, &member, path.id, true).await?;
    require_own_control(&mut tx, &member, path.id).await?;
    let (current, status) = lock_item(&mut tx, &member, path).await?;
    let request_id = &input.binding.request_id;
    let recorded = sqlx::query_as::<
        _,
        (
            i64,
            i32,
            DbJson<EvidenceItemDefinition>,
            DbJson<EvidenceItemStatus>,
            Option<String>,
        ),
    >(
        "SELECT item_id, revision, definition, to_jsonb(status), not_applicable_reason
         FROM control_evidence_item_revisions
         WHERE workspace_id = $1 AND revised_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((item, revision, DbJson(saved), DbJson(saved_status), saved_reason)) = recorded {
        if item != path.item
            || input.expected_revision.checked_add(1) != Some(revision)
            || saved != definition
            || saved_status != input.status
            || saved_reason != reason
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let item = read_item(&mut tx, &member, path.id, path.item, due_soon_days(window)).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(EvidenceItemResponse {
                access: member,
                item,
            }),
        ));
    }
    require_not_retired(&mut tx, &member, path.id).await?;
    if status == EvidenceItemStatus::Retired {
        return Err(conflict(ErrorCode::EvidenceItemRetired));
    }
    if current != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let revision = current
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
    insert_revision(
        &mut tx,
        &member,
        &NewRevision {
            item: path.item,
            revision,
            definition: &definition,
            status: input.status,
            reason: reason.as_deref(),
            library_version: None,
            request_id,
        },
    )
    .await?;
    let item = read_item(&mut tx, &member, path.id, path.item, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(EvidenceItemResponse {
            access: member,
            item,
        }),
    ))
}

/// One recorded revision of an item.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceItemRevision {
    revision: i32,
    #[sqlx(json)]
    definition: EvidenceItemDefinition,
    #[sqlx(json)]
    status: EvidenceItemStatus,
    #[schema(required = true)]
    not_applicable_reason: Option<String>,
    #[sqlx(json)]
    revised_by: PersonRef,
    revised_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceItemRevisionPage {
    access: Member,
    revisions: Vec<EvidenceItemRevision>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceItemRevisionQuery {
    /// Use nextBefore from the preceding page.
    before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/controls/{id}/evidence-items/{item}/revisions",
    operation_id = "listControlEvidenceItemRevisions",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("item" = String, Path, description = "Evidence item ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 revisions of the item, newest first, retired ones included", body = EvidenceItemRevisionPage),
        (status = 400, description = "Invalid ID or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control or item unavailable in this scope", body = ApiError),
        (status = 500, description = "Revisions could not be read", body = ApiError)
    )
)]
pub async fn revisions(
    State(state): State<AppState>,
    path: Result<Path<(String, String)>, axum::extract::rejection::PathRejection>,
    headers: HeaderMap,
    query: Result<Query<EvidenceItemRevisionQuery>, QueryRejection>,
) -> Result<Json<EvidenceItemRevisionPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let path = item_path(path)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query
        .before
        .as_deref()
        .map(|value| i32::try_from(positive_id(value)?).map_err(|_| invalid()))
        .transpose()?;
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM control_evidence_items WHERE workspace_id = $1 AND control_id = $2 AND id = $3",
    )
    .bind(&member.workspace_id)
    .bind(path.id)
    .bind(path.item)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let mut revisions = sqlx::query_as::<_, EvidenceItemRevision>(concat!(
        "SELECT r.revision, r.definition, to_jsonb(r.status) AS status, r.not_applicable_reason, ",
        person_sql!("r.workspace_id", "r.revised_by_member_id"),
        " AS revised_by, r.revised_at
         FROM control_evidence_item_revisions r
         WHERE r.workspace_id = $1 AND r.item_id = $2 AND ($3::integer IS NULL OR r.revision < $3)
         ORDER BY r.revision DESC LIMIT $4"
    ))
    .bind(&member.workspace_id)
    .bind(path.item)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let next_before = if revisions.len() > PAGE_SIZE {
        revisions.truncate(PAGE_SIZE);
        revisions
            .last()
            .map(|revision| revision.revision.to_string())
    } else {
        None
    };
    Ok(Json(EvidenceItemRevisionPage {
        access: member,
        revisions,
        next_before,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkItemDocument {
    #[serde(flatten)]
    binding: WriteBinding,
    document_id: String,
    version: i32,
    /// The date or period end the document is evidence for.
    evidence_on: NaiveDate,
}

#[utoipa::path(
    post, path = "/api/controls/{id}/evidence-items/{item}/documents",
    operation_id = "linkControlEvidenceItemDocument",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("item" = String, Path, description = "Evidence item ID")
    ),
    request_body = LinkItemDocument,
    responses(
        (status = 200, description = "The link already recorded for this request ID, also when the document was unlinked since (send a new request ID to link it again), or for this attached version", body = EvidenceItemResponse),
        (status = 201, description = "The exact document version linked to the item: the version already attached to the control's current revision for that date, or a new attachment", body = EvidenceItemResponse),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control, item or document version unavailable in this scope", body = ApiError),
        (status = 409, description = "The item was retired or the request ID was reused", body = ApiError),
        (status = 422, description = "The evidence date is later than the upload (evidence_date_after_upload)", body = ApiError),
        (status = 500, description = "The link could not be recorded", body = ApiError)
    )
)]
pub async fn link_document(
    State(state): State<AppState>,
    path: Result<Path<(String, String)>, axum::extract::rejection::PathRejection>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<LinkItemDocument>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceItemResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let path = item_path(path)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    let document = positive_id(&input.document_id)?;
    if input.version < 1 || !(1..=9999).contains(&input.evidence_on.year()) {
        return Err(invalid());
    }
    require_control(&mut tx, &member, path.id, true).await?;
    require_own_control(&mut tx, &member, path.id).await?;
    let (_, status) = lock_item(&mut tx, &member, path).await?;
    let request_id = &input.binding.request_id;
    let recorded = sqlx::query_as::<_, (i64, i64, i32, NaiveDate, Option<i64>)>(
        "SELECT p.control_id, p.document_id, p.document_version, p.evidence_on, l.item_id
         FROM control_document_pins p
         LEFT JOIN control_evidence_item_documents l ON (l.workspace_id, l.pin_id) = (p.workspace_id, p.id)
         WHERE p.workspace_id = $1 AND p.id IN (
             SELECT id FROM control_document_pins
             WHERE workspace_id = $1 AND pinned_by_member_id = $2 AND request_id = $3
             UNION
             SELECT pin_id FROM control_evidence_item_documents
             WHERE workspace_id = $1 AND linked_by_member_id = $2 AND request_id = $3
         )
         ORDER BY (l.linked_by_member_id, l.request_id) IS NOT DISTINCT FROM ($2, $3) DESC, l.linked_at
         LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some(recorded) = recorded {
        if recorded
            != (
                path.id,
                document,
                input.version,
                input.evidence_on,
                Some(path.item),
            )
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let item = read_item(&mut tx, &member, path.id, path.item, due_soon_days(window)).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(EvidenceItemResponse {
                access: member,
                item,
            }),
        ));
    }
    require_not_retired(&mut tx, &member, path.id).await?;
    if status == EvidenceItemStatus::Retired {
        return Err(conflict(ErrorCode::EvidenceItemRetired));
    }
    let revision = current_revision(&mut tx, &member, path.id).await?;
    let attached = document_pins::attached(
        &mut tx,
        &member,
        (path.id, revision),
        (document, input.version),
        input.evidence_on,
    )
    .await?;
    let pin = if let Some(pin) = attached {
        pin
    } else {
        document_pins::insert_pin(
            &mut tx,
            &member,
            (path.id, revision),
            (document, input.version),
            input.evidence_on,
            request_id,
            None,
        )
        .await?
    };
    let linked = sqlx::query(
        "INSERT INTO control_evidence_item_documents
            (workspace_id, item_id, control_id, pin_id, document_id, document_version, content_digest,
             linked_by_member_id, request_id)
         SELECT p.workspace_id, $2, p.control_id, p.id, p.document_id, p.document_version,
                p.content_digest, $4, $5
         FROM control_document_pins p WHERE (p.workspace_id, p.id) = ($1, $3)
         ON CONFLICT (workspace_id, item_id, pin_id) DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(path.item)
    .bind(pin)
    .bind(&member.member_id)
    .bind(request_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?
    .rows_affected()
        > 0;
    if linked && attached.is_some() {
        record_activity(
            &mut tx,
            &member,
            path.id,
            revision,
            ControlActivity::EvidenceAttached,
        )
        .await?;
    }
    let item = read_item(&mut tx, &member, path.id, path.item, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        if linked {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(EvidenceItemResponse {
            access: member,
            item,
        }),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkItemCheck {
    #[serde(flatten)]
    binding: WriteBinding,
    check_id: String,
    evidence_revision_digest: String,
}

#[utoipa::path(
    post, path = "/api/controls/{id}/evidence-items/{item}/checks",
    operation_id = "linkControlEvidenceItemCheck",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("item" = String, Path, description = "Evidence item ID")
    ),
    request_body = LinkItemCheck,
    responses(
        (status = 200, description = "The link already recorded for this request ID or check revision", body = EvidenceItemResponse),
        (status = 201, description = "The exact check revision pinned to the control's current revision and linked to the item", body = EvidenceItemResponse),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control, item or check unavailable in this scope", body = ApiError),
        (status = 409, description = "The item was retired, the check is not applicable, its revision changed or was tombstoned, or the request ID was reused", body = ApiError),
        (status = 500, description = "The link could not be recorded", body = ApiError)
    )
)]
pub async fn link_check(
    State(state): State<AppState>,
    path: Result<Path<(String, String)>, axum::extract::rejection::PathRejection>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<LinkItemCheck>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceItemResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let path = item_path(path)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    if input.check_id.is_empty()
        || input.check_id.len() > 256
        || input.check_id.contains('\0')
        || !check_review::valid_revision(&input.evidence_revision_digest)
    {
        return Err(invalid());
    }
    require_control(&mut tx, &member, path.id, true).await?;
    require_own_control(&mut tx, &member, path.id).await?;
    let (_, status) = lock_item(&mut tx, &member, path).await?;
    let request_id = &input.binding.request_id;
    let recorded = sqlx::query_as::<_, (i64, i64, String, String)>(
        "SELECT ic.control_id, ic.item_id, l.check_id, l.evidence_revision_digest
         FROM control_evidence_item_checks ic
         JOIN control_evidence_links l
           ON (l.workspace_id, l.control_id, l.id) = (ic.workspace_id, ic.control_id, ic.link_id)
         WHERE ic.workspace_id = $1 AND ic.linked_by_member_id = $2 AND ic.request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some(recorded) = recorded {
        if recorded.0 != path.id
            || recorded.1 != path.item
            || recorded.2 != input.check_id
            || recorded.3 != input.evidence_revision_digest
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let item = read_item(&mut tx, &member, path.id, path.item, due_soon_days(window)).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(EvidenceItemResponse {
                access: member,
                item,
            }),
        ));
    }
    require_not_retired(&mut tx, &member, path.id).await?;
    if status == EvidenceItemStatus::Retired {
        return Err(conflict(ErrorCode::EvidenceItemRetired));
    }
    let revision = current_revision(&mut tx, &member, path.id).await?;
    let (link_id, _) = evidence_links::ensure_link(
        &state,
        &mut tx,
        &member,
        path.id,
        revision,
        &input.check_id,
        &input.evidence_revision_digest,
        true,
    )
    .await?;
    let already_linked: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM control_evidence_item_checks
            WHERE workspace_id = $1 AND item_id = $2 AND link_id = $3
        )",
    )
    .bind(&member.workspace_id)
    .bind(path.item)
    .bind(link_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let status_code = if already_linked {
        StatusCode::OK
    } else {
        sqlx::query(
            "INSERT INTO control_evidence_item_checks
                (workspace_id, item_id, control_id, link_id, linked_by_member_id, request_id)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&member.workspace_id)
        .bind(path.item)
        .bind(path.id)
        .bind(link_id)
        .bind(&member.member_id)
        .bind(request_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        StatusCode::CREATED
    };
    let item = read_item(&mut tx, &member, path.id, path.item, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status_code,
        Json(EvidenceItemResponse {
            access: member,
            item,
        }),
    ))
}

/// How a shipped item differs from what the control holds.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceItemChangeKind {
    /// The control's starter entry ships this item and the control does not hold it.
    Added,
    /// A newer item set changed an item the control holds.
    Changed,
}

/// One difference between the shipped item set and an adopted control's items.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceItemLibraryChange {
    library_item_id: String,
    change: EvidenceItemChangeKind,
    /// The control's item a change applies to; absent for an added item.
    #[schema(required = true)]
    item_id: Option<String>,
    /// The item as the current set ships it.
    shipped: EvidenceItemDefinition,
    /// The shipped definition the item was attached from; absent for an added item.
    #[schema(required = true)]
    adopted: Option<EvidenceItemDefinition>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceItemLibraryChanges {
    access: Member,
    /// The shipped item set version the changes come from.
    version: i32,
    changes: Vec<EvidenceItemLibraryChange>,
}

#[derive(FromRow)]
struct AttachedRow {
    id: i64,
    library_item_id: String,
    library_version: i32,
    library_definition: DbJson<EvidenceItemDefinition>,
    /// The item's newest revision retires it.
    retired: bool,
    /// The program asks for the item ([`item_asked_sql`]).
    asked: bool,
}

/// What the shipped item set would add to or change on a control adopted from a starter entry.
/// Nothing for a control that did not come from the library, and nothing for an item the
/// control retired or the program does not ask for. Reads only.
async fn library_changes(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
) -> Result<Vec<EvidenceItemLibraryChange>, AppError> {
    let entry = sqlx::query_scalar::<_, String>(
        "SELECT library_entry_id FROM control_adoption_entries
         WHERE workspace_id = $1 AND control_id = $2 AND library_entry_id IS NOT NULL
         ORDER BY id LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(control_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(entry) = entry else {
        return Ok(Vec::new());
    };
    let owes_statement: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {}",
        statement_asked_sql("$1", None)
    )))
    .bind(&member.workspace_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let attached = sqlx::query_as::<_, AttachedRow>(sqlx::AssertSqlSafe(format!(
        "SELECT i.id, i.library_item_id, i.library_version, i.library_definition,
                latest.status = 'retired' AS retired, {asked} AS asked
         FROM control_evidence_items i
         CROSS JOIN LATERAL (
             SELECT r.status FROM control_evidence_item_revisions r
             WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest
         WHERE i.workspace_id = $1 AND i.control_id = $2 AND i.library_item_id IS NOT NULL",
        asked = item_asked_sql("i", None),
    )))
    .bind(&member.workspace_id)
    .bind(control_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let set = shipped::shipped()?;
    let mut changes = Vec::new();
    for item in set.of_entry(&entry) {
        let shipped = item.definition();
        match attached.iter().find(|row| row.library_item_id == item.id) {
            // A retired item left the control; a newer set neither brings it back nor changes it.
            Some(row) if row.retired || !row.asked => {}
            None if item.id == STATEMENT_ITEM && !owes_statement => {}
            None => changes.push(EvidenceItemLibraryChange {
                library_item_id: item.id.clone(),
                change: EvidenceItemChangeKind::Added,
                item_id: None,
                shipped,
                adopted: None,
            }),
            Some(row)
                if set.version > row.library_version && row.library_definition.0 != shipped =>
            {
                changes.push(EvidenceItemLibraryChange {
                    library_item_id: item.id.clone(),
                    change: EvidenceItemChangeKind::Changed,
                    item_id: Some(row.id.to_string()),
                    shipped,
                    adopted: Some(row.library_definition.0.clone()),
                });
            }
            Some(_) => {}
        }
    }
    Ok(changes)
}

#[utoipa::path(
    get, path = "/api/controls/{id}/evidence-items/library-changes",
    operation_id = "readControlEvidenceItemLibraryChanges",
    params(("id" = String, Path, description = "Control ID")),
    responses(
        (status = 200, description = "Shipped evidence items of the control's starter entry that the control does not hold, and items a newer set changed; empty for a control that did not come from the library", body = EvidenceItemLibraryChanges),
        (status = 400, description = "Invalid control ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "The changes could not be read", body = ApiError)
    )
)]
pub async fn read_library_changes(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<EvidenceItemLibraryChanges>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    require_control(&mut tx, &member, id, false).await?;
    let changes = library_changes(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(EvidenceItemLibraryChanges {
        access: member,
        version: shipped::shipped()?.version,
        changes,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApplyEvidenceItemLibraryChanges {
    #[serde(flatten)]
    binding: WriteBinding,
    /// The item set version the operator read the changes from.
    version: i32,
    /// Offered shipped items to take: an added one is attached, a changed one gets the shipped
    /// text as a new revision. Every other offered change stays offered.
    library_item_ids: Vec<String>,
}

#[utoipa::path(
    post, path = "/api/controls/{id}/evidence-items/library-changes",
    operation_id = "applyControlEvidenceItemLibraryChanges",
    params(("id" = String, Path, description = "Control ID")),
    request_body = ApplyEvidenceItemLibraryChanges,
    responses(
        (status = 200, description = "The same request again: the changes still offered", body = EvidenceItemLibraryChanges),
        (status = 201, description = "Chosen items attached or revised; the changes still offered", body = EvidenceItemLibraryChanges),
        (status = 400, description = "Invalid input, an empty choice, or an item the changes do not offer", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 409, description = "The item set changed since it was read, or the request ID was reused", body = ApiError),
        (status = 500, description = "The changes could not be recorded", body = ApiError)
    )
)]
pub async fn apply_library_changes(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ApplyEvidenceItemLibraryChanges>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceItemLibraryChanges>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    input.library_item_ids.sort();
    if input.library_item_ids.is_empty()
        || input
            .library_item_ids
            .windows(2)
            .any(|pair| pair[0] == pair[1])
    {
        return Err(invalid());
    }
    require_control(&mut tx, &member, id, true).await?;
    require_own_control(&mut tx, &member, id).await?;
    let set = shipped::shipped()?;
    let request_id = &input.binding.request_id;
    let replayed = sqlx::query_as::<_, (i64, Option<String>, Option<i32>)>(
        "SELECT i.control_id, i.library_item_id, r.library_version
         FROM control_evidence_item_revisions r
         JOIN control_evidence_items i ON (i.workspace_id, i.id) = (r.workspace_id, r.item_id)
         WHERE r.workspace_id = $1 AND r.revised_by_member_id = $2
           AND left(r.request_id, length($3)) = $3
           AND substr(r.request_id, length($3) + 1) ~ '^[0-9]+$'
         ORDER BY i.library_item_id COLLATE \"C\"",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(format!("{request_id}:"))
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if !replayed.is_empty() {
        let same = replayed.len() == input.library_item_ids.len()
            && replayed.iter().zip(&input.library_item_ids).all(
                |((control, item, version), chosen)| {
                    *control == id
                        && item.as_ref() == Some(chosen)
                        && *version == Some(input.version)
                },
            );
        if !same {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let changes = library_changes(&mut tx, &member, id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(EvidenceItemLibraryChanges {
                access: member,
                version: set.version,
                changes,
            }),
        ));
    }
    require_not_retired(&mut tx, &member, id).await?;
    if input.version != set.version {
        return Err(conflict(ErrorCode::LibraryChanged));
    }
    let offered = library_changes(&mut tx, &member, id).await?;
    let chosen: Vec<&EvidenceItemLibraryChange> = input
        .library_item_ids
        .iter()
        .map(|chosen| {
            offered
                .iter()
                .find(|change| &change.library_item_id == chosen)
                .ok_or_else(invalid)
        })
        .collect::<Result<_, _>>()?;
    for (position, change) in chosen.into_iter().enumerate() {
        let item_request = format!("{request_id}:{position}");
        match (&change.change, &change.item_id) {
            (EvidenceItemChangeKind::Added, _) => {
                insert_item(
                    &mut tx,
                    &member,
                    id,
                    Some((&change.library_item_id, set.version)),
                    &change.shipped,
                    &item_request,
                )
                .await?
                .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
            }
            (EvidenceItemChangeKind::Changed, Some(item)) => {
                let item = positive_id(item)?;
                let (current, status) = lock_item(&mut tx, &member, ItemPath { id, item }).await?;
                if status == EvidenceItemStatus::Retired {
                    return Err(conflict(ErrorCode::EvidenceItemRetired));
                }
                let reason = sqlx::query_scalar::<_, Option<String>>(
                    "SELECT not_applicable_reason FROM control_evidence_item_revisions
                     WHERE (workspace_id, item_id, revision) = ($1, $2, $3)",
                )
                .bind(&member.workspace_id)
                .bind(item)
                .bind(current)
                .fetch_one(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?;
                let revision = current
                    .checked_add(1)
                    .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
                insert_revision(
                    &mut tx,
                    &member,
                    &NewRevision {
                        item,
                        revision,
                        definition: &change.shipped,
                        status,
                        reason: reason.as_deref(),
                        library_version: Some(set.version),
                        request_id: &item_request,
                    },
                )
                .await?;
                sqlx::query(
                    "UPDATE control_evidence_items SET library_version = $3, library_definition = $4
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(&member.workspace_id)
                .bind(item)
                .bind(set.version)
                .bind(DbJson(&change.shipped))
                .execute(&mut *tx)
                .await
                .map_err(errors::database_input)?;
            }
            (EvidenceItemChangeKind::Changed, None) => return Err(invalid()),
        }
    }
    records::match_templates(&mut tx, &member, MatchScope::Control(id)).await?;
    let changes = library_changes(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(EvidenceItemLibraryChanges {
            access: member,
            version: set.version,
            changes,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn periodic(interval: Option<EvidenceInterval>) -> EvidenceItemDefinition {
        EvidenceItemDefinition {
            name: "Completed access review".into(),
            description: "The dated review with sign-off.".into(),
            item_type: EvidenceItemType::Recurring,
            cadence: EvidenceItemCadence::Periodic,
            interval,
            providing_role: "IT".into(),
            need: EvidenceItemNeed::Required,
            required_when: None,
            rule: None,
        }
    }

    #[test]
    fn fields_an_item_does_not_use_are_refused() {
        let mut with_rule = periodic(None);
        with_rule.rule = Some("github.change-approval@1".into());
        assert!(with_rule.normalized().is_err());
        let mut condition_on_suggested = periodic(None);
        condition_on_suggested.need = EvidenceItemNeed::Suggested;
        condition_on_suggested.required_when = Some("When processing starts".into());
        assert!(condition_on_suggested.normalized().is_err());
        let mut unknown_rule = periodic(None);
        unknown_rule.item_type = EvidenceItemType::Automated;
        unknown_rule.cadence = EvidenceItemCadence::Continuous;
        unknown_rule.rule = Some("github.no-such-rule@1".into());
        let Ok(unknown_rule) = unknown_rule.normalized() else {
            panic!("an automated item may name a rule");
        };
        assert!(unknown_rule.require_known_rule().is_err());
    }
}
