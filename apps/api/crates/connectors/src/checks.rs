use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use utoipa::ToSchema;

use crate::{
    access::{DEMO_WORKSPACE, Member},
    connector_contract::{
        CoverageReason, CoverageState, ENTERED_SETTINGS_SQL, OVERLAPPING_SETTINGS_SQL, Provider,
        UNSET_SETTINGS_SQL, health::HealthState,
    },
    people::{PersonRef, person_json},
    test_title_search,
};

/// Summaries per page when the caller sends no `limit`.
pub const DEFAULT_PAGE_SIZE: u16 = 25;
/// Largest `limit` a caller may ask for.
pub const MAX_PAGE_SIZE: u16 = 100;

/// SQL: whether the remediation task `task` is still open; connector tasks close at their proving
/// run. A task whose fix is recorded stays open until it is verified.
pub const TASK_OPEN: &str = "(task.verified_at IS NULL AND (task.source_kind <> 'connector_check'
    OR connector_check_fixed_by(task.workspace_id, task.failure_check_id) IS NULL))";

/// Members who may own a remediation task: those the fix route admits. A task whose owner no
/// longer may reads as unowned. Every place that gives a task an owner reads this one value.
pub const REMEDIATION_OWNERS: open_compliance_core::route_guard::Admits =
    open_compliance_core::route_guard::ASSIGNED_WORK;

/// SQL: whether the task `task` follows the check `check`: it was opened from that check or from
/// the auditor's disposition on it, or, for a connector check, from any run of the same rule and
/// target. `$1` is the workspace.
pub fn follows_check(check: &str) -> String {
    format!(
        "({names} OR {same_subject})",
        names = names_check(check),
        same_subject = follows_check_subject(check),
    )
}

/// SQL: whether the connector task `task` is on a failure that was over before the check `check`, so
/// that what `check` found is new although the task is still open: a pass that left resources out
/// of the test ends a failure without proving it fixed. Wherever a task counts as covering a later
/// failure of its test, one of these does not.
pub fn on_earlier_failure(task: &str, check: &str) -> String {
    format!(
        "({task}.source_kind = 'connector_check' AND {task}.proof_check_id IS NULL
          AND connector_check_fixed_before($1, {task}.failure_check_id, {check}))"
    )
}

/// SQL: the time up to which the closed task `task` settles the failures of its test. One closed
/// because the test passed with resources left out settles what failed before that pass: a later
/// failure is on something else, or on a resource that is tested again. The recorded time can be later
/// than that pass when the task was opened after it, so ask [`on_earlier_failure`] as well.
pub fn settles_until(task: &str) -> String {
    format!("COALESCE({task}.closed_resources_left_out_at, {task}.verified_at)")
}

/// SQL: the part of [`follows_check`] that compares check IDs: the task `task` was opened from the
/// check `check` or from the auditor's disposition on it.
pub fn names_check(check: &str) -> String {
    format!(
        "(task.failure_check_id = {check}
          OR (task.source_kind = 'review_disposition' AND task.source_id = {check}))"
    )
}

/// SQL: the part of [`follows_check`] that reads the check's rule and target. A query over many
/// checks tests it in an `EXISTS` of its own, apart from [`names_check`]: PostgreSQL then hashes
/// the tasks and reads each check's subject once, instead of once for every task.
pub fn follows_check_subject(check: &str) -> String {
    format!(
        "(task.source_kind = 'connector_check' AND task.source_id = connector_check_subject($1, {check}))"
    )
}

/// SQL: whether the member `member`, a current internal member of the workspace `$1` whose presets
/// grant at least assigned work, owns an open remediation task that names the check `check`: the
/// only checks a member whose contribution reaches their assigned work reads.
pub fn open_task_names(member: &str, check: &str) -> String {
    format!(
        "(EXISTS (SELECT 1 FROM workspace_members assignee
                  WHERE (assignee.workspace_id, assignee.member_id) = ($1, {member})
                    AND {assigned})
          AND EXISTS (SELECT 1 FROM remediation_tasks task
                      WHERE task.workspace_id = $1 AND task.owner_member_id = {member}
                        AND {TASK_OPEN} AND {follows}))",
        assigned = open_compliance_core::route_guard::ASSIGNED_WORK.member_sql("assignee"),
        follows = follows_check(check),
    )
}

/// SQL: whether the member `member`, a current internal member of the workspace `$1` whose presets
/// grant approval, is reading a check that has a recorded exception proposal (pending or decided).
pub fn exception_proposal_check(member: &str, check: &str) -> String {
    format!(
        "(EXISTS (SELECT 1 FROM workspace_members approver
                  WHERE (approver.workspace_id, approver.member_id) = ($1, {member})
                    AND {approves})
          AND EXISTS (SELECT 1 FROM check_exception_proposals proposal
                      WHERE (proposal.workspace_id, proposal.check_id) = ($1, {check})))",
        approves = open_compliance_core::route_guard::APPROVE.member_sql("approver"),
    )
}

/// The checks a member reads: every check of the workspace for an operator, those shared with a
/// reviewer through a grant (failing closed once any released engagement selecting the check has
/// restricted, withdrawn, or ended access without another unrestricted open engagement), those an
/// assignee's open tasks name, and for an approval-only member those with an exception proposal.
/// `$2` is the reviewer, assignee or approver, null for a full-workspace operator.
pub fn check_scope() -> String {
    let team_open = "e.completed_at IS NULL
         AND e.revoked_at IS NULL
         AND e.released_at IS NOT NULL
         AND (
             e.access_starts_on IS NULL
             OR (now() AT TIME ZONE 'UTC')::date BETWEEN e.access_starts_on AND e.access_ends_on
         )";
    format!(
        "checks.workspace_id = $1
         AND checks.tombstoned_at IS NULL
         AND ($2::text IS NULL OR EXISTS (
             SELECT 1 FROM review_grants
             WHERE workspace_id = checks.workspace_id AND check_id = checks.id AND member_id = $2
         ) OR {named} OR {exception_check})
         AND (
             $2::text IS NULL
             OR NOT EXISTS (
                 SELECT 1 FROM audit_engagement_checks c
                 JOIN audit_engagements e
                   ON (e.workspace_id, e.id) = (c.workspace_id, c.engagement_id)
                 JOIN audit_engagement_reviewers r
                   ON (r.workspace_id, r.engagement_id) = (e.workspace_id, e.id)
                 WHERE c.workspace_id = checks.workspace_id
                   AND c.check_id = checks.id
                   AND r.member_id = $2
                   AND e.released_at IS NOT NULL
                   AND NOT (
                       r.removed_at IS NULL
                       AND e.completed_at IS NULL
                       AND e.revoked_at IS NULL
                       AND e.access_starts_on IS NOT NULL
                       AND (now() AT TIME ZONE 'UTC')::date < e.access_starts_on
                       AND c.withdrawn_at IS NULL
                       AND NOT (
                           'check_receipts' = ANY(e.restricted_export_classes)
                           OR c.redaction_id IS NOT NULL
                       )
                   )
             )
             OR EXISTS (
                 SELECT 1 FROM audit_engagement_checks c
                 JOIN audit_engagements e
                   ON (e.workspace_id, e.id) = (c.workspace_id, c.engagement_id)
                 JOIN audit_engagement_reviewers r
                   ON (r.workspace_id, r.engagement_id) = (e.workspace_id, e.id)
                 WHERE c.workspace_id = checks.workspace_id
                   AND c.check_id = checks.id
                   AND r.member_id = $2
                   AND r.removed_at IS NULL
                   AND {team_open}
                   AND c.withdrawn_at IS NULL
                   AND NOT (
                       'check_receipts' = ANY(e.restricted_export_classes)
                       OR c.redaction_id IS NOT NULL
                   )
             )
         )",
        named = open_task_names("$2", "checks.id"),
        exception_check = exception_proposal_check("$2", "checks.id"),
    )
}

/// SQL: a `WITH` item `reader_checks`, the `check_id` of every check [`check_scope`] can let the member `$2`
/// read and perhaps some more. It decides nothing: the list and the overview, which read their checks from here,
/// still test the scope on each, but not on every check of the workspace.
///
/// Each part names one way into the scope: a grant, an open task on the check or on its test and target,
/// and an exception proposal. A connector task names every run of its subject, a JSON array, also those
/// of an account removed since, which has no row in `live_connector_heads`. A new way into
/// [`check_scope`] needs its part here.
const READER_CHECKS: &str = "reader_checks AS MATERIALIZED (
     SELECT check_id FROM review_grants WHERE (workspace_id, member_id) = ($1, $2)
     UNION
     SELECT named.check_id
     FROM remediation_tasks task
     CROSS JOIN LATERAL (VALUES
         (task.failure_check_id),
         (CASE WHEN task.source_kind = 'review_disposition' THEN task.source_id END)
     ) named(check_id)
     WHERE (task.workspace_id, task.owner_member_id) = ($1, $2) AND task.verified_at IS NULL
       AND named.check_id IS NOT NULL
     UNION
     SELECT record.check_id
     FROM (
         SELECT DISTINCT CASE WHEN task.source_id LIKE '[%]' THEN task.source_id::jsonb END AS parts
         FROM remediation_tasks task
         WHERE (task.workspace_id, task.owner_member_id) = ($1, $2) AND task.verified_at IS NULL
           AND task.source_kind = 'connector_check'
     ) subject
     JOIN connector_check_records record
       ON (record.workspace_id, record.provider, record.rule_id, record.target_id)
        = ($1, subject.parts->>0, subject.parts->>1, subject.parts->>2)
     UNION
     SELECT check_id FROM check_exception_proposals WHERE workspace_id = $1
 )";

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Check {
    id: String,
    title: String,
    description: String,
    repository: String,
    checked_at: DateTime<Utc>,
    status: CheckStatus,
    rule: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_available: Option<bool>,
    #[schema(value_type = Vec<Observation>)]
    observations: Json<Vec<Observation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<crate::connector_contract::CheckFinding>)]
    finding: Option<Json<crate::connector_contract::CheckFinding>>,
    /// Connector rule source and coverage; absent for checks recorded before the contract.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<CheckSource>)]
    source: Option<Json<CheckSource>>,
    /// Present when a script reported the check for a custom rule through an API token: the
    /// result is self-reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<SelfReportedSource>)]
    self_reported: Option<Json<SelfReportedSource>>,
}

/// The custom rule and the API token behind a self-reported check, and the coverage the script
/// stated.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelfReportedSource {
    rule_id: String,
    rule_title: String,
    token_name: String,
    coverage: ResultCoverage,
    #[schema(required = true)]
    coverage_reason: Option<String>,
}

/// The coverage a self-reported result carries.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = CustomResultCoverage)]
pub enum ResultCoverage {
    Complete,
    Incomplete,
    /// The result came without a coverage statement.
    NotStated,
}

/// The self-reported source of the check `check` of the workspace `workspace` as a JSON object, or
/// NULL for a check no script reported. The rule's title is the one of the version the result was
/// reported under.
pub fn self_reported_json(workspace: &str, check: &str) -> String {
    format!(
        "(SELECT jsonb_build_object(
                     'ruleId', reported.rule_id, 'ruleTitle', rule.title,
                     'tokenName', token.name, 'coverage', reported.coverage,
                     'coverageReason', reported.coverage_reason)
          FROM custom_rule_results reported
          JOIN custom_rule_versions rule
            ON (rule.workspace_id, rule.rule_id, rule.version)
             = (reported.workspace_id, reported.rule_id, reported.rule_version)
          JOIN api_tokens token
            ON (token.workspace_id, token.id) = (reported.workspace_id, reported.api_token_id)
          WHERE reported.workspace_id = {workspace} AND reported.check_id = {check})"
    )
}

/// A later result of what a check judged: the same rule on the same target or, for a rule a script
/// reports, on the same subject.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NewerResult {
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    /// Whether it is a failure that replaces an earlier pass. Read it only when the check itself passed.
    replaces_pass: bool,
}

/// SQL: the newest [`NewerResult`] of the check `check` of `workspace` recorded after `checked_at`
/// (all expressions), as JSON; NULL when the check is the newest itself. A removed result is left
/// out, and so is an imported Prowler finding, whose scans are compared on their own page. Pull
/// requests of one repository are told apart, as `live_connector_heads` does. A later failure that
/// stands ([`standing_failure`]) and has not ended (`linked_failures_ended`) comes first, marked as
/// replacing the check's own pass.
pub fn newer_result_json(workspace: &str, check: &str, checked_at: &str) -> String {
    let failure = standing_failure(workspace, check, checked_at, None);
    format!(
        "COALESCE((SELECT jsonb_build_object('result', 'failed', 'checkedAt', failure.checked_at, 'replacesPass', TRUE)
          FROM ({failure}) failure
          WHERE NOT EXISTS (SELECT 1 FROM linked_failures_ended({workspace}, {check}, 'passed', NULL) ended
                            WHERE ended.result IS NOT NULL)),
         (SELECT jsonb_build_object('result', newest.status, 'checkedAt', newest.checked_at, 'replacesPass', FALSE)
          FROM (
              SELECT run.id, run.status, run.checked_at
              FROM connector_check_records own
              JOIN live_connector_heads head
                ON (head.workspace_id, head.provider, head.rule_id, head.target_id, head.scope)
                 = (own.workspace_id, own.provider, own.rule_id, own.target_id, live_connector_scope(own))
              JOIN checks run ON (run.workspace_id, run.id) = (head.workspace_id, head.check_id)
              WHERE (own.workspace_id, own.check_id) = ({workspace}, {check})
                AND own.target_id NOT LIKE 'prowler:%'
              UNION ALL
              SELECT run.id, run.status, run.checked_at
              FROM custom_rule_results own
              JOIN custom_rule_results other
                ON (other.workspace_id, other.rule_id, other.subject)
                 = (own.workspace_id, own.rule_id, own.subject)
              JOIN checks run
                ON (run.workspace_id, run.id) = (other.workspace_id, other.check_id)
               AND run.tombstoned_at IS NULL
              WHERE (own.workspace_id, own.check_id) = ({workspace}, {check})
                AND NOT EXISTS (
                    SELECT 1 FROM connector_check_records judged
                    WHERE (judged.workspace_id, judged.check_id) = (own.workspace_id, own.check_id)
                )
          ) newest
          WHERE newest.checked_at > {checked_at}
          ORDER BY newest.checked_at DESC, newest.id DESC
          LIMIT 1))"
    )
}

/// Which later results of a check's target [`later_result`] reads.
#[derive(Clone, Copy)]
pub enum LaterResults {
    /// Every result.
    Any,
    /// Those that passed or failed: an insufficient one gives no answer, and one that was not
    /// applicable tested nothing.
    Answers,
    /// Those that passed.
    Passes,
}

impl LaterResults {
    /// SQL predicate on the status `status` of a run.
    fn predicate(self, status: &str) -> String {
        match self {
            Self::Any => "TRUE".to_owned(),
            Self::Answers => format!("{status} IN ('passed', 'failed')"),
            Self::Passes => format!("{status} = 'passed'"),
        }
    }
}

/// SQL: a query of at most one row, the `check_id`, `status` and `checked_at` of the latest result
/// on the same target ([`NewerResult`]) after the check `check` of `workspace` recorded at
/// `checked_at` (all expressions), with its `provider`, `rule_id` and `target_id`, which are null for
/// a result a script reported. Whether that result still counts is [`later_result_counts`]. With
/// `before` (a `timestamptz` expression) it is the latest of that moment; a null value is now.
pub fn later_result(
    workspace: &str,
    check: &str,
    checked_at: &str,
    before: Option<&str>,
    results: LaterResults,
) -> String {
    let newest_read = results.predicate("newest.status");
    let run_read = results.predicate("run.status");
    // Today's heads leave out an account removed since, so its runs are read themselves, as those of a
    // past moment are. `before` may be NULL, which is today too.
    let removed = left_by_aws_account(workspace, "own.provider", "own.target_id", checked_at);
    let without_head = before.map_or_else(
        || removed.clone(),
        |before| format!("({before} IS NOT NULL OR {removed})"),
    );
    let newer_head = format!(
        "CASE WHEN head.check_id IS NULL THEN {without_head} ELSE head.checked_at > {checked_at} END"
    );
    let (head_known, earlier, received) = before.map_or_else(
        || ("TRUE".to_owned(), "TRUE".to_owned(), "TRUE".to_owned()),
        |before| {
            (
                format!("({before} IS NULL OR head.checked_at < {before})"),
                format!("({before} IS NULL OR run.checked_at < {before})"),
                format!("({before} IS NULL OR other.received_at < {before})"),
            )
        },
    );
    format!(
        "SELECT answer.*
         FROM (
             SELECT later.id AS check_id, later.status, later.checked_at, own.provider, own.rule_id, own.target_id
             FROM connector_check_records own
             LEFT JOIN live_connector_heads head
               ON (head.workspace_id, head.provider, head.rule_id, head.target_id, head.scope)
                = (own.workspace_id, own.provider, own.rule_id, own.target_id, live_connector_scope(own))
              -- Follows from the same target; it lets `live_connector_heads_repository` find the row directly.
              AND split_part(head.target_id, '#', 1) = split_part(own.target_id, '#', 1)
             LEFT JOIN checks newest ON (newest.workspace_id, newest.id) = (head.workspace_id, head.check_id)
             CROSS JOIN LATERAL (SELECT COALESCE(newest.id IS NOT NULL AND {head_known} AND {newest_read}, FALSE) AS value) answered
             CROSS JOIN LATERAL (
                 SELECT newest.id, newest.status, newest.checked_at WHERE answered.value
                 UNION ALL
                 -- The target's earlier runs are read only when its newest one is not the one asked for.
                 SELECT run.id, run.status, run.checked_at
                 FROM connector_check_records other
                 JOIN checks run ON (run.workspace_id, run.id) = (other.workspace_id, other.check_id)
                 WHERE NOT answered.value
                   AND (other.workspace_id, other.provider, other.rule_id, other.target_id)
                     = (own.workspace_id, own.provider, own.rule_id, own.target_id)
                   AND live_connector_scope(other) = live_connector_scope(own)
                   AND run.tombstoned_at IS NULL AND {run_read} AND {earlier}
             ) later
             WHERE (own.workspace_id, own.check_id) = ({workspace}, {check})
               AND own.target_id NOT LIKE 'prowler:%' AND {newer_head}
             UNION ALL
             SELECT run.id, run.status, run.checked_at, NULL, NULL, NULL
             FROM custom_rule_results own
             JOIN custom_rule_results other
               ON (other.workspace_id, other.rule_id, other.subject)
                = (own.workspace_id, own.rule_id, own.subject)
             JOIN checks run
               ON (run.workspace_id, run.id) = (other.workspace_id, other.check_id)
              AND run.tombstoned_at IS NULL
             WHERE (own.workspace_id, own.check_id) = ({workspace}, {check})
               AND {run_read} AND {earlier} AND {received}
               AND NOT EXISTS (
                   SELECT 1 FROM connector_check_records judged
                   WHERE (judged.workspace_id, judged.check_id) = (own.workspace_id, own.check_id)
               )
             ORDER BY 3 DESC, 1 DESC LIMIT 1
         ) answer
         WHERE answer.checked_at > {checked_at}"
    )
}

/// SQL: whether the [`later_result`] row `later` counts itself ([`result_counts`]), at the moment
/// `before` as there: not while its repository is out of scope, its account is no longer read or the
/// workspace does not count its test (`test_rule_needed`), and a pass not once it is too old.
pub fn later_result_counts(workspace: &str, later: &str, before: Option<&str>) -> String {
    let moment = before.unwrap_or("NULL");
    format!(
        "({later}.provider IS NULL
          OR ({read}
              AND test_rule_needed({workspace}, {later}.provider, {later}.rule_id, {moment}::timestamptz)))",
        read = later_result_still_read(workspace, later, before),
    )
}

/// SQL: whether the [`later_result`] row `later` of a connector says something about what the
/// workspace reads at the moment `before` as there, whether or not the workspace counts its test.
fn later_result_still_read(workspace: &str, later: &str, before: Option<&str>) -> String {
    let provider = format!("{later}.provider");
    let target = format!("{later}.target_id");
    let checked_at = format!("{later}.checked_at");
    let at = before.map_or_else(
        || "statement_timestamp()".to_owned(),
        |before| format!("COALESCE({before}, statement_timestamp())"),
    );
    let counts = result_counts_at(
        workspace,
        &provider,
        &target,
        &format!("{later}.status::text"),
        &checked_at,
        &at,
    );
    let account_left = left_by_aws_account_at(workspace, &provider, &target, &checked_at, &at);
    format!("({counts} AND NOT {account_left})")
}

/// SQL: whether the [`later_result`] row `later` is a failure of a target that is no longer read at the
/// moment `before` as there: its repository, project, subscription or domain is out of scope or its
/// account is no longer read. Nobody showed it fixed, so it does not count, but a pass before it says
/// nothing any more either.
pub fn left_failing(workspace: &str, later: &str, before: Option<&str>) -> String {
    format!(
        "({later}.status = 'failed' AND {later}.provider IS NOT NULL AND NOT {read})",
        read = later_result_still_read(workspace, later, before),
    )
}

/// SQL: a query of at most one row, the `check_id` and `checked_at` of the failure that replaced the
/// check `check` of `workspace` recorded at `checked_at` (all expressions): the latest
/// [`later_result`] that gives an answer, when that answer is a failure that counts
/// ([`later_result_counts`]). An insufficient result gives none and neither does one that was not
/// applicable, so they never bring back a pass that a failure replaced.
pub fn standing_failure(
    workspace: &str,
    check: &str,
    checked_at: &str,
    before: Option<&str>,
) -> String {
    format!(
        "SELECT later.check_id, later.checked_at FROM ({answer}) later
         WHERE later.status = 'failed' AND {counts}",
        answer = later_result(workspace, check, checked_at, before, LaterResults::Answers),
        counts = later_result_counts(workspace, "later", before),
    )
}

/// SQL: whether the check `check` of `workspace`, recorded at `checked_at` (all expressions), was
/// followed by a failure at the moment `before` that stands ([`standing_failure`]) or whose target is
/// no longer read ([`left_failing`]).
pub fn failed_since(
    workspace: &str,
    check: &str,
    checked_at: &str,
    before: Option<&str>,
) -> String {
    format!(
        "EXISTS (SELECT 1 FROM ({answer}) later
                 WHERE (later.status = 'failed' AND {counts}) OR {left})",
        answer = later_result(workspace, check, checked_at, before, LaterResults::Answers),
        counts = later_result_counts(workspace, "later", before),
        left = left_failing(workspace, "later", before),
    )
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckSource {
    provider: Provider,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rule_id: Option<String>,
    target_name: String,
    coverage: CoverageState,
    coverage_reasons: Vec<CoverageReason>,
    /// Labels of test settings recorded as not set when `setting_not_set` is among the
    /// coverage reasons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unset_settings: Vec<String>,
    /// Labels of test settings recorded as overlapping when `overlapping_settings` is among the
    /// coverage reasons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    overlapping_settings: Vec<String>,
    /// Labels of the settings a pass rests on although the source does not report their value:
    /// they were entered in the workspace and are not checked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    entered_settings: Vec<String>,
    /// Latest recorded connection health of the provider; null when none is recorded.
    #[schema(required = true)]
    health: Option<HealthState>,
}

/// What keeps a repository out of scope: a member's decision. Without one, the subscription, project,
/// email domain or account is no longer read.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = RepositoryOutOfScope)]
pub struct OutOfScope {
    since: DateTime<Utc>,
    #[schema(required = true)]
    decided_by: Option<PersonRef>,
}

impl Check {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn repository(&self) -> &str {
        &self.repository
    }

    pub fn is_failed(&self) -> bool {
        self.status == CheckStatus::Failed
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "check_status", rename_all = "snake_case")]
pub enum CheckStatus {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

/// What date on an open audit engagement the next audit milestone names.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditMilestoneKind {
    /// Point-in-time engagement's as-of date (`as_of_on`).
    AsOf,
    /// First day of an operating period that has not started yet (`period_from`).
    PeriodStarts,
    /// End of an operating period that has not ended yet (`period_until`).
    PeriodEnds,
    /// First day of audit team access that has not started yet (`access_starts_on`).
    AccessStarts,
    /// Last day of audit team access (`access_ends_on`, excluding the open-ended `9999-12-31` sentinel).
    AccessEnds,
    /// Last day of a phase of the engagement's plan whose work is still open (`phase` names it).
    PhaseEnds,
}

impl TryFrom<String> for AuditMilestoneKind {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "as_of" => Ok(Self::AsOf),
            "period_starts" => Ok(Self::PeriodStarts),
            "period_ends" => Ok(Self::PeriodEnds),
            "access_starts" => Ok(Self::AccessStarts),
            "access_ends" => Ok(Self::AccessEnds),
            "phase_ends" => Ok(Self::PhaseEnds),
            _ => Err("unknown audit milestone kind"),
        }
    }
}

/// Nearest upcoming date of an open audit engagement visible to the caller, shown on Home's
/// description line.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NextAuditMilestone {
    pub engagement_id: String,
    pub engagement_title: String,
    #[sqlx(try_from = "String")]
    pub kind: AuditMilestoneKind,
    pub date: NaiveDate,
    /// The phase a `phase_ends` milestone names: `planning`, `observation`, `evidence`,
    /// `fieldwork`, `follow_ups` or `report`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
}

/// Paused-collection state exposed to internal workspace members on Home so non-administrators can
/// see why collection is paused without calling the administrator-only installation identity route.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CollectionPauseNotice {
    pub mode: open_compliance_core::installation_identity::InstallationMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub restored_from_backup_at: Option<DateTime<Utc>>,
}

#[derive(Default, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    /// Current checks, whatever their result: the latest run of each rule on each target and
    /// every self-reported check. An earlier run of the same rule on the same target stays on
    /// Evidence and is not counted here, so the totals do not grow with each scheduled run.
    total: i64,
    /// Current checks that passed.
    passed: i64,
    /// Current checks that failed.
    failed: i64,
    /// Current checks that lack evidence.
    insufficient_evidence: i64,
    /// Distinct repositories among checks whose source is neither a Google Workspace tenant nor a
    /// custom rule's self-reported subject. Absent when the request leaves the source counts out.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    repository_count: Option<i64>,
    /// Distinct Google Workspace tenants among checks. Absent when the request leaves the source
    /// counts out.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant_count: Option<i64>,
    #[schema(required = true)]
    latest_checked_at: Option<DateTime<Utc>>,
    #[sqlx(json)]
    recent_checks: Vec<CheckSummary>,
    /// Nearest upcoming date of an open audit engagement visible to the caller; absent when no
    /// open engagement has an upcoming date or the caller cannot read engagements.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_audit_milestone: Option<NextAuditMilestone>,
    /// Present for internal workspace members (excluding the public demo) when evidence collection
    /// is paused after a backup restore.
    #[sqlx(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection_pause: Option<CollectionPauseNotice>,
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access: Option<Member>,
}

/// Text used by a failed AWS row, without unrelated check metadata or identifiers.
#[derive(Deserialize, Serialize, ToSchema)]
struct RowExplanation {
    description: String,
    rule: String,
    observations: Vec<RowObservation>,
}

#[derive(Deserialize, Serialize, ToSchema)]
struct RowObservation {
    label: String,
    detail: String,
}

impl std::fmt::Debug for RowExplanation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RowExplanation").finish_non_exhaustive()
    }
}

#[derive(Debug, Deserialize, Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CheckSummary {
    id: String,
    title: String,
    repository: String,
    checked_at: DateTime<Utc>,
    status: CheckStatus,
    /// Only requested connector rows in an operator's evidence scope include labels.
    #[sqlx(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    finding: Option<crate::connector_contract::CheckFinding>,
    #[sqlx(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    explanation: Option<RowExplanation>,
    /// Connector provider of the check's source; absent for checks recorded before the contract.
    #[sqlx(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider: Option<Provider>,
    /// Present when a script reported the check for a custom rule through an API token: the
    /// result is self-reported.
    #[sqlx(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    self_reported: Option<SelfReportedSource>,
    /// Scheduled deletion date under the `connector_receipts` retention rule, when configured.
    #[sqlx(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retention_due_at: Option<DateTime<Utc>>,
    /// The newest later result of the same rule on the same target or subject, when the request asks
    /// for it and there is one.
    #[sqlx(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    newer_result: Option<NewerResult>,
}

#[derive(Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CheckSummaries {
    checks: Vec<CheckSummary>,
    /// Authorized totals by status before pagination when grouped. Missing statuses have zero checks.
    #[serde(skip_serializing_if = "Option::is_none")]
    result_counts: Option<std::collections::BTreeMap<String, i64>>,
    #[schema(required = true)]
    next_cursor: Option<CheckCursor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access: Option<Member>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CheckCursor {
    /// Present only for result-grouped pages.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<CheckStatus>,
    pub checked_at: DateTime<Utc>,
    pub id: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct Observation {
    id: String,
    label: String,
    detail: String,
    recorded_at: DateTime<Utc>,
    source: String,
    /// What names this observation's record at its source (a GitHub account and review number),
    /// for the check's Details. Absent on an observation recorded without any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identifiers: Option<Vec<ObservationIdentifier>>,
}

#[derive(Deserialize, Serialize, ToSchema)]
struct ObservationIdentifier {
    label: String,
    value: String,
}

/// The workspace whose checks `member` reads, and the member [`check_scope`] limits them to;
/// `None` for a member who reads no checks.
pub fn scope(member: Option<&Member>) -> Option<(&str, Option<&str>)> {
    match member {
        Some(member) if member.is_operator() => Some((&member.workspace_id, None)),
        Some(member) => member
            .reviewer_scope()
            .or(member.task_scope())
            .or_else(|| {
                member
                    .exception_approval_scope()
                    .then_some(member.member_id.as_str())
            })
            .map(|reader| (member.workspace_id.as_str(), Some(reader))),
        None => Some((DEMO_WORKSPACE, None)),
    }
}

/// Whether `check_id` is currently readable by `member` under `check_scope`.
pub async fn in_scope(
    connection: &mut PgConnection,
    member: &Member,
    check_id: &str,
) -> Result<bool, sqlx::Error> {
    let Some((workspace, reviewer)) = scope(Some(member)) else {
        return Ok(false);
    };
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (
             SELECT 1 FROM checks
             WHERE {check_scope} AND checks.id = $3
         )",
        check_scope = check_scope(),
    )))
    .bind(workspace)
    .bind(reviewer)
    .bind(check_id)
    .fetch_one(connection)
    .await
}

/// Reads one authorized check with all its observations; empty when the check is not in scope.
pub async fn read(
    connection: &mut PgConnection,
    member: Option<&Member>,
    check_id: &str,
) -> Result<Vec<Check>, sqlx::Error> {
    let Some((workspace, reviewer)) = scope(member) else {
        return Ok(Vec::new());
    };
    read_scoped(connection, workspace, reviewer, &[check_id]).await
}

/// Reads the scheduled retention date of one authorized check without altering `Check`
/// serialization (which is hashed into `evidence_revision_digest`).
pub async fn read_retention_due_at(
    connection: &mut PgConnection,
    member: Option<&Member>,
    check_id: &str,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    let Some((workspace, reviewer)) = scope(member) else {
        return Ok(None);
    };
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT checks.retention_due_at
         FROM checks
         WHERE {check_scope} AND checks.id = $3",
        check_scope = check_scope(),
    )))
    .bind(workspace)
    .bind(reviewer)
    .bind(check_id)
    .fetch_optional(connection)
    .await
    .map(Option::flatten)
}

/// Reads the versioned rule identifier, such as `github.change-approval@1`, that judged one authorized
/// check, without altering `Check` serialization, like [`read_retention_due_at`]. A check that no
/// connector rule judged has none.
pub async fn read_rule_version(
    connection: &mut PgConnection,
    member: Option<&Member>,
    check_id: &str,
) -> Result<Option<String>, sqlx::Error> {
    let Some((workspace, reviewer)) = scope(member) else {
        return Ok(None);
    };
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT record.rule_version
         FROM checks
         JOIN connector_check_records record
           ON (record.workspace_id, record.check_id) = (checks.workspace_id, checks.id)
         WHERE {check_scope} AND checks.id = $3",
        check_scope = check_scope(),
    )))
    .bind(workspace)
    .bind(reviewer)
    .bind(check_id)
    .fetch_optional(connection)
    .await
}

/// Reads the decision that keeps the repository of one authorized check out of scope, if one does,
/// without altering `Check` serialization, like [`read_retention_due_at`]: a scope decision does not
/// change what the check recorded. A check of the GitHub schedule from before connector records names
/// its repository through its run.
pub async fn read_out_of_scope(
    connection: &mut PgConnection,
    member: Option<&Member>,
    check_id: &str,
) -> Result<Option<OutOfScope>, sqlx::Error> {
    let Some((workspace, reviewer)) = scope(member) else {
        return Ok(None);
    };
    sqlx::query_scalar::<_, Json<OutOfScope>>(sqlx::AssertSqlSafe(format!(
        // Auditors read it too, and a person's membership status is for operators only.
        "SELECT jsonb_build_object('since', known.left_at, 'decidedBy', ({person}) - 'active')
         FROM checks
         JOIN connector_repositories_left known
           ON known.workspace_id = checks.workspace_id AND known.returned_at IS NULL
         WHERE {check_scope} AND checks.id = $3
           AND (EXISTS (
                    SELECT 1 FROM connector_check_records record
                    WHERE (record.workspace_id, record.check_id) = (checks.workspace_id, checks.id)
                      AND (record.provider, split_part(record.target_id, '#', 1))
                          = (known.provider, known.repository_id))
                OR (known.provider = 'github' AND EXISTS (
                    SELECT 1 FROM github_scheduled_check_run_checks link
                    JOIN github_scheduled_check_runs run
                      ON (run.workspace_id, run.id) = (link.workspace_id, link.run_id)
                    WHERE (link.workspace_id, link.check_id) = (checks.workspace_id, checks.id)
                      AND run.repository_id::text = known.repository_id)))
         LIMIT 1",
        person = person_json("checks.workspace_id", "known.left_by_member_id"),
        check_scope = check_scope(),
    )))
    .bind(workspace)
    .bind(reviewer)
    .bind(check_id)
    .fetch_optional(connection)
    .await
    .map(|found| found.map(|Json(decision)| decision))
}

/// Reads one check of a workspace as its operators see it, for a writer that records the check's
/// evidence revision without a signed-in member.
pub async fn read_for_operators(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
) -> Result<Vec<Check>, sqlx::Error> {
    read_scoped(connection, workspace, None, &[check_id]).await
}

/// Reads several checks of a workspace as its operators see them, in one query and in no
/// particular order; a check that does not exist is left out.
pub async fn read_many_for_operators(
    connection: &mut PgConnection,
    workspace: &str,
    check_ids: &[&str],
) -> Result<Vec<Check>, sqlx::Error> {
    read_scoped(connection, workspace, None, check_ids).await
}

async fn read_scoped(
    connection: &mut PgConnection,
    workspace: &str,
    reviewer: Option<&str>,
    check_ids: &[&str],
) -> Result<Vec<Check>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT checks.*,
               CASE WHEN EXISTS (
                   SELECT 1 FROM github_change_captures
                   WHERE workspace_id = checks.workspace_id AND check_id = checks.id
               ) THEN TRUE END AS bundle_available,
               CASE WHEN checks.status IN ('failed', 'insufficient_evidence')
                    THEN record.record->'finding' END AS finding,
               COALESCE(evidence.observations, '[]'::jsonb) AS observations,
               CASE WHEN record.check_id IS NOT NULL THEN jsonb_build_object(
                   'provider', record.provider,
                   'ruleId', CASE WHEN ('setting_not_set' = ANY(record.coverage_reasons)
                                        OR 'overlapping_settings' = ANY(record.coverage_reasons))
                                       AND jsonb_array_length(
                                           CASE WHEN jsonb_typeof(record.record->'settings') = 'array'
                                                THEN record.record->'settings'
                                                ELSE '[]'::jsonb
                                           END
                                       ) > 0
                                  THEN record.rule_id END,
                   'targetName', record.target_name,
                   'coverage', record.coverage,
                   'coverageReasons', to_jsonb(record.coverage_reasons),
                   'unsetSettings', to_jsonb({unset_settings}),
                   'overlappingSettings', to_jsonb({overlapping_settings}),
                   'enteredSettings', to_jsonb({entered_settings}),
                   'health', (
                       SELECT health.state FROM connector_health_events health
                       WHERE health.workspace_id = checks.workspace_id
                         AND health.provider = record.provider
                       ORDER BY health.id DESC LIMIT 1
                   )
               ) END AS source,
               {self_reported} AS self_reported
        FROM checks
        LEFT JOIN connector_check_records record
          ON record.workspace_id = checks.workspace_id AND record.check_id = checks.id
        CROSS JOIN LATERAL (
            SELECT jsonb_agg(
                jsonb_build_object(
                    'id', id,
                    'label', label,
                    'detail', detail,
                    'recordedAt', recorded_at,
                    'source', source
                ) || CASE WHEN identifiers IS NULL THEN jsonb_build_object()
                          ELSE jsonb_build_object('identifiers', identifiers) END
                ORDER BY recorded_at, id
            ) AS observations
            FROM observations
            WHERE workspace_id = checks.workspace_id AND check_id = checks.id
        ) AS evidence
        WHERE {check_scope} AND checks.id = ANY($3)
        "#,
        unset_settings = UNSET_SETTINGS_SQL,
        overlapping_settings = OVERLAPPING_SETTINGS_SQL,
        entered_settings = ENTERED_SETTINGS_SQL,
        self_reported = self_reported_json("checks.workspace_id", "checks.id"),
        check_scope = check_scope(),
    )))
    .bind(workspace)
    .bind(reviewer)
    .bind(check_ids)
    .fetch_all(connection)
    .await
}

/// SQL condition: the result recorded for `target` at `checked_at` is one an AWS account left
/// behind: a member stopped reading the account, or connected it again after the result. Such a
/// result stays readable and no longer says anything about the workspace today.
pub fn left_by_aws_account(
    workspace: &str,
    provider: &str,
    target: &str,
    checked_at: &str,
) -> String {
    format!(
        "({provider} = 'aws' AND EXISTS (
            SELECT 1 FROM aws_accounts account
            WHERE (account.workspace_id, account.account_id) = ({workspace}, {target})
              AND (account.removed_at IS NOT NULL OR {checked_at} < account.added_at)))"
    )
}

/// SQL condition: [`left_by_aws_account`] as of the moment `at`.
fn left_by_aws_account_at(
    workspace: &str,
    provider: &str,
    target: &str,
    checked_at: &str,
    at: &str,
) -> String {
    format!(
        "({provider} = 'aws' AND EXISTS (
            SELECT 1 FROM aws_account_times account
            WHERE (account.workspace_id, account.account_id) = ({workspace}, {target})
              AND (account.over_at IS NULL OR account.over_at >= {at})
              AND (account.removed_at < {at}
                   OR (account.added_at < {at} AND {checked_at} < account.added_at))))"
    )
}

/// SQL condition: a failure deleted under the retention rules may have replaced the pass `check` of
/// `workspace` recorded at `checked_at` by the moment `before` (a `timestamptz` expression; null is
/// now), which [`standing_failure`] cannot see any more. A deleted result keeps its test and when a
/// later run on its target replaced it, not its target, so any target it can have been counts,
/// unless a run that is still there shows otherwise.
pub fn failure_may_be_deleted(
    workspace: &str,
    check: &str,
    checked_at: &str,
    before: &str,
) -> String {
    let deleted = format!(
        "(SELECT gone.provider, gone.rule_id, run.status, run.checked_at,
                 COALESCE(gone.replaced_at, run.tombstoned_at) AS over_at
          FROM deleted_connector_results gone
          JOIN checks run ON (run.workspace_id, run.id) = (gone.workspace_id, gone.check_id)
          WHERE gone.workspace_id = {workspace})"
    );
    later_run_deleted(
        &deleted,
        workspace,
        check,
        checked_at,
        before,
        "lost.status = 'failed'",
        "run.status IN ('passed', 'failed')",
    )
}

/// SQL query: the runs that the retention rules deleted since the moment `before`, of those before it,
/// for [`linked_result_may_be_lost`]. There can be many, so a query reads them once, and they are
/// gathered by test and result: a linked check then reads only those that can matter to it.
pub fn erased_runs(workspace: &str, before: &str) -> String {
    format!(
        "SELECT gone.provider, gone.rule_id, run.status, array_agg(run.checked_at) AS checked_at,
                array_agg(COALESCE(gone.replaced_at, run.tombstoned_at)) AS over_at
         FROM deleted_connector_results gone
         JOIN checks run ON (run.workspace_id, run.id) = (gone.workspace_id, gone.check_id)
         WHERE gone.workspace_id = {workspace} AND run.tombstoned_at >= {before} AND run.checked_at < {before}
         GROUP BY gone.provider, gone.rule_id, run.status"
    )
}

/// SQL condition: a run deleted under the retention rules may have changed what the linked check
/// `link` (`control_evidence_links`) counts as at the moment `before`, a `timestamptz` expression:
/// `counted` is the result it counts as without that run, and `erased` the relation of [`erased_runs`].
/// - A linked pass: a failure, or, while it counts as something else, a run that took that away.
/// - Any other: every run since, unless a failure followed it.
///
/// A run deleted by that moment was gone then too. One before the run that decides changed nothing,
/// except where that run found nothing left to test: it also depends on the failures before it.
pub fn linked_result_may_be_lost(erased: &str, link: &str, counted: &str, before: &str) -> String {
    let matters = format!(
        // First what the gathered runs can be told apart by, before each of them is read.
        "(lost.status = 'failed' OR {link}.result::text <> 'passed' OR {counted}.result::text <> 'passed')
         AND CASE WHEN {link}.result::text = 'passed'
              THEN lost.status = 'failed'
                   OR ({counted}.result::text <> 'passed' AND lost.status IN ('passed', 'not_applicable'))
              ELSE TRUE END
         AND NOT ({counted}.checked_at > lost.checked_at AND {counted}.result::text <> 'not_applicable')"
    );
    let settles = format!(
        "(run.status = 'failed' OR (run.status = 'passed' AND {link}.result::text = 'passed'))"
    );
    let deleted = format!(
        "(SELECT test.provider, test.rule_id, test.status, run.checked_at, run.over_at
          FROM {erased} test CROSS JOIN LATERAL unnest(test.checked_at, test.over_at) run(checked_at, over_at))"
    );
    later_run_deleted(
        &deleted,
        &format!("{link}.workspace_id"),
        &format!("{link}.check_id"),
        &format!("{link}.checked_at"),
        before,
        &matters,
        &settles,
    )
}

/// SQL condition: a run of the test of `check` on its target after `checked_at` was deleted since, by the
/// moment `before`. `deleted` is the relation of the deleted runs. `matters` is asked of the deleted run
/// `lost`, and a kept run `run` after it that `settles` holds for leaves it without effect.
fn later_run_deleted(
    deleted: &str,
    workspace: &str,
    check: &str,
    checked_at: &str,
    before: &str,
    matters: &str,
    settles: &str,
) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM (
                SELECT record.provider, record.rule_id, record.target_id AS target
                FROM connector_check_records record
                WHERE (record.workspace_id, record.check_id) = ({workspace}, {check})
                  AND record.target_id NOT LIKE 'prowler:%'
                UNION ALL
                SELECT NULL, reported.rule_id, reported.subject FROM custom_rule_results reported
                WHERE (reported.workspace_id, reported.check_id) = ({workspace}, {check})
                  AND NOT EXISTS (SELECT 1 FROM connector_check_records record
                                  WHERE (record.workspace_id, record.check_id) = ({workspace}, {check}))
            ) own
            JOIN {deleted} lost
              ON lost.rule_id IS NULL
              OR (lost.rule_id = own.rule_id AND lost.provider IS NOT DISTINCT FROM own.provider)
            WHERE {matters} AND lost.checked_at > {checked_at}
              AND ({before} IS NULL OR lost.checked_at < {before})
              AND NOT EXISTS (
                  SELECT 1 FROM (
                      SELECT later.check_id FROM connector_check_records later
                      WHERE (later.workspace_id, later.provider, later.rule_id, later.target_id)
                          = ({workspace}, own.provider, own.rule_id, own.target)
                      UNION ALL
                      SELECT later.check_id FROM custom_rule_results later
                      WHERE own.provider IS NULL
                        AND (later.workspace_id, later.rule_id, later.subject)
                          = ({workspace}, own.rule_id, own.target)
                  ) later
                  JOIN checks run ON (run.workspace_id, run.id) = ({workspace}, later.check_id)
                  WHERE run.checked_at > lost.checked_at AND run.tombstoned_at IS NULL
                    AND (({settles}
                          AND ({before} IS NULL OR run.checked_at < {before}))
                         -- This target ran before the deleted result was replaced: it was another's.
                         OR (lost.rule_id IS NOT NULL
                             AND run.checked_at < lost.over_at))
              ))"
    )
}

/// SQL condition: the result recorded for `target` at `checked_at` is one its source left behind: an
/// AWS account ([`left_by_aws_account`]), a repository a member took out of scope, or a repository,
/// subscription, project, email domain or account no longer read ([`note_run_targets`]). Its callers ask
/// about results that did not pass: back in scope, such a result of a GitHub pull request counts at once and
/// one of the repository itself from its next run. What is left behind asks nothing of anyone.
pub fn left_behind(workspace: &str, provider: &str, target: &str, checked_at: &str) -> String {
    let account = left_by_aws_account(workspace, provider, target, checked_at);
    let has_left = target_has_left(workspace, provider, target);
    format!(
        "({account} OR ({has_left}
          AND connector_repository_left({workspace}, {provider}, {target}, 'failed', \
         {checked_at}, statement_timestamp())))"
    )
}

/// SQL condition: the workspace ever recorded that the target left. Only then can
/// `connector_repository_left` be true, a function that costs a call per result; PostgreSQL reads
/// this from the table's primary key, or hashes the targets that left once for a large query.
fn target_has_left(workspace: &str, provider: &str, target: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM connector_repositories_left known
                 WHERE known.workspace_id = {workspace} AND known.provider = {provider}
                   AND known.repository_id = split_part({target}, '#', 1))"
    )
}

/// SQL condition: a repository is back in scope that `rule` has not read since. The rule's result on
/// the other repositories does not speak for it. With a `target`, whether that repository is the one
/// the target names: its own old result does not count, and says that the rule has no answer yet.
pub fn repository_unread(
    workspace: &str,
    provider: &str,
    rule: &str,
    target: Option<&str>,
) -> String {
    let target = target.unwrap_or("NULL");
    // Most workspaces have no such repository, and the function costs a call per result.
    format!(
        "(EXISTS (SELECT 1 FROM connector_repositories_left known
                  WHERE (known.workspace_id, known.provider) = ({workspace}, {provider})
                    AND known.returned_at IS NOT NULL)
          AND connector_repository_unread({workspace}, {provider}, {rule}, {target}))"
    )
}

/// The connectors whose tests read each target one by one: a repository a member chose, or a
/// subscription or project that the settings name or a walk of the organization found.
pub const CHOSEN_TARGET_PROVIDERS: [Provider; 6] = [
    Provider::Azure,
    Provider::GoogleCloud,
    Provider::Github,
    Provider::Gitlab,
    Provider::Bitbucket,
    Provider::AzureDevops,
];

/// SQL condition: a repository is selected, or a subscription or project is to be read, that `rule`
/// never read, while it read another one. The rule's result on the others does not speak for it. The
/// change approval test reads a repository on its schedule: once that has stopped for as long as a
/// pass counts, it says nothing about any of them.
pub fn target_never_read(workspace: &str, provider: &str, rule: &str) -> String {
    let providers = CHOSEN_TARGET_PROVIDERS
        .map(|provider| format!("'{}'", provider.as_str()))
        .join(",");
    // Of the many other connectors no result asks the function.
    format!(
        "({provider} IN ({providers})
          AND ({rule} <> '{scheduled}' OR EXISTS (
              SELECT 1 FROM github_scheduled_check_runs run
              WHERE run.workspace_id = {workspace}
                AND run.recorded_at >= statement_timestamp() - make_interval(days => {PASS_COUNTS_DAYS})))
          AND EXISTS (SELECT 1 FROM connector_targets_never_read({workspace}, {provider}, {rule})))",
        scheduled = crate::connector_contract::github::RULE.id,
    )
}

/// SQL condition: an AWS account is connected that no run of `rule` has read since it was added.
/// The rule's result on the other accounts does not speak for it.
pub fn aws_account_unread(workspace: &str, provider: &str, rule: &str) -> String {
    format!(
        "({provider} = 'aws' AND EXISTS (
            SELECT 1 FROM aws_accounts account
            WHERE account.workspace_id = {workspace} AND account.removed_at IS NULL
              AND NOT EXISTS (
                  SELECT 1 FROM live_connector_heads read
                  WHERE (read.workspace_id, read.provider, read.rule_id, read.target_id)
                      = ({workspace}, 'aws', {rule}, account.account_id)
                    AND read.checked_at >= account.added_at)))"
    )
}

/// My work distinguishes GitHub pull requests within a target. Home and
/// Evidence count the latest live result across those scopes. Retention
/// maintains these pointers independently of the webhook watermark. A test the
/// workspace does not follow (`test_rule_needed`: its active frameworks do not
/// need it) has no current result, and neither has a result that no longer counts
/// ([`result_counts`]).
/// `test_rule_needed` is asked once for each rule and not for each result: `OFFSET 0` keeps
/// PostgreSQL from moving it below the `DISTINCT`.
/// The rule is the same for every reader, so an auditor never reads a higher figure than the
/// operator.
fn latest_runs() -> String {
    let counts = result_counts(
        "$1",
        "head.provider",
        "head.target_id",
        "run.status::text",
        "run.checked_at",
    );
    format!(
        "latest_run AS MATERIALIZED (
         SELECT head.check_id FROM (
             SELECT DISTINCT ON (provider, rule_id, target_id) provider, rule_id, target_id, check_id
             FROM live_connector_heads
             WHERE workspace_id = $1
             ORDER BY provider, rule_id, target_id, checked_at DESC, check_id DESC
         ) head
         JOIN checks run ON (run.workspace_id, run.id) = ($1, head.check_id)
         WHERE (head.provider, head.rule_id) IN (
                   SELECT listed.provider, listed.rule_id
                   FROM (SELECT DISTINCT provider, rule_id FROM live_connector_heads
                         WHERE workspace_id = $1 OFFSET 0) listed
                   WHERE test_rule_needed($1, listed.provider, listed.rule_id))
           AND {counts}
     )"
    )
}

/// Records that a run begun at `read_from` reads these targets, without a word on any other: one that
/// had left before then is back, and a subscription or project no test has read yet holds the tests
/// back ([`target_never_read`]).
pub async fn note_targets_read(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    targets: &[String],
    read_from: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT note_connector_targets_read($1, $2, $3, $4)")
        .bind(workspace)
        .bind(provider.as_str())
        .bind(targets)
        .bind(read_from)
        .execute(connection)
        .await
        .map(|_| ())
}

/// Records that no run reads these targets any more: their results count no more ([`left_behind`]),
/// and an open task on one can be closed without proof.
pub async fn note_targets_gone(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    targets: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT connector_targets_gone($1, $2, $3)")
        .bind(workspace)
        .bind(provider.as_str())
        .bind(targets)
        .execute(connection)
        .await
        .map(|_| ())
}

/// Records which subscriptions, projects or accounts a connector reads, at the end of a run that began
/// at `read_from` and read all of `targets`. The results of one it no longer reads count no more
/// ([`left_behind`]); one that is back counts from this run. When a run that began later read something
/// else, the settings changed under this run, and it says nothing.
pub async fn note_run_targets(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    targets: &[String],
    read_from: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT note_connector_run_targets($1, $2, $3, $4)")
        .bind(workspace)
        .bind(provider.as_str())
        .bind(targets)
        .bind(read_from)
        .execute(connection)
        .await
        .map(|_| ())
}

/// [`note_run_targets`] for the targets a connector's settings name, when its schedule starts: the server
/// starts it again after every change of the settings. False when nothing was recorded, because this
/// installation is paused.
pub async fn note_configured_targets(
    pool: &PgPool,
    workspace: &str,
    provider: Provider,
    targets: &[String],
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(false);
    }
    // The database's time, as every `left_at`: a run that began before is told from one that did not.
    sqlx::query("SELECT note_connector_targets($1, $2, $3, statement_timestamp())")
        .bind(workspace)
        .bind(provider.as_str())
        .bind(targets)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

/// Days a connector's pass keeps counting. Every enabled connector schedule runs at least every
/// 168 hours, so an older pass means the connector stopped running or the target is never read
/// again.
pub const PASS_COUNTS_DAYS: i32 = 8;

/// SQL: whether a connector's `result` (as text) read from `target` at `checked_at` counts now, all
/// of them expressions. The one rule every screen, total and export reads: a failure and insufficient
/// evidence count until a later run replaces them; a pass counts for [`PASS_COUNTS_DAYS`] and only
/// while no member has disconnected its source, turned it off, removed its settings or switched it to
/// another account since. No result counts while its repository is out of scope, or its repository,
/// subscription, project, email domain or account is no longer read. Back in scope the repository counts from its
/// next run, and a GitHub pull request that did not pass at once.
pub fn result_counts(
    workspace: &str,
    provider: &str,
    target: &str,
    result: &str,
    checked_at: &str,
) -> String {
    result_counts_at(
        workspace,
        provider,
        target,
        result,
        checked_at,
        "statement_timestamp()",
    )
}

/// SQL: [`result_counts`] as of the moment `at`, for a figure of a past day.
pub fn result_counts_at(
    workspace: &str,
    provider: &str,
    target: &str,
    result: &str,
    checked_at: &str,
    at: &str,
) -> String {
    let has_left = target_has_left(workspace, provider, target);
    // The whole rule costs a call per result, and only these results need it.
    format!(
        "(CASE WHEN {provider} IN (SELECT stopped.provider FROM connector_sources_stopped({workspace}) stopped)
                 OR {has_left}
               THEN connector_result_counts({workspace}, {provider}, {target}, {result}, {checked_at}, {at}, {PASS_COUNTS_DAYS})
               ELSE connector_result_in_time({result}, {checked_at}, {at}, {PASS_COUNTS_DAYS}) END)"
    )
}

/// SQL: whether, at `at`, the source a result was read from at `checked_at` is gone (all
/// expressions): the part of [`result_counts`] for a custom rule, whose own cadence says how long
/// its results count.
pub fn source_gone(workspace: &str, provider: &str, checked_at: &str, at: &str) -> String {
    format!("connector_source_gone({workspace}, {provider}, {checked_at}, {at})")
}

/// SQL condition: the check is the current result of what it checked. A connector check is one
/// run of a rule against a target, so only the latest run of each `(provider, rule, target)`
/// is current, the way the Tests screen reads a test's result; a later run replaces it whether
/// or not the caller may read that run. A check with no connector record (self-reported
/// evidence, including every custom report) and an imported Prowler finding
/// are always current; a pass that no longer counts is not. Expects `checks`, its left-joined `record` and the
/// [`latest_runs`] expression in the query's `WITH`.
fn current_check() -> &'static str {
    "(record.check_id IS NULL OR record.target_id LIKE 'prowler:%'
      OR checks.id IN (SELECT check_id FROM latest_run))"
}

/// PostgreSQL's `parallel_tuple_cost` for a text search in [`summaries`]; its default is 0.1.
const SEARCH_PARALLEL_TUPLE_COST: &str = "0.005";

/// Server-side filters applied to [`summaries`].
#[derive(Default)]
pub struct CheckSummaryFilters<'a> {
    pub finding_ids: Option<&'a [String]>,
    pub group_by_result: bool,
    pub search: Option<&'a str>,
    /// The reader's language, so `search` also matches the title of a shipped test as they see it.
    pub language: Option<&'a str>,
    pub results: Option<&'a [CheckStatus]>,
    pub providers: Option<&'a [Provider]>,
    pub repository: Option<&'a str>,
    /// Keep only current checks, as [`current_check`] does: the latest run of each rule on each target.
    pub current: bool,
    /// Name each check's [`NewerResult`]. Only for a member who reads every check of the workspace.
    pub newer_results: bool,
}

/// One page of authorized check summaries, newest first within each optional result band. `search` keeps checks whose title,
/// repository, target name, rule ID or identifier contains the text, ignoring case; `results`,
/// `providers` and `repository`, when given, keep matching checks.
pub async fn summaries(
    connection: &mut PgConnection,
    member: Option<&Member>,
    limit: u16,
    cursor: Option<CheckCursor>,
    filters: CheckSummaryFilters<'_>,
) -> Result<CheckSummaries, sqlx::Error> {
    let Some((workspace, reviewer)) = scope(member) else {
        return Ok(CheckSummaries {
            result_counts: filters.group_by_result.then(Default::default),
            ..Default::default()
        });
    };
    // Keep the chronological query for pickers. Grouped pages and their totals share one
    // authorized, filtered snapshot. Only the page needs the self-reported source lookup.
    let rank = |status: &str| {
        format!(
            "array_position(ARRAY['failed','insufficient_evidence','passed','not_applicable']::check_status[], {status})"
        )
    };
    let band = if filters.group_by_result {
        rank("checks.status")
    } else {
        "0".to_owned()
    };
    let include_findings = filters.finding_ids.is_some() && member.is_some_and(Member::is_operator);
    // AWS has always shown the check's own explanation when available. Read only the
    // failing parts or the single observation used by the row, in check detail order.
    let explanation = if include_findings {
        "CASE WHEN checks.status = 'failed' AND record.provider = 'aws' THEN
            jsonb_build_object('description', checks.description, 'rule', checks.rule,
                'observations', COALESCE((
                    SELECT jsonb_agg(jsonb_build_object('label', label, 'detail', detail)
                                     ORDER BY recorded_at, id)
                    FROM (
                        SELECT label, detail, recorded_at, id, count(*) OVER () AS total
                        FROM observations
                        WHERE workspace_id = checks.workspace_id AND check_id = checks.id
                    ) parts
                    WHERE total = 1 OR rtrim(detail) LIKE '%This part did not pass.'
                ), '[]'::jsonb))
         END"
    } else {
        "NULL::jsonb"
    };
    let finding = if include_findings {
        // One legacy resource can fail several requirements. Count its source ID
        // once and keep its first label, as CheckFinding::resources does.
        "CASE WHEN checks.status IN ('failed', 'insufficient_evidence') THEN
             COALESCE(record.record->'finding',
                 CASE WHEN checks.status = 'failed'
                       AND jsonb_typeof(record.record->'failingResources') = 'array' THEN (
                     SELECT jsonb_build_object('unit', 'resource', 'failing', count(*),
                                               'itemLabels', jsonb_agg(name ORDER BY source_id))
                     FROM (
                         SELECT DISTINCT ON (item->>'id') item->>'id' AS source_id, item->>'name' AS name
                         FROM jsonb_array_elements(record.record->'failingResources') WITH ORDINALITY AS r(item, position)
                         WHERE item->>'id' <> '' AND item->>'name' <> ''
                         ORDER BY item->>'id', position
                     ) resources
                     HAVING count(*) > 0
                 ) END)
         END"
    } else {
        "NULL::jsonb"
    };
    let newer_result = if filters.newer_results && reviewer.is_none() {
        newer_result_json("checks.workspace_id", "checks.id", "checks.checked_at")
    } else {
        "NULL::jsonb".to_owned()
    };
    let after = match &cursor {
        None => String::new(),
        Some(c) => {
            let later = "(checked_at < $11 OR (checked_at = $11 AND id > $12))";
            if c.status.is_some() {
                let previous = rank("$13::check_status");
                format!("WHERE band > {previous} OR (band = {previous} AND {later})")
            } else {
                format!("WHERE {later}")
            }
        }
    };
    let counts = if filters.group_by_result {
        "(SELECT coalesce(jsonb_object_agg(status, total), '{}'::jsonb)
          FROM (SELECT status, count(*) AS total FROM filtered GROUP BY status) totals)"
    } else {
        "NULL::jsonb"
    };
    // A page with totals reads `filtered` twice. For a member who reads every check that is
    // faster than writing them all down once, but not when a filter reads their connector records too.
    let costly = reviewer.is_some()
        || filters.current
        || filters.search.is_some()
        || filters.providers.is_some()
        || filters.repository.is_some();
    let kept = if filters.group_by_result && costly {
        "MATERIALIZED"
    } else {
        "NOT MATERIALIZED"
    };
    // PostgreSQL runs a statement on one processor as soon as it names a function not marked safe for
    // more, also in a branch it never reads. So the scope of one member stands only in their statement,
    // and the current results are read first, in a statement of their own.
    let (reader_checks, check_scope) = if reviewer.is_some() {
        (
            format!("{READER_CHECKS}, "),
            format!(
                "checks.id IN (SELECT check_id FROM reader_checks) AND {}",
                check_scope()
            ),
        )
    } else {
        (
            String::new(),
            "checks.workspace_id = $1 AND checks.tombstoned_at IS NULL AND $2::text IS NULL"
                .to_owned(),
        )
    };
    let current: Option<Vec<String>> = if filters.current {
        let latest = format!("WITH {} SELECT check_id FROM latest_run", latest_runs());
        Some(
            sqlx::query_scalar(sqlx::AssertSqlSafe(&latest[..]))
                .bind(workspace)
                .fetch_all(&mut *connection)
                .await?,
        )
    } else {
        None
    };
    if filters.search.is_some() && reviewer.is_none() {
        // PostgreSQL expects a search to match nearly every check, and then finds it too dear to hand the
        // matches from one process to another. The setting ends with the caller's transaction.
        sqlx::query("SELECT set_config('parallel_tuple_cost', $1, TRUE)")
            .bind(SEARCH_PARALLEL_TUPLE_COST)
            .execute(&mut *connection)
            .await?;
    }
    // A search also reads the custom test that reported a check, at most one. It is joined, because a
    // subquery for each check would keep the search on one processor.
    let (custom_tests, named_by_custom_test) = if filters.search.is_some() {
        (
            "LEFT JOIN (
                 custom_rule_results reported
                 JOIN custom_rule_versions rule
                   ON (rule.workspace_id, rule.rule_id, rule.version)
                    = (reported.workspace_id, reported.rule_id, reported.rule_version)
             ) ON (reported.workspace_id, reported.check_id) = (checks.workspace_id, checks.id)",
            "OR strpos(lower(reported.rule_id), lower($4)) > 0
                OR strpos(lower(rule.title), lower($4)) > 0",
        )
    } else {
        ("", "")
    };
    let sql = format!(
        "WITH {reader_checks}filtered AS {kept} (
         SELECT checks.workspace_id, checks.id, checks.checked_at, checks.status, {band} AS band
         FROM checks
         LEFT JOIN connector_check_records record
           ON record.workspace_id = checks.workspace_id AND record.check_id = checks.id
         {custom_tests}
         WHERE {check_scope}
           AND ($9::text[] IS NULL OR checks.id = ANY($9))
           AND ($4::text IS NULL
                OR strpos(lower(checks.title), lower($4)) > 0
                OR {shown_title}
                OR strpos(lower(checks.repository), lower($4)) > 0
                OR strpos(lower(checks.id), lower($4)) > 0
                OR (record.rule_id IS NOT NULL AND strpos(lower(record.rule_id), lower($4)) > 0)
                OR (record.target_name IS NOT NULL AND strpos(lower(record.target_name), lower($4)) > 0)
                {named_by_custom_test})
           AND ($5::check_status[] IS NULL OR checks.status = ANY($5))
           AND ($6::text[] IS NULL OR record.provider = ANY($6))
           AND ($7::text IS NULL
                OR lower(checks.repository) = lower($7)
                OR (record.target_name IS NOT NULL AND lower(record.target_name) = lower($7)))
           AND ($8::text[] IS NULL OR record.check_id IS NULL OR record.target_id LIKE 'prowler:%'
                OR checks.id = ANY($8))
         ), page AS (
             SELECT * FROM filtered {after}
             ORDER BY band, checked_at DESC, id LIMIT $3
         )
         SELECT coalesce(jsonb_agg(jsonb_build_object(
                    'id', checks.id, 'title', checks.title, 'repository', checks.repository,
                    'checkedAt', checks.checked_at, 'status', checks.status,
                    'provider', record.provider, 'finding', {finding},
                    'explanation', {explanation}, 'selfReported', {self_reported},
                    'retentionDueAt', checks.retention_due_at, 'newerResult', {newer_result}
                ) ORDER BY page.band, checks.checked_at DESC, checks.id), '[]'::jsonb), {counts}
         FROM page
         JOIN checks ON (checks.workspace_id, checks.id) = (page.workspace_id, page.id)
         LEFT JOIN connector_check_records record
           ON record.workspace_id = checks.workspace_id AND record.check_id = checks.id",
        self_reported = self_reported_json("checks.workspace_id", "checks.id"),
        shown_title = test_title_search::starts_with_one_of("checks.title", "$10"),
    );
    let provider_names = filters.providers.map(|list| {
        list.iter()
            .map(|provider| provider.as_str().to_owned())
            .collect::<Vec<_>>()
    });
    // Planned with its own values every time. A kept statement gets one plan for all values after a few
    // uses, which reads the connector records without need and searches the current results one by one.
    let mut query = sqlx::query_as(sqlx::AssertSqlSafe(&sql[..]))
        .persistent(false)
        .bind(workspace)
        .bind(reviewer)
        .bind(i64::from(limit) + 1)
        .bind(filters.search)
        .bind(filters.results.map(<[CheckStatus]>::to_vec))
        .bind(provider_names)
        .bind(filters.repository)
        .bind(current)
        .bind(filters.finding_ids)
        .bind(test_title_search::english_titles(
            filters.search,
            filters.language,
        ));
    if let Some(cursor) = cursor {
        query = query.bind(cursor.checked_at).bind(cursor.id);
        if let Some(status) = cursor.status {
            query = query.bind(status);
        }
    }
    let (Json(mut checks), counts): (Json<Vec<CheckSummary>>, Option<Json<_>>) =
        query.fetch_one(connection).await?;
    let next_cursor = if checks.len() > usize::from(limit) {
        checks.truncate(usize::from(limit));
        checks.last().map(|check| CheckCursor {
            status: filters.group_by_result.then_some(check.status),
            checked_at: check.checked_at,
            id: check.id.clone(),
        })
    } else {
        None
    };
    Ok(CheckSummaries {
        checks,
        result_counts: counts.map(|Json(counts)| counts),
        next_cursor,
        access: None,
    })
}

pub async fn overview(
    connection: &mut PgConnection,
    member: Option<&Member>,
    source_counts: bool,
) -> Result<Overview, sqlx::Error> {
    let mut overview = match scope(member) {
        Some((workspace, reviewer)) => overview_in(&mut *connection, workspace, reviewer).await?,
        None => Overview::default(),
    };
    if source_counts {
        let (repositories, tenants) = match scope(member) {
            Some((workspace, reviewer)) => count_sources(connection, workspace, reviewer).await?,
            None => (0, 0),
        };
        overview.repository_count = Some(repositories);
        overview.tenant_count = Some(tenants);
    }
    Ok(overview)
}

/// How many distinct repositories and Google Workspace tenants the checks a member reads name. This
/// reads every one of these checks, earlier runs too, so a screen that shows neither figure leaves
/// it out.
async fn count_sources(
    connection: &mut PgConnection,
    workspace: &str,
    reviewer: Option<&str>,
) -> Result<(i64, i64), sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT count(DISTINCT checks.repository COLLATE "C")
                   FILTER (WHERE record.provider IS DISTINCT FROM 'google_workspace'
                                 AND (record.target_id IS NULL OR record.target_id NOT LIKE 'prowler:%')),
               count(DISTINCT checks.repository COLLATE "C")
                   FILTER (WHERE record.provider = 'google_workspace')
        FROM checks
        LEFT JOIN connector_check_records record
          ON (record.workspace_id, record.check_id) = (checks.workspace_id, checks.id)
        WHERE {check_scope}
          AND NOT EXISTS (SELECT 1 FROM custom_rule_results custom_result
                          WHERE (custom_result.workspace_id, custom_result.check_id)
                              = (checks.workspace_id, checks.id))
        "#,
        check_scope = check_scope(),
    )))
    .bind(workspace)
    .bind(reviewer)
    .fetch_one(connection)
    .await
}

/// How many of a workspace's current checks ([`current_check`]) have each result, and when the latest was checked: the
/// overview's totals over every check of the workspace, for a caller that reads them without a
/// member, such as an API token.
pub async fn workspace_totals(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<CheckTotals, sqlx::Error> {
    let overview = overview_in(connection, workspace, None).await?;
    Ok(CheckTotals {
        total: overview.total,
        passed: overview.passed,
        failed: overview.failed,
        insufficient_evidence: overview.insufficient_evidence,
        latest_checked_at: overview.latest_checked_at,
    })
}

/// Counts of checks by their result, with no check named.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CheckTotals {
    /// Every current check, whatever its result, not applicable included: the latest run of
    /// each rule on each target, and every self-reported check. Earlier runs are not counted.
    total: i64,
    passed: i64,
    failed: i64,
    insufficient_evidence: i64,
    /// When the latest check was checked; null while there is none.
    #[schema(required = true)]
    latest_checked_at: Option<DateTime<Utc>>,
}

async fn overview_in(
    connection: &mut PgConnection,
    workspace: &str,
    reviewer: Option<&str>,
) -> Result<Overview, sqlx::Error> {
    let overview = if reviewer.is_some() {
        scoped_overview_sql()
    } else {
        workspace_overview_sql()
    };
    sqlx::query_as(sqlx::AssertSqlSafe(overview))
        .bind(workspace)
        .bind(reviewer)
        .fetch_one(connection)
        .await
}

/// SQL: the newest checks of `source` as the overview lists them.
fn recent_checks_json(source: &str) -> String {
    format!(
        "(SELECT COALESCE(jsonb_agg(jsonb_build_object(
              'id', id, 'title', title, 'repository', repository,
              'checkedAt', checked_at, 'status', status, 'provider', provider,
              'selfReported', self_reported, 'retentionDueAt', retention_due_at
          ) ORDER BY checked_at DESC, id), '[]'::jsonb) FROM {source})"
    )
}

/// How many of the newest checks the overview lists.
const RECENT_CHECKS: i64 = 5;

/// SQL: the overview of a member who reads every check of the workspace `$1`, without reading the
/// history of earlier runs. The [`current_check`]s are the latest runs, every imported Prowler
/// finding (each has a row for its target in `live_connector_heads`) and the checks without a
/// connector record (each has its own row in `check_result_heads` or is a custom rule's result).
/// `OFFSET 0` keeps a lookup by key from becoming a read of all checks.
fn workspace_overview_sql() -> String {
    format!(
        r#"
        WITH {latest_runs}, current AS (
            SELECT run.status
            FROM (
                SELECT check_id FROM latest_run
                UNION
                SELECT record.check_id
                FROM live_connector_heads head
                JOIN connector_check_records record
                  ON (record.workspace_id, record.provider, record.rule_id, record.target_id)
                   = (head.workspace_id, head.provider, head.rule_id, head.target_id)
                WHERE head.workspace_id = $1 AND head.target_id LIKE 'prowler:%'
                UNION
                SELECT own.check_id
                FROM (
                    (SELECT check_id FROM check_result_heads WHERE workspace_id = $1
                     UNION
                     SELECT check_id FROM custom_rule_results WHERE workspace_id = $1)
                    EXCEPT
                    SELECT check_id FROM live_connector_heads WHERE workspace_id = $1
                ) own
                WHERE NOT EXISTS (
                    SELECT 1 FROM connector_check_records record
                    WHERE (record.workspace_id, record.check_id) = ($1, own.check_id))
            ) named
            CROSS JOIN LATERAL (
                SELECT status FROM checks
                WHERE (workspace_id, id) = ($1, named.check_id) AND tombstoned_at IS NULL
                OFFSET 0
            ) run
        ), recent AS (
            SELECT checks.id, checks.title, checks.repository, checks.checked_at, checks.status,
                   checks.retention_due_at, record.provider, {self_reported} AS self_reported
            FROM (
                SELECT * FROM checks WHERE workspace_id = $1 AND tombstoned_at IS NULL
                ORDER BY checked_at DESC, id LIMIT {RECENT_CHECKS}
            ) checks
            LEFT JOIN connector_check_records record
              ON (record.workspace_id, record.check_id) = (checks.workspace_id, checks.id)
        )
        SELECT count(*) AS total,
               count(*) FILTER (WHERE status = 'passed') AS passed,
               count(*) FILTER (WHERE status = 'failed') AS failed,
               count(*) FILTER (WHERE status = 'insufficient_evidence') AS insufficient_evidence,
               (SELECT checked_at FROM checks
                WHERE workspace_id = $1 AND tombstoned_at IS NULL
                ORDER BY checked_at DESC LIMIT 1) AS latest_checked_at,
               {recent_checks} AS recent_checks
        FROM current WHERE $2::text IS NULL
        "#,
        latest_runs = latest_runs(),
        self_reported = self_reported_json("checks.workspace_id", "checks.id"),
        recent_checks = recent_checks_json("recent"),
    )
}

/// SQL: the overview of the checks `$2` reads: of those in [`READER_CHECKS`], the ones [`check_scope`] admits.
fn scoped_overview_sql() -> String {
    format!(
        r#"
        WITH {latest_runs}, {READER_CHECKS}, authorized AS MATERIALIZED (
            SELECT checks.id, checks.title, checks.repository, checks.checked_at, checks.status,
                   checks.retention_due_at,
                   record.provider, {self_reported} AS self_reported, {current} AS current
            FROM reader_checks reader
            CROSS JOIN LATERAL (
                SELECT * FROM checks WHERE (workspace_id, id) = ($1, reader.check_id) OFFSET 0
            ) checks
            LEFT JOIN connector_check_records record
              ON record.workspace_id = checks.workspace_id AND record.check_id = checks.id
            WHERE {check_scope}
        ), recent AS (
            SELECT * FROM authorized ORDER BY checked_at DESC, id LIMIT {RECENT_CHECKS}
        )
        SELECT count(*) FILTER (WHERE current) AS total,
               count(*) FILTER (WHERE current AND status = 'passed') AS passed,
               count(*) FILTER (WHERE current AND status = 'failed') AS failed,
               count(*) FILTER (WHERE current AND status = 'insufficient_evidence')
                   AS insufficient_evidence,
               max(checked_at) AS latest_checked_at,
               {recent_checks} AS recent_checks
        FROM authorized
        "#,
        self_reported = self_reported_json("checks.workspace_id", "checks.id"),
        check_scope = check_scope(),
        current = current_check(),
        latest_runs = latest_runs(),
        recent_checks = recent_checks_json("recent"),
    )
}

pub async fn seed_demo(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut transaction = pool.begin().await?;
    sqlx::raw_sql(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../demo.sql"
    )))
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await
}

pub mod export;
pub mod reviewer_guard;
