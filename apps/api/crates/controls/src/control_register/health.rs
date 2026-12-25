//! Unified server health rule for a control's current revision, shared by the controls register,
//! the control peek, and the control record header.
//!
//! Freshness (`evidence_schedule`) only answers whether some dated evidence exists on the current
//! revision. Health combines freshness with every condition that prevents a control from counting
//! as healthy:
//! - retired controls read `retired`,
//! - excluded controls read `excluded`,
//! - a failed pinned check on the current revision, or one of the control's own connector tests
//!   failing today (`evidence_schedule::control_test_results`), reads `check_failed`,
//! - an insufficient pinned check or own test, or an unreported custom rule, reads
//!   `check_insufficient`,
//! - a `needs_work` review with an open remediation task reads `needs_work`,
//! - an automated control whose source connector is disconnected, revoked, or not configured reads
//!   `source_disconnected`,
//! - an active required evidence item that is missing or stale reads `required_items_missing`,
//! - otherwise health follows the control's evidence freshness (`stale`, `due_soon`,
//!   `never_provided`, or `current`).

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    TODAY_UTC,
    evidence_items::{item_asked_sql, latest_covering_evidence_on_sql},
    evidence_links::counted_link_join,
    evidence_schedule::{already_said, control_test_results},
};
use crate::{checks::CheckStatus, custom_rules::check_not_reported, test_catalog};

/// Server-computed health of a control on its current revision.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ControlHealthState {
    /// The control has been retired and is no longer active.
    Retired,
    /// The control is excluded from scope.
    Excluded,
    /// At least one pinned check on the current revision, or one of the control's own connector
    /// tests today, failed.
    CheckFailed,
    /// At least one pinned check on the current revision or own connector test today lacked
    /// evidence, or a pinned check passed for an unreported custom rule.
    CheckInsufficient,
    /// A "needs work" review has an open remediation task.
    NeedsWork,
    /// The automated control's source connector is disconnected, revoked, or not configured.
    SourceDisconnected,
    /// At least one active required evidence item is missing or stale.
    RequiredItemsMissing,
    /// Evidence exists on the current revision, but none counts for the current schedule period
    /// (or it has expired).
    Stale,
    /// Previous period is covered and the current period's grace window is open.
    DueSoon,
    /// No evidence has been recorded on the current revision.
    NeverProvided,
    /// Evidence is current, linked checks pass, required items are covered, the source connector
    /// is connected (when automated), and no review remediation is open.
    Current,
}

/// Full health snapshot of a control's current revision, computed on the server.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlHealth {
    pub state: ControlHealthState,
    /// Due date while `due_soon`; otherwise the date of the latest covering evidence.
    #[schema(required = true)]
    pub evidence_date: Option<NaiveDate>,
    /// Outcome of the newest non-tombstoned, non-`not_applicable` check pinned to the current
    /// revision or own connector test result today.
    #[schema(required = true)]
    pub latest_check_result: Option<CheckStatus>,
    /// Timestamp of that newest check.
    #[schema(required = true)]
    pub latest_check_at: Option<DateTime<Utc>>,
    /// Timestamp of the newest failing pinned check or own test run, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub latest_failed_check_at: Option<DateTime<Utc>>,
    /// Distinct non-tombstoned checks pinned to the current revision, and own connector tests not
    /// pinned, whose worst outcome is failed.
    pub failed_checks: i64,
    /// Distinct pinned checks and own connector tests whose worst outcome is insufficient evidence.
    pub insufficient_checks: i64,
    /// Distinct non-tombstoned checks pinned to the current revision that passed for a custom rule
    /// not reported within its cadence.
    pub not_reported_checks: i64,
    /// Distinct pinned checks that passed and are reported, and own connector tests that pass.
    pub passed_checks: i64,
    /// Active required evidence items that are missing or stale.
    pub missing_required_items: i64,
    /// Total active required evidence items on the control.
    pub total_required_items: i64,
    /// Connector provider behind `automatedRule`, when the control is continuous automated with a
    /// known rule.
    #[schema(required = true)]
    pub source_provider: Option<String>,
    /// True when the control names an automated rule whose source connector is not connected.
    pub source_disconnected: bool,
    /// True when the source connector was explicitly disconnected or had credentials revoked
    /// (as opposed to never configured).
    pub source_explicitly_disconnected: bool,
    /// Open remediation tasks opened by a "needs work" review of this control.
    pub open_remediation_count: i64,
    /// Earliest due date among open review remediation tasks, when any exist.
    #[schema(required = true)]
    pub open_remediation_due_on: Option<NaiveDate>,
}

/// Builds a SQL expression mapping an automated rule version string (e.g.
/// `github.change-approval@1`) to its connector provider slug (e.g. `github`), generated from
/// [`test_catalog::SHIPPED`] so every shipped rule stays in sync.
pub(crate) fn rule_provider_sql(rule_expr: &str) -> String {
    let mut by_prefix: BTreeMap<&'static str, &'static str> = BTreeMap::new();
    for entry in test_catalog::SHIPPED {
        if let Some(prefix) = entry.rule.id.split('.').next() {
            by_prefix.insert(prefix, entry.provider().as_str());
        }
    }
    let cases: String = by_prefix
        .into_iter()
        .map(|(prefix, provider)| format!("WHEN '{prefix}' THEN '{provider}'"))
        .collect::<Vec<_>>()
        .join(" ");
    format!("CASE split_part(COALESCE({rule_expr}, ''), '.', 1) {cases} ELSE NULL END")
}

/// SQL: whether `provider` (an expression) is connected in `workspace`, as a control's health judges
/// its automated source in [`health_join`]: no member has it stopped (disconnected, turned off or
/// without its settings), and its newest health event, or without one its inventory, says it is set
/// up. False without a provider.
pub(crate) fn source_connected(workspace: &str, provider: &str) -> String {
    format!(
        "({provider} IS NOT NULL
          AND connector_stopped_at({workspace}, {provider}) IS NULL
          AND COALESCE(
              (SELECT event.state NOT IN ('not_configured', 'revoked')
               FROM connector_health_events event
               WHERE (event.workspace_id, event.provider) = ({workspace}, {provider})
               ORDER BY event.id DESC LIMIT 1),
              EXISTS (
                  SELECT 1 FROM connector_inventory inventory
                  WHERE (inventory.workspace_id, inventory.provider) = ({workspace}, {provider})
                    AND inventory.disconnected_at IS NULL
              )
          ))"
    )
}

/// SQL: today's results of the control's own tests ([`control_test_results`], whose columns it
/// keeps) that are not [`already_said`] by a check pinned to `revision`, so no result counts twice.
pub(crate) fn own_tests_not_pinned(workspace: &str, control: &str, revision: &str) -> String {
    let own_results = control_test_results(workspace, control);
    let already_said = already_said("own", "counted");
    let counted = counted_link_join("pinned", None);
    format!(
        "SELECT own.* FROM ({own_results}) own
         WHERE NOT EXISTS (
             SELECT 1 FROM control_evidence_links pinned
             {counted}
             WHERE (pinned.workspace_id, pinned.control_id, pinned.control_revision, counted.check_id)
                 = ({workspace}, {control}, {revision}, own.check_id)
               AND pinned.removed_at IS NULL AND pinned.result <> 'not_applicable' AND {already_said}
               AND NOT EXISTS (
                   SELECT 1 FROM review_evidence_receipts r_t
                   WHERE (r_t.workspace_id, r_t.check_id, r_t.evidence_revision_digest)
                       = (pinned.workspace_id, pinned.check_id, pinned.evidence_revision_digest)
                     AND r_t.tombstoned_at IS NOT NULL
               )
         )"
    )
}

/// SQL: a `LEFT JOIN LATERAL` yielding `health` (a JSONB [`ControlHealth`] object) for the
/// current revision of control `control` in `workspace`, reading freshness from `freshness_state`
/// and `freshness_on` (already computed by `evidence_schedule::freshness_join`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn health_join(
    workspace: &str,
    control: &str,
    revision: &str,
    definition: &str,
    retired_at: &str,
    freshness_state: &str,
    freshness_on: &str,
) -> String {
    let not_reported = check_not_reported(
        "link.workspace_id",
        "counted.check_id",
        "statement_timestamp()",
        None,
    );
    let item_asked = item_asked_sql("i", None);
    let latest_item_on =
        latest_covering_evidence_on_sql("i", "latest_item.definition", revision, None);
    let provider_sql = rule_provider_sql(&format!("{definition}->>'automatedRule'"));
    let own_results = own_tests_not_pinned(workspace, control, revision);
    let counted = counted_link_join("link", None);
    format!(
        "LEFT JOIN LATERAL (
            SELECT jsonb_build_object(
                'state', CASE
                    WHEN {retired_at} IS NOT NULL THEN 'retired'
                    WHEN {definition}->>'applicability' = 'excluded' THEN 'excluded'
                    WHEN pinned_checks.failed_checks > 0 THEN 'check_failed'
                    WHEN pinned_checks.insufficient_checks > 0 OR pinned_checks.not_reported_checks > 0 THEN 'check_insufficient'
                    WHEN open_rem.open_count > 0 THEN 'needs_work'
                    WHEN source_conn.disconnected THEN 'source_disconnected'
                    WHEN req_items.missing_count > 0 THEN 'required_items_missing'
                    WHEN {freshness_state} = 'stale' THEN 'stale'
                    WHEN {freshness_state} = 'due_soon' THEN 'due_soon'
                    WHEN {freshness_state} = 'never_provided' THEN 'never_provided'
                    ELSE 'current'
                END,
                'evidenceDate', {freshness_on},
                'latestCheckResult', latest_check.result,
                'latestCheckAt', latest_check.checked_at,
                'latestFailedCheckAt', pinned_checks.latest_failed_check_at,
                'failedChecks', pinned_checks.failed_checks,
                'insufficientChecks', pinned_checks.insufficient_checks,
                'notReportedChecks', pinned_checks.not_reported_checks,
                'passedChecks', pinned_checks.passed_checks,
                'missingRequiredItems', req_items.missing_count,
                'totalRequiredItems', req_items.total_count,
                'sourceProvider', source_conn.provider,
                'sourceDisconnected', source_conn.disconnected,
                'sourceExplicitlyDisconnected', source_conn.explicitly_disconnected,
                'openRemediationCount', open_rem.open_count,
                'openRemediationDueOn', open_rem.earliest_due_on
            ) AS health
            FROM (SELECT TRUE) _health_anchor
            -- Today's results of the control's own connector tests not pinned to the current
            -- revision, read once for the counts and the newest result.
            CROSS JOIN LATERAL (
                SELECT COALESCE(jsonb_agg(jsonb_build_object(
                           'result', own.result, 'checked_at', own.checked_at
                       )), '[]'::jsonb) AS results
                FROM ({own_results}) own
            ) own_tests
            CROSS JOIN LATERAL (
                SELECT count(*) FILTER (WHERE per_check.result = 'failed')::bigint AS failed_checks,
                       max(per_check.checked_at) FILTER (WHERE per_check.result = 'failed') AS latest_failed_check_at,
                       count(*) FILTER (WHERE per_check.result = 'insufficient_evidence')::bigint AS insufficient_checks,
                       count(*) FILTER (WHERE per_check.result = 'passed' AND per_check.not_reported)::bigint AS not_reported_checks,
                       count(*) FILTER (WHERE per_check.result = 'passed' AND NOT per_check.not_reported)::bigint AS passed_checks
                FROM (
                    SELECT own.result, own.checked_at, FALSE AS not_reported
                    FROM jsonb_to_recordset(own_tests.results) AS own(result text, checked_at timestamptz)
                    UNION ALL
                    (SELECT DISTINCT ON (counted.check_id)
                           counted.result::text,
                           counted.checked_at,
                           {not_reported} AS not_reported
                    FROM control_evidence_links link
                    {counted}
                    WHERE (link.workspace_id, link.control_id, link.control_revision)
                        = ({workspace}, {control}, {revision})
                      AND link.removed_at IS NULL AND link.result <> 'not_applicable'
                      AND NOT EXISTS (
                          SELECT 1 FROM checks ch_t
                          WHERE (ch_t.workspace_id, ch_t.id) = (link.workspace_id, link.check_id)
                            AND ch_t.tombstoned_at IS NOT NULL
                      )
                      AND NOT EXISTS (
                          SELECT 1 FROM review_evidence_receipts r_t
                          WHERE (r_t.workspace_id, r_t.check_id, r_t.evidence_revision_digest)
                              = (link.workspace_id, link.check_id, link.evidence_revision_digest)
                            AND r_t.tombstoned_at IS NOT NULL
                      )
                    ORDER BY counted.check_id,
                             CASE counted.result
                                 WHEN 'failed' THEN 0
                                 WHEN 'insufficient_evidence' THEN 1
                                 WHEN 'passed' THEN 2
                                 ELSE 3
                             END,
                             counted.checked_at DESC, link.id DESC)
                ) per_check
            ) pinned_checks
            LEFT JOIN LATERAL (
                SELECT newest.result, newest.checked_at FROM (
                SELECT own.result, own.checked_at, 0::bigint AS link_id
                FROM jsonb_to_recordset(own_tests.results) AS own(result text, checked_at timestamptz)
                UNION ALL
                (SELECT counted.result::text AS result, counted.checked_at, link.id AS link_id
                FROM control_evidence_links link
                {counted}
                WHERE (link.workspace_id, link.control_id, link.control_revision)
                    = ({workspace}, {control}, {revision})
                  AND link.removed_at IS NULL AND link.result <> 'not_applicable'
                  AND NOT EXISTS (
                      SELECT 1 FROM checks ch_t
                      WHERE (ch_t.workspace_id, ch_t.id) = (link.workspace_id, link.check_id)
                        AND ch_t.tombstoned_at IS NOT NULL
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM review_evidence_receipts r_t
                      WHERE (r_t.workspace_id, r_t.check_id, r_t.evidence_revision_digest)
                          = (link.workspace_id, link.check_id, link.evidence_revision_digest)
                        AND r_t.tombstoned_at IS NOT NULL
                  )
                ORDER BY counted.checked_at DESC, link.id DESC
                LIMIT 1)
                ) newest
                ORDER BY newest.checked_at DESC, newest.link_id DESC
                LIMIT 1
            ) latest_check ON TRUE
            CROSS JOIN LATERAL (
                SELECT count(*)::bigint AS open_count,
                       min(task.due_on) AS earliest_due_on
                FROM program_control_reviews review
                JOIN remediation_tasks task
                  ON task.source_kind = 'control_review'
                 AND (task.workspace_id, task.source_id) = (review.workspace_id, review.id::text)
                WHERE (review.workspace_id, review.control_id) = ({workspace}, {control})
                  AND review.outcome = 'needs_work'
                  AND task.verified_at IS NULL
            ) open_rem
            CROSS JOIN LATERAL (
                SELECT src.provider,
                       CASE
                           WHEN src.provider IS NULL THEN FALSE
                           WHEN src.disconnected_at IS NOT NULL THEN TRUE
                           WHEN src.health_state IS NOT NULL THEN src.health_state IN ('not_configured', 'revoked')
                           ELSE NOT src.inventory_connected
                       END AS disconnected,
                       CASE
                           WHEN src.provider IS NULL THEN FALSE
                           WHEN src.disconnected_at IS NOT NULL THEN TRUE
                           ELSE COALESCE(src.health_state = 'revoked', FALSE)
                       END AS explicitly_disconnected
                FROM (
                    SELECT mapped.provider,
                           CASE WHEN mapped.provider IS NOT NULL
                                THEN connector_stopped_at({workspace}, mapped.provider)
                           END AS disconnected_at,
                           CASE WHEN mapped.provider IS NOT NULL
                                THEN (
                                    SELECT health.state
                                    FROM connector_health_events health
                                    WHERE health.workspace_id = {workspace}
                                      AND health.provider = mapped.provider
                                    ORDER BY health.id DESC
                                    LIMIT 1
                                )
                           END AS health_state,
                           CASE WHEN mapped.provider IS NOT NULL
                                THEN EXISTS (
                                    SELECT 1 FROM connector_inventory inv
                                    WHERE inv.workspace_id = {workspace}
                                      AND inv.provider = mapped.provider
                                      AND inv.disconnected_at IS NULL
                                )
                                ELSE FALSE
                           END AS inventory_connected
                    FROM (
                        SELECT CASE
                                   WHEN {definition}->>'evidenceCadence' = 'continuous_automated'
                                        AND NULLIF({definition}->>'automatedRule', '') IS NOT NULL
                                   THEN ({provider_sql})
                                   ELSE NULL
                               END AS provider
                        OFFSET 0
                    ) mapped
                    -- Keep the provider lookups shared across the health fields.
                    OFFSET 0
                ) src
            ) source_conn
            CROSS JOIN LATERAL (
                SELECT count(*)::bigint AS total_count,
                       count(*) FILTER (
                           WHERE item_eval.latest_on IS NULL
                              OR (
                                  item_eval.cadence = 'periodic'
                                  AND item_eval.interval_months IS NOT NULL
                                  AND (item_eval.latest_on + make_interval(months => item_eval.interval_months))::date < {TODAY_UTC}
                              )
                       )::bigint AS missing_count
                FROM (
                    SELECT latest_item.definition->>'cadence' AS cadence,
                           CASE COALESCE(
                               NULLIF(latest_item.definition->>'interval', ''),
                               NULLIF({definition}->>'evidenceInterval', '')
                           )
                               WHEN 'monthly' THEN 1
                               WHEN 'quarterly' THEN 3
                               WHEN 'half_yearly' THEN 6
                               WHEN 'yearly' THEN 12
                               ELSE NULL
                           END AS interval_months,
                           ({latest_item_on}) AS latest_on
                    FROM control_evidence_items i
                    CROSS JOIN LATERAL (
                        SELECT r.definition, r.status
                        FROM control_evidence_item_revisions r
                        WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
                        ORDER BY r.revision DESC
                        LIMIT 1
                    ) latest_item
                    WHERE (i.workspace_id, i.control_id) = ({workspace}, {control})
                      AND latest_item.status = 'active'
                      AND latest_item.definition->>'need' = 'required'
                      AND {item_asked}
                ) item_eval
            ) req_items
        ) current_health ON TRUE"
    )
}
