//! When a finding waits for its tester's retest: one rule for their My work and the finding's own page.

use sqlx::PgConnection;

/// SQL: the outcome of the finding aliased `finding`'s latest report, NULL when it has none.
pub const LATEST_OUTCOME: &str = "(SELECT report.outcome FROM external_finding_reports report
     WHERE (report.workspace_id,report.finding_id)=(finding.workspace_id,finding.id)
     ORDER BY report.revision_number DESC LIMIT 1)";

/// SQL: compares [`LATEST_OUTCOME`]; a finding without a report compares as NULL.
pub const NOT_RESOLVED: &str = "<>'resolved'";

/// SQL: whether the finding aliased `finding` waits for a fix rather than for its tester: a remediation
/// task is open, or no verified fix stands, because there is none or a later retest found the finding
/// still open.
pub const WAITS_FOR_FIX: &str = "(EXISTS (
     SELECT 1 FROM remediation_tasks task
     WHERE (task.workspace_id,task.source_kind,task.source_id)
         =(finding.workspace_id,'external_finding',finding.id)
       AND task.verified_at IS NULL
 ) OR NOT EXISTS (
     SELECT 1 FROM remediation_tasks task
     WHERE (task.workspace_id,task.source_kind,task.source_id)
         =(finding.workspace_id,'external_finding',finding.id)
       AND NOT EXISTS (
           SELECT 1 FROM external_finding_reports report
           WHERE (report.workspace_id,report.finding_id)=(finding.workspace_id,finding.id)
             AND report.recorded_at>task.verified_at
             AND report.outcome='still_open'
             AND NOT EXISTS (
                 SELECT 1 FROM external_finding_reports later
                 WHERE (later.workspace_id,later.finding_id)=(report.workspace_id,report.finding_id)
                   AND later.revision_number>report.revision_number
                   AND later.outcome='resolved'
             )
       )
 ))";

/// SQL: whether the finding aliased `finding` is ready for its retest. A finding that waits for a fix is in
/// the remediation list instead, so it never stands in both.
pub fn retest_due() -> String {
    format!("{LATEST_OUTCOME}{NOT_RESOLVED} AND NOT {WAITS_FOR_FIX}")
}

/// Whether this finding is ready for its retest.
pub(super) async fn waits_for_retest(
    connection: &mut PgConnection,
    workspace_id: &str,
    finding_id: &str,
) -> Result<bool, sqlx::Error> {
    let due = retest_due();
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM external_findings finding
                        WHERE finding.workspace_id=$1 AND finding.id=$2 AND {due})"
    )))
    .bind(workspace_id)
    .bind(finding_id)
    .fetch_one(connection)
    .await
}
