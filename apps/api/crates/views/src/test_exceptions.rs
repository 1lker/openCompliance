//! The approved exceptions that accept a test's failed results, so that the tests list and a test's
//! page say so beside the result, as the check's own page does.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use crate::{
    checks::CheckStatus,
    test_catalog_view::{ScopeState, Viewer},
};

/// SQL: until when an approved exception in force accepts the failed run `check` of workspace `$1`,
/// NULL while none does: it was decided on that run and accepts every resource it failed on, or it
/// covered the run when it arrived.
fn accepted_until(check: &str) -> String {
    format!(
        "(SELECT max(p.expires_at)
          FROM check_exception_proposals p
          JOIN check_exception_decisions d
            ON (d.workspace_id, d.check_id, d.exception_id) = (p.workspace_id, p.check_id, p.id)
          WHERE p.workspace_id = $1 AND d.decision = 'approved'
            AND p.expires_at > statement_timestamp()
            AND ((p.check_id = {check}
                  AND check_exception_accepts_run(p.workspace_id, p.check_id, p.accepted_resources))
                 OR EXISTS (
                     SELECT 1 FROM check_exception_coverage coverage
                     WHERE (coverage.workspace_id, coverage.covered_check_id) = ($1, {check})
                       AND (coverage.check_id, coverage.exception_id) = (p.check_id, p.id))))"
    )
}

/// Notes on each failed result that counts until when an exception accepts it. A scheduled GitHub
/// run stands for several pull requests, so it is accepted only when each one that failed is. An
/// exception is the workspace's own decision, which a reviewer reads on the checks shared with them.
pub(crate) async fn note<'a>(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    scopes: impl Iterator<Item = &'a mut ScopeState>,
) -> Result<(), sqlx::Error> {
    if viewer.reviewer.is_some() {
        return Ok(());
    }
    let mut failed: Vec<&mut ScopeState> = scopes
        .filter(|scope| {
            scope.result == CheckStatus::Failed && !scope.lapsed && scope.check_id.is_some()
        })
        .collect();
    if failed.is_empty() {
        return Ok(());
    }
    let checks: Vec<String> = failed
        .iter()
        .filter_map(|scope| scope.check_id.clone())
        .collect();
    let mut accepted: HashMap<String, DateTime<Utc>> =
        sqlx::query_as::<_, (String, DateTime<Utc>)>(sqlx::AssertSqlSafe(format!(
            "SELECT asked.check_id, own.until
             FROM unnest($2::text[]) AS asked(check_id)
             CROSS JOIN LATERAL (SELECT {own} AS until) own
             WHERE own.until IS NOT NULL",
            own = accepted_until("asked.check_id"),
        )))
        .bind(viewer.workspace)
        .bind(&checks)
        .fetch_all(&mut *connection)
        .await?
        .into_iter()
        .collect();
    if accepted.is_empty() {
        return Ok(());
    }
    let asked: Vec<String> = accepted.keys().cloned().collect();
    // The other failed pull requests of each scheduled run, with until when each is accepted.
    let siblings: Vec<(String, Option<DateTime<Utc>>)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT latest.check_id, {other}
             FROM (SELECT link.check_id, max(link.run_id) AS run_id
                   FROM github_scheduled_check_run_checks link
                   WHERE link.workspace_id = $1 AND link.check_id = ANY($2)
                   GROUP BY link.check_id) latest
             JOIN github_scheduled_check_run_checks sibling
               ON (sibling.workspace_id, sibling.run_id) = ($1, latest.run_id)
              AND sibling.check_id <> latest.check_id
             JOIN checks run ON (run.workspace_id, run.id) = (sibling.workspace_id, sibling.check_id)
             WHERE run.status = 'failed'",
            other = accepted_until("sibling.check_id"),
        )))
        .bind(viewer.workspace)
        .bind(&asked)
        .fetch_all(connection)
        .await?;
    for (check, until) in siblings {
        match (accepted.get(&check).copied(), until) {
            (Some(own), Some(other)) => {
                accepted.insert(check, own.min(other));
            }
            _ => {
                accepted.remove(&check);
            }
        }
    }
    for scope in &mut failed {
        scope.exception_until = scope
            .check_id
            .as_ref()
            .and_then(|check| accepted.get(check).copied());
    }
    Ok(())
}
