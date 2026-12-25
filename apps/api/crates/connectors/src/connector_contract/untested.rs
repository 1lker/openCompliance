//! What a run passed over although it still exists, such as a server that is stopped or a cluster that
//! is paused. A pass is no proof that a failure on it was fixed (`connector_check_fixed_by` in the
//! database), and the task on that failure may be closed without one. A resource the source no longer
//! lists is gone and is not passed over.

use sqlx::PgConnection;

/// A Region as the second part of a failing resource's name, so that a name such as
/// `iam-policy/a/b` is not taken for one.
const REGION: &str = "^[a-z]{2}(-[a-z]+)+-[0-9]+$";

/// Stores what earlier runs of the test of the check `check_id`, a pass, failed on and this run did
/// not test again: it is in `passed_over`, or in a Region that is not one of `regions`, those the run
/// read (`None` for a source without AWS Regions). A failure that names no resource counts as not
/// tested again when the run passed anything over or read fewer Regions than the failed one.
pub async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
    passed_over: &[String],
    regions: Option<&[String]>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO connector_check_untested (workspace_id, check_id, failed)
         SELECT DISTINCT $1, $2, untested.failed
         FROM connector_check_records run
         JOIN connector_check_records earlier
           ON (earlier.workspace_id, earlier.provider, earlier.rule_id, earlier.target_id)
            = (run.workspace_id, run.provider, run.rule_id, run.target_id)
         JOIN checks failure
           ON (failure.workspace_id, failure.id) = (earlier.workspace_id, earlier.check_id)
          AND failure.status = 'failed'
         CROSS JOIN LATERAL (
             SELECT connector_check_failing_resources(earlier.record) AS failing
         ) named
         CROSS JOIN LATERAL (
             SELECT failed FROM unnest(named.failing) failed
             WHERE EXISTS (SELECT 1 FROM unnest($3::text[]) passed_over
                           WHERE starts_with(failed || '/', passed_over || '/'))
                OR (split_part(failed, '/', 3) <> '' AND split_part(failed, '/', 2) ~ $5
                    AND split_part(failed, '/', 2) <> ALL($4))
             UNION ALL
             SELECT '' WHERE cardinality(named.failing) = 0
               AND (cardinality($3) > 0
                    OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(
                                   earlier.record->'run'->'requestedScope') scope
                               WHERE scope ~ $5 AND scope <> ALL($4)))
         ) untested
         WHERE (run.workspace_id, run.check_id) = ($1, $2)
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(passed_over)
    .bind(regions)
    .bind(REGION)
    .execute(connection)
    .await?;
    Ok(())
}

/// Follows the check `check_id` with the tasks on earlier failures of its test. While such a failure
/// is over but not proven fixed, because the pass that ended it left resources out or did not test
/// again what had failed ([`record`]), a member may close its task without proof, also when the test
/// has failed on something else since.
pub async fn follow(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH followed AS (
             SELECT DISTINCT task.failure_check_id AS check_id, latest.provider,
                    connector_check_over($1, task.failure_check_id)
                        AND connector_check_fixed_by($1, task.failure_check_id) IS NULL AS unproven
             FROM connector_check_records latest
             JOIN connector_check_records failure
               ON (failure.workspace_id, failure.provider, failure.rule_id, failure.target_id)
                = (latest.workspace_id, latest.provider, latest.rule_id, latest.target_id)
             JOIN remediation_tasks task
               ON (task.workspace_id, task.failure_check_id) = (failure.workspace_id, failure.check_id)
             WHERE (latest.workspace_id, latest.check_id) = ($1, $2)
               AND task.source_kind = 'connector_check' AND task.verified_at IS NULL
         ), ended AS (
             DELETE FROM removed_connector_check_records marker USING followed
             WHERE (marker.workspace_id, marker.check_id) = ($1, followed.check_id)
               AND marker.left_out AND NOT followed.unproven
         )
         INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at, left_out)
         SELECT $1, check_id, provider, statement_timestamp(), true FROM followed WHERE unproven
         ON CONFLICT (workspace_id, check_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(check_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// The tests that failed while something was in use and pass once it is stopped, after asserting
/// that each such pass tells it passed over everything the test had failed on.
#[cfg(any(test, feature = "test-support"))]
pub fn passes_once_stopped(
    in_use: &[super::CheckResult],
    stopped: &[super::CheckResult],
) -> std::collections::BTreeSet<&'static str> {
    use super::Outcome;

    let mut tests = std::collections::BTreeSet::new();
    for (failure, pass) in in_use.iter().zip(stopped) {
        let rule = failure.collection().rule.id;
        assert_eq!(rule, pass.collection().rule.id);
        if (failure.outcome(), pass.outcome()) != (Outcome::Failed, Outcome::Passed) {
            continue;
        }
        let failed = failure.failing_resources();
        assert!(!failed.is_empty(), "{rule} names what failed");
        let passed_over = pass.passed_over().unwrap_or_default();
        for resource in failed {
            assert!(
                passed_over.contains(&resource.id),
                "{rule} passed over {}, not {passed_over:?}",
                resource.id
            );
        }
        tests.insert(rule);
    }
    tests
}
