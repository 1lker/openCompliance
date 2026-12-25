//! What a run passed over although it still exists: servers that are stopped, and the services a test
//! judges only for running servers, in a Region where every server is stopped. A pass is no proof
//! that a failure on one of them was fixed (`connector_check_fixed_by` in the database).
//!
//! A server EC2 no longer lists is gone and is not passed over.

use sqlx::PgConnection;

use super::{
    collect::Evaluation,
    rules,
    source::{CallError, Ec2Instance},
};
use crate::connector_contract::RuleIdentity;

/// The tests that judge servers only while they run.
const SERVER_TESTS: [RuleIdentity; 8] = [
    rules::INSPECTOR_VULNERABILITY_SLA,
    rules::INSPECTOR_SCANNING_COVERAGE,
    rules::SSM_WINDOWS_FEATURE_INVENTORY,
    rules::SSM_APP_CONTROL_COMPLIANCE,
    rules::SSM_OS_VERSION_AND_EOL,
    rules::SSM_OS_RELEASE_CURRENCY,
    rules::CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS,
    rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
];
/// What the records of failed runs call a server.
const SERVERS: [&str; 2] = ["ec2-instance", "managed-server"];
/// What they call the services these tests judge for running servers. Such a service may also serve
/// something that was tested, such as a Kubernetes cluster. The record does not tell what it failed
/// for, so it counts as passed over.
const SERVICES_OF_SERVERS: [&str; 2] = ["guardduty-detector", "ssm-association"];
/// A Region as the second part of a failing resource's name, so that a name such as
/// `iam-policy/a/b` is not taken for one.
const REGION: &str = "^[a-z]{2}(-[a-z]+)+-[0-9]+$";

/// Notes in the evaluation of each test on servers what it passed over: names of failing resources,
/// or the leading parts that several of them share.
pub(crate) fn note(
    servers: &[(String, Result<Vec<Ec2Instance>, CallError>)],
    evaluations: &mut [(RuleIdentity, Evaluation)],
) {
    let mut passed_over = Vec::new();
    for (region, listed) in servers {
        // An unread listing leaves the test without a verdict, so there is no pass to hold back.
        let Ok(listed) = listed else { continue };
        let stopped = || listed.iter().filter(|server| !server.running);
        passed_over.extend(stopped().flat_map(|server| {
            SERVERS.map(|kind| format!("{kind}/{region}/{}", server.id.trim()))
        }));
        if stopped().next().is_some() && listed.iter().all(|server| !server.running) {
            passed_over.extend(SERVICES_OF_SERVERS.map(|kind| format!("{kind}/{region}")));
        }
    }
    for (rule, evaluation) in evaluations {
        if SERVER_TESTS.iter().any(|test| test.id == rule.id) {
            evaluation.passed_over.clone_from(&passed_over);
        }
    }
}

/// Stores what earlier runs of the test of the check `check_id`, a pass, failed on and this run did
/// not test again: it is in `passed_over`, or in a Region that is not one of `regions`, those the run
/// read. A failure that names no resource counts as not tested again when the run passed anything
/// over or read fewer Regions than the failed one.
pub(crate) async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
    passed_over: &[String],
    regions: &[String],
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
