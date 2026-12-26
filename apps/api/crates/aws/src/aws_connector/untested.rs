//! What a run passed over although it still exists: servers that are stopped, and the services a test
//! judges only for running servers, in a Region where every server is stopped. A pass is no proof
//! that a failure on one of them was fixed (`connector_check_fixed_by` in the database).
//!
//! A server EC2 no longer lists is gone and is not passed over.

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
