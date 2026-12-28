//! What the tests passed over in one project although it still exists: virtual machines that do not
//! run, the threat detection that only running ones need, and App Engine versions that do not serve.

use serde_json::Value;

use super::{
    collect::{Snapshot, resources::Resources},
    essential_eight::{is_serving, running_vms},
    rules::{self, listed},
    security_operations::vm_threat_detection_not_on,
};
use crate::connector_contract::RuleIdentity;

/// The tests that judge virtual machines only while they run.
const VM_TESTS: [RuleIdentity; 6] = [
    rules::VM_OS_VULNERABILITY_REMEDIATION_SLA,
    rules::VULNERABILITY_SCANNING_CADENCE,
    rules::OSCONFIG_APP_CONTROL_POLICIES,
    rules::OSCONFIG_WINDOWS_INVENTORY,
    rules::VM_OS_VERSION_AND_EOL,
    rules::VM_OS_RELEASE_CURRENCY,
];

/// What the test `rule` did not judge, named as its failures name it. `None` for a test that passes
/// nothing over.
pub(super) fn passed_over(rule: &RuleIdentity, snapshot: &Snapshot) -> Option<Vec<String>> {
    let project = &snapshot.project;
    let mut names = Vec::new();
    // Each is named alone, so that one without a usable name does not hide the others.
    let mut add = |name: &dyn Fn(&mut Resources)| {
        let mut resources = Resources::default();
        name(&mut resources);
        names.extend(
            resources
                .finish()
                .into_iter()
                .flatten()
                .map(|found| found.id),
        );
    };
    if VM_TESTS.iter().any(|test| test.id == rule.id) {
        for vm in stopped_vms(snapshot) {
            add(&|resources| resources.vm(project, vm));
        }
    } else if rule.id == rules::SCC_THREAT_DETECTION_ENABLED.id {
        if running_vms(snapshot).is_empty()
            && !stopped_vms(snapshot).is_empty()
            && let Some(service) = vm_threat_detection_not_on(snapshot)
        {
            add(&|resources| {
                resources.nested(
                    project,
                    &["locations", "securityCenterServices"],
                    Some(service),
                );
            });
        }
    } else if rule.id == rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id {
        for version in listed(&snapshot.app_engine_versions).filter(|version| !is_serving(version))
        {
            add(&|resources| resources.app_version(project, version["name"].as_str()));
        }
    } else {
        return None;
    }
    Some(names)
}

fn stopped_vms(snapshot: &Snapshot) -> Vec<&Value> {
    let running = running_vms(snapshot);
    listed(&snapshot.compute_instances)
        .filter(|vm| !running.iter().any(|judged| std::ptr::eq(*judged, *vm)))
        .collect()
}
