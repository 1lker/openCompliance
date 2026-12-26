//! What the tests passed over although it still exists: clusters that are paused.

use super::{Inputs, catalog};
use crate::connector_contract::{CheckResult, RuleIdentity};

/// The tests that judge clusters only while they are not paused.
const CLUSTER_TESTS: [RuleIdentity; 8] = [
    catalog::TLS_MIN_VERSION_AND_CIPHERS,
    catalog::CLOUD_BACKUPS_ENABLED,
    catalog::SUPPORTED_MONGODB_VERSION,
    catalog::CMK_ENCRYPTION_AT_REST,
    catalog::BACKUP_PITR_AND_RETENTION,
    catalog::CLUSTER_TERMINATION_PROTECTION,
    catalog::BACKUP_RESTORE_TESTED,
    catalog::CLUSTER_HARDENING_PROCESS_ARGS,
];
/// Tells each result of a test on clusters what it passed over, named as its failures name it: the
/// paused clusters, and for the tests that also judge a project, one whose clusters are all paused.
pub(super) fn note(inputs: &Inputs, results: Vec<CheckResult>) -> Vec<CheckResult> {
    let paused: Vec<String> = inputs
        .groups
        .iter()
        .flat_map(|group| &group.clusters)
        .filter(|cluster| cluster.paused)
        .map(|cluster| format!("cluster/{}", cluster.id))
        .collect();
    // Flex clusters can't be paused. The restore test judges a project by them too.
    let idle_projects = |counts_flex: bool| {
        let idle = inputs.groups.iter().filter(move |group| {
            let mut clusters = group.clusters.iter();
            clusters.clone().any(|cluster| cluster.paused)
                && clusters.all(|cluster| cluster.paused || !cluster.is_dedicated())
                && (!counts_flex || group.flex_clusters.is_empty())
        });
        idle.map(|group| format!("project/{}", group.id))
    };
    results
        .into_iter()
        .map(|result| {
            let is = |test: &RuleIdentity| test.id == result.collection().rule.id;
            if !CLUSTER_TESTS.iter().any(is) {
                return result;
            }
            let mut passed_over = paused.clone();
            if is(&catalog::CMK_ENCRYPTION_AT_REST) {
                passed_over.extend(idle_projects(false));
            } else if is(&catalog::BACKUP_RESTORE_TESTED) {
                passed_over.extend(idle_projects(true));
            }
            result.passing_over(passed_over)
        })
        .collect()
}
