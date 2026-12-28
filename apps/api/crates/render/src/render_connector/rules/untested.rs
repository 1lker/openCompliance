//! What the tests passed over although it still exists: services and databases that are suspended, and
//! the disks and custom domains of suspended services.

use super::{
    CUSTOM_DOMAIN_ONRENDER_SUBDOMAIN_DISABLED, CUSTOM_DOMAINS_VERIFIED, DISKS_SNAPSHOTS_RECENT,
    Inputs, KEY_VALUE_IP_ALLOWLIST_RESTRICTED, KEY_VALUE_SUPPORTED_ENGINE, LOG_STREAM_CONFIGURED,
    POSTGRES_CREDENTIAL_ROTATION, POSTGRES_HIGH_AVAILABILITY, POSTGRES_IP_ALLOWLIST_RESTRICTED,
    POSTGRES_PITR_AVAILABLE, POSTGRES_STORAGE_AUTOSCALING, POSTGRES_SUPPORTED_VERSION,
    PUBLIC_SERVICES_APPROVED, SERVICES_DEPLOY_AFTER_CI_OR_MANUAL, STATIC_SITES_HSTS_HEADER,
    WEB_SERVICES_IP_ALLOWLIST_RESTRICTED,
};
use crate::connector_contract::{CheckResult, RuleIdentity};

const SERVICE_TESTS: [RuleIdentity; 5] = [
    PUBLIC_SERVICES_APPROVED,
    SERVICES_DEPLOY_AFTER_CI_OR_MANUAL,
    WEB_SERVICES_IP_ALLOWLIST_RESTRICTED,
    CUSTOM_DOMAIN_ONRENDER_SUBDOMAIN_DISABLED,
    STATIC_SITES_HSTS_HEADER,
];
const POSTGRES_TESTS: [RuleIdentity; 6] = [
    POSTGRES_IP_ALLOWLIST_RESTRICTED,
    POSTGRES_PITR_AVAILABLE,
    POSTGRES_SUPPORTED_VERSION,
    POSTGRES_HIGH_AVAILABILITY,
    POSTGRES_STORAGE_AUTOSCALING,
    POSTGRES_CREDENTIAL_ROTATION,
];
const KEY_VALUE_TESTS: [RuleIdentity; 2] = [
    KEY_VALUE_IP_ALLOWLIST_RESTRICTED,
    KEY_VALUE_SUPPORTED_ENGINE,
];
/// What failures call a custom domain. Alone it stands for every custom domain.
const CUSTOM_DOMAIN: &str = "custom-domain";

/// Tells each result of a test that skips what is suspended what it passed over, named as its
/// failures name it.
pub(super) fn note(inputs: &Inputs, results: Vec<CheckResult>) -> Vec<CheckResult> {
    results
        .into_iter()
        .map(
            |result| match passed_over(inputs, result.collection().rule.id) {
                Some(passed_over) => result.passing_over(passed_over),
                None => result,
            },
        )
        .collect()
}

fn passed_over(inputs: &Inputs, rule: &str) -> Option<Vec<String>> {
    let is_one_of = |tests: &[RuleIdentity]| tests.iter().any(|test| test.id == rule);
    let services = || {
        let all = inputs.services.iter();
        all.filter(|service| !service.is_active())
            .map(|service| service.id.as_str())
    };
    let postgres = || {
        let all = inputs.postgres.iter();
        all.filter(|database| !database.is_active())
            .map(|database| database.id.as_str())
    };
    let key_value = || {
        let all = inputs.key_value.iter();
        all.filter(|store| !store.is_active())
            .map(|store| store.id.as_str())
    };
    let named = |kind: &str, id: &str| format!("{kind}/{id}");
    Some(if is_one_of(&SERVICE_TESTS) {
        services().map(|id| named("service", id)).collect()
    } else if is_one_of(&POSTGRES_TESTS) {
        postgres().map(|id| named("postgres", id)).collect()
    } else if is_one_of(&KEY_VALUE_TESTS) {
        key_value().map(|id| named("key-value", id)).collect()
    } else if rule == LOG_STREAM_CONFIGURED.id {
        services()
            .chain(postgres())
            .chain(key_value())
            .map(|id| named("log-stream", id))
            .collect()
    } else if rule == DISKS_SNAPSHOTS_RECENT.id {
        let all = inputs.disks.iter();
        all.filter(|disk| services().any(|id| disk.service_id.as_deref() == Some(id)))
            .map(|disk| named("disk", &disk.id))
            .collect()
    } else if rule == CUSTOM_DOMAINS_VERIFIED.id {
        suspended_domains(inputs)
    } else {
        return None;
    })
}

/// The custom domains of suspended services, or every custom domain when those of one such service
/// could not be read.
fn suspended_domains(inputs: &Inputs) -> Vec<String> {
    let mut domains = Vec::new();
    for service in &inputs.services {
        if service.is_active() || !service.has_custom_domains() {
            continue;
        }
        match inputs.service_custom_domains.get(&service.id) {
            Some(read) if read.error.is_none() => domains.extend(
                read.domains
                    .iter()
                    .map(|domain| format!("{CUSTOM_DOMAIN}/{}", domain.id)),
            ),
            _ => return vec![CUSTOM_DOMAIN.to_owned()],
        }
    }
    domains
}
