//! HR system connectors: each reads the people roster an HR system holds into the common shape
//! of `connectors::hr_roster`, which every people test reads, and runs the system's own checks.

pub mod bamboohr;
pub mod deel;
pub mod people_joins;
pub mod rippling;
mod routes;

use std::sync::Arc;

pub use open_compliance_connectors::hr_roster;
use open_compliance_connectors::{
    connector_contract, connector_inventory,
    startup::enabled_or_off,
    test_settings,
    token_account::{self, TokenAccount as _},
    training_roster,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, limits, valid_id, validation,
};

pub use routes::routes;

/// Add only a complete set, each matched by its source ID and named as the evidence names it, without displacing observations from the export.
/// Each caller supplies one entry per distinct resource after resolving repeated records.
fn with_failures<'a>(
    workspace: &str,
    result: connector_contract::CheckResult,
    kind: &str,
    failures: impl Iterator<Item = (&'a str, Option<&'a str>)>,
) -> connector_contract::CheckResult {
    use connector_contract::{FAILING_RESOURCES_MAX, FailingResource, Outcome, portable};

    if result.outcome() != Outcome::Failed {
        return result;
    }
    let mut resources = Vec::new();
    for (id, name) in failures {
        if resources.len() == FAILING_RESOURCES_MAX || id.chars().any(char::is_control) {
            return result;
        }
        resources.push(FailingResource::named_or_id(
            format!("{kind}/{id}"),
            name,
            id,
        ));
    }
    portable::without_unfit_resources(workspace, result.with_failing_resources(Some(resources)))
}

/// Loaded HR connector configurations for a deployment. Two or more HR connectors may target the
/// same workspace; [`hr_roster::latest`] composes their rosters into one people list.
pub type LoadedHrConnectors = (
    Option<Arc<rippling::Config>>,
    Option<Arc<bamboohr::Config>>,
    Option<Arc<deel::Config>>,
);

/// Loads Rippling, BambooHR, and Deel configurations using `read`. Two or more HR connectors may
/// target the same workspace. One whose settings are refused stays off, with the reason in the
/// log, and the others still load.
fn load_hr_connectors_with(
    policy: &access::AccessPolicy,
    oidc_configured: bool,
    read: impl Fn(&str) -> Option<String>,
) -> LoadedHrConnectors {
    (
        enabled_or_off(
            "Rippling",
            rippling::Config::from_settings(policy, oidc_configured, &read),
        ),
        enabled_or_off(
            "BambooHR",
            bamboohr::Config::from_settings(policy, oidc_configured, &read),
        ),
        enabled_or_off(
            "Deel",
            deel::Config::from_settings(policy, oidc_configured, &read),
        ),
    )
}

/// Loads Rippling, BambooHR, and Deel configurations from deployment settings. A server that hosts
/// several workspaces has no such settings: there each workspace connects its own Rippling and Deel.
pub fn load_hr_connectors(
    policy: &access::AccessPolicy,
    oidc_configured: bool,
) -> LoadedHrConnectors {
    load_hr_connectors_with(policy, oidc_configured, config::setting)
}

/// Registers configured HR connectors with `hr_roster` at startup so [`hr_roster::latest`] fails
/// closed whenever a configured HR source has not yet recorded its first roster or
/// `connector_inventory` row.
pub fn register_configured_hr_providers(loaded: &LoadedHrConnectors) {
    hr_roster::set_configured_providers(configured_providers(loaded, config::setting));
}

/// The workspace each HR connector serves. A connector whose settings were refused still counts
/// for the workspace its settings name, so that workspace's people roster fails closed instead of
/// reading the other HR sources as if they were complete.
fn configured_providers(
    (rippling, bamboohr, deel): &LoadedHrConnectors,
    read: impl Fn(&str) -> Option<String>,
) -> Vec<(String, connector_contract::Provider)> {
    let named = |key: &str| read(key).filter(|id| valid_id(id) && id != access::DEMO_WORKSPACE);
    [
        (
            rippling
                .as_deref()
                .map(|config| config.workspace().to_owned())
                .or_else(|| named(rippling::WORKSPACE)),
            connector_contract::Provider::Rippling,
        ),
        (
            bamboohr
                .as_deref()
                .map(|config| config.workspace().to_owned())
                .or_else(|| named(bamboohr::WORKSPACE)),
            connector_contract::Provider::Bamboohr,
        ),
        (
            deel.as_deref()
                .map(|config| config.workspace().to_owned())
                .or_else(|| named(deel::WORKSPACE)),
            connector_contract::Provider::Deel,
        ),
    ]
    .into_iter()
    .filter_map(|(workspace, provider)| workspace.map(|workspace| (workspace, provider)))
    .collect()
}
