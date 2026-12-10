//! HR system connectors: each reads the people roster an HR system holds into the common shape
//! of `connectors::hr_roster`, which every people test reads, and runs the system's own checks.

pub mod bamboohr;
pub mod deel;
pub mod people_joins;
pub mod rippling;
mod routes;

use std::{io, sync::Arc};

pub use open_compliance_connectors::hr_roster;
use open_compliance_connectors::{
    connector_contract, connector_inventory, test_settings, training_roster,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, limits, valid_id, validation,
};

pub use routes::routes;

/// Loaded HR connector configurations for a deployment. Two or more HR connectors may target the
/// same workspace; [`hr_roster::latest`] composes their rosters into one people list.
pub type LoadedHrConnectors = (
    Option<Arc<rippling::Config>>,
    Option<Arc<bamboohr::Config>>,
    Option<Arc<deel::Config>>,
);

/// Loads Rippling, BambooHR, and Deel configurations using `read`. Two or more HR connectors may
/// target the same workspace.
fn load_hr_connectors_with(
    policy: &access::AccessPolicy,
    oidc_configured: bool,
    read: impl Fn(&str) -> Option<String>,
) -> io::Result<LoadedHrConnectors> {
    let rippling = rippling::Config::from_settings(policy, oidc_configured, &read)?;
    let bamboohr = bamboohr::Config::from_settings(policy, oidc_configured, &read)?;
    let deel = deel::Config::from_settings(policy, oidc_configured, &read)?;
    Ok((rippling, bamboohr, deel))
}

/// Loads Rippling, BambooHR, and Deel configurations from deployment settings.
pub fn load_hr_connectors(
    policy: &access::AccessPolicy,
    oidc_configured: bool,
) -> io::Result<LoadedHrConnectors> {
    load_hr_connectors_with(policy, oidc_configured, config::setting)
}

/// Registers configured HR connectors with `hr_roster` at startup so [`hr_roster::latest`] fails
/// closed whenever a configured HR source has not yet recorded its first roster or
/// `connector_inventory` row.
pub fn register_configured_hr_providers(
    rippling: Option<&rippling::Config>,
    bamboohr: Option<&bamboohr::Config>,
    deel: Option<&deel::Config>,
) {
    let mut entries = Vec::new();
    if let Some(config) = rippling {
        entries.push((
            config.workspace().to_owned(),
            connector_contract::Provider::Rippling,
        ));
    }
    if let Some(config) = bamboohr {
        entries.push((
            config.workspace().to_owned(),
            connector_contract::Provider::Bamboohr,
        ));
    }
    if let Some(config) = deel {
        entries.push((
            config.workspace().to_owned(),
            connector_contract::Provider::Deel,
        ));
    }
    hr_roster::set_configured_providers(entries);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(entries: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            entries
                .iter()
                .find(|(candidate, _)| *candidate == key)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    #[test]
    fn load_hr_connectors_allows_single_distinct_and_multiple_same_workspace_hr_sources() {
        let policy = access::AccessPolicy::new("https://compliance.example", false, false).unwrap();

        // Zero configured -> Ok.
        let (r, b, d) = load_hr_connectors_with(&policy, true, lookup(&[])).unwrap();
        assert!(r.is_none() && b.is_none() && d.is_none());

        // Single provider alone -> Ok.
        for single in [
            vec![
                ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
                    "/run/secrets/rippling",
                ),
            ],
            vec![
                ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
                ("OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE", "/run/secrets/bhr"),
            ],
            vec![
                ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_DEEL_TOKEN_FILE", "/run/secrets/deel"),
            ],
        ] {
            assert!(load_hr_connectors_with(&policy, true, lookup(&single)).is_ok());
        }

        // Different workspaces in the same deployment -> Ok.
        let distinct = load_hr_connectors_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "ws-a"),
                (
                    "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
                    "/run/secrets/rippling",
                ),
                ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "ws-b"),
                ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
                ("OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE", "/run/secrets/bhr"),
                ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "ws-c"),
                ("OPEN_COMPLIANCE_DEEL_TOKEN_FILE", "/run/secrets/deel"),
            ]),
        )
        .unwrap();
        assert_eq!(distinct.0.unwrap().workspace(), "ws-a");
        assert_eq!(distinct.1.unwrap().workspace(), "ws-b");
        assert_eq!(distinct.2.unwrap().workspace(), "ws-c");

        // All same-workspace pairs and the 3-way combination load cleanly.
        type MultiHrCase<'a> = (&'a [(&'a str, &'a str)], (bool, bool, bool));
        let cases: &[MultiHrCase<'_>] = &[
            (
                &[
                    ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
                        "/run/secrets/rippling",
                    ),
                    ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
                    ("OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE", "/run/secrets/bhr"),
                ],
                (true, true, false),
            ),
            (
                &[
                    ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
                        "/run/secrets/rippling",
                    ),
                    ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_DEEL_TOKEN_FILE", "/run/secrets/deel"),
                ],
                (true, false, true),
            ),
            (
                &[
                    ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
                    ("OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE", "/run/secrets/bhr"),
                    ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_DEEL_TOKEN_FILE", "/run/secrets/deel"),
                ],
                (false, true, true),
            ),
            (
                &[
                    ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
                        "/run/secrets/rippling",
                    ),
                    ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
                    ("OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE", "/run/secrets/bhr"),
                    ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_DEEL_TOKEN_FILE", "/run/secrets/deel"),
                ],
                (true, true, true),
            ),
        ];

        for (settings, (expect_r, expect_b, expect_d)) in cases {
            let (r, b, d) = load_hr_connectors_with(&policy, true, lookup(settings)).unwrap();
            assert_eq!(
                r.as_deref().map(rippling::Config::workspace),
                expect_r.then_some("northwind")
            );
            assert_eq!(
                b.as_deref().map(bamboohr::Config::workspace),
                expect_b.then_some("northwind")
            );
            assert_eq!(
                d.as_deref().map(deel::Config::workspace),
                expect_d.then_some("northwind")
            );
        }
    }
}
