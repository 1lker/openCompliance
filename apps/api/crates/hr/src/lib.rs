//! HR system connectors: each reads the people roster an HR system holds into the common shape
//! of `connectors::hr_roster`, which every people test reads, and runs the system's own checks.

pub mod bamboohr;
pub mod deel;
pub mod rippling;
mod routes;

use std::{collections::BTreeMap, io, sync::Arc};

pub use open_compliance_connectors::hr_roster;
use open_compliance_connectors::{
    connector_contract::{self, Provider},
    connector_inventory, test_settings,
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode, access, config, errors, valid_id,
};

pub use routes::routes;

/// Loaded HR connector configurations for a deployment (at most one per workspace).
pub type LoadedHrConnectors = (
    Option<Arc<rippling::Config>>,
    Option<Arc<bamboohr::Config>>,
    Option<Arc<deel::Config>>,
);

/// Returns every workspace that has two or more HR connectors configured at once, in deterministic
/// workspace and provider order (`Rippling`, `BambooHR`, `Deel`).
pub fn hr_workspace_conflicts<'a>(
    rippling_ws: Option<&'a str>,
    bamboohr_ws: Option<&'a str>,
    deel_ws: Option<&'a str>,
) -> Vec<(&'a str, Vec<Provider>)> {
    let mut by_workspace: BTreeMap<&'a str, Vec<Provider>> = BTreeMap::new();
    for (provider, workspace) in [
        (Provider::Rippling, rippling_ws),
        (Provider::Bamboohr, bamboohr_ws),
        (Provider::Deel, deel_ws),
    ] {
        if let Some(workspace) = workspace {
            by_workspace.entry(workspace).or_default().push(provider);
        }
    }
    by_workspace
        .into_iter()
        .filter(|(_, providers)| providers.len() >= 2)
        .collect()
}

/// Refuses configuring two or more HR connectors for the same workspace. Different workspaces in
/// the same deployment may each configure one HR connector.
fn validate_single_hr_source(
    rippling_ws: Option<&str>,
    bamboohr_ws: Option<&str>,
    deel_ws: Option<&str>,
) -> io::Result<()> {
    let conflicts = hr_workspace_conflicts(rippling_ws, bamboohr_ws, deel_ws);
    if conflicts.is_empty() {
        return Ok(());
    }
    let details: Vec<String> = conflicts
        .into_iter()
        .map(|(workspace, providers)| {
            format!(
                "workspace '{workspace}' configures {} at the same time",
                hr_roster::format_provider_names(&providers),
            )
        })
        .collect();
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "only one HR connector may be configured per workspace ({}). Remove the unused HR connector settings before starting Open Compliance.",
            details.join("; "),
        ),
    ))
}

/// Loads Rippling, BambooHR, and Deel configurations using `read` and refuses startup whenever
/// two or more HR connectors target the same workspace.
fn load_hr_connectors_with(
    policy: &access::AccessPolicy,
    oidc_configured: bool,
    read: impl Fn(&str) -> Option<String>,
) -> io::Result<LoadedHrConnectors> {
    let rippling = rippling::Config::from_settings(policy, oidc_configured, &read)?;
    let bamboohr = bamboohr::Config::from_settings(policy, oidc_configured, &read)?;
    let deel = deel::Config::from_settings(policy, oidc_configured, &read)?;
    validate_single_hr_source(
        rippling.as_deref().map(rippling::Config::workspace),
        bamboohr.as_deref().map(bamboohr::Config::workspace),
        deel.as_deref().map(deel::Config::workspace),
    )?;
    Ok((rippling, bamboohr, deel))
}

/// Loads Rippling, BambooHR, and Deel configurations from deployment settings and refuses startup
/// whenever two or more HR connectors target the same workspace.
pub fn load_hr_connectors(
    policy: &access::AccessPolicy,
    oidc_configured: bool,
) -> io::Result<LoadedHrConnectors> {
    load_hr_connectors_with(policy, oidc_configured, config::setting)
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
    fn single_hr_source_allows_zero_one_or_distinct_workspaces_and_refuses_same_workspace_pairs() {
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

        // All same-workspace pairs and the 3-way combination are refused with InvalidInput naming
        // the exact conflicting HR providers.
        type ConflictCase<'a> = (&'a [(&'a str, &'a str)], &'a [&'a str]);
        let cases: &[ConflictCase<'_>] = &[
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
                &["Rippling", "BambooHR"],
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
                &["Rippling", "Deel"],
            ),
            (
                &[
                    ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
                    ("OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE", "/run/secrets/bhr"),
                    ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_DEEL_TOKEN_FILE", "/run/secrets/deel"),
                ],
                &["BambooHR", "Deel"],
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
                &["Rippling", "BambooHR", "Deel"],
            ),
        ];

        for (settings, expected_names) in cases {
            let err = load_hr_connectors_with(&policy, true, lookup(settings)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            let message = err.to_string();
            for name in *expected_names {
                assert!(
                    message.contains(name),
                    "expected error message to name {name}: {message}"
                );
            }
            assert!(
                message.contains("only one HR connector"),
                "unexpected error message: {message}"
            );
        }
    }
}
