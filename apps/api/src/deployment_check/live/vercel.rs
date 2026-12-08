//! Setup check of the Vercel connector: every required setting is present and valid, and the
//! configured API token file is readable and holds a usable token.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    vercel::{Config, client::Token},
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

/// Why the deployment's Vercel settings were refused before reading the token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    TeamId,
    TokenFile,
    Invalid,
}

pub(crate) fn load(policy: &AccessPolicy, shared_oidc: bool) -> ConnectorSetup<Arc<Config>, Issue> {
    load_with(policy, shared_oidc, crate::config::setting)
}

pub(crate) fn load_with(
    policy: &AccessPolicy,
    shared_oidc: bool,
    read: impl Fn(&str) -> Option<String>,
) -> ConnectorSetup<Arc<Config>, Issue> {
    match Config::from_settings(policy, shared_oidc, &read) {
        Ok(None) => ConnectorSetup::Disabled,
        Ok(Some(config)) => ConnectorSetup::Ready(config),
        Err(error) => ConnectorSetup::Invalid {
            workspace: configured_workspace("OPEN_COMPLIANCE_VERCEL_WORKSPACE", &read),
            issue: classify(policy, shared_oidc, &error.to_string()),
        },
    }
}

fn classify(policy: &AccessPolicy, shared_oidc: bool, message: &str) -> Issue {
    if policy.public_demo {
        return Issue::PublicDemo;
    }
    if !shared_oidc {
        return Issue::SignInRequired;
    }
    if message.starts_with("OPEN_COMPLIANCE_VERCEL_WORKSPACE ") {
        Issue::Workspace
    } else if message.starts_with("OPEN_COMPLIANCE_VERCEL_TEAM_ID ") {
        Issue::TeamId
    } else if message.starts_with("OPEN_COMPLIANCE_VERCEL_TOKEN_FILE ") {
        Issue::TokenFile
    } else {
        Issue::Invalid
    }
}

pub(super) async fn probes(
    setup: &ConnectorSetup<Arc<Config>, Issue>,
    scope: Scope<'_>,
) -> Vec<Probe> {
    match setup {
        ConnectorSetup::Ready(config) if scope.includes(config.workspace()) => {
            vec![check(config).await]
        }
        ConnectorSetup::Invalid { workspace, issue }
            if workspace
                .as_deref()
                .is_none_or(|workspace| scope.includes(workspace)) =>
        {
            vec![refusal(*issue)]
        }
        // A connector bound to another workspace reads exactly like no connector.
        ConnectorSetup::Disabled | ConnectorSetup::Ready(_) | ConnectorSetup::Invalid { .. } => {
            vec![Probe::skipped(
                ProbeId::VercelConnection,
                "not_enabled",
                "The Vercel connector is not enabled.",
            )]
        }
    }
}

/// Checks that the API token file is readable and holds a usable bearer token, without printing
/// or logging its contents.
pub(crate) async fn token_readable(path: &Path) -> bool {
    tokio::fs::read_to_string(path)
        .await
        .ok()
        .and_then(|value| Token::new(&value))
        .is_some()
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::VercelConnection;
    if token_readable(Path::new(&config.token_file())).await {
        Probe::ok(id, "configured")
            .with_hint("Reads the API token from OPEN_COMPLIANCE_VERCEL_TOKEN_FILE.")
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "The Vercel API token file cannot be read or holds no usable token. Check OPEN_COMPLIANCE_VERCEL_TOKEN_FILE names a readable, non-empty file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::VercelConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Vercel. Remove the OPEN_COMPLIANCE_VERCEL_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Vercel connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_VERCEL_WORKSPACE to the workspace that owns the Vercel connector.",
        ),
        Issue::TeamId => Probe::failed(
            id,
            "team_id_missing",
            "Set OPEN_COMPLIANCE_VERCEL_TEAM_ID to the Vercel team ID.",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "token_file_missing",
            "Set OPEN_COMPLIANCE_VERCEL_TOKEN_FILE to the API token file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Report, Status};
    use super::*;

    fn lookup<'a>(entries: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            entries
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    fn assert_probe(probe: &Probe, status: Status, code: &str) {
        assert_eq!(
            (probe.id, probe.status, probe.code),
            (ProbeId::VercelConnection, status, code),
            "{probe:?}"
        );
    }

    #[tokio::test]
    async fn disabled_and_refusals_report_expected_codes_and_hints() {
        let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();

        let disabled = load_with(&policy, true, lookup(&[]));
        assert_probe(
            &probes(&disabled, Scope::Installation).await[0],
            Status::Skipped,
            "not_enabled",
        );

        let public_demo = load_with(
            &demo,
            true,
            lookup(&[("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind")]),
        );
        assert_probe(
            &probes(&public_demo, Scope::Installation).await[0],
            Status::Failed,
            "public_demo",
        );

        let no_oidc = load_with(
            &policy,
            false,
            lookup(&[("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind")]),
        );
        assert_probe(
            &probes(&no_oidc, Scope::Installation).await[0],
            Status::Failed,
            "shared_sign_in_required",
        );

        for (settings, expected_code, expected_setting) in [
            (
                vec![("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team_northwind")],
                "workspace_missing",
                "OPEN_COMPLIANCE_VERCEL_WORKSPACE",
            ),
            (
                vec![
                    ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "demo"),
                    ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team_northwind"),
                ],
                "workspace_missing",
                "OPEN_COMPLIANCE_VERCEL_WORKSPACE",
            ),
            (
                vec![("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind")],
                "team_id_missing",
                "OPEN_COMPLIANCE_VERCEL_TEAM_ID",
            ),
            (
                vec![
                    ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team/invalid"),
                ],
                "team_id_missing",
                "OPEN_COMPLIANCE_VERCEL_TEAM_ID",
            ),
            (
                vec![
                    ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team_northwind"),
                ],
                "token_file_missing",
                "OPEN_COMPLIANCE_VERCEL_TOKEN_FILE",
            ),
        ] {
            let setup = load_with(&policy, true, lookup(&settings));
            let result = probes(&setup, Scope::Installation).await;
            assert_probe(&result[0], Status::Failed, expected_code);
            assert!(
                result[0].hint.unwrap().contains(expected_setting),
                "{expected_code}: {:?}",
                result[0].hint
            );
        }

        let invalid = refusal(Issue::Invalid);
        assert_probe(&invalid, Status::Failed, "invalid_configuration");
        assert_eq!(invalid.hint, Some(FIX_CONFIGURATION));
    }

    #[tokio::test]
    async fn configured_probe_checks_token_file_and_workspace_scope() {
        let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let token_path = directory.path().join("vercel-token");
        let token_file = token_path.to_str().unwrap();

        let configured = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team_northwind"),
                ("OPEN_COMPLIANCE_VERCEL_TOKEN_FILE", token_file),
            ]),
        );

        assert_probe(
            &probes(&configured, Scope::Workspace("northwind")).await[0],
            Status::Failed,
            "token_unreadable",
        );

        std::fs::write(&token_path, "  \n").unwrap();
        assert_probe(
            &probes(&configured, Scope::Workspace("northwind")).await[0],
            Status::Failed,
            "token_unreadable",
        );

        std::fs::write(&token_path, "line-one\nline-two\n").unwrap();
        assert_probe(
            &probes(&configured, Scope::Workspace("northwind")).await[0],
            Status::Failed,
            "token_unreadable",
        );

        std::fs::write(&token_path, "vercel-fixture-token\n").unwrap();
        let ok = probes(&configured, Scope::Workspace("northwind")).await;
        assert_probe(&ok[0], Status::Ok, "configured");
        assert!(
            ok[0]
                .hint
                .unwrap()
                .contains("OPEN_COMPLIANCE_VERCEL_TOKEN_FILE")
        );

        assert_probe(
            &probes(&configured, Scope::Workspace("other")).await[0],
            Status::Skipped,
            "not_enabled",
        );

        let missing_token_for_northwind = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team_northwind"),
            ]),
        );
        assert_probe(
            &probes(&missing_token_for_northwind, Scope::Workspace("northwind")).await[0],
            Status::Failed,
            "token_file_missing",
        );
        assert_probe(
            &probes(&missing_token_for_northwind, Scope::Workspace("other")).await[0],
            Status::Skipped,
            "not_enabled",
        );
    }

    #[tokio::test]
    async fn probe_output_never_echoes_token_or_file_path() {
        let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path_sentinel = "vercel-secret-path-sentinel";
        let valid_secret = "vercel-sentinel-token-must-never-appear";
        let bad_secret = "vercel-bad-sentinel\nsecond-line";
        let token_path = directory.path().join(path_sentinel);
        let token_file = token_path.to_str().unwrap();

        let setup = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team_northwind"),
                ("OPEN_COMPLIANCE_VERCEL_TOKEN_FILE", token_file),
            ]),
        );

        let mut all = Vec::new();
        all.extend(probes(&setup, Scope::Installation).await);
        std::fs::write(&token_path, valid_secret).unwrap();
        all.extend(probes(&setup, Scope::Installation).await);
        std::fs::write(&token_path, bad_secret).unwrap();
        all.extend(probes(&setup, Scope::Installation).await);

        let output = serde_json::to_string(&Report::new(all)).unwrap();
        for sentinel in [path_sentinel, valid_secret, "vercel-bad-sentinel"] {
            assert!(!output.contains(sentinel), "probe output leaked {sentinel}");
        }
    }
}
