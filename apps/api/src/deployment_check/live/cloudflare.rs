//! Setup check of the Cloudflare connector: every required setting is present and valid, and the
//! configured Account API Token file is readable and holds a usable token.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    cloudflare::{Config, client::Token},
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

/// Why the deployment's Cloudflare settings were refused before reading the token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    AccountId,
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
            workspace: configured_workspace("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", &read),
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
    if message.starts_with("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE ") {
        Issue::Workspace
    } else if message.starts_with("OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID ") {
        Issue::AccountId
    } else if message.starts_with("OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE ") {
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
                ProbeId::CloudflareConnection,
                "not_enabled",
                "The Cloudflare connector is not enabled.",
            )]
        }
    }
}

/// Checks that the Account API Token file is readable and holds a usable bearer token, without
/// printing or logging its contents.
pub(crate) async fn token_readable(path: &Path) -> bool {
    tokio::fs::read_to_string(path)
        .await
        .ok()
        .and_then(|value| Token::new(&value))
        .is_some()
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::CloudflareConnection;
    if token_readable(Path::new(&config.token_file())).await {
        Probe::ok(id, "configured")
            .with_hint("Reads the Account API Token from OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE.")
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "The Cloudflare Account API Token file cannot be read or holds no usable token. Check OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE names a readable, non-empty file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::CloudflareConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Cloudflare. Remove the OPEN_COMPLIANCE_CLOUDFLARE_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Cloudflare connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE to the workspace that owns the Cloudflare connector.",
        ),
        Issue::AccountId => Probe::failed(
            id,
            "account_id_missing",
            "Set OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID to the Cloudflare account ID (32-character hex or alphanumeric, hyphens and underscores, up to 64 characters).",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "token_file_missing",
            "Set OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE to the Account API Token file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}

#[cfg(test)]
mod tests {
    use crate::deployment_check::live::Status;

    use super::*;

    const ACCOUNT_ID: &str = "0123456789abcdef0123456789abcdef";

    fn lookup<'a>(values: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            values
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    fn assert_probe(probe: &Probe, status: Status, code: &str) {
        assert_eq!(
            (probe.id, probe.status, probe.code),
            (ProbeId::CloudflareConnection, status, code),
            "{probe:?}"
        );
    }

    #[tokio::test]
    async fn cloudflare_probe_reports_disabled_refusals_scope_and_token_readability() {
        let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let token_path = directory.path().join("cloudflare-token");
        let token_file = token_path.to_str().unwrap();

        let disabled = load_with(&policy, true, lookup(&[]));
        let result = probes(&disabled, Scope::Installation).await;
        assert_probe(&result[0], Status::Skipped, "not_enabled");

        let public_demo = load_with(
            &demo,
            true,
            lookup(&[("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", "northwind")]),
        );
        let result = probes(&public_demo, Scope::Installation).await;
        assert_probe(&result[0], Status::Failed, "public_demo");

        let no_oidc = load_with(
            &policy,
            false,
            lookup(&[("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", "northwind")]),
        );
        let result = probes(&no_oidc, Scope::Installation).await;
        assert_probe(&result[0], Status::Failed, "shared_sign_in_required");

        let missing_workspace = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID", ACCOUNT_ID),
                ("OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE", token_file),
            ]),
        );
        let result = probes(&missing_workspace, Scope::Installation).await;
        assert_probe(&result[0], Status::Failed, "workspace_missing");
        assert!(
            result[0]
                .hint
                .unwrap()
                .contains("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE")
        );
        // An invalid config with no valid workspace still surfaces in a workspace-scoped report.
        let scoped_missing_workspace =
            probes(&missing_workspace, Scope::Workspace("northwind")).await;
        assert_probe(
            &scoped_missing_workspace[0],
            Status::Failed,
            "workspace_missing",
        );

        let missing_account_id = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE", token_file),
            ]),
        );
        let result = probes(&missing_account_id, Scope::Workspace("northwind")).await;
        assert_probe(&result[0], Status::Failed, "account_id_missing");
        assert!(
            result[0]
                .hint
                .unwrap()
                .contains("OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID")
        );

        let invalid_account_id = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID", "bad/account?id"),
                ("OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE", token_file),
            ]),
        );
        let result = probes(&invalid_account_id, Scope::Installation).await;
        assert_probe(&result[0], Status::Failed, "account_id_missing");
        assert!(!result[0].hint.unwrap().contains("bad/account?id"));

        let missing_token_file = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID", ACCOUNT_ID),
            ]),
        );
        let result = probes(&missing_token_file, Scope::Workspace("northwind")).await;
        assert_probe(&result[0], Status::Failed, "token_file_missing");
        assert!(
            result[0]
                .hint
                .unwrap()
                .contains("OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE")
        );
        // Another workspace sees a misconfigured connector bound to northwind as not enabled.
        let other_workspace_invalid = probes(&missing_token_file, Scope::Workspace("other")).await;
        assert_probe(&other_workspace_invalid[0], Status::Skipped, "not_enabled");

        let invalid_fallback = refusal(Issue::Invalid);
        assert_probe(&invalid_fallback, Status::Failed, "invalid_configuration");

        let configured = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID", ACCOUNT_ID),
                ("OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE", token_file),
            ]),
        );
        let other_workspace_ready = probes(&configured, Scope::Workspace("other")).await;
        assert_probe(&other_workspace_ready[0], Status::Skipped, "not_enabled");

        let missing_on_disk = probes(&configured, Scope::Workspace("northwind")).await;
        assert_probe(&missing_on_disk[0], Status::Failed, "token_unreadable");
        assert!(!missing_on_disk[0].hint.unwrap().contains(token_file));

        std::fs::write(&token_path, "   \n").unwrap();
        let empty_on_disk = probes(&configured, Scope::Workspace("northwind")).await;
        assert_probe(&empty_on_disk[0], Status::Failed, "token_unreadable");

        std::fs::write(&token_path, "line-one\nline-two\n").unwrap();
        let multiline_on_disk = probes(&configured, Scope::Workspace("northwind")).await;
        assert_probe(&multiline_on_disk[0], Status::Failed, "token_unreadable");

        let sentinel = "cfat_synthetic_secret_do_not_echo_9f8e7d";
        std::fs::write(&token_path, format!("{sentinel}\n")).unwrap();
        let ready = probes(&configured, Scope::Workspace("northwind")).await;
        assert_probe(&ready[0], Status::Ok, "configured");
        let hint = ready[0].hint.unwrap();
        assert!(hint.contains("OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE"));
        assert!(!hint.contains(sentinel));
        assert!(!hint.contains(token_file));
        assert!(!hint.contains(ACCOUNT_ID));
    }
}
