//! Setup check of the Netlify connector: every required setting is present and valid, and the
//! configured API token file is readable and holds a usable token.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    netlify::{Config, client::Token},
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

/// Why the deployment's Netlify settings were refused before reading the token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    AccountSlug,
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
            workspace: configured_workspace("OPEN_COMPLIANCE_NETLIFY_WORKSPACE", &read),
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
    if message.starts_with("OPEN_COMPLIANCE_NETLIFY_WORKSPACE ") {
        Issue::Workspace
    } else if message.starts_with("OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG ") {
        Issue::AccountSlug
    } else if message.starts_with("OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE ") {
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
                ProbeId::NetlifyConnection,
                "not_enabled",
                "The Netlify connector is not enabled.",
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
    let id = ProbeId::NetlifyConnection;
    if token_readable(Path::new(&config.token_file())).await {
        Probe::ok(id, "configured")
            .with_hint("Reads the API token from OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE.")
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "The Netlify API token file cannot be read or holds no usable token. Check OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE names a readable, non-empty file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::NetlifyConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Netlify. Remove the OPEN_COMPLIANCE_NETLIFY_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Netlify connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_NETLIFY_WORKSPACE to the workspace that owns the Netlify connector.",
        ),
        Issue::AccountSlug => Probe::failed(
            id,
            "account_slug_missing",
            "Set OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG to the Netlify team slug.",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "token_file_missing",
            "Set OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE to the API token file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::{Arc, Mutex},
    };

    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;
    use crate::deployment_check::live::{Report, Status};

    fn lookup<'a>(settings: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            settings
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    fn assert_probe(probe: &Probe, status: Status, code: &str) {
        assert_eq!(
            (probe.id, probe.status, probe.code),
            (ProbeId::NetlifyConnection, status, code),
            "{probe:?}"
        );
    }

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    struct SinkWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for SinkWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Sink {
        type Writer = SinkWriter;

        fn make_writer(&'a self) -> Self::Writer {
            SinkWriter(self.0.clone())
        }
    }

    #[tokio::test]
    async fn netlify_probe_reports_disabled_refusals_readability_and_workspace_scope() {
        let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("netlify-token");
        let token_file = token_path.to_str().unwrap();

        let disabled = load_with(&policy, true, lookup(&[]));
        assert_probe(
            &probes(&disabled, Scope::Installation).await[0],
            Status::Skipped,
            "not_enabled",
        );

        let demo_setup = load_with(
            &demo,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_NETLIFY_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG", "northwind-team"),
                ("OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE", token_file),
            ]),
        );
        let demo_probe = &probes(&demo_setup, Scope::Installation).await[0];
        assert_probe(demo_probe, Status::Failed, "public_demo");
        assert!(
            demo_probe
                .hint
                .unwrap()
                .contains("OPEN_COMPLIANCE_NETLIFY_*")
        );

        let no_oidc = load_with(
            &policy,
            false,
            lookup(&[
                ("OPEN_COMPLIANCE_NETLIFY_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG", "northwind-team"),
                ("OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE", token_file),
            ]),
        );
        assert_probe(
            &probes(&no_oidc, Scope::Installation).await[0],
            Status::Failed,
            "shared_sign_in_required",
        );
        // An invalid setup bound to another workspace stays hidden in a workspace-scoped check.
        assert_probe(
            &probes(&no_oidc, Scope::Workspace("other")).await[0],
            Status::Skipped,
            "not_enabled",
        );
        assert_probe(
            &probes(&no_oidc, Scope::Workspace("northwind")).await[0],
            Status::Failed,
            "shared_sign_in_required",
        );

        for (settings, expected_code, expected_setting) in [
            (
                vec![("OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG", "northwind-team")],
                "workspace_missing",
                "OPEN_COMPLIANCE_NETLIFY_WORKSPACE",
            ),
            (
                vec![("OPEN_COMPLIANCE_NETLIFY_WORKSPACE", "northwind")],
                "account_slug_missing",
                "OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG",
            ),
            (
                vec![
                    ("OPEN_COMPLIANCE_NETLIFY_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG", "bad/slug"),
                ],
                "account_slug_missing",
                "OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG",
            ),
            (
                vec![
                    ("OPEN_COMPLIANCE_NETLIFY_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG", "northwind-team"),
                ],
                "token_file_missing",
                "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE",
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

        assert_probe(
            &refusal(Issue::Invalid),
            Status::Failed,
            "invalid_configuration",
        );

        let configured = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_NETLIFY_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG", "northwind-team"),
                ("OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE", token_file),
            ]),
        );

        // Missing file -> token_unreadable.
        assert_probe(
            &probes(&configured, Scope::Workspace("northwind")).await[0],
            Status::Failed,
            "token_unreadable",
        );

        // Empty, whitespace, multiline, and control-char files -> token_unreadable.
        for bad in ["", "  \t\r\n", "line-one\nline-two\n", "bad\x07token\n"] {
            std::fs::write(&token_path, bad).unwrap();
            assert_probe(
                &probes(&configured, Scope::Workspace("northwind")).await[0],
                Status::Failed,
                "token_unreadable",
            );
        }

        // Valid token file -> configured, hidden from other workspaces.
        std::fs::write(&token_path, "nfp_synthetic_valid_token_for_test\n").unwrap();
        let ok_probe = &probes(&configured, Scope::Workspace("northwind")).await[0];
        assert_probe(ok_probe, Status::Ok, "configured");
        assert!(
            ok_probe
                .hint
                .unwrap()
                .contains("OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE")
        );
        assert_probe(
            &probes(&configured, Scope::Workspace("other")).await[0],
            Status::Skipped,
            "not_enabled",
        );
    }

    #[tokio::test]
    async fn netlify_probe_never_leaks_tokens_to_output_or_logs() {
        let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("netlify-token");
        let valid_secret = "nfp_netlify_sentinel_token_must_never_appear";
        let bad_secret = "nfp_netlify_bad_sentinel\nsecond-line";
        std::fs::write(&token_path, valid_secret).unwrap();

        let sink = Sink::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_max_level(tracing::Level::TRACE)
            .finish();
        let output = async {
            let setup = load_with(
                &policy,
                true,
                lookup(&[
                    ("OPEN_COMPLIANCE_NETLIFY_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG", "northwind-team"),
                    (
                        "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE",
                        token_path.to_str().unwrap(),
                    ),
                ]),
            );
            let mut all = probes(&setup, Scope::Installation).await;
            std::fs::write(&token_path, bad_secret).unwrap();
            all.extend(probes(&setup, Scope::Installation).await);
            serde_json::to_string(&Report::new(all)).unwrap()
        }
        .with_subscriber(subscriber)
        .await;
        let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        for secret in [valid_secret, "nfp_netlify_bad_sentinel", "second-line"] {
            assert!(!output.contains(secret), "probe output leaked a secret");
            assert!(!logs.contains(secret), "a log line leaked a secret");
        }
    }
}
