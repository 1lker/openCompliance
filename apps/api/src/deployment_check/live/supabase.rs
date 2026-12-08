//! Setup check of the Supabase connector: every required setting is present and valid, and the
//! configured Scoped Personal Access Token file is readable and holds a usable bearer token.

use std::{path::Path, sync::Arc};

use crate::{
    access::AccessPolicy,
    supabase::{Config, client::Token},
};

use super::{ConnectorSetup, FIX_CONFIGURATION, Probe, ProbeId, Scope, configured_workspace};

/// Why the deployment's Supabase settings were refused before reading the token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    PublicDemo,
    SignInRequired,
    Workspace,
    OrgSlug,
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
            workspace: configured_workspace("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", &read),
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
    if message.starts_with("OPEN_COMPLIANCE_SUPABASE_WORKSPACE ") {
        Issue::Workspace
    } else if message.starts_with("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG ") {
        Issue::OrgSlug
    } else if message.starts_with("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE ") {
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
                ProbeId::SupabaseConnection,
                "not_enabled",
                "The Supabase connector is not enabled.",
            )]
        }
    }
}

/// Checks that the Scoped Personal Access Token file is readable and holds a usable bearer token,
/// without printing or logging its contents.
pub(crate) async fn token_readable(path: &Path) -> bool {
    tokio::fs::read_to_string(path)
        .await
        .ok()
        .and_then(|value| Token::new(&value))
        .is_some()
}

async fn check(config: &Config) -> Probe {
    let id = ProbeId::SupabaseConnection;
    if token_readable(Path::new(&config.token_file())).await {
        Probe::ok(id, "configured").with_hint(
            "Reads the Scoped Personal Access Token from OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE.",
        )
    } else {
        Probe::failed(
            id,
            "token_unreadable",
            "The Supabase Scoped Personal Access Token file cannot be read or holds no usable token. Check OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE names a readable, non-empty file on the server.",
        )
    }
}

pub(super) fn refusal(issue: Issue) -> Probe {
    let id = ProbeId::SupabaseConnection;
    match issue {
        Issue::PublicDemo => Probe::failed(
            id,
            "public_demo",
            "The public demo cannot read Supabase. Remove the OPEN_COMPLIANCE_SUPABASE_* settings or turn the public demo off.",
        ),
        Issue::SignInRequired => Probe::failed(
            id,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the Supabase connector.",
        ),
        Issue::Workspace => Probe::failed(
            id,
            "workspace_missing",
            "Set OPEN_COMPLIANCE_SUPABASE_WORKSPACE to the workspace that owns the Supabase connector.",
        ),
        Issue::OrgSlug => Probe::failed(
            id,
            "org_slug_missing",
            "Set OPEN_COMPLIANCE_SUPABASE_ORG_SLUG to the Supabase organization slug (ASCII letters, digits, '-' or '_').",
        ),
        Issue::TokenFile => Probe::failed(
            id,
            "token_file_missing",
            "Set OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE to the Scoped Personal Access Token file on the server.",
        ),
        Issue::Invalid => Probe::failed(id, "invalid_configuration", FIX_CONFIGURATION),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deployment_check::live::Status;

    fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            pairs
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    fn assert_probe(probe: &Probe, status: Status, code: &str) {
        assert_eq!(
            (probe.id, probe.status, probe.code),
            (ProbeId::SupabaseConnection, status, code),
            "{probe:?}"
        );
    }

    #[tokio::test]
    async fn supabase_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
        let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let token_path = directory.path().join("supabase-token");
        let token_file = token_path.to_str().unwrap();

        let disabled = load_with(&policy, true, lookup(&[]));
        let result = probes(&disabled, Scope::Installation).await;
        assert_probe(&result[0], Status::Skipped, "not_enabled");

        let public_demo = load_with(
            &demo,
            true,
            lookup(&[("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind")]),
        );
        let result = probes(&public_demo, Scope::Installation).await;
        assert_probe(&result[0], Status::Failed, "public_demo");

        let no_oidc = load_with(
            &policy,
            false,
            lookup(&[("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind")]),
        );
        let result = probes(&no_oidc, Scope::Installation).await;
        assert_probe(&result[0], Status::Failed, "shared_sign_in_required");

        let missing_workspace = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "northwind-org"),
                ("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE", token_file),
            ]),
        );
        let result = probes(&missing_workspace, Scope::Installation).await;
        assert_probe(&result[0], Status::Failed, "workspace_missing");
        assert!(
            result[0]
                .hint
                .unwrap()
                .contains("OPEN_COMPLIANCE_SUPABASE_WORKSPACE")
        );

        let demo_workspace = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "demo"),
                ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "northwind-org"),
                ("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE", token_file),
            ]),
        );
        let result = probes(&demo_workspace, Scope::Installation).await;
        assert_probe(&result[0], Status::Failed, "workspace_missing");

        let missing_org_slug = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE", token_file),
            ]),
        );
        let result = probes(&missing_org_slug, Scope::Installation).await;
        assert_probe(&result[0], Status::Failed, "org_slug_missing");
        assert!(
            result[0]
                .hint
                .unwrap()
                .contains("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG")
        );
        let other_workspace_org_slug = probes(&missing_org_slug, Scope::Workspace("other")).await;
        assert_probe(&other_workspace_org_slug[0], Status::Skipped, "not_enabled");

        let bad_org_slug = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "bad/slug"),
                ("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE", token_file),
            ]),
        );
        let result = probes(&bad_org_slug, Scope::Installation).await;
        assert_probe(&result[0], Status::Failed, "org_slug_missing");

        let missing_token_file = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "northwind-org"),
            ]),
        );
        let result = probes(&missing_token_file, Scope::Installation).await;
        assert_probe(&result[0], Status::Failed, "token_file_missing");
        assert!(
            result[0]
                .hint
                .unwrap()
                .contains("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE")
        );
        let other_workspace_missing = probes(&missing_token_file, Scope::Workspace("other")).await;
        assert_probe(&other_workspace_missing[0], Status::Skipped, "not_enabled");

        let invalid_probe = refusal(Issue::Invalid);
        assert_probe(&invalid_probe, Status::Failed, "invalid_configuration");
        assert_eq!(invalid_probe.hint, Some(FIX_CONFIGURATION));

        let configured = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "northwind-org"),
                ("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE", token_file),
            ]),
        );
        let missing_on_disk = probes(&configured, Scope::Workspace("northwind")).await;
        assert_probe(&missing_on_disk[0], Status::Failed, "token_unreadable");

        std::fs::write(&token_path, "   \n").unwrap();
        let empty_on_disk = probes(&configured, Scope::Workspace("northwind")).await;
        assert_probe(&empty_on_disk[0], Status::Failed, "token_unreadable");

        std::fs::write(&token_path, "sbp_fc_bad\ntoken").unwrap();
        let malformed = probes(&configured, Scope::Workspace("northwind")).await;
        assert_probe(&malformed[0], Status::Failed, "token_unreadable");

        std::fs::write(&token_path, "sbp_fc_fixture_token_9d4e2a1c8b\n").unwrap();
        let ready = probes(&configured, Scope::Workspace("northwind")).await;
        assert_probe(&ready[0], Status::Ok, "configured");
        assert!(
            ready[0]
                .hint
                .unwrap()
                .contains("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE")
        );

        let other_workspace = probes(&configured, Scope::Workspace("other")).await;
        assert_probe(&other_workspace[0], Status::Skipped, "not_enabled");
    }

    #[tokio::test]
    async fn supabase_probe_never_echoes_secret_org_slug_or_file_path() {
        let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let token_path = directory.path().join("secret-supabase-pat-file");
        let token_file = token_path.to_str().unwrap();
        let good_secret = "sbp_fc_sentinel_must_never_leak_001";
        let bad_secret = "sbp_fc_bad_sentinel_002\nsecond-line";
        let org_slug = "secret-org-slug-sentinel";

        std::fs::write(&token_path, good_secret).unwrap();
        let setup = load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", org_slug),
                ("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE", token_file),
            ]),
        );

        let mut collected = Vec::new();
        collected.extend(probes(&setup, Scope::Installation).await);
        std::fs::write(&token_path, bad_secret).unwrap();
        collected.extend(probes(&setup, Scope::Installation).await);
        for issue in [
            Issue::PublicDemo,
            Issue::SignInRequired,
            Issue::Workspace,
            Issue::OrgSlug,
            Issue::TokenFile,
            Issue::Invalid,
        ] {
            collected.push(refusal(issue));
        }

        let serialized = serde_json::to_string(&collected).unwrap();
        for sentinel in [
            good_secret,
            "sbp_fc_bad_sentinel_002",
            org_slug,
            token_file,
            "secret-supabase-pat-file",
        ] {
            assert!(
                !serialized.contains(sentinel),
                "probe output leaked sentinel {sentinel:?}"
            );
        }
    }
}
