use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::server_secret::EncryptionSecret;

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_repo_file(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|error| panic!("{rel}: {error}"))
}

fn compose_service_env_entries(compose_yaml: &str) -> BTreeMap<String, String> {
    let mut in_services = false;
    let mut in_app = false;
    let mut in_env = false;
    let mut entries = BTreeMap::new();

    for line in compose_yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if !in_services {
            if indent == 0 && trimmed == "services:" {
                in_services = true;
            }
            continue;
        }
        if indent == 0 {
            break;
        }
        if !in_app {
            if indent == 2 && trimmed == "app:" {
                in_app = true;
            }
            continue;
        }
        if indent <= 2 {
            break;
        }
        if !in_env {
            if indent == 4 && trimmed == "environment:" {
                in_env = true;
            }
            continue;
        }
        if indent <= 4 {
            break;
        }
        let (key, value) = trimmed
            .split_once(':')
            .unwrap_or_else(|| panic!("invalid compose environment line: {trimmed}"));
        let key = key.trim().to_owned();
        let value = value.trim().to_owned();
        assert!(
            entries.insert(key.clone(), value).is_none(),
            "duplicate compose environment key in app service: {key}"
        );
    }

    assert!(in_app, "compose file does not define services.app");
    assert!(
        in_env,
        "compose file app service does not define environment"
    );
    entries
}

fn is_self_passthrough(key: &str, raw_value: &str) -> bool {
    let value = raw_value.trim();
    value.is_empty() || value == format!("\"${{{key}:-}}\"") || value == format!("${{{key}:-}}")
}

fn assert_self_passthrough(file: &str, entries: &BTreeMap<String, String>, key: &str) {
    let Some(value) = entries.get(key) else {
        panic!("{file} app service does not forward {key}");
    };
    assert!(
        is_self_passthrough(key, value),
        "{file} app service entry {key} must be a bare passthrough (`{key}:`) or self-passthrough (`\"${{{key}:-}}\"`), found `{value}`"
    );
}

fn compose_app_forwarded_keys(compose_yaml: &str) -> BTreeSet<String> {
    compose_service_env_entries(compose_yaml)
        .into_iter()
        .filter(|(key, value)| is_self_passthrough(key, value))
        .map(|(key, _)| key)
        .collect()
}

#[test]
fn compose_passthrough_parser_rejects_hardcoded_or_mismatched_values() {
    let sample = "\
services:
  app:
    environment:
      OPEN_COMPLIANCE_GOOD_BARE:
      OPEN_COMPLIANCE_GOOD_INTERP: \"${OPEN_COMPLIANCE_GOOD_INTERP:-}\"
      OPEN_COMPLIANCE_BAD_EMPTY: \"\"
      OPEN_COMPLIANCE_BAD_LITERAL: \"hardcoded\"
      OPEN_COMPLIANCE_BAD_WRONG_VAR: \"${OPEN_COMPLIANCE_OTHER:-}\"
";
    let entries = compose_service_env_entries(sample);
    let forwarded = compose_app_forwarded_keys(sample);
    for (key, expected) in [
        ("OPEN_COMPLIANCE_GOOD_BARE", true),
        ("OPEN_COMPLIANCE_GOOD_INTERP", true),
        ("OPEN_COMPLIANCE_BAD_EMPTY", false),
        ("OPEN_COMPLIANCE_BAD_LITERAL", false),
        ("OPEN_COMPLIANCE_BAD_WRONG_VAR", false),
    ] {
        assert_eq!(
            is_self_passthrough(key, &entries[key]),
            expected,
            "unexpected passthrough classification for {key}"
        );
        assert_eq!(
            forwarded.contains(key),
            expected,
            "unexpected forwarded set membership for {key}"
        );
    }
}

#[test]
fn compose_base_omits_ambient_cloud_credentials_and_aws_overlays_opt_in() {
    let compose = read_repo_file("compose.yaml");
    let base_entries = compose_service_env_entries(&compose);

    assert!(
        !base_entries.contains_key("GOOGLE_APPLICATION_CREDENTIALS"),
        "compose.yaml must not forward bare GOOGLE_APPLICATION_CREDENTIALS; keep it in deploy/compose/google-cloud.yaml"
    );
    let leaked_aws: Vec<&String> = base_entries
        .keys()
        .filter(|key| key.starts_with("AWS_"))
        .collect();
    assert!(
        leaked_aws.is_empty(),
        "compose.yaml must not forward unprefixed AWS_* variables: {leaked_aws:?}"
    );

    let aws_overlay = read_repo_file("deploy/compose/aws.yaml");
    let aws_entries = compose_service_env_entries(&aws_overlay);
    let expected_aws_env: &[&str] = &[
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_PROFILE",
        "AWS_ROLE_ARN",
        "AWS_ROLE_SESSION_NAME",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    ];
    for key in expected_aws_env {
        assert_self_passthrough("deploy/compose/aws.yaml", &aws_entries, key);
    }
    let unmounted_file_vars: Vec<&String> = aws_entries
        .keys()
        .filter(|key| key.ends_with("_FILE"))
        .collect();
    assert!(
        unmounted_file_vars.is_empty(),
        "deploy/compose/aws.yaml must not forward unmounted *_FILE host paths: {unmounted_file_vars:?}"
    );
    assert_eq!(
        aws_entries.len(),
        expected_aws_env.len(),
        "deploy/compose/aws.yaml should only forward the documented non-file AWS_* SDK variables"
    );

    let guide = read_repo_file("docs/connector-setup.md");
    let aws_section = guide
        .split_once("\n## AWS account setup\n")
        .expect("docs/connector-setup.md defines AWS account setup")
        .1
        .split_once("\n## Google Workspace setup\n")
        .expect("docs/connector-setup.md defines Google Workspace setup after AWS")
        .0;
    let aws_overlays = [
        "deploy/compose/aws.yaml",
        "deploy/compose/aws-config.yaml",
        "deploy/compose/aws-credentials.yaml",
    ];
    for overlay in aws_overlays {
        assert!(
            aws_section.contains(overlay),
            "docs/connector-setup.md AWS account setup section does not document {overlay}"
        );
    }
}

#[test]
fn compose_forwards_all_missing_connectors_and_gcp_settings() {
    let compose = read_repo_file("compose.yaml");
    let entries = compose_service_env_entries(&compose);

    for (key, value) in &entries {
        if key.starts_with("OPEN_COMPLIANCE_") {
            assert!(
                is_self_passthrough(key, value),
                "compose.yaml app service entry {key} must be a bare passthrough or self-passthrough, found `{value}`"
            );
        }
    }

    let required_settings: &[&str] = &[
        // Google Cloud
        "OPEN_COMPLIANCE_GCP_WORKSPACE",
        "OPEN_COMPLIANCE_GCP_PROJECTS",
        "OPEN_COMPLIANCE_GCP_ORGANIZATION_ID",
        "OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT",
        "OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE",
        "OPEN_COMPLIANCE_GCP_MAX_KEY_AGE_DAYS",
        "OPEN_COMPLIANCE_GCP_PUBLIC_SOURCE_RANGES",
        "OPEN_COMPLIANCE_GCP_PUBLIC_BUCKETS",
        "OPEN_COMPLIANCE_GCP_REQUIRED_AUDIT_LOG_TYPES",
        "OPEN_COMPLIANCE_GCP_ALLOWED_PUBLIC_PROTOCOL_PORTS",
        "OPEN_COMPLIANCE_GCP_EXEMPT_FIREWALL_RULES",
        "OPEN_COMPLIANCE_GCP_PUBLIC_CLOUD_RUN_SERVICES",
        "OPEN_COMPLIANCE_GCP_CLOUD_RUN_NON_PUBLIC_INGRESS",
        "OPEN_COMPLIANCE_GCP_PUBLIC_FUNCTIONS",
        "OPEN_COMPLIANCE_GCP_FUNCTIONS_NON_PUBLIC_INGRESS",
        "OPEN_COMPLIANCE_GCP_SQL_MIN_RETAINED_BACKUPS",
        // AWS
        "OPEN_COMPLIANCE_AWS_WORKSPACE",
        "OPEN_COMPLIANCE_AWS_ACCOUNT_ID",
        "OPEN_COMPLIANCE_AWS_ROLE_ARN",
        "OPEN_COMPLIANCE_AWS_EXTERNAL_ID",
        "OPEN_COMPLIANCE_AWS_PROFILE",
        "OPEN_COMPLIANCE_AWS_REGIONS",
        "OPEN_COMPLIANCE_AWS_PASSWORD_MINIMUM_LENGTH",
        "OPEN_COMPLIANCE_AWS_PASSWORD_REUSE_PREVENTION",
        "OPEN_COMPLIANCE_AWS_PASSWORD_MAX_AGE_DAYS",
        // Azure
        "OPEN_COMPLIANCE_AZURE_WORKSPACE",
        "OPEN_COMPLIANCE_AZURE_TENANT_ID",
        "OPEN_COMPLIANCE_AZURE_SUBSCRIPTIONS",
        "OPEN_COMPLIANCE_AZURE_CLIENT_ID",
        "OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE",
        "OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE",
        "OPEN_COMPLIANCE_AZURE_DEFENDER_PLANS",
        "OPEN_COMPLIANCE_AZURE_ALERT_SEVERITIES",
        "OPEN_COMPLIANCE_AZURE_ALERT_ROLES",
        "OPEN_COMPLIANCE_AZURE_MIN_TLS_VERSION",
        "OPEN_COMPLIANCE_AZURE_INTERNET_SOURCES",
        "OPEN_COMPLIANCE_AZURE_RDP_PORTS",
        "OPEN_COMPLIANCE_AZURE_SSH_PORTS",
        "OPEN_COMPLIANCE_AZURE_SQL_AZURE_SERVICES_EXCEPTIONS",
        "OPEN_COMPLIANCE_AZURE_ACTIVITY_LOG_CATEGORIES",
        "OPEN_COMPLIANCE_AZURE_ACTIVITY_LOG_DESTINATIONS",
        "OPEN_COMPLIANCE_AZURE_MAX_SUBSCRIPTION_OWNERS",
        // Slack
        "OPEN_COMPLIANCE_SLACK_WORKSPACE",
        "OPEN_COMPLIANCE_SLACK_TEAM_ID",
        "OPEN_COMPLIANCE_SLACK_CLIENT_ID",
        "OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE",
        "OPEN_COMPLIANCE_SLACK_TOKEN_FILE",
        // JumpCloud
        "OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE",
        "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
        "OPEN_COMPLIANCE_JUMPCLOUD_REGION",
        // Supabase
        "OPEN_COMPLIANCE_SUPABASE_WORKSPACE",
        "OPEN_COMPLIANCE_SUPABASE_ORG_SLUG",
        "OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE",
        // Vercel
        "OPEN_COMPLIANCE_VERCEL_WORKSPACE",
        "OPEN_COMPLIANCE_VERCEL_TEAM_ID",
        "OPEN_COMPLIANCE_VERCEL_TOKEN_FILE",
        // Cloudflare
        "OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE",
        "OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID",
        "OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE",
        // Netlify
        "OPEN_COMPLIANCE_NETLIFY_WORKSPACE",
        "OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG",
        "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE",
        // Azure DevOps
        "OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE",
        "OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY",
        "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_ID",
        "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_SECRET_FILE",
        "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_CERTIFICATE_FILE",
        "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE",
        "OPEN_COMPLIANCE_AZURE_DEVOPS_DELEGATED_TOKEN_FILE",
        // Bitbucket
        "OPEN_COMPLIANCE_BITBUCKET_WORKSPACE",
        "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE",
        // GitLab
        "OPEN_COMPLIANCE_GITLAB_WORKSPACE",
        "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
        // CrowdStrike Falcon
        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE",
        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID",
        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
        // Microsoft Defender for Endpoint
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
        // Datadog
        "OPEN_COMPLIANCE_DATADOG_WORKSPACE",
        "OPEN_COMPLIANCE_DATADOG_SITE",
        "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
        "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
        // KnowBe4
        "OPEN_COMPLIANCE_KNOWBE4_WORKSPACE",
        "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
        "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
        // 1Password
        "OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE",
        "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
        "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID",
        "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID",
        "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE",
        // PagerDuty
        "OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE",
        "OPEN_COMPLIANCE_PAGERDUTY_REGION",
        "OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN",
        "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE",
        "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID",
        "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE",
        // Jira
        "OPEN_COMPLIANCE_JIRA_WORKSPACE",
        "OPEN_COMPLIANCE_JIRA_CLOUD_ID",
        "OPEN_COMPLIANCE_JIRA_TOKEN_FILE",
        "OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL",
        "OPEN_COMPLIANCE_JIRA_SITE_URL",
        // Linear
        "OPEN_COMPLIANCE_LINEAR_WORKSPACE",
        "OPEN_COMPLIANCE_LINEAR_ORGANIZATION",
        "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
        "OPEN_COMPLIANCE_LINEAR_CLIENT_ID",
        "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
        // Snowflake
        "OPEN_COMPLIANCE_SNOWFLAKE_WORKSPACE",
        "OPEN_COMPLIANCE_SNOWFLAKE_ACCOUNT",
        "OPEN_COMPLIANCE_SNOWFLAKE_USER",
        "OPEN_COMPLIANCE_SNOWFLAKE_ROLE",
        "OPEN_COMPLIANCE_SNOWFLAKE_WAREHOUSE",
        "OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE",
        // Tenable VM
        "OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE",
        "OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE",
        "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE",
        "OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT",
        // Qualys VMDR
        "OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE",
        "OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM",
        "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE",
        "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
    ];

    for setting in required_settings {
        assert_self_passthrough("compose.yaml", &entries, setting);
    }

    // Also cross-check public SETTINGS constants exposed by connector crates.
    for setting in crate::supabase::SETTINGS
        .iter()
        .chain(crate::vercel::SETTINGS.iter())
        .chain(crate::cloudflare::SETTINGS.iter())
        .chain(crate::netlify::SETTINGS.iter())
        .chain(crate::crowdstrike_falcon::SETTINGS.iter())
        .chain(crate::microsoft_defender_endpoint::SETTINGS.iter())
        .chain(crate::datadog::SETTINGS.iter())
        .chain(crate::knowbe4::SETTINGS.iter())
        .chain(crate::onepassword::SETTINGS.iter())
        .chain(crate::pagerduty_connector::auth::SETTINGS.iter())
        .chain(crate::jira::SETTINGS.iter())
        .chain(crate::linear::auth::SETTINGS.iter())
        .chain(crate::snowflake::SETTINGS.iter())
        .chain(crate::tenable_vm::SETTINGS.iter())
        .chain(crate::qualys_vmdr::SETTINGS.iter())
        .chain(crate::snyk::SETTINGS.iter())
        .chain(crate::sophos_central::SETTINGS.iter())
        .chain(crate::fleet::SETTINGS.iter())
    {
        assert_self_passthrough("compose.yaml", &entries, setting);
    }
}

type SecretMount = (&'static str, &'static str, &'static str);
type OverlaySpec = (&'static str, &'static [SecretMount]);

#[test]
fn compose_overlays_mount_all_connector_secret_files_and_docs_match() {
    let overlays: &[OverlaySpec] = &[
        (
            "deploy/compose/aws-config.yaml",
            &[("AWS_CONFIG_FILE", "aws_config", "/run/secrets/aws_config")],
        ),
        (
            "deploy/compose/aws-credentials.yaml",
            &[(
                "AWS_SHARED_CREDENTIALS_FILE",
                "aws_shared_credentials",
                "/run/secrets/aws_shared_credentials",
            )],
        ),
        (
            "deploy/compose/azure.yaml",
            &[(
                "OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE",
                "azure_client_secret",
                "/run/secrets/azure_client_secret",
            )],
        ),
        (
            "deploy/compose/azure-certificate.yaml",
            &[(
                "OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE",
                "azure_client_certificate",
                "/run/secrets/azure_client_certificate",
            )],
        ),
        (
            "deploy/compose/azure-devops.yaml",
            &[(
                "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_SECRET_FILE",
                "azure_devops_client_secret",
                "/run/secrets/azure_devops_client_secret",
            )],
        ),
        (
            "deploy/compose/azure-devops-certificate.yaml",
            &[(
                "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_CERTIFICATE_FILE",
                "azure_devops_client_certificate",
                "/run/secrets/azure_devops_client_certificate",
            )],
        ),
        (
            "deploy/compose/azure-devops-pat.yaml",
            &[(
                "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE",
                "azure_devops_pat",
                "/run/secrets/azure_devops_pat",
            )],
        ),
        (
            "deploy/compose/azure-devops-delegated-token.yaml",
            &[(
                "OPEN_COMPLIANCE_AZURE_DEVOPS_DELEGATED_TOKEN_FILE",
                "azure_devops_delegated_token",
                "/run/secrets/azure_devops_delegated_token",
            )],
        ),
        (
            "deploy/compose/bitbucket.yaml",
            &[(
                "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE",
                "bitbucket_token",
                "/run/secrets/bitbucket_token",
            )],
        ),
        (
            "deploy/compose/cloudflare.yaml",
            &[(
                "OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE",
                "cloudflare_token",
                "/run/secrets/cloudflare_token",
            )],
        ),
        (
            "deploy/compose/crowdstrike-falcon.yaml",
            &[(
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                "crowdstrike_falcon_client_secret",
                "/run/secrets/crowdstrike_falcon_client_secret",
            )],
        ),
        (
            "deploy/compose/datadog.yaml",
            &[
                (
                    "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
                    "datadog_api_key",
                    "/run/secrets/datadog_api_key",
                ),
                (
                    "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
                    "datadog_app_key",
                    "/run/secrets/datadog_app_key",
                ),
            ],
        ),
        (
            "deploy/compose/gitlab.yaml",
            &[(
                "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
                "gitlab_token",
                "/run/secrets/gitlab_token",
            )],
        ),
        (
            "deploy/compose/google-cloud-credentials.yaml",
            &[(
                "OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE",
                "google_cloud_credentials",
                "/run/secrets/google_cloud_credentials",
            )],
        ),
        (
            "deploy/compose/jira.yaml",
            &[(
                "OPEN_COMPLIANCE_JIRA_TOKEN_FILE",
                "jira_token",
                "/run/secrets/jira_token",
            )],
        ),
        (
            "deploy/compose/jumpcloud.yaml",
            &[(
                "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
                "jumpcloud_api_key",
                "/run/secrets/jumpcloud_api_key",
            )],
        ),
        (
            "deploy/compose/knowbe4.yaml",
            &[(
                "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
                "knowbe4_api_key",
                "/run/secrets/knowbe4_api_key",
            )],
        ),
        (
            "deploy/compose/linear.yaml",
            &[(
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                "linear_client_secret",
                "/run/secrets/linear_client_secret",
            )],
        ),
        (
            "deploy/compose/linear-token.yaml",
            &[(
                "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
                "linear_token",
                "/run/secrets/linear_token",
            )],
        ),
        (
            "deploy/compose/microsoft-defender-endpoint.yaml",
            &[(
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
                "microsoft_defender_endpoint_client_secret",
                "/run/secrets/microsoft_defender_endpoint_client_secret",
            )],
        ),
        (
            "deploy/compose/microsoft-defender-endpoint-certificate.yaml",
            &[(
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
                "microsoft_defender_endpoint_client_certificate",
                "/run/secrets/microsoft_defender_endpoint_client_certificate",
            )],
        ),
        (
            "deploy/compose/netlify.yaml",
            &[(
                "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE",
                "netlify_token",
                "/run/secrets/netlify_token",
            )],
        ),
        (
            "deploy/compose/onepassword.yaml",
            &[(
                "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE",
                "onepassword_client_secret",
                "/run/secrets/onepassword_client_secret",
            )],
        ),
        (
            "deploy/compose/pagerduty.yaml",
            &[(
                "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE",
                "pagerduty_api_key",
                "/run/secrets/pagerduty_api_key",
            )],
        ),
        (
            "deploy/compose/pagerduty-oauth.yaml",
            &[(
                "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE",
                "pagerduty_client_secret",
                "/run/secrets/pagerduty_client_secret",
            )],
        ),
        (
            "deploy/compose/qualys-vmdr.yaml",
            &[
                (
                    "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE",
                    "qualys_vmdr_username",
                    "/run/secrets/qualys_vmdr_username",
                ),
                (
                    "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
                    "qualys_vmdr_password",
                    "/run/secrets/qualys_vmdr_password",
                ),
            ],
        ),
        (
            "deploy/compose/slack.yaml",
            &[(
                "OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE",
                "slack_client_secret",
                "/run/secrets/slack_client_secret",
            )],
        ),
        (
            "deploy/compose/slack-token.yaml",
            &[(
                "OPEN_COMPLIANCE_SLACK_TOKEN_FILE",
                "slack_token",
                "/run/secrets/slack_token",
            )],
        ),
        (
            "deploy/compose/snowflake.yaml",
            &[(
                "OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE",
                "snowflake_private_key",
                "/run/secrets/snowflake_private_key",
            )],
        ),
        (
            "deploy/compose/fleet.yaml",
            &[(
                "OPEN_COMPLIANCE_FLEET_API_TOKEN_FILE",
                "fleet_api_token",
                "/run/secrets/fleet_api_token",
            )],
        ),
        (
            "deploy/compose/snyk.yaml",
            &[(
                "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE",
                "snyk_api_token",
                "/run/secrets/snyk_api_token",
            )],
        ),
        (
            "deploy/compose/sophos-central.yaml",
            &[(
                "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE",
                "sophos_central_client_secret",
                "/run/secrets/sophos_central_client_secret",
            )],
        ),
        (
            "deploy/compose/supabase.yaml",
            &[(
                "OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE",
                "supabase_token",
                "/run/secrets/supabase_token",
            )],
        ),
        (
            "deploy/compose/tenable-vm.yaml",
            &[
                (
                    "OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE",
                    "tenable_vm_access_key",
                    "/run/secrets/tenable_vm_access_key",
                ),
                (
                    "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE",
                    "tenable_vm_secret_key",
                    "/run/secrets/tenable_vm_secret_key",
                ),
            ],
        ),
        (
            "deploy/compose/vercel.yaml",
            &[(
                "OPEN_COMPLIANCE_VERCEL_TOKEN_FILE",
                "vercel_token",
                "/run/secrets/vercel_token",
            )],
        ),
    ];

    let guide = read_repo_file("docs/connector-setup.md");
    for (overlay, entries) in overlays {
        let content = read_repo_file(overlay);
        assert!(
            guide.contains(overlay),
            "docs/connector-setup.md does not document {overlay}"
        );
        for (setting, secret_name, secret_path) in *entries {
            assert!(
                content.contains(&format!("{setting}: {secret_path}")),
                "{overlay} does not point {setting} at {secret_path}"
            );
            assert!(
                content
                    .lines()
                    .any(|line| line.trim() == format!("- {secret_name}")),
                "{overlay} does not attach secret {secret_name} to the app service"
            );
            assert!(
                content
                    .lines()
                    .any(|line| line.trim() == format!("{secret_name}:")),
                "{overlay} does not define top-level secret {secret_name}"
            );
            assert!(
                content.contains(&format!("${{{setting}:?")),
                "{overlay} does not mount host file from {setting}"
            );
        }
    }
}

/// Connectors with no server setup step on their page (they render no `ConnectorNotSetUp`), so
/// no Compose overlay.
const PROVIDERS_WITHOUT_OVERLAY: &[&str] = &["email_domain", "people_joins"];

#[test]
fn every_connector_page_names_an_overlay_that_exists() {
    // `apps/web/src/connectors/serverSetup.ts` tells operators to add
    // `deploy/compose/<provider with dashes>.yaml` for every connector, so each one must exist and
    // be documented. The provider list is the API contract's, which CI keeps in step with the code.
    let openapi: serde_json::Value = serde_json::from_str(&read_repo_file("apps/web/openapi.json"))
        .expect("parse apps/web/openapi.json");
    let providers: Vec<&str> = openapi["components"]["schemas"]["ConnectorProvider"]["enum"]
        .as_array()
        .expect("apps/web/openapi.json lists ConnectorProvider values")
        .iter()
        .map(|provider| provider.as_str().expect("provider is a string"))
        .collect();
    assert!(
        providers.len() > 30,
        "expected the full connector list, found {providers:?}"
    );
    for exempt in PROVIDERS_WITHOUT_OVERLAY {
        assert!(
            providers.contains(exempt),
            "{exempt} is no longer a connector; drop it from PROVIDERS_WITHOUT_OVERLAY"
        );
    }

    let server_setup = read_repo_file("apps/web/src/connectors/serverSetup.ts");
    assert!(
        server_setup.contains("overlay: provider.replaceAll(\"_\", \"-\")")
            && server_setup.contains("`-f deploy/compose/${overlay}.yaml`"),
        "apps/web/src/connectors/serverSetup.ts changed how it names a connector's overlay; update this test"
    );
    // Connectors with more than one kind of credentials name each overlay by hand: each must exist.
    let mut missing_choices = Vec::new();
    for named in server_setup.split("overlay: \"").skip(1) {
        let overlay = format!(
            "deploy/compose/{}.yaml",
            named.split('"').next().unwrap_or_default()
        );
        if !repo_root().join(&overlay).is_file() {
            missing_choices.push(overlay);
        }
    }
    assert!(
        missing_choices.is_empty(),
        "apps/web/src/connectors/serverSetup.ts names overlays that do not exist: {missing_choices:?}"
    );

    let guide = read_repo_file("docs/connector-setup.md");
    let mut missing = Vec::new();
    for provider in providers
        .iter()
        .filter(|provider| !PROVIDERS_WITHOUT_OVERLAY.contains(provider))
    {
        let overlay = format!("deploy/compose/{}.yaml", provider.replace('_', "-"));
        if !repo_root().join(&overlay).is_file() {
            missing.push(format!("{provider}: {overlay} does not exist"));
            continue;
        }
        if !guide.contains(&overlay) {
            missing.push(format!(
                "{provider}: docs/connector-setup.md does not mention {overlay}"
            ));
        }
        let content = read_repo_file(&overlay);
        let app_keys = compose_service_env_entries(&content);
        if app_keys.is_empty() {
            missing.push(format!(
                "{provider}: {overlay} sets nothing on the app service"
            ));
        }
    }
    assert!(
        missing.is_empty(),
        "connector pages point at Compose overlays that are missing or undocumented:\n{}",
        missing.join("\n")
    );
}

#[test]
fn compose_google_cloud_overlay_does_not_require_service_account() {
    let gcp_overlay = read_repo_file("deploy/compose/google-cloud.yaml");
    assert!(
        !gcp_overlay.contains("OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT:?"),
        "deploy/compose/google-cloud.yaml must not require OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT"
    );
    assert!(
        gcp_overlay.contains("GOOGLE_APPLICATION_CREDENTIALS: /run/secrets/google_cloud_adc"),
        "deploy/compose/google-cloud.yaml must mount google_cloud_adc at GOOGLE_APPLICATION_CREDENTIALS"
    );

    // Simulating Compose forwarding from compose.yaml without _SERVICE_ACCOUNT enables GCP via
    // OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE.
    let compose = read_repo_file("compose.yaml");
    let forwarded = compose_app_forwarded_keys(&compose);
    let policy = AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let key_file_env: &[(&str, &str)] = &[
        ("OPEN_COMPLIANCE_GCP_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_GCP_PROJECTS", "example-project-1"),
        (
            "OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE",
            "/run/secrets/google_cloud_credentials",
        ),
    ];
    let config = crate::google_cloud::Config::from_settings(&policy, true, |key| {
        let full = format!("OPEN_COMPLIANCE_GCP_{key}");
        forwarded
            .contains(&full)
            .then(|| lookup(key_file_env)(&full))
            .flatten()
    })
    .expect("GCP key-file config through compose.yaml should be valid")
    .expect("GCP connector must be enabled without _SERVICE_ACCOUNT");
    assert_eq!(config.workspace, "northwind");
}

fn with_forwarded<'a>(
    forwarded: &'a BTreeSet<String>,
    entries: &'a [(&'a str, &'a str)],
) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        forwarded
            .contains(key)
            .then(|| lookup(entries)(key))
            .flatten()
    }
}

#[test]
fn compose_forwarded_env_enables_all_19_connectors() {
    let compose = read_repo_file("compose.yaml");
    let forwarded = compose_app_forwarded_keys(&compose);
    let policy = AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let enc = || Ok(Some(EncryptionSecret::from_bytes(&[7u8; 32])));

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("token-file");
    std::fs::write(&token_path, "valid-connector-token-value\n").unwrap();
    let token_path_str = token_path.to_str().unwrap().to_owned();

    let slack_token_path = dir.path().join("slack-token");
    std::fs::write(&slack_token_path, "xoxp-valid-slack-token\n").unwrap();
    let slack_token_str = slack_token_path.to_str().unwrap().to_owned();

    // 1. AWS
    assert!(
        aws_connector::Config::from_settings(
            with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_AWS_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", "111122223333"),
                ],
            ),
            false,
            true,
        )
        .unwrap()
        .is_some(),
        "AWS must turn on when forwarded through compose.yaml"
    );

    // 2. Azure
    let azure_entries: &[(&str, &str)] = &[
        ("OPEN_COMPLIANCE_AZURE_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_AZURE_TENANT_ID",
            "11111111-1111-1111-1111-111111111111",
        ),
        (
            "OPEN_COMPLIANCE_AZURE_SUBSCRIPTIONS",
            "22222222-2222-2222-2222-222222222222",
        ),
        (
            "OPEN_COMPLIANCE_AZURE_CLIENT_ID",
            "33333333-3333-3333-3333-333333333333",
        ),
        (
            "OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE",
            "/run/secrets/azure_client_secret",
        ),
    ];
    assert!(
        crate::azure::Config::from_settings(&policy, true, |key| {
            let full = format!("OPEN_COMPLIANCE_AZURE_{key}");
            forwarded
                .contains(&full)
                .then(|| lookup(azure_entries)(&full))
                .flatten()
        })
        .unwrap()
        .is_some(),
        "Azure must turn on when forwarded through compose.yaml"
    );

    // 3. Slack
    assert!(
        crate::slack_connector::Config::load_with(
            &policy,
            true,
            &with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_SLACK_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_SLACK_TEAM_ID", "T01234567"),
                    ("OPEN_COMPLIANCE_SLACK_TOKEN_FILE", &slack_token_str),
                ],
            ),
            enc,
        )
        .unwrap()
        .is_some(),
        "Slack must turn on when forwarded through compose.yaml"
    );

    // 4. JumpCloud
    assert!(
        crate::jumpcloud_connector::Config::load_with(
            &policy,
            true,
            &with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
                        "/run/secrets/jumpcloud_api_key",
                    ),
                ],
            ),
            enc,
        )
        .unwrap()
        .is_some(),
        "JumpCloud must turn on when forwarded through compose.yaml"
    );

    // 5. Supabase
    assert!(
        crate::supabase::Config::from_settings(
            &policy,
            true,
            with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "northwind-org"),
                    (
                        "OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE",
                        "/run/secrets/supabase_token",
                    ),
                ],
            ),
        )
        .unwrap()
        .is_some(),
        "Supabase must turn on when forwarded through compose.yaml"
    );

    // 6. Vercel
    assert!(
        crate::vercel::Config::from_settings(
            &policy,
            true,
            with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team_northwind"),
                    (
                        "OPEN_COMPLIANCE_VERCEL_TOKEN_FILE",
                        "/run/secrets/vercel_token",
                    ),
                ],
            ),
        )
        .unwrap()
        .is_some(),
        "Vercel must turn on when forwarded through compose.yaml"
    );

    // 7. Cloudflare
    assert!(
        crate::cloudflare::Config::from_settings(
            &policy,
            true,
            with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID",
                        "0123456789abcdef0123456789abcdef",
                    ),
                    (
                        "OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE",
                        "/run/secrets/cloudflare_token",
                    ),
                ],
            ),
        )
        .unwrap()
        .is_some(),
        "Cloudflare must turn on when forwarded through compose.yaml"
    );

    // 8. Netlify
    assert!(
        crate::netlify::Config::from_settings(
            &policy,
            true,
            with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_NETLIFY_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG", "northwind"),
                    (
                        "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE",
                        "/run/secrets/netlify_token",
                    ),
                ],
            ),
        )
        .unwrap()
        .is_some(),
        "Netlify must turn on when forwarded through compose.yaml"
    );

    // 9. Azure DevOps
    assert!(
        crate::azure_devops::Config::load_with(
            &policy,
            true,
            &with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY", "true"),
                ],
            ),
            enc,
        )
        .unwrap()
        .is_some(),
        "Azure DevOps must turn on when forwarded through compose.yaml"
    );

    // 10. Bitbucket
    assert!(
        crate::bitbucket::Config::load_with(
            &policy,
            true,
            &with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_BITBUCKET_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE", &token_path_str),
                ],
            ),
            enc,
        )
        .unwrap()
        .is_some(),
        "Bitbucket must turn on when forwarded through compose.yaml"
    );

    // 11. GitLab
    assert!(
        crate::gitlab::Config::load_with(
            &policy,
            true,
            &with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_GITLAB_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_GITLAB_TOKEN_FILE", &token_path_str),
                ],
            ),
            enc,
        )
        .unwrap()
        .is_some(),
        "GitLab must turn on when forwarded through compose.yaml"
    );

    // 12. CrowdStrike Falcon
    assert!(
        crate::crowdstrike_falcon::Config::from_settings(
            &policy,
            true,
            with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                        "https://api.crowdstrike.com",
                    ),
                    (
                        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID",
                        "falcon-client-id",
                    ),
                    (
                        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                        "/run/secrets/crowdstrike_falcon_client_secret",
                    ),
                ],
            ),
        )
        .unwrap()
        .is_some(),
        "CrowdStrike Falcon must turn on when forwarded through compose.yaml"
    );

    // 13. Microsoft Defender for Endpoint
    assert!(
        crate::microsoft_defender_endpoint::Config::from_settings(
            &policy,
            true,
            with_forwarded(
                &forwarded,
                &[
                    (
                        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                        "northwind",
                    ),
                    (
                        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                        "11111111-1111-1111-1111-111111111111",
                    ),
                    (
                        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
                        "33333333-3333-3333-3333-333333333333",
                    ),
                    (
                        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
                        "/run/secrets/microsoft_defender_endpoint_client_secret",
                    ),
                ],
            ),
        )
        .unwrap()
        .is_some(),
        "Microsoft Defender for Endpoint must turn on when forwarded through compose.yaml"
    );

    // 14. Datadog
    assert!(
        crate::datadog::Config::from_settings(
            &policy,
            true,
            with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_DATADOG_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_DATADOG_SITE", "datadoghq.com"),
                    (
                        "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
                        "/run/secrets/datadog_api_key",
                    ),
                    (
                        "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
                        "/run/secrets/datadog_app_key",
                    ),
                ],
            ),
        )
        .unwrap()
        .is_some(),
        "Datadog must turn on when forwarded through compose.yaml"
    );

    // 15. KnowBe4
    assert!(
        crate::knowbe4::Config::from_settings(
            &policy,
            true,
            with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
                        "https://us.api.knowbe4.com",
                    ),
                    (
                        "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
                        "/run/secrets/knowbe4_api_key",
                    ),
                ],
            ),
        )
        .unwrap()
        .is_some(),
        "KnowBe4 must turn on when forwarded through compose.yaml"
    );

    // 16. 1Password
    assert!(
        crate::onepassword::Config::from_settings(
            &policy,
            true,
            with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
                        "https://api.1password.com",
                    ),
                    (
                        "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID",
                        "WX52YXL2MVEPBK43P3R4XMWKXI",
                    ),
                    (
                        "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID",
                        "onepassword-client-id",
                    ),
                    (
                        "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE",
                        "/run/secrets/onepassword_client_secret",
                    ),
                ],
            ),
        )
        .unwrap()
        .is_some(),
        "1Password must turn on when forwarded through compose.yaml"
    );

    // 17. PagerDuty
    assert!(
        crate::pagerduty_connector::Config::from_settings(
            &policy,
            true,
            with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE",
                        "/run/secrets/pagerduty_api_key",
                    ),
                ],
            ),
        )
        .unwrap()
        .is_some(),
        "PagerDuty must turn on when forwarded through compose.yaml"
    );

    // 18. Jira
    assert!(
        crate::jira::Config::from_settings(
            &policy,
            true,
            with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_JIRA_CLOUD_ID",
                        "11111111-1111-1111-1111-111111111111",
                    ),
                    ("OPEN_COMPLIANCE_JIRA_TOKEN_FILE", "/run/secrets/jira_token"),
                ],
            ),
        )
        .unwrap()
        .is_some(),
        "Jira must turn on when forwarded through compose.yaml"
    );

    // 19. Linear
    assert!(
        crate::linear::Config::from_settings(
            &policy,
            true,
            with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
                    ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", "linear-client-id"),
                    (
                        "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                        "/run/secrets/linear_client_secret",
                    ),
                ],
            ),
        )
        .unwrap()
        .is_some(),
        "Linear must turn on when forwarded through compose.yaml"
    );

    // 20. Snowflake
    assert!(
        crate::snowflake::Config::from_settings(
            &policy,
            true,
            with_forwarded(
                &forwarded,
                &[
                    ("OPEN_COMPLIANCE_SNOWFLAKE_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_SNOWFLAKE_ACCOUNT", "acme-prod"),
                    ("OPEN_COMPLIANCE_SNOWFLAKE_USER", "open_compliance_svc"),
                    ("OPEN_COMPLIANCE_SNOWFLAKE_ROLE", "open_compliance_reader"),
                    ("OPEN_COMPLIANCE_SNOWFLAKE_WAREHOUSE", "compute_wh"),
                    (
                        "OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE",
                        "/run/secrets/snowflake_private_key",
                    ),
                ],
            ),
        )
        .unwrap()
        .is_some(),
        "Snowflake must turn on when forwarded through compose.yaml"
    );

    // 21. Tenable VM
    let tenable = crate::tenable_vm::Config::from_settings(
        &policy,
        true,
        with_forwarded(
            &forwarded,
            &[
                ("OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT", "fedcloud"),
                (
                    "OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE",
                    "/run/secrets/tenable_vm_access_key",
                ),
                (
                    "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE",
                    "/run/secrets/tenable_vm_secret_key",
                ),
            ],
        ),
    )
    .unwrap()
    .expect("Tenable VM must turn on when forwarded through compose.yaml");
    assert_eq!(
        tenable.deployment(),
        crate::tenable_vm::Deployment::Fedcloud,
        "OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT must be forwarded through compose.yaml"
    );

    // 22. Qualys VMDR
    let qualys = crate::qualys_vmdr::Config::from_settings(
        &policy,
        true,
        with_forwarded(
            &forwarded,
            &[
                ("OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM", "EU2"),
                (
                    "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE",
                    "/run/secrets/qualys_vmdr_username",
                ),
                (
                    "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
                    "/run/secrets/qualys_vmdr_password",
                ),
            ],
        ),
    )
    .unwrap()
    .expect("Qualys VMDR must turn on when forwarded through compose.yaml");
    assert_eq!(
        qualys.platform(),
        crate::qualys_vmdr::QualysPlatform::Eu2,
        "OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM must be forwarded through compose.yaml"
    );
}
