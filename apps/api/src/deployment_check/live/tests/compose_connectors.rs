use std::collections::{BTreeMap, BTreeSet};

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

    let aws_section = read_repo_file("docs/connectors/aws-account-setup.md");
    let aws_overlays = [
        "deploy/compose/aws.yaml",
        "deploy/compose/aws-config.yaml",
        "deploy/compose/aws-credentials.yaml",
    ];
    for overlay in aws_overlays {
        assert!(
            aws_section.contains(overlay),
            "docs/connectors/aws-account-setup.md does not document {overlay}"
        );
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
            "deploy/compose/personio.yaml",
            &[(
                "OPEN_COMPLIANCE_PERSONIO_CLIENT_SECRET_FILE",
                "personio_client_secret",
                "/run/secrets/personio_client_secret",
            )],
        ),
        (
            "deploy/compose/hibob.yaml",
            &[(
                "OPEN_COMPLIANCE_HIBOB_TOKEN_FILE",
                "hibob_token",
                "/run/secrets/hibob_token",
            )],
        ),
        (
            "deploy/compose/auth0.yaml",
            &[(
                "OPEN_COMPLIANCE_AUTH0_CLIENT_SECRET_FILE",
                "auth0_client_secret",
                "/run/secrets/auth0_client_secret",
            )],
        ),
        (
            "deploy/compose/tailscale.yaml",
            &[(
                "OPEN_COMPLIANCE_TAILSCALE_CLIENT_SECRET_FILE",
                "tailscale_client_secret",
                "/run/secrets/tailscale_client_secret",
            )],
        ),
        (
            "deploy/compose/sentinelone.yaml",
            &[(
                "OPEN_COMPLIANCE_SENTINELONE_API_TOKEN_FILE",
                "sentinelone_api_token",
                "/run/secrets/sentinelone_api_token",
            )],
        ),
        (
            "deploy/compose/oci.yaml",
            &[(
                "OPEN_COMPLIANCE_OCI_PRIVATE_KEY_FILE",
                "oci_private_key",
                "/run/secrets/oci_private_key",
            )],
        ),
        (
            "deploy/compose/anthropic.yaml",
            &[(
                "OPEN_COMPLIANCE_ANTHROPIC_ADMIN_KEY_FILE",
                "anthropic_admin_key",
                "/run/secrets/anthropic_admin_key",
            )],
        ),
        (
            "deploy/compose/openai.yaml",
            &[(
                "OPEN_COMPLIANCE_OPENAI_ADMIN_KEY_FILE",
                "openai_admin_key",
                "/run/secrets/openai_admin_key",
            )],
        ),
        (
            "deploy/compose/clerk.yaml",
            &[(
                "OPEN_COMPLIANCE_CLERK_SECRET_KEY_FILE",
                "clerk_secret_key",
                "/run/secrets/clerk_secret_key",
            )],
        ),
        (
            "deploy/compose/doppler.yaml",
            &[(
                "OPEN_COMPLIANCE_DOPPLER_AUDIT_TOKEN_FILE",
                "doppler_audit_token",
                "/run/secrets/doppler_audit_token",
            )],
        ),
        (
            "deploy/compose/doppler-service-account.yaml",
            &[(
                "OPEN_COMPLIANCE_DOPPLER_SERVICE_ACCOUNT_TOKEN_FILE",
                "doppler_service_account_token",
                "/run/secrets/doppler_service_account_token",
            )],
        ),
        (
            "deploy/compose/hetzner.yaml",
            &[(
                "OPEN_COMPLIANCE_HETZNER_TOKEN_FILE",
                "hetzner_token",
                "/run/secrets/hetzner_token",
            )],
        ),
        (
            "deploy/compose/hetzner-project-2.yaml",
            &[(
                "OPEN_COMPLIANCE_HETZNER_TOKEN_2_FILE",
                "hetzner_token_2",
                "/run/secrets/hetzner_token_2",
            )],
        ),
        (
            "deploy/compose/hetzner-project-3.yaml",
            &[(
                "OPEN_COMPLIANCE_HETZNER_TOKEN_3_FILE",
                "hetzner_token_3",
                "/run/secrets/hetzner_token_3",
            )],
        ),
        (
            "deploy/compose/hetzner-project-4.yaml",
            &[(
                "OPEN_COMPLIANCE_HETZNER_TOKEN_4_FILE",
                "hetzner_token_4",
                "/run/secrets/hetzner_token_4",
            )],
        ),
        (
            "deploy/compose/hetzner-project-5.yaml",
            &[(
                "OPEN_COMPLIANCE_HETZNER_TOKEN_5_FILE",
                "hetzner_token_5",
                "/run/secrets/hetzner_token_5",
            )],
        ),
        (
            "deploy/compose/kubernetes.yaml",
            &[
                (
                    "OPEN_COMPLIANCE_KUBERNETES_AUTH_TOKEN_FILE",
                    "kubernetes_auth_token",
                    "/run/secrets/kubernetes_auth_token",
                ),
                (
                    "OPEN_COMPLIANCE_KUBERNETES_CA_FILE",
                    "kubernetes_ca",
                    "/run/secrets/kubernetes_ca",
                ),
            ],
        ),
        (
            "deploy/compose/sentry.yaml",
            &[(
                "OPEN_COMPLIANCE_SENTRY_AUTH_TOKEN_FILE",
                "sentry_auth_token",
                "/run/secrets/sentry_auth_token",
            )],
        ),
        (
            "deploy/compose/terraform.yaml",
            &[(
                "OPEN_COMPLIANCE_TERRAFORM_TOKEN_FILE",
                "terraform_token",
                "/run/secrets/terraform_token",
            )],
        ),
        (
            "deploy/compose/terraform-ca.yaml",
            &[(
                "OPEN_COMPLIANCE_TERRAFORM_CA_FILE",
                "terraform_ca",
                "/run/secrets/terraform_ca",
            )],
        ),
        (
            "deploy/compose/posthog.yaml",
            &[(
                "OPEN_COMPLIANCE_POSTHOG_AUTH_TOKEN_FILE",
                "posthog_auth_token",
                "/run/secrets/posthog_auth_token",
            )],
        ),
        (
            "deploy/compose/notion.yaml",
            &[(
                "OPEN_COMPLIANCE_NOTION_TOKEN_FILE",
                "notion_token",
                "/run/secrets/notion_token",
            )],
        ),
        (
            "deploy/compose/confluence.yaml",
            &[(
                "OPEN_COMPLIANCE_CONFLUENCE_API_TOKEN_FILE",
                "confluence_api_token",
                "/run/secrets/confluence_api_token",
            )],
        ),
        (
            "deploy/compose/zendesk.yaml",
            &[(
                "OPEN_COMPLIANCE_ZENDESK_API_TOKEN_FILE",
                "zendesk_api_token",
                "/run/secrets/zendesk_api_token",
            )],
        ),
        (
            "deploy/compose/zendesk-oauth.yaml",
            &[(
                "OPEN_COMPLIANCE_ZENDESK_CLIENT_SECRET_FILE",
                "zendesk_client_secret",
                "/run/secrets/zendesk_client_secret",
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

    let guide = super::connector_setup_docs();
    for (overlay, entries) in overlays {
        let content = read_repo_file(overlay);
        assert!(
            guide.contains(overlay),
            "connector setup documentation does not document {overlay}"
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
