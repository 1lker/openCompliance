use std::collections::BTreeSet;

use super::*;
use crate::server_secret::EncryptionSecret;

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_repo_file(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|error| panic!("{rel}: {error}"))
}

fn compose_app_env_keys(compose_yaml: &str) -> BTreeSet<String> {
    let app_section = compose_yaml
        .split_once("\n  db:")
        .expect("compose.yaml defines app before db")
        .0;
    let env_section = app_section
        .split_once("\n    environment:\n")
        .expect("compose.yaml app service defines environment")
        .1
        .split_once("\n    depends_on:")
        .expect("compose.yaml app service defines depends_on after environment")
        .0;
    env_section
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            trimmed
                .split_once(':')
                .map(|(key, _)| key.trim().to_owned())
        })
        .collect()
}

#[test]
fn compose_forwards_all_missing_connectors_and_gcp_settings() {
    let compose = read_repo_file("compose.yaml");
    let forwarded = compose_app_env_keys(&compose);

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
        "GOOGLE_APPLICATION_CREDENTIALS",
        // AWS + AWS SDK
        "OPEN_COMPLIANCE_AWS_WORKSPACE",
        "OPEN_COMPLIANCE_AWS_ACCOUNT_ID",
        "OPEN_COMPLIANCE_AWS_ROLE_ARN",
        "OPEN_COMPLIANCE_AWS_EXTERNAL_ID",
        "OPEN_COMPLIANCE_AWS_PROFILE",
        "OPEN_COMPLIANCE_AWS_REGIONS",
        "OPEN_COMPLIANCE_AWS_PASSWORD_MINIMUM_LENGTH",
        "OPEN_COMPLIANCE_AWS_PASSWORD_REUSE_PREVENTION",
        "OPEN_COMPLIANCE_AWS_PASSWORD_MAX_AGE_DAYS",
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_PROFILE",
        "AWS_CONFIG_FILE",
        "AWS_SHARED_CREDENTIALS_FILE",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AWS_ROLE_ARN",
        "AWS_ROLE_SESSION_NAME",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        "AWS_CONTAINER_AUTHORIZATION_TOKEN",
        "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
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
    ];

    for setting in required_settings {
        assert!(
            forwarded.contains(*setting),
            "compose.yaml app service does not forward {setting}"
        );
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
    {
        assert!(
            forwarded.contains(*setting),
            "compose.yaml app service does not forward crate setting {setting}"
        );
    }
}

type SecretMount = (&'static str, &'static str, &'static str);
type OverlaySpec = (&'static str, &'static [SecretMount]);

#[test]
fn compose_overlays_mount_all_connector_secret_files_and_docs_match() {
    let overlays: &[OverlaySpec] = &[
        (
            "compose.azure.yaml",
            &[(
                "OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE",
                "azure_client_secret",
                "/run/secrets/azure_client_secret",
            )],
        ),
        (
            "compose.azure-certificate.yaml",
            &[(
                "OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE",
                "azure_client_certificate",
                "/run/secrets/azure_client_certificate",
            )],
        ),
        (
            "compose.azure-devops.yaml",
            &[(
                "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_SECRET_FILE",
                "azure_devops_client_secret",
                "/run/secrets/azure_devops_client_secret",
            )],
        ),
        (
            "compose.azure-devops-certificate.yaml",
            &[(
                "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_CERTIFICATE_FILE",
                "azure_devops_client_certificate",
                "/run/secrets/azure_devops_client_certificate",
            )],
        ),
        (
            "compose.azure-devops-pat.yaml",
            &[(
                "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE",
                "azure_devops_pat",
                "/run/secrets/azure_devops_pat",
            )],
        ),
        (
            "compose.azure-devops-delegated-token.yaml",
            &[(
                "OPEN_COMPLIANCE_AZURE_DEVOPS_DELEGATED_TOKEN_FILE",
                "azure_devops_delegated_token",
                "/run/secrets/azure_devops_delegated_token",
            )],
        ),
        (
            "compose.bitbucket.yaml",
            &[(
                "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE",
                "bitbucket_token",
                "/run/secrets/bitbucket_token",
            )],
        ),
        (
            "compose.cloudflare.yaml",
            &[(
                "OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE",
                "cloudflare_token",
                "/run/secrets/cloudflare_token",
            )],
        ),
        (
            "compose.crowdstrike-falcon.yaml",
            &[(
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                "crowdstrike_falcon_client_secret",
                "/run/secrets/crowdstrike_falcon_client_secret",
            )],
        ),
        (
            "compose.datadog.yaml",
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
            "compose.gitlab.yaml",
            &[(
                "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
                "gitlab_token",
                "/run/secrets/gitlab_token",
            )],
        ),
        (
            "compose.google-cloud-credentials.yaml",
            &[(
                "OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE",
                "google_cloud_credentials",
                "/run/secrets/google_cloud_credentials",
            )],
        ),
        (
            "compose.jira.yaml",
            &[(
                "OPEN_COMPLIANCE_JIRA_TOKEN_FILE",
                "jira_token",
                "/run/secrets/jira_token",
            )],
        ),
        (
            "compose.jumpcloud.yaml",
            &[(
                "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
                "jumpcloud_api_key",
                "/run/secrets/jumpcloud_api_key",
            )],
        ),
        (
            "compose.knowbe4.yaml",
            &[(
                "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
                "knowbe4_api_key",
                "/run/secrets/knowbe4_api_key",
            )],
        ),
        (
            "compose.linear.yaml",
            &[(
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                "linear_client_secret",
                "/run/secrets/linear_client_secret",
            )],
        ),
        (
            "compose.linear-token.yaml",
            &[(
                "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
                "linear_token",
                "/run/secrets/linear_token",
            )],
        ),
        (
            "compose.microsoft-defender-endpoint.yaml",
            &[(
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
                "microsoft_defender_endpoint_client_secret",
                "/run/secrets/microsoft_defender_endpoint_client_secret",
            )],
        ),
        (
            "compose.microsoft-defender-endpoint-certificate.yaml",
            &[(
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
                "microsoft_defender_endpoint_client_certificate",
                "/run/secrets/microsoft_defender_endpoint_client_certificate",
            )],
        ),
        (
            "compose.netlify.yaml",
            &[(
                "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE",
                "netlify_token",
                "/run/secrets/netlify_token",
            )],
        ),
        (
            "compose.onepassword.yaml",
            &[(
                "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE",
                "onepassword_client_secret",
                "/run/secrets/onepassword_client_secret",
            )],
        ),
        (
            "compose.pagerduty.yaml",
            &[(
                "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE",
                "pagerduty_api_key",
                "/run/secrets/pagerduty_api_key",
            )],
        ),
        (
            "compose.pagerduty-oauth.yaml",
            &[(
                "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE",
                "pagerduty_client_secret",
                "/run/secrets/pagerduty_client_secret",
            )],
        ),
        (
            "compose.slack.yaml",
            &[(
                "OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE",
                "slack_client_secret",
                "/run/secrets/slack_client_secret",
            )],
        ),
        (
            "compose.slack-token.yaml",
            &[(
                "OPEN_COMPLIANCE_SLACK_TOKEN_FILE",
                "slack_token",
                "/run/secrets/slack_token",
            )],
        ),
        (
            "compose.supabase.yaml",
            &[(
                "OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE",
                "supabase_token",
                "/run/secrets/supabase_token",
            )],
        ),
        (
            "compose.vercel.yaml",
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

#[test]
fn compose_google_cloud_overlay_does_not_require_service_account() {
    let gcp_overlay = read_repo_file("compose.google-cloud.yaml");
    assert!(
        !gcp_overlay.contains("OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT:?"),
        "compose.google-cloud.yaml must not require OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT"
    );
    assert!(
        gcp_overlay.contains("GOOGLE_APPLICATION_CREDENTIALS: /run/secrets/google_cloud_adc"),
        "compose.google-cloud.yaml must mount google_cloud_adc at GOOGLE_APPLICATION_CREDENTIALS"
    );

    // Simulating Compose forwarding from compose.yaml without _SERVICE_ACCOUNT enables GCP via
    // OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE.
    let compose = read_repo_file("compose.yaml");
    let forwarded = compose_app_env_keys(&compose);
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
    let forwarded = compose_app_env_keys(&compose);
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
}
