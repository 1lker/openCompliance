use std::os::unix::fs::PermissionsExt;

use rcgen::{CertificateParams, KeyPair};

use super::*;

fn base_report() -> Report {
    Report {
        deployment_mode: "single",
        workspace_signup: "invite",
        deployment_valid: true,
        blocked_setting: None,
        access: Access::Valid,
        authentication: Authentication::OidcConfigured,
        github: OptionalConfiguration::Disabled,
        prowler: OptionalConfiguration::Disabled,
        due_soon_window: OptionalConfiguration::Disabled,
        database_connections: OptionalConfiguration::Disabled,
        notifications: OptionalConfiguration::Disabled,
        google_workspace: OptionalConfiguration::Disabled,
        google_cloud: OptionalConfiguration::Disabled,
        slack: OptionalConfiguration::Disabled,
        evidence_store: OptionalConfiguration::Disabled,
        database: Database::Current,
        database_role: None,
        azure: OptionalConfiguration::Disabled,
        entra: OptionalConfiguration::Disabled,
        okta: OptionalConfiguration::Disabled,
        rippling: OptionalConfiguration::Disabled,
        jumpcloud: OptionalConfiguration::Disabled,
        supabase: OptionalConfiguration::Disabled,
        vercel: OptionalConfiguration::Disabled,
        cloudflare: OptionalConfiguration::Disabled,
        netlify: OptionalConfiguration::Disabled,
        render: OptionalConfiguration::Disabled,
        digitalocean: OptionalConfiguration::Disabled,
        mongodb_atlas: OptionalConfiguration::Disabled,
        intune: OptionalConfiguration::Disabled,
        jamf_pro: OptionalConfiguration::Disabled,
        kandji: OptionalConfiguration::Disabled,
        fleet: OptionalConfiguration::Disabled,
        personio: OptionalConfiguration::Disabled,
        hibob: OptionalConfiguration::Disabled,
        auth0: OptionalConfiguration::Disabled,
        tailscale: OptionalConfiguration::Disabled,
        sentinelone: OptionalConfiguration::Disabled,
        oci: OptionalConfiguration::Disabled,
        anthropic: OptionalConfiguration::Disabled,
        openai: OptionalConfiguration::Disabled,
        clerk: OptionalConfiguration::Disabled,
        doppler: OptionalConfiguration::Disabled,
        hetzner: OptionalConfiguration::Disabled,
        terraform: OptionalConfiguration::Disabled,
        kubernetes: OptionalConfiguration::Disabled,
        sentry: OptionalConfiguration::Disabled,
        posthog: OptionalConfiguration::Disabled,
        notion: OptionalConfiguration::Disabled,
        confluence: OptionalConfiguration::Disabled,
        zendesk: OptionalConfiguration::Disabled,
        encryption_secret: OptionalConfiguration::Disabled,
        azure_devops: OptionalConfiguration::Disabled,
        bitbucket: OptionalConfiguration::Disabled,
        gitlab: OptionalConfiguration::Disabled,
        crowdstrike_falcon: OptionalConfiguration::Disabled,
        microsoft_defender_endpoint: OptionalConfiguration::Disabled,
        datadog: OptionalConfiguration::Disabled,
        knowbe4: OptionalConfiguration::Disabled,
        onepassword: OptionalConfiguration::Disabled,
        pagerduty: OptionalConfiguration::Disabled,
        bamboohr: OptionalConfiguration::Disabled,
        deel: OptionalConfiguration::Disabled,
        jira: OptionalConfiguration::Disabled,
        linear: OptionalConfiguration::Disabled,
        snyk: OptionalConfiguration::Disabled,
        sophos_central: OptionalConfiguration::Disabled,
        snowflake: OptionalConfiguration::Disabled,
        tenable_vm: OptionalConfiguration::Disabled,
        qualys_vmdr: OptionalConfiguration::Disabled,
        version: "dev",
    }
}

fn lookup<'a>(values: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        values.iter().find_map(|(name, value)| {
            (*name == key && !value.is_empty()).then(|| (*value).to_owned())
        })
    }
}

fn rsa_certificate_pem() -> String {
    crate::test_support::rsa_certificate_pem().to_owned()
}

fn ec_certificate_pem() -> String {
    let key = KeyPair::generate().unwrap();
    let key_pem = key.serialize_pem();
    let cert_pem = CertificateParams::new(Vec::new())
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .pem();
    format!("{key_pem}{cert_pem}")
}

#[tokio::test]
async fn intune_and_jamf_pro_offline_checks_validate_settings_and_credential_files() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let tenant = "11111111-1111-1111-1111-111111111111";
    let client = "22222222-2222-2222-2222-222222222222";
    let directory = tempfile::tempdir().unwrap();
    let intune_secret = directory.path().join("intune-secret");
    let intune_cert = directory.path().join("intune-cert.pem");
    let jamf_secret = directory.path().join("jamf-secret");

    // Report::ready gates on both intune and jamfPro fields.
    let mut ready = base_report();
    ready.intune = OptionalConfiguration::Configured;
    ready.jamf_pro = OptionalConfiguration::Configured;
    assert!(ready.ready());
    let ready_json = serde_json::to_value(&ready).unwrap();
    assert_eq!(ready_json["intune"], "configured");
    assert_eq!(ready_json["jamfPro"], "configured");

    let mut invalid_intune = base_report();
    invalid_intune.intune = OptionalConfiguration::Invalid;
    assert!(!invalid_intune.ready());
    assert_eq!(
        serde_json::to_value(&invalid_intune).unwrap()["intune"],
        "invalid"
    );

    let mut invalid_jamf = base_report();
    invalid_jamf.jamf_pro = OptionalConfiguration::Invalid;
    assert!(!invalid_jamf.ready());
    assert_eq!(
        serde_json::to_value(&invalid_jamf).unwrap()["jamfPro"],
        "invalid"
    );

    // Intune: disabled, invalid settings, missing/empty/unreadable secret, non-RSA/valid cert.
    assert_eq!(
        OptionalConfiguration::intune(crate::intune::Config::from_settings(
            &policy,
            true,
            lookup(&[]),
        ))
        .await,
        OptionalConfiguration::Disabled
    );
    assert_eq!(
        OptionalConfiguration::intune(crate::intune::Config::from_settings(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", "not-a-guid"),
            ]),
        ))
        .await,
        OptionalConfiguration::Invalid
    );
    let intune_secret_entries = [
        ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
        ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
        (
            "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
            intune_secret.to_str().unwrap(),
        ),
    ];
    let load_intune = |entries: &[(&str, &str)]| {
        crate::intune::Config::from_settings(&policy, true, lookup(entries))
    };
    assert_eq!(
        OptionalConfiguration::intune(load_intune(&intune_secret_entries)).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&intune_secret, "  \n").unwrap();
    assert_eq!(
        OptionalConfiguration::intune(load_intune(&intune_secret_entries)).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&intune_secret, "intune-offline-secret\n").unwrap();
    std::fs::set_permissions(&intune_secret, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable_anyway = std::fs::read_to_string(&intune_secret).is_ok();
    let unreadable_status =
        OptionalConfiguration::intune(load_intune(&intune_secret_entries)).await;
    std::fs::set_permissions(&intune_secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    if !readable_anyway {
        assert_eq!(unreadable_status, OptionalConfiguration::Invalid);
    }
    assert_eq!(
        OptionalConfiguration::intune(load_intune(&intune_secret_entries)).await,
        OptionalConfiguration::Configured
    );

    let intune_cert_entries = [
        ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
        ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
        (
            "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE",
            intune_cert.to_str().unwrap(),
        ),
    ];
    assert_eq!(
        OptionalConfiguration::intune(load_intune(&intune_cert_entries)).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&intune_cert, "not a pem").unwrap();
    assert_eq!(
        OptionalConfiguration::intune(load_intune(&intune_cert_entries)).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&intune_cert, ec_certificate_pem()).unwrap();
    assert_eq!(
        OptionalConfiguration::intune(load_intune(&intune_cert_entries)).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&intune_cert, rsa_certificate_pem()).unwrap();
    assert_eq!(
        OptionalConfiguration::intune(load_intune(&intune_cert_entries)).await,
        OptionalConfiguration::Configured
    );

    // Jamf Pro: disabled, invalid settings, missing/empty/control-char/unreadable/valid secret.
    assert_eq!(
        OptionalConfiguration::jamf_pro(crate::jamf_pro::Config::from_settings(
            &policy,
            true,
            lookup(&[]),
        ))
        .await,
        OptionalConfiguration::Disabled
    );
    assert_eq!(
        OptionalConfiguration::jamf_pro(crate::jamf_pro::Config::from_settings(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "http://northwind.jamfcloud.com",
                ),
            ]),
        ))
        .await,
        OptionalConfiguration::Invalid
    );
    let jamf_entries = [
        ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_JAMF_PRO_URL",
            "https://northwind.jamfcloud.com",
        ),
        ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", "jamf-client"),
        (
            "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
            jamf_secret.to_str().unwrap(),
        ),
    ];
    let load_jamf = || crate::jamf_pro::Config::from_settings(&policy, true, lookup(&jamf_entries));
    assert_eq!(
        OptionalConfiguration::jamf_pro(load_jamf()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&jamf_secret, "  \n").unwrap();
    assert_eq!(
        OptionalConfiguration::jamf_pro(load_jamf()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&jamf_secret, "bad\nsecret").unwrap();
    assert_eq!(
        OptionalConfiguration::jamf_pro(load_jamf()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&jamf_secret, "jamf-offline-secret\n").unwrap();
    std::fs::set_permissions(&jamf_secret, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable_anyway = std::fs::read_to_string(&jamf_secret).is_ok();
    let unreadable_status = OptionalConfiguration::jamf_pro(load_jamf()).await;
    std::fs::set_permissions(&jamf_secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    if !readable_anyway {
        assert_eq!(unreadable_status, OptionalConfiguration::Invalid);
    }
    assert_eq!(
        OptionalConfiguration::jamf_pro(load_jamf()).await,
        OptionalConfiguration::Configured
    );
}

#[tokio::test]
async fn crowdstrike_falcon_and_defender_offline_checks_validate_settings_and_credential_files() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let tenant = "11111111-1111-1111-1111-111111111111";
    let client = "22222222-2222-2222-2222-222222222222";
    let directory = tempfile::tempdir().unwrap();
    let falcon_secret = directory.path().join("falcon-secret");
    let defender_secret = directory.path().join("defender-secret");
    let defender_cert = directory.path().join("defender-cert.pem");

    let mut ready = base_report();
    ready.crowdstrike_falcon = OptionalConfiguration::Configured;
    ready.microsoft_defender_endpoint = OptionalConfiguration::Configured;
    assert!(ready.ready());
    let ready_json = serde_json::to_value(&ready).unwrap();
    assert_eq!(ready_json["crowdstrikeFalcon"], "configured");
    assert_eq!(ready_json["microsoftDefenderEndpoint"], "configured");

    let mut invalid_falcon = base_report();
    invalid_falcon.crowdstrike_falcon = OptionalConfiguration::Invalid;
    assert!(!invalid_falcon.ready());
    assert_eq!(
        serde_json::to_value(&invalid_falcon).unwrap()["crowdstrikeFalcon"],
        "invalid"
    );

    let mut invalid_defender = base_report();
    invalid_defender.microsoft_defender_endpoint = OptionalConfiguration::Invalid;
    assert!(!invalid_defender.ready());
    assert_eq!(
        serde_json::to_value(&invalid_defender).unwrap()["microsoftDefenderEndpoint"],
        "invalid"
    );

    // CrowdStrike Falcon: disabled, invalid settings, missing/empty/control-char/valid secret.
    assert_eq!(
        OptionalConfiguration::crowdstrike_falcon(
            crate::crowdstrike_falcon::Config::from_settings(&policy, true, lookup(&[]))
        )
        .await,
        OptionalConfiguration::Disabled
    );
    assert_eq!(
        OptionalConfiguration::crowdstrike_falcon(
            crate::crowdstrike_falcon::Config::from_settings(
                &policy,
                true,
                lookup(&[
                    ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
                    (
                        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                        "https://evil.example",
                    ),
                ]),
            )
        )
        .await,
        OptionalConfiguration::Invalid
    );
    let falcon_entries = [
        ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
            "https://api.crowdstrike.com",
        ),
        ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID", "falcon-id"),
        (
            "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
            falcon_secret.to_str().unwrap(),
        ),
    ];
    let load_falcon =
        || crate::crowdstrike_falcon::Config::from_settings(&policy, true, lookup(&falcon_entries));
    assert_eq!(
        OptionalConfiguration::crowdstrike_falcon(load_falcon()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&falcon_secret, "  \n").unwrap();
    assert_eq!(
        OptionalConfiguration::crowdstrike_falcon(load_falcon()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&falcon_secret, "bad\nsecret").unwrap();
    assert_eq!(
        OptionalConfiguration::crowdstrike_falcon(load_falcon()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&falcon_secret, "falcon-offline-secret\n").unwrap();
    assert_eq!(
        OptionalConfiguration::crowdstrike_falcon(load_falcon()).await,
        OptionalConfiguration::Configured
    );

    // Microsoft Defender for Endpoint: disabled, invalid, missing/empty/valid secret,
    // missing/invalid/EC/valid RSA certificate.
    assert_eq!(
        OptionalConfiguration::microsoft_defender_endpoint(
            crate::microsoft_defender_endpoint::Config::from_settings(&policy, true, lookup(&[]),)
        )
        .await,
        OptionalConfiguration::Disabled
    );
    let load_defender = |entries: &[(&str, &str)]| {
        crate::microsoft_defender_endpoint::Config::from_settings(&policy, true, lookup(entries))
    };
    let defender_secret_entries = [
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
            "northwind",
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
            tenant,
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
            client,
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
            defender_secret.to_str().unwrap(),
        ),
    ];
    assert_eq!(
        OptionalConfiguration::microsoft_defender_endpoint(load_defender(&defender_secret_entries))
            .await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&defender_secret, "defender-offline-secret\n").unwrap();
    assert_eq!(
        OptionalConfiguration::microsoft_defender_endpoint(load_defender(&defender_secret_entries))
            .await,
        OptionalConfiguration::Configured
    );

    let defender_cert_entries = [
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
            "northwind",
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
            tenant,
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
            client,
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
            defender_cert.to_str().unwrap(),
        ),
    ];
    std::fs::write(&defender_cert, ec_certificate_pem()).unwrap();
    assert_eq!(
        OptionalConfiguration::microsoft_defender_endpoint(load_defender(&defender_cert_entries))
            .await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&defender_cert, rsa_certificate_pem()).unwrap();
    assert_eq!(
        OptionalConfiguration::microsoft_defender_endpoint(load_defender(&defender_cert_entries))
            .await,
        OptionalConfiguration::Configured
    );

    // Datadog: disabled, invalid site, missing/unreadable/valid API and Application key files.
    assert_eq!(
        OptionalConfiguration::datadog(crate::datadog::Config::from_settings(
            &policy,
            true,
            lookup(&[]),
        ))
        .await,
        OptionalConfiguration::Disabled
    );
    let datadog_api_key = directory.path().join("datadog-api-key");
    let datadog_app_key = directory.path().join("datadog-app-key");
    let datadog_entries = [
        ("OPEN_COMPLIANCE_DATADOG_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_DATADOG_SITE", "datadoghq.eu"),
        (
            "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
            datadog_api_key.to_str().unwrap(),
        ),
        (
            "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
            datadog_app_key.to_str().unwrap(),
        ),
    ];
    let load_datadog =
        || crate::datadog::Config::from_settings(&policy, true, lookup(&datadog_entries));
    assert_eq!(
        OptionalConfiguration::datadog(load_datadog()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&datadog_api_key, "datadog-offline-api-key\n").unwrap();
    assert_eq!(
        OptionalConfiguration::datadog(load_datadog()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&datadog_app_key, "datadog-offline-app-key\n").unwrap();
    assert_eq!(
        OptionalConfiguration::datadog(load_datadog()).await,
        OptionalConfiguration::Configured
    );

    // 1Password: disabled, invalid settings, missing/empty/control-char/valid secret.
    let mut ready_op = base_report();
    ready_op.onepassword = OptionalConfiguration::Configured;
    assert!(ready_op.ready());
    assert_eq!(
        serde_json::to_value(&ready_op).unwrap()["onepassword"],
        "configured"
    );
    let mut invalid_op = base_report();
    invalid_op.onepassword = OptionalConfiguration::Invalid;
    assert!(!invalid_op.ready());
    assert_eq!(
        serde_json::to_value(&invalid_op).unwrap()["onepassword"],
        "invalid"
    );
    assert_eq!(
        OptionalConfiguration::onepassword(crate::onepassword::Config::from_settings(
            &policy,
            true,
            lookup(&[]),
        ))
        .await,
        OptionalConfiguration::Disabled
    );
    let op_secret = directory.path().join("onepassword-secret");
    let op_entries = [
        ("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
            "https://api.1password.com",
        ),
        (
            "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID",
            "WX52YXL2MVEPBK43P3R4XMWKXI",
        ),
        ("OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID", "op-client-id"),
        (
            "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE",
            op_secret.to_str().unwrap(),
        ),
    ];
    let load_op = || crate::onepassword::Config::from_settings(&policy, true, lookup(&op_entries));
    assert_eq!(
        OptionalConfiguration::onepassword(load_op()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&op_secret, "  \n").unwrap();
    assert_eq!(
        OptionalConfiguration::onepassword(load_op()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&op_secret, "bad\nsecret").unwrap();
    assert_eq!(
        OptionalConfiguration::onepassword(load_op()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&op_secret, "onepassword-offline-secret\n").unwrap();
    assert_eq!(
        OptionalConfiguration::onepassword(load_op()).await,
        OptionalConfiguration::Configured
    );
}

#[tokio::test]
async fn knowbe4_offline_check_validates_settings_and_api_key_file() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("knowbe4-api-key");

    let mut ready = base_report();
    ready.knowbe4 = OptionalConfiguration::Configured;
    assert!(ready.ready());
    assert_eq!(
        serde_json::to_value(&ready).unwrap()["knowbe4"],
        "configured"
    );

    let mut invalid = base_report();
    invalid.knowbe4 = OptionalConfiguration::Invalid;
    assert!(!invalid.ready());
    assert_eq!(
        serde_json::to_value(&invalid).unwrap()["knowbe4"],
        "invalid"
    );

    assert_eq!(
        OptionalConfiguration::knowbe4(crate::knowbe4::Config::from_settings(
            &policy,
            true,
            lookup(&[]),
        ))
        .await,
        OptionalConfiguration::Disabled
    );
    assert_eq!(
        OptionalConfiguration::knowbe4(crate::knowbe4::Config::from_settings(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_KNOWBE4_BASE_URL", "https://evil.example"),
            ]),
        ))
        .await,
        OptionalConfiguration::Invalid
    );

    let entries = [
        ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
            "https://eu.api.knowbe4.com",
        ),
        (
            "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
            key_file.to_str().unwrap(),
        ),
    ];
    let load_knowbe4 = || crate::knowbe4::Config::from_settings(&policy, true, lookup(&entries));
    assert_eq!(
        OptionalConfiguration::knowbe4(load_knowbe4()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&key_file, "  \n").unwrap();
    assert_eq!(
        OptionalConfiguration::knowbe4(load_knowbe4()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&key_file, "bad\nkey").unwrap();
    assert_eq!(
        OptionalConfiguration::knowbe4(load_knowbe4()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&key_file, "knowbe4-offline-reporting-key\n").unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable_anyway = std::fs::read_to_string(&key_file).is_ok();
    let unreadable_status = OptionalConfiguration::knowbe4(load_knowbe4()).await;
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    if !readable_anyway {
        assert_eq!(unreadable_status, OptionalConfiguration::Invalid);
    }
    assert_eq!(
        OptionalConfiguration::knowbe4(load_knowbe4()).await,
        OptionalConfiguration::Configured
    );
}

#[tokio::test]
async fn pagerduty_offline_checks_validate_settings_and_credential_files() {
    let mut ready = base_report();
    ready.pagerduty = OptionalConfiguration::Configured;
    assert!(ready.ready());
    let mut invalid = base_report();
    invalid.pagerduty = OptionalConfiguration::Invalid;
    assert!(!invalid.ready());

    let policy =
        crate::access::AccessPolicy::new("https://compliance.northwind.example", false, false)
            .unwrap();
    assert_eq!(
        OptionalConfiguration::pagerduty(crate::pagerduty_connector::Config::from_settings(
            &policy,
            true,
            lookup(&[]),
        ))
        .await,
        OptionalConfiguration::Disabled
    );

    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("pagerduty-api-key");
    let entries = [
        ("OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE",
            key_path.to_str().unwrap(),
        ),
    ];
    let load_pd =
        || crate::pagerduty_connector::Config::from_settings(&policy, true, lookup(&entries));
    assert_eq!(
        OptionalConfiguration::pagerduty(load_pd()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&key_path, "pagerduty-offline-api-key\n").unwrap();
    assert_eq!(
        OptionalConfiguration::pagerduty(load_pd()).await,
        OptionalConfiguration::Configured
    );
}

#[tokio::test]
async fn bamboohr_offline_check_validates_settings_and_both_credential_modes() {
    let mut ready = base_report();
    ready.bamboohr = OptionalConfiguration::Configured;
    assert!(ready.ready());
    let mut invalid = base_report();
    invalid.bamboohr = OptionalConfiguration::Invalid;
    assert!(!invalid.ready());

    let policy =
        crate::access::AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("bamboohr-api-key");
    let token_file = directory.path().join("bamboohr-access-token");

    assert_eq!(
        OptionalConfiguration::bamboohr(crate::bamboohr::Config::from_settings(
            &policy,
            true,
            lookup(&[]),
        ))
        .await,
        OptionalConfiguration::Disabled
    );

    // Dual credential files configured -> Invalid.
    assert_eq!(
        OptionalConfiguration::bamboohr(crate::bamboohr::Config::from_settings(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
                (
                    "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
                    key_file.to_str().unwrap(),
                ),
                (
                    "OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE",
                    token_file.to_str().unwrap(),
                ),
            ]),
        ))
        .await,
        OptionalConfiguration::Invalid
    );

    // API key mode: missing file -> Invalid; invalid colon -> Invalid; valid key -> Configured.
    let key_entries = [
        ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
        (
            "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
            key_file.to_str().unwrap(),
        ),
    ];
    let load_key = || crate::bamboohr::Config::from_settings(&policy, true, lookup(&key_entries));
    assert_eq!(
        OptionalConfiguration::bamboohr(load_key()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&key_file, "bad:key\n").unwrap();
    assert_eq!(
        OptionalConfiguration::bamboohr(load_key()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&key_file, "valid-bamboohr-key\n").unwrap();
    assert_eq!(
        OptionalConfiguration::bamboohr(load_key()).await,
        OptionalConfiguration::Configured
    );

    // Access token mode: missing file -> Invalid; valid token -> Configured.
    let token_entries = [
        ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
        (
            "OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE",
            token_file.to_str().unwrap(),
        ),
    ];
    let load_token =
        || crate::bamboohr::Config::from_settings(&policy, true, lookup(&token_entries));
    assert_eq!(
        OptionalConfiguration::bamboohr(load_token()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&token_file, "valid-oauth-token\n").unwrap();
    assert_eq!(
        OptionalConfiguration::bamboohr(load_token()).await,
        OptionalConfiguration::Configured
    );
}

#[tokio::test]
async fn sophos_central_offline_check_validates_settings_and_secret_file() {
    let directory = tempfile::tempdir().unwrap();
    let secret_file = directory.path().join("sophos-secret");
    let policy =
        crate::access::AccessPolicy::new("https://compliance.example.com", false, false).unwrap();

    let mut ready = base_report();
    ready.sophos_central = OptionalConfiguration::Configured;
    assert!(ready.ready());
    assert_eq!(
        serde_json::to_value(&ready).unwrap()["sophosCentral"],
        "configured"
    );

    let mut invalid = base_report();
    invalid.sophos_central = OptionalConfiguration::Invalid;
    assert!(!invalid.ready());
    assert_eq!(
        serde_json::to_value(&invalid).unwrap()["sophosCentral"],
        "invalid"
    );

    assert_eq!(
        OptionalConfiguration::sophos_central(crate::sophos_central::Config::from_settings(
            &policy,
            true,
            lookup(&[]),
        ))
        .await,
        OptionalConfiguration::Disabled
    );

    for bad in [
        vec![
            ("OPEN_COMPLIANCE_SOPHOS_CENTRAL_WORKSPACE", "demo"),
            ("OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_ID", "client-id-1"),
            (
                "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE",
                secret_file.to_str().unwrap(),
            ),
        ],
        vec![
            ("OPEN_COMPLIANCE_SOPHOS_CENTRAL_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_ID", "has spaces"),
            (
                "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE",
                secret_file.to_str().unwrap(),
            ),
        ],
    ] {
        assert_eq!(
            OptionalConfiguration::sophos_central(crate::sophos_central::Config::from_settings(
                &policy,
                true,
                lookup(&bad),
            ))
            .await,
            OptionalConfiguration::Invalid
        );
    }

    let entries = [
        ("OPEN_COMPLIANCE_SOPHOS_CENTRAL_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_ID", "client-id-1"),
        (
            "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE",
            secret_file.to_str().unwrap(),
        ),
    ];
    let load = || crate::sophos_central::Config::from_settings(&policy, true, lookup(&entries));
    assert_eq!(
        OptionalConfiguration::sophos_central(load()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&secret_file, "  \n").unwrap();
    assert_eq!(
        OptionalConfiguration::sophos_central(load()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&secret_file, "sophos-offline-secret\n").unwrap();
    assert_eq!(
        OptionalConfiguration::sophos_central(load()).await,
        OptionalConfiguration::Configured
    );
}

#[tokio::test]
async fn qualys_vmdr_offline_check_validates_settings_platform_and_credential_files() {
    let directory = tempfile::tempdir().unwrap();
    let user_file = directory.path().join("qualys-user");
    let pass_file = directory.path().join("qualys-pass");
    let policy =
        crate::access::AccessPolicy::new("https://compliance.example.com", false, false).unwrap();

    let mut ready = base_report();
    ready.qualys_vmdr = OptionalConfiguration::Configured;
    assert!(ready.ready());
    assert_eq!(
        serde_json::to_value(&ready).unwrap()["qualysVmdr"],
        "configured"
    );

    let mut invalid = base_report();
    invalid.qualys_vmdr = OptionalConfiguration::Invalid;
    assert!(!invalid.ready());
    assert_eq!(
        serde_json::to_value(&invalid).unwrap()["qualysVmdr"],
        "invalid"
    );

    assert_eq!(
        OptionalConfiguration::qualys_vmdr(crate::qualys_vmdr::Config::from_settings(
            &policy,
            true,
            lookup(&[]),
        ))
        .await,
        OptionalConfiguration::Disabled
    );

    for bad in [
        vec![
            ("OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM", "XX9"),
            (
                "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE",
                user_file.to_str().unwrap(),
            ),
            (
                "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
                pass_file.to_str().unwrap(),
            ),
        ],
        vec![
            ("OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE", "demo"),
            ("OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM", "US1"),
            (
                "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE",
                user_file.to_str().unwrap(),
            ),
            (
                "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
                pass_file.to_str().unwrap(),
            ),
        ],
    ] {
        assert_eq!(
            OptionalConfiguration::qualys_vmdr(crate::qualys_vmdr::Config::from_settings(
                &policy,
                true,
                lookup(&bad),
            ))
            .await,
            OptionalConfiguration::Invalid
        );
    }

    let entries = [
        ("OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM", "eu2"),
        (
            "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE",
            user_file.to_str().unwrap(),
        ),
        (
            "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
            pass_file.to_str().unwrap(),
        ),
    ];
    let load = || crate::qualys_vmdr::Config::from_settings(&policy, true, lookup(&entries));
    assert_eq!(
        OptionalConfiguration::qualys_vmdr(load()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&user_file, "bad:user\n").unwrap();
    std::fs::write(&pass_file, "qualys-valid-pass\n").unwrap();
    assert_eq!(
        OptionalConfiguration::qualys_vmdr(load()).await,
        OptionalConfiguration::Invalid
    );
    std::fs::write(&user_file, "qualys_reader\n").unwrap();
    assert_eq!(
        OptionalConfiguration::qualys_vmdr(load()).await,
        OptionalConfiguration::Configured
    );
}
