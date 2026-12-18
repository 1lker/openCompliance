use super::*;

#[tokio::test]
async fn intune_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let tenant = "11111111-1111-1111-1111-111111111111";
    let client = "22222222-2222-2222-2222-222222222222";
    let directory = tempfile::tempdir().unwrap();
    let secret_path = directory.path().join("intune-secret");
    let cert_path = directory.path().join("intune-cert.pem");
    let secret_file = secret_path.to_str().unwrap();
    let cert_file = cert_path.to_str().unwrap();

    let disabled = intune::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &intune::probes(&disabled, Scope::Installation).await[0],
        ProbeId::IntuneConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = intune::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &intune::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::IntuneConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = intune::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &intune::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::IntuneConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, expected_code, expected_setting) in [
        (
            vec![("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant)],
            "workspace_missing",
            "OPEN_COMPLIANCE_INTUNE_WORKSPACE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "demo"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
            ],
            "workspace_missing",
            "OPEN_COMPLIANCE_INTUNE_WORKSPACE",
        ),
        (
            vec![("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind")],
            "tenant_id_missing",
            "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", "not-a-guid"),
            ],
            "tenant_id_missing",
            "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
            ],
            "client_id_missing",
            "OPEN_COMPLIANCE_INTUNE_CLIENT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
            ],
            "credential_file_missing",
            "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE", secret_file),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE", cert_file),
            ],
            "multiple_credential_files",
            "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE", "   "),
            ],
            "client_secret_file_missing",
            "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
                ("OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE", "   "),
            ],
            "client_certificate_file_missing",
            "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE",
        ),
    ] {
        let setup = intune::load_with(&policy, true, lookup(&settings));
        let probes = intune::probes(&setup, Scope::Installation).await;
        assert_probe(
            &probes[0],
            ProbeId::IntuneConnection,
            Status::Failed,
            expected_code,
        );
        assert!(
            probes[0].hint.unwrap().contains(expected_setting),
            "{expected_code}: {:?}",
            probes[0].hint
        );
    }

    let other_workspace_invalid = intune::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &intune::probes(&other_workspace_invalid, Scope::Workspace("other")).await[0],
        ProbeId::IntuneConnection,
        Status::Skipped,
        "not_enabled",
    );

    let secret_setup = intune::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
            ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
            ("OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE", secret_file),
        ]),
    );
    assert_probe(
        &intune::probes(&secret_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::IntuneConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "  \n").unwrap();
    assert_probe(
        &intune::probes(&secret_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::IntuneConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "intune-fixture-secret\n").unwrap();
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable_anyway = std::fs::read_to_string(&secret_path).is_ok();
    let unreadable = intune::probes(&secret_setup, Scope::Workspace("northwind")).await;
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    if !readable_anyway {
        assert_probe(
            &unreadable[0],
            ProbeId::IntuneConnection,
            Status::Failed,
            "client_secret_unreadable",
        );
    }
    let ready_secret = intune::probes(&secret_setup, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready_secret[0],
        ProbeId::IntuneConnection,
        Status::Ok,
        "client_secret_configured",
    );
    assert!(
        ready_secret[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE")
    );
    assert_probe(
        &intune::probes(&secret_setup, Scope::Workspace("other")).await[0],
        ProbeId::IntuneConnection,
        Status::Skipped,
        "not_enabled",
    );

    let cert_setup = intune::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_INTUNE_TENANT_ID", tenant),
            ("OPEN_COMPLIANCE_INTUNE_CLIENT_ID", client),
            ("OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE", cert_file),
        ]),
    );
    assert_probe(
        &intune::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::IntuneConnection,
        Status::Failed,
        "client_certificate_unreadable",
    );
    std::fs::write(&cert_path, "not a pem certificate").unwrap();
    assert_probe(
        &intune::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::IntuneConnection,
        Status::Failed,
        "client_certificate_unreadable",
    );
    let (_, ec_pem) = ec_certificate_pem();
    std::fs::write(&cert_path, ec_pem).unwrap();
    assert_probe(
        &intune::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::IntuneConnection,
        Status::Failed,
        "client_certificate_not_rsa",
    );
    std::fs::write(&cert_path, rsa_certificate_pem()).unwrap();
    let ready_cert = intune::probes(&cert_setup, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready_cert[0],
        ProbeId::IntuneConnection,
        Status::Ok,
        "client_certificate_configured",
    );
    assert!(
        ready_cert[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE")
    );
    assert_probe(
        &intune::probes(&cert_setup, Scope::Workspace("other")).await[0],
        ProbeId::IntuneConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn jamf_pro_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let secret_path = directory.path().join("jamf-pro-secret");
    let secret_file = secret_path.to_str().unwrap();

    let disabled = jamf_pro::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &jamf_pro::probes(&disabled, Scope::Installation).await[0],
        ProbeId::JamfProConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = jamf_pro::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &jamf_pro::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::JamfProConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = jamf_pro::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &jamf_pro::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::JamfProConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, expected_code, expected_setting) in [
        (
            vec![(
                "OPEN_COMPLIANCE_JAMF_PRO_URL",
                "https://northwind.jamfcloud.com",
            )],
            "workspace_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "demo"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "https://northwind.jamfcloud.com",
                ),
            ],
            "workspace_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE",
        ),
        (
            vec![("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind")],
            "server_url_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_URL",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "http://northwind.jamfcloud.com",
                ),
            ],
            "server_url_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_URL",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_JAMF_PRO_URL", "https://127.0.0.1:8443"),
            ],
            "server_url_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_URL",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "https://northwind.jamfcloud.com/api",
                ),
            ],
            "server_url_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_URL",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "https://northwind.jamfcloud.com",
                ),
            ],
            "client_id_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "https://northwind.jamfcloud.com",
                ),
                ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", "jamf-client"),
            ],
            "client_secret_file_missing",
            "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
        ),
    ] {
        let setup = jamf_pro::load_with(&policy, true, lookup(&settings));
        let probes = jamf_pro::probes(&setup, Scope::Installation).await;
        assert_probe(
            &probes[0],
            ProbeId::JamfProConnection,
            Status::Failed,
            expected_code,
        );
        assert!(
            probes[0].hint.unwrap().contains(expected_setting),
            "{expected_code}: {:?}",
            probes[0].hint
        );
    }

    let other_workspace_invalid = jamf_pro::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &jamf_pro::probes(&other_workspace_invalid, Scope::Workspace("other")).await[0],
        ProbeId::JamfProConnection,
        Status::Skipped,
        "not_enabled",
    );

    let configured = jamf_pro::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_JAMF_PRO_URL",
                "https://jamf.northwind.example:8443",
            ),
            ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", "jamf-client"),
            ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE", secret_file),
        ]),
    );
    assert_probe(
        &jamf_pro::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::JamfProConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "   \n").unwrap();
    assert_probe(
        &jamf_pro::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::JamfProConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "bad\nsecret").unwrap();
    assert_probe(
        &jamf_pro::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::JamfProConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "jamf-fixture-secret\n").unwrap();
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable_anyway = std::fs::read_to_string(&secret_path).is_ok();
    let unreadable = jamf_pro::probes(&configured, Scope::Workspace("northwind")).await;
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    if !readable_anyway {
        assert_probe(
            &unreadable[0],
            ProbeId::JamfProConnection,
            Status::Failed,
            "client_secret_unreadable",
        );
    }
    let ready = jamf_pro::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready[0],
        ProbeId::JamfProConnection,
        Status::Ok,
        "configured",
    );
    assert!(
        ready[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE")
    );
    assert_probe(
        &jamf_pro::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::JamfProConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn intune_and_jamf_pro_probes_never_leak_secrets_to_output_or_logs() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let intune_secret = "intune-sentinel-client-secret-must-never-appear";
    let intune_cert_pem = rsa_certificate_pem();
    let jamf_secret = "jamf-sentinel-client-secret-must-never-appear";
    let jamf_bad_secret = "jamf-bad-sentinel\nsecond-line";

    let intune_secret_file = directory.path().join("intune-secret");
    let intune_cert_file = directory.path().join("intune-cert.pem");
    let jamf_secret_file = directory.path().join("jamf-secret");
    std::fs::write(&intune_secret_file, intune_secret).unwrap();
    std::fs::write(&intune_cert_file, &intune_cert_pem).unwrap();
    std::fs::write(&jamf_secret_file, jamf_secret).unwrap();

    let mut secrets: Vec<&str> = vec![intune_secret, jamf_secret, "jamf-bad-sentinel"];
    secrets.extend(
        intune_cert_pem
            .lines()
            .filter(|line| !line.starts_with("-----") && !line.is_empty()),
    );

    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let output = async {
        let mut all = Vec::new();
        let intune_secret_setup = intune::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
                    "11111111-1111-1111-1111-111111111111",
                ),
                (
                    "OPEN_COMPLIANCE_INTUNE_CLIENT_ID",
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
                    intune_secret_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(intune::probes(&intune_secret_setup, Scope::Installation).await);

        let intune_cert_setup = intune::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
                    "11111111-1111-1111-1111-111111111111",
                ),
                (
                    "OPEN_COMPLIANCE_INTUNE_CLIENT_ID",
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE",
                    intune_cert_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(intune::probes(&intune_cert_setup, Scope::Installation).await);

        let jamf_setup = jamf_pro::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "https://northwind.jamfcloud.com",
                ),
                ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", "jamf-client"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
                    jamf_secret_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(jamf_pro::probes(&jamf_setup, Scope::Installation).await);
        std::fs::write(&jamf_secret_file, jamf_bad_secret).unwrap();
        all.extend(jamf_pro::probes(&jamf_setup, Scope::Installation).await);
        serde_json::to_string(&Report::new(all)).unwrap()
    }
    .with_subscriber(subscriber)
    .await;
    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    for secret in secrets {
        assert!(!output.contains(secret), "probe output leaked a secret");
        assert!(!logs.contains(secret), "a log line leaked a secret");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn intune_and_jamf_pro_workspace_probes_check_existence_and_scope() {
    let pool = scratch_pool().await;
    let existing = workspace_with(&pool, "operator").await;
    let missing = crate::access::random_token().unwrap();
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let intune_file = directory.path().join("intune-secret");
    let jamf_file = directory.path().join("jamf-secret");
    std::fs::write(&intune_file, "intune-workspace-probe-secret\n").unwrap();
    std::fs::write(&jamf_file, "jamf-workspace-probe-secret\n").unwrap();

    let target = |workspace: &str| Target {
        origin: "http://127.0.0.1:3000".to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: ConnectorSetup::Disabled,
        google: ConnectorSetup::Disabled,
        google_cloud: ConnectorSetup::Disabled,
        aws: Ok(None),
        prowler_workspace: Setup::Disabled,
        azure: ConnectorSetup::Disabled,
        entra: ConnectorSetup::Disabled,
        okta: ConnectorSetup::Disabled,
        rippling: ConnectorSetup::Disabled,
        jumpcloud: ConnectorSetup::Disabled,
        supabase: ConnectorSetup::Disabled,
        vercel: ConnectorSetup::Disabled,
        cloudflare: ConnectorSetup::Disabled,
        netlify: ConnectorSetup::Disabled,
        heroku: ConnectorSetup::Disabled,
        render: ConnectorSetup::Disabled,
        digitalocean: ConnectorSetup::Disabled,
        mongodb_atlas: ConnectorSetup::Disabled,
        intune: intune::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_INTUNE_WORKSPACE", workspace),
                (
                    "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
                    "11111111-1111-1111-1111-111111111111",
                ),
                (
                    "OPEN_COMPLIANCE_INTUNE_CLIENT_ID",
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
                    intune_file.to_str().unwrap(),
                ),
            ]),
        ),
        jamf_pro: jamf_pro::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", workspace),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_URL",
                    "https://northwind.jamfcloud.com",
                ),
                ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", "jamf-client"),
                (
                    "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
                    jamf_file.to_str().unwrap(),
                ),
            ]),
        ),
        kandji: ConnectorSetup::Disabled,
        fleet: ConnectorSetup::Disabled,
        personio: ConnectorSetup::Disabled,
        auth0: ConnectorSetup::Disabled,
        tailscale: ConnectorSetup::Disabled,
        sentinelone: ConnectorSetup::Disabled,
        sentry: ConnectorSetup::Disabled,
        notion: ConnectorSetup::Disabled,
        confluence: ConnectorSetup::Disabled,
        zendesk: ConnectorSetup::Disabled,
        azure_devops: ConnectorSetup::Disabled,
        bitbucket: ConnectorSetup::Disabled,
        gitlab: ConnectorSetup::Disabled,
        crowdstrike_falcon: ConnectorSetup::Disabled,
        microsoft_defender_endpoint: ConnectorSetup::Disabled,
        datadog: ConnectorSetup::Disabled,
        knowbe4: ConnectorSetup::Disabled,
        onepassword: ConnectorSetup::Disabled,
        pagerduty: ConnectorSetup::Disabled,
        bamboohr: ConnectorSetup::Disabled,
        deel: ConnectorSetup::Disabled,
        jira: ConnectorSetup::Disabled,
        linear: ConnectorSetup::Disabled,
        snyk: ConnectorSetup::Disabled,
        sophos_central: ConnectorSetup::Disabled,
        snowflake: ConnectorSetup::Disabled,
        tenable_vm: ConnectorSetup::Disabled,
        qualys_vmdr: ConnectorSetup::Disabled,
        evidence_directory: None,
        thresholds: Thresholds::from_environment(),
    };

    let present =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Installation).await;
    assert_eq!(present.len(), 2);
    assert_probe(
        &present[0],
        ProbeId::IntuneWorkspace,
        Status::Ok,
        "workspace_exists",
    );
    assert_probe(
        &present[1],
        ProbeId::JamfProWorkspace,
        Status::Ok,
        "workspace_exists",
    );

    let absent =
        database::connector_workspaces(Some(&pool), &target(&missing), Scope::Installation).await;
    assert_eq!(absent.len(), 2);
    assert_probe(
        &absent[0],
        ProbeId::IntuneWorkspace,
        Status::Failed,
        "workspace_missing",
    );
    assert_probe(
        &absent[1],
        ProbeId::JamfProWorkspace,
        Status::Failed,
        "workspace_missing",
    );

    let other_scope =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Workspace(&missing))
            .await;
    assert!(other_scope.is_empty());

    let no_db = database::connector_workspaces(None, &target(&existing), Scope::Installation).await;
    assert_eq!(no_db.len(), 2);
    assert_probe(
        &no_db[0],
        ProbeId::IntuneWorkspace,
        Status::Skipped,
        "database_unavailable",
    );
    assert_probe(
        &no_db[1],
        ProbeId::JamfProWorkspace,
        Status::Skipped,
        "database_unavailable",
    );
}

#[test]
fn compose_forwards_intune_and_jamf_pro_settings_with_secret_overlays() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |file: &str| {
        std::fs::read_to_string(root.join(file)).unwrap_or_else(|error| panic!("{file}: {error}"))
    };
    let compose = read("compose.yaml");
    let app_section = compose
        .split_once("\n  db:")
        .expect("compose.yaml defines app before db")
        .0;
    for setting in crate::intune::SETTINGS
        .iter()
        .chain(crate::jamf_pro::SETTINGS.iter())
        .chain(crate::kandji::SETTINGS.iter())
    {
        assert!(
            app_section
                .lines()
                .any(|line| line.trim_start().starts_with(&format!("{setting}:"))),
            "compose.yaml app service does not forward {setting}"
        );
    }

    // Docker Compose top-level `secrets:` mounts host files read-only at `/run/secrets/<name>`
    // (https://docs.docker.com/reference/compose-file/secrets/).
    for (overlay, setting, secret_name, secret_path) in [
        (
            "deploy/compose/intune.yaml",
            "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
            "intune_client_secret",
            "/run/secrets/intune_client_secret",
        ),
        (
            "deploy/compose/intune-certificate.yaml",
            "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE",
            "intune_client_certificate",
            "/run/secrets/intune_client_certificate",
        ),
        (
            "deploy/compose/jamf-pro.yaml",
            "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
            "jamf_pro_client_secret",
            "/run/secrets/jamf_pro_client_secret",
        ),
        (
            "deploy/compose/kandji.yaml",
            "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE",
            "kandji_api_token",
            "/run/secrets/kandji_api_token",
        ),
    ] {
        let content = read(overlay);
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

#[tokio::test]
async fn crowdstrike_falcon_probe_reports_configured_missing_setting_unreadable_and_workspace_scope()
 {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo_policy =
        crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let secret_path = directory.path().join("falcon-secret");
    let secret_file = secret_path.to_str().unwrap();

    // Disabled -> skipped not_enabled.
    let disabled = crowdstrike_falcon::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &crowdstrike_falcon::probes(&disabled, Scope::Installation).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Skipped,
        "not_enabled",
    );

    // Public demo and missing shared OIDC fail with clear codes.
    let public_demo = crowdstrike_falcon::load_with(
        &demo_policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &crowdstrike_falcon::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = crowdstrike_falcon::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &crowdstrike_falcon::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, expected_code) in [
        (
            vec![(
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                "https://api.crowdstrike.com",
            )],
            "workspace_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                    "https://evil.example",
                ),
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID", "falcon-id"),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                    secret_file,
                ),
            ],
            "base_url_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                    "https://api.crowdstrike.com",
                ),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                    secret_file,
                ),
            ],
            "client_id_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                    "https://api.crowdstrike.com",
                ),
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID", "falcon-id"),
            ],
            "client_secret_file_missing",
        ),
    ] {
        let setup = crowdstrike_falcon::load_with(&policy, true, lookup(&settings));
        assert_probe(
            &crowdstrike_falcon::probes(&setup, Scope::Installation).await[0],
            ProbeId::CrowdstrikeFalconConnection,
            Status::Failed,
            expected_code,
        );
    }

    // Invalid configuration bound to another workspace reads as not_enabled.
    let other_invalid = crowdstrike_falcon::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &crowdstrike_falcon::probes(&other_invalid, Scope::Workspace("other")).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Skipped,
        "not_enabled",
    );

    let configured = crowdstrike_falcon::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                "https://api.crowdstrike.com",
            ),
            ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID", "falcon-id"),
            (
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                secret_file,
            ),
        ]),
    );

    // Missing, blank, and multiline secret files fail closed as client_secret_unreadable.
    assert_probe(
        &crowdstrike_falcon::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "  \n").unwrap();
    assert_probe(
        &crowdstrike_falcon::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "line1\nline2").unwrap();
    assert_probe(
        &crowdstrike_falcon::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Failed,
        "client_secret_unreadable",
    );

    // Readable secret passes for owning workspace and reads as not_enabled for another workspace.
    std::fs::write(&secret_path, "falcon-fixture-secret\n").unwrap();
    let ready = crowdstrike_falcon::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Ok,
        "configured",
    );
    assert!(
        ready[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE")
    );
    assert_probe(
        &crowdstrike_falcon::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::CrowdstrikeFalconConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn microsoft_defender_endpoint_probe_reports_configured_missing_setting_unreadable_and_workspace_scope()
 {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo_policy =
        crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let secret_path = directory.path().join("defender-secret");
    let cert_path = directory.path().join("defender-cert.pem");
    let secret_file = secret_path.to_str().unwrap();
    let cert_file = cert_path.to_str().unwrap();
    let tenant = "11111111-1111-1111-1111-111111111111";
    let client = "22222222-2222-2222-2222-222222222222";

    let disabled = microsoft_defender_endpoint::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &microsoft_defender_endpoint::probes(&disabled, Scope::Installation).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = microsoft_defender_endpoint::load_with(
        &demo_policy,
        true,
        lookup(&[(
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
            "northwind",
        )]),
    );
    assert_probe(
        &microsoft_defender_endpoint::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = microsoft_defender_endpoint::load_with(
        &policy,
        false,
        lookup(&[(
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
            "northwind",
        )]),
    );
    assert_probe(
        &microsoft_defender_endpoint::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, expected_code) in [
        (
            vec![(
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                tenant,
            )],
            "workspace_missing",
        ),
        (
            vec![(
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                "northwind",
            )],
            "tenant_id_missing",
        ),
        (
            vec![
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                    "northwind",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                    tenant,
                ),
            ],
            "client_id_missing",
        ),
        (
            vec![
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
            ],
            "credential_file_missing",
        ),
        (
            vec![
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
                    secret_file,
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
                    cert_file,
                ),
            ],
            "multiple_credential_files",
        ),
    ] {
        let setup = microsoft_defender_endpoint::load_with(&policy, true, lookup(&settings));
        assert_probe(
            &microsoft_defender_endpoint::probes(&setup, Scope::Installation).await[0],
            ProbeId::MicrosoftDefenderEndpointConnection,
            Status::Failed,
            expected_code,
        );
    }

    let secret_setup = microsoft_defender_endpoint::load_with(
        &policy,
        true,
        lookup(&[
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
                secret_file,
            ),
        ]),
    );
    assert_probe(
        &microsoft_defender_endpoint::probes(&secret_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "defender-fixture-secret\n").unwrap();
    assert_probe(
        &microsoft_defender_endpoint::probes(&secret_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Ok,
        "client_secret_configured",
    );
    assert_probe(
        &microsoft_defender_endpoint::probes(&secret_setup, Scope::Workspace("other")).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Skipped,
        "not_enabled",
    );

    let cert_setup = microsoft_defender_endpoint::load_with(
        &policy,
        true,
        lookup(&[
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
                cert_file,
            ),
        ]),
    );
    assert_probe(
        &microsoft_defender_endpoint::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Failed,
        "client_certificate_unreadable",
    );
    let (_ec_key, ec_pem) = ec_certificate_pem();
    std::fs::write(&cert_path, ec_pem).unwrap();
    assert_probe(
        &microsoft_defender_endpoint::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Failed,
        "client_certificate_not_rsa",
    );
    std::fs::write(&cert_path, rsa_certificate_pem()).unwrap();
    assert_probe(
        &microsoft_defender_endpoint::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Ok,
        "client_certificate_configured",
    );
    assert_probe(
        &microsoft_defender_endpoint::probes(&cert_setup, Scope::Workspace("other")).await[0],
        ProbeId::MicrosoftDefenderEndpointConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn crowdstrike_falcon_and_defender_probes_never_leak_secrets_to_output_or_logs() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let falcon_secret = "falcon-sentinel-secret-must-never-appear";
    let defender_secret = "defender-sentinel-secret-must-never-appear";
    let defender_cert_pem = rsa_certificate_pem();

    let falcon_file = directory.path().join("falcon-secret");
    let defender_secret_file = directory.path().join("defender-secret");
    let defender_cert_file = directory.path().join("defender-cert.pem");
    std::fs::write(&falcon_file, falcon_secret).unwrap();
    std::fs::write(&defender_secret_file, defender_secret).unwrap();
    std::fs::write(&defender_cert_file, &defender_cert_pem).unwrap();

    let mut secrets: Vec<&str> = vec![falcon_secret, defender_secret];
    secrets.extend(
        defender_cert_pem
            .lines()
            .filter(|line| !line.starts_with("-----") && !line.is_empty()),
    );

    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let output = async {
        let mut all = Vec::new();
        let falcon_setup = crowdstrike_falcon::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                    "https://api.crowdstrike.com",
                ),
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID", "falcon-id"),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                    falcon_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(crowdstrike_falcon::probes(&falcon_setup, Scope::Installation).await);

        let defender_secret_setup = microsoft_defender_endpoint::load_with(
            &policy,
            true,
            lookup(&[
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
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
                    defender_secret_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(
            microsoft_defender_endpoint::probes(&defender_secret_setup, Scope::Installation).await,
        );

        let defender_cert_setup = microsoft_defender_endpoint::load_with(
            &policy,
            true,
            lookup(&[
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
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
                    defender_cert_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(
            microsoft_defender_endpoint::probes(&defender_cert_setup, Scope::Installation).await,
        );

        serde_json::to_string(&Report::new(all)).unwrap()
    }
    .with_subscriber(subscriber)
    .await;

    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    for secret in secrets {
        assert!(!output.contains(secret), "probe output leaked a secret");
        assert!(!logs.contains(secret), "probe logs leaked a secret");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn crowdstrike_falcon_and_defender_workspace_probes_check_existence_and_scope() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let existing = crate::access::random_token().unwrap();
    let missing = crate::access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&existing)
        .execute(&pool)
        .await
        .unwrap();

    let directory = tempfile::tempdir().unwrap();
    let falcon_file = directory.path().join("falcon-secret");
    let defender_file = directory.path().join("defender-secret");
    std::fs::write(&falcon_file, "falcon-workspace-probe-secret\n").unwrap();
    std::fs::write(&defender_file, "defender-workspace-probe-secret\n").unwrap();
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();

    let target = |workspace: &str| Target {
        origin: "http://127.0.0.1:3000".to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: ConnectorSetup::Disabled,
        google: ConnectorSetup::Disabled,
        google_cloud: ConnectorSetup::Disabled,
        aws: Ok(None),
        prowler_workspace: Setup::Disabled,
        azure: ConnectorSetup::Disabled,
        entra: ConnectorSetup::Disabled,
        okta: ConnectorSetup::Disabled,
        rippling: ConnectorSetup::Disabled,
        jumpcloud: ConnectorSetup::Disabled,
        supabase: ConnectorSetup::Disabled,
        vercel: ConnectorSetup::Disabled,
        cloudflare: ConnectorSetup::Disabled,
        netlify: ConnectorSetup::Disabled,
        heroku: ConnectorSetup::Disabled,
        render: ConnectorSetup::Disabled,
        digitalocean: ConnectorSetup::Disabled,
        mongodb_atlas: ConnectorSetup::Disabled,
        intune: ConnectorSetup::Disabled,
        jamf_pro: ConnectorSetup::Disabled,
        kandji: ConnectorSetup::Disabled,
        fleet: ConnectorSetup::Disabled,
        personio: ConnectorSetup::Disabled,
        auth0: ConnectorSetup::Disabled,
        tailscale: ConnectorSetup::Disabled,
        sentinelone: ConnectorSetup::Disabled,
        sentry: ConnectorSetup::Disabled,
        notion: ConnectorSetup::Disabled,
        confluence: ConnectorSetup::Disabled,
        zendesk: ConnectorSetup::Disabled,
        azure_devops: ConnectorSetup::Disabled,
        bitbucket: ConnectorSetup::Disabled,
        gitlab: ConnectorSetup::Disabled,
        crowdstrike_falcon: crowdstrike_falcon::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", workspace),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                    "https://api.crowdstrike.com",
                ),
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID", "falcon-id"),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                    falcon_file.to_str().unwrap(),
                ),
            ]),
        ),
        microsoft_defender_endpoint: microsoft_defender_endpoint::load_with(
            &policy,
            true,
            lookup(&[
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
                    workspace,
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                    "11111111-1111-1111-1111-111111111111",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
                    defender_file.to_str().unwrap(),
                ),
            ]),
        ),
        datadog: ConnectorSetup::Disabled,
        knowbe4: ConnectorSetup::Disabled,
        onepassword: ConnectorSetup::Disabled,
        pagerduty: ConnectorSetup::Disabled,
        bamboohr: ConnectorSetup::Disabled,
        deel: ConnectorSetup::Disabled,
        jira: ConnectorSetup::Disabled,
        linear: ConnectorSetup::Disabled,
        snyk: ConnectorSetup::Disabled,
        sophos_central: ConnectorSetup::Disabled,
        snowflake: ConnectorSetup::Disabled,
        tenable_vm: ConnectorSetup::Disabled,
        qualys_vmdr: ConnectorSetup::Disabled,
        evidence_directory: None,
        thresholds: Thresholds::from_environment(),
    };

    let present =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Installation).await;
    assert_eq!(present.len(), 2);
    assert_probe(
        &present[0],
        ProbeId::CrowdstrikeFalconWorkspace,
        Status::Ok,
        "workspace_exists",
    );
    assert_probe(
        &present[1],
        ProbeId::MicrosoftDefenderEndpointWorkspace,
        Status::Ok,
        "workspace_exists",
    );

    let absent =
        database::connector_workspaces(Some(&pool), &target(&missing), Scope::Installation).await;
    assert_eq!(absent.len(), 2);
    assert_probe(
        &absent[0],
        ProbeId::CrowdstrikeFalconWorkspace,
        Status::Failed,
        "workspace_missing",
    );
    assert_probe(
        &absent[1],
        ProbeId::MicrosoftDefenderEndpointWorkspace,
        Status::Failed,
        "workspace_missing",
    );

    let other_scope =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Workspace(&missing))
            .await;
    assert!(other_scope.is_empty());

    let no_db = database::connector_workspaces(None, &target(&existing), Scope::Installation).await;
    assert_eq!(no_db.len(), 2);
    assert_probe(
        &no_db[0],
        ProbeId::CrowdstrikeFalconWorkspace,
        Status::Skipped,
        "database_unavailable",
    );
    assert_probe(
        &no_db[1],
        ProbeId::MicrosoftDefenderEndpointWorkspace,
        Status::Skipped,
        "database_unavailable",
    );
}

#[tokio::test]
async fn kandji_live_probe_classifies_settings_and_token_file_without_leaking() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("kandji-token");
    let token_sentinel = "kandji-live-probe-secret-sentinel-do-not-print";

    let disabled = kandji::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &kandji::probes(&disabled, Scope::Installation).await[0],
        ProbeId::KandjiConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = kandji::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_KANDJI_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &kandji::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::KandjiConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = kandji::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_KANDJI_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &kandji::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::KandjiConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    let missing_url = kandji::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_KANDJI_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &kandji::probes(&missing_url, Scope::Installation).await[0],
        ProbeId::KandjiConnection,
        Status::Failed,
        "api_url_missing",
    );

    let configured = kandji::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_KANDJI_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_KANDJI_URL",
                "https://northwind.api.iru.com",
            ),
            (
                "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE",
                token_path.to_str().unwrap(),
            ),
        ]),
    );
    // Missing token file fails with api_token_unreadable.
    assert_probe(
        &kandji::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::KandjiConnection,
        Status::Failed,
        "api_token_unreadable",
    );
    // Symlink token file is refused.
    let target_file = dir.path().join("real-token");
    std::fs::write(&target_file, format!("{token_sentinel}\n")).unwrap();
    std::os::unix::fs::symlink(&target_file, &token_path).unwrap();
    assert_probe(
        &kandji::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::KandjiConnection,
        Status::Failed,
        "api_token_unreadable",
    );
    std::fs::remove_file(&token_path).unwrap();
    // Regular readable file succeeds and never echoes the token.
    std::fs::write(&token_path, format!("{token_sentinel}\n")).unwrap();
    let ready = kandji::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready[0],
        ProbeId::KandjiConnection,
        Status::Ok,
        "configured",
    );
    assert!(
        !serde_json::to_string(&ready[0])
            .unwrap()
            .contains(token_sentinel)
    );
    // Another workspace sees not_enabled.
    assert_probe(
        &kandji::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::KandjiConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn kandji_workspace_probe_checks_existence_and_scope() {
    let pool = scratch_pool().await;
    let existing = workspace_with(&pool, "operator").await;
    let missing = crate::access::random_token().unwrap();
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let kandji_file = directory.path().join("kandji-token");
    std::fs::write(&kandji_file, "kandji-workspace-probe-token\n").unwrap();

    let target = |workspace: &str| Target {
        origin: "http://127.0.0.1:3000".to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: ConnectorSetup::Disabled,
        google: ConnectorSetup::Disabled,
        google_cloud: ConnectorSetup::Disabled,
        aws: Ok(None),
        prowler_workspace: Setup::Disabled,
        azure: ConnectorSetup::Disabled,
        entra: ConnectorSetup::Disabled,
        okta: ConnectorSetup::Disabled,
        rippling: ConnectorSetup::Disabled,
        jumpcloud: ConnectorSetup::Disabled,
        supabase: ConnectorSetup::Disabled,
        vercel: ConnectorSetup::Disabled,
        cloudflare: ConnectorSetup::Disabled,
        netlify: ConnectorSetup::Disabled,
        heroku: ConnectorSetup::Disabled,
        render: ConnectorSetup::Disabled,
        digitalocean: ConnectorSetup::Disabled,
        mongodb_atlas: ConnectorSetup::Disabled,
        intune: ConnectorSetup::Disabled,
        jamf_pro: ConnectorSetup::Disabled,
        kandji: kandji::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_KANDJI_WORKSPACE", workspace),
                (
                    "OPEN_COMPLIANCE_KANDJI_URL",
                    "https://northwind.api.kandji.io",
                ),
                (
                    "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE",
                    kandji_file.to_str().unwrap(),
                ),
            ]),
        ),
        fleet: ConnectorSetup::Disabled,
        personio: ConnectorSetup::Disabled,
        auth0: ConnectorSetup::Disabled,
        tailscale: ConnectorSetup::Disabled,
        sentinelone: ConnectorSetup::Disabled,
        sentry: ConnectorSetup::Disabled,
        notion: ConnectorSetup::Disabled,
        confluence: ConnectorSetup::Disabled,
        zendesk: ConnectorSetup::Disabled,
        azure_devops: ConnectorSetup::Disabled,
        bitbucket: ConnectorSetup::Disabled,
        gitlab: ConnectorSetup::Disabled,
        crowdstrike_falcon: ConnectorSetup::Disabled,
        microsoft_defender_endpoint: ConnectorSetup::Disabled,
        datadog: ConnectorSetup::Disabled,
        knowbe4: ConnectorSetup::Disabled,
        onepassword: ConnectorSetup::Disabled,
        pagerduty: ConnectorSetup::Disabled,
        bamboohr: ConnectorSetup::Disabled,
        deel: ConnectorSetup::Disabled,
        jira: ConnectorSetup::Disabled,
        linear: ConnectorSetup::Disabled,
        snyk: ConnectorSetup::Disabled,
        sophos_central: ConnectorSetup::Disabled,
        snowflake: ConnectorSetup::Disabled,
        tenable_vm: ConnectorSetup::Disabled,
        qualys_vmdr: ConnectorSetup::Disabled,
        evidence_directory: None,
        thresholds: Thresholds::from_environment(),
    };

    let present =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Installation).await;
    assert_eq!(present.len(), 1);
    assert_probe(
        &present[0],
        ProbeId::KandjiWorkspace,
        Status::Ok,
        "workspace_exists",
    );

    let absent =
        database::connector_workspaces(Some(&pool), &target(&missing), Scope::Installation).await;
    assert_eq!(absent.len(), 1);
    assert_probe(
        &absent[0],
        ProbeId::KandjiWorkspace,
        Status::Failed,
        "workspace_missing",
    );

    let other_scope =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Workspace(&missing))
            .await;
    assert!(other_scope.is_empty());

    let no_db = database::connector_workspaces(None, &target(&existing), Scope::Installation).await;
    assert_eq!(no_db.len(), 1);
    assert_probe(
        &no_db[0],
        ProbeId::KandjiWorkspace,
        Status::Skipped,
        "database_unavailable",
    );
}
