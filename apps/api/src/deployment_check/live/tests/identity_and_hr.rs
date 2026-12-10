use super::*;

#[tokio::test]
async fn rippling_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let token_path = directory.path().join("rippling-token");
    let token_file = token_path.to_str().unwrap();

    let disabled = rippling::load_with(&policy, true, lookup(&[]));
    let probes = rippling::probes(&disabled, Scope::Installation).await;
    assert_probe(
        &probes[0],
        ProbeId::RipplingConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = rippling::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind")]),
    );
    let probes = rippling::probes(&public_demo, Scope::Installation).await;
    assert_probe(
        &probes[0],
        ProbeId::RipplingConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = rippling::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind")]),
    );
    let probes = rippling::probes(&no_oidc, Scope::Installation).await;
    assert_probe(
        &probes[0],
        ProbeId::RipplingConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    let missing_workspace = rippling::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE", token_file)]),
    );
    let probes = rippling::probes(&missing_workspace, Scope::Installation).await;
    assert_probe(
        &probes[0],
        ProbeId::RipplingConnection,
        Status::Failed,
        "workspace_missing",
    );
    assert!(
        probes[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_RIPPLING_WORKSPACE")
    );

    let missing_token_file = rippling::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind")]),
    );
    let probes = rippling::probes(&missing_token_file, Scope::Installation).await;
    assert_probe(
        &probes[0],
        ProbeId::RipplingConnection,
        Status::Failed,
        "token_file_missing",
    );
    assert!(
        probes[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE")
    );
    let other_workspace_missing =
        rippling::probes(&missing_token_file, Scope::Workspace("other")).await;
    assert_probe(
        &other_workspace_missing[0],
        ProbeId::RipplingConnection,
        Status::Skipped,
        "not_enabled",
    );

    let configured = rippling::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE", token_file),
        ]),
    );
    let missing_on_disk = rippling::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &missing_on_disk[0],
        ProbeId::RipplingConnection,
        Status::Failed,
        "token_unreadable",
    );

    std::fs::write(&token_path, "   \n").unwrap();
    let empty_on_disk = rippling::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &empty_on_disk[0],
        ProbeId::RipplingConnection,
        Status::Failed,
        "token_unreadable",
    );

    std::fs::write(&token_path, "bad\ntoken").unwrap();
    let malformed = rippling::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &malformed[0],
        ProbeId::RipplingConnection,
        Status::Failed,
        "token_unreadable",
    );

    std::fs::write(&token_path, "rippling-fixture-token\n").unwrap();
    let ready = rippling::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready[0],
        ProbeId::RipplingConnection,
        Status::Ok,
        "configured",
    );
    assert!(
        ready[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE")
    );

    let other_workspace = rippling::probes(&configured, Scope::Workspace("other")).await;
    assert_probe(
        &other_workspace[0],
        ProbeId::RipplingConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn entra_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let tenant = "11111111-1111-1111-1111-111111111111";
    let client = "22222222-2222-2222-2222-222222222222";
    let account = "33333333-3333-3333-3333-333333333333";
    let directory = tempfile::tempdir().unwrap();
    let secret_path = directory.path().join("entra-secret");
    let cert_path = directory.path().join("entra-cert.pem");
    let secret_file = secret_path.to_str().unwrap();
    let cert_file = cert_path.to_str().unwrap();

    let disabled = entra::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &entra::probes(&disabled, Scope::Installation).await[0],
        ProbeId::EntraConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = entra::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &entra::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::EntraConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = entra::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &entra::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::EntraConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, expected_code, expected_setting) in [
        (
            vec![("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant)],
            "workspace_missing",
            "OPEN_COMPLIANCE_ENTRA_WORKSPACE",
        ),
        (
            vec![("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind")],
            "tenant_id_missing",
            "OPEN_COMPLIANCE_ENTRA_TENANT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
            ],
            "client_id_missing",
            "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", "not-a-guid"),
            ],
            "client_id_missing",
            "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
            ],
            "credential_file_missing",
            "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE", secret_file),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE", cert_file),
            ],
            "multiple_credential_files",
            "OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE",
        ),
    ] {
        let setup = entra::load_with(&policy, true, lookup(&settings));
        let probes = entra::probes(&setup, Scope::Installation).await;
        assert_probe(
            &probes[0],
            ProbeId::EntraConnection,
            Status::Failed,
            expected_code,
        );
        assert!(
            probes[0].hint.unwrap().contains(expected_setting),
            "{expected_code}: {:?}",
            probes[0].hint
        );
    }

    let secret_setup = entra::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
            ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
            ("OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE", secret_file),
        ]),
    );
    assert_probe(
        &entra::probes(&secret_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "  \n").unwrap();
    assert_probe(
        &entra::probes(&secret_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "entra-fixture-secret\n").unwrap();
    assert_probe(
        &entra::probes(&secret_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Ok,
        "client_secret_configured",
    );
    assert_probe(
        &entra::probes(&secret_setup, Scope::Workspace("other")).await[0],
        ProbeId::EntraConnection,
        Status::Skipped,
        "not_enabled",
    );

    let cert_setup = entra::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
            ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
            ("OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE", cert_file),
        ]),
    );
    assert_probe(
        &entra::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Failed,
        "client_certificate_unreadable",
    );
    let (_, ec_pem) = ec_certificate_pem();
    std::fs::write(&cert_path, ec_pem).unwrap();
    assert_probe(
        &entra::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Failed,
        "client_certificate_not_rsa",
    );
    std::fs::write(&cert_path, rsa_certificate_pem()).unwrap();
    assert_probe(
        &entra::probes(&cert_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Ok,
        "client_certificate_configured",
    );

    // Retired OPEN_COMPLIANCE_ENTRA_ACCOUNTS never fails readiness: valid or malformed values emit
    // a Warning (ready == true) naming only the setting, never echoing the value.
    for retired_value in [account, "not-a-guid-secret-token", " , "] {
        let with_secret = entra::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", retired_value),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE", secret_file),
            ]),
        );
        let probes = entra::probes(&with_secret, Scope::Workspace("northwind")).await;
        assert_probe(
            &probes[0],
            ProbeId::EntraConnection,
            Status::Warning,
            "retired_accounts_setting",
        );
        let hint = probes[0].hint.unwrap();
        assert!(hint.contains("OPEN_COMPLIANCE_ENTRA_ACCOUNTS"), "{hint}");
        assert!(
            hint.contains("OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE"),
            "{hint}"
        );
        assert!(!hint.contains(retired_value), "{hint}");
        assert!(Report::new(probes).ready);
        assert_probe(
            &entra::probes(&with_secret, Scope::Workspace("other")).await[0],
            ProbeId::EntraConnection,
            Status::Skipped,
            "not_enabled",
        );

        let with_cert = entra::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
                ("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", retired_value),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
                ("OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE", cert_file),
            ]),
        );
        let cert_probes = entra::probes(&with_cert, Scope::Workspace("northwind")).await;
        assert_probe(
            &cert_probes[0],
            ProbeId::EntraConnection,
            Status::Warning,
            "retired_accounts_setting",
        );
        let cert_hint = cert_probes[0].hint.unwrap();
        assert!(
            cert_hint.contains("OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE"),
            "{cert_hint}"
        );
        assert!(Report::new(cert_probes).ready);
    }

    // Credential failures still take precedence over the retired accounts warning.
    let missing_secret = directory.path().join("missing-entra-secret");
    let unreadable_with_retired = entra::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
            ("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", account),
            ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
            (
                "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
                missing_secret.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &entra::probes(&unreadable_with_retired, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Failed,
        "client_secret_unreadable",
    );

    // Empty "" counts as unset, both alongside active settings and standalone.
    let empty_with_secret = entra::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_ENTRA_TENANT_ID", tenant),
            ("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", ""),
            ("OPEN_COMPLIANCE_ENTRA_CLIENT_ID", client),
            ("OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE", secret_file),
        ]),
    );
    assert_probe(
        &entra::probes(&empty_with_secret, Scope::Workspace("northwind")).await[0],
        ProbeId::EntraConnection,
        Status::Ok,
        "client_secret_configured",
    );
    let empty_standalone = entra::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", "")]),
    );
    assert_probe(
        &entra::probes(&empty_standalone, Scope::Installation).await[0],
        ProbeId::EntraConnection,
        Status::Skipped,
        "not_enabled",
    );

    // Standalone OPEN_COMPLIANCE_ENTRA_ACCOUNTS (valid or malformed, even in public demo or
    // without OIDC): Installation warns without failing readiness; Workspace stays Skipped.
    for (p, oidc, standalone_value) in [
        (&policy, true, account),
        (&policy, true, "not-a-guid-standalone-token"),
        (&policy, false, "not-a-guid-no-oidc"),
        (&demo, true, "not-a-guid-public-demo"),
    ] {
        let standalone = entra::load_with(
            p,
            oidc,
            lookup(&[("OPEN_COMPLIANCE_ENTRA_ACCOUNTS", standalone_value)]),
        );
        let install_probes = entra::probes(&standalone, Scope::Installation).await;
        assert_probe(
            &install_probes[0],
            ProbeId::EntraConnection,
            Status::Warning,
            "retired_accounts_setting",
        );
        let hint = install_probes[0].hint.unwrap();
        assert!(hint.contains("OPEN_COMPLIANCE_ENTRA_ACCOUNTS"), "{hint}");
        assert!(!hint.contains(standalone_value), "{hint}");
        assert!(Report::new(install_probes).ready);
        assert_probe(
            &entra::probes(&standalone, Scope::Workspace("northwind")).await[0],
            ProbeId::EntraConnection,
            Status::Skipped,
            "not_enabled",
        );
    }
}

#[tokio::test]
async fn okta_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let key_path = directory.path().join("okta-key.pem");
    let key_file = key_path.to_str().unwrap();

    let disabled = okta::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &okta::probes(&disabled, Scope::Installation).await[0],
        ProbeId::OktaConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = okta::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &okta::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::OktaConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = okta::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &okta::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::OktaConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, expected_code, expected_setting) in [
        (
            vec![("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com")],
            "workspace_missing",
            "OPEN_COMPLIANCE_OKTA_WORKSPACE",
        ),
        (
            vec![("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind")],
            "org_url_missing",
            "OPEN_COMPLIANCE_OKTA_ORG_URL",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com"),
            ],
            "client_id_missing",
            "OPEN_COMPLIANCE_OKTA_CLIENT_ID",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com"),
                ("OPEN_COMPLIANCE_OKTA_CLIENT_ID", "0oanorthwind0service"),
            ],
            "private_key_file_missing",
            "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com"),
                ("OPEN_COMPLIANCE_OKTA_CLIENT_ID", "0oanorthwind0service"),
                ("OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE", key_file),
                ("OPEN_COMPLIANCE_OKTA_KEY_ID", "bad key id"),
            ],
            "invalid_key_id",
            "OPEN_COMPLIANCE_OKTA_KEY_ID",
        ),
    ] {
        let setup = okta::load_with(&policy, true, lookup(&settings));
        let probes = okta::probes(&setup, Scope::Installation).await;
        assert_probe(
            &probes[0],
            ProbeId::OktaConnection,
            Status::Failed,
            expected_code,
        );
        assert!(
            probes[0].hint.unwrap().contains(expected_setting),
            "{expected_code}: {:?}",
            probes[0].hint
        );
    }

    let configured = okta::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com"),
            ("OPEN_COMPLIANCE_OKTA_CLIENT_ID", "0oanorthwind0service"),
            ("OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE", key_file),
            ("OPEN_COMPLIANCE_OKTA_KEY_ID", "northwind-key-1"),
        ]),
    );
    assert_probe(
        &okta::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::OktaConnection,
        Status::Failed,
        "private_key_unreadable",
    );
    std::fs::write(&key_path, "not a pem key").unwrap();
    assert_probe(
        &okta::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::OktaConnection,
        Status::Failed,
        "private_key_unreadable",
    );
    std::fs::write(&key_path, private_key()).unwrap();
    assert_probe(
        &okta::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::OktaConnection,
        Status::Ok,
        "configured",
    );
    let (ec_key_pem, _) = ec_certificate_pem();
    std::fs::write(&key_path, ec_key_pem).unwrap();
    assert_probe(
        &okta::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::OktaConnection,
        Status::Ok,
        "configured",
    );
    assert_probe(
        &okta::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::OktaConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn jumpcloud_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    use open_compliance_core::server_secret::EncryptionSecret;

    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let key_path = directory.path().join("jumpcloud-api-key");
    let key_file = key_path.to_str().unwrap();
    let secret_ok = || Ok(Some(EncryptionSecret::from_bytes(&[7; 32])));
    let secret_none = || Ok(None);

    let disabled = jumpcloud::load_with(&policy, true, lookup(&[]), secret_ok);
    assert_probe(
        &jumpcloud::probes(&disabled, Scope::Installation).await[0],
        ProbeId::JumpcloudConnection,
        Status::Skipped,
        "not_enabled",
    );

    let public_demo = jumpcloud::load_with(
        &demo,
        true,
        lookup(&[("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind")]),
        secret_ok,
    );
    assert_probe(
        &jumpcloud::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "public_demo",
    );

    let no_oidc = jumpcloud::load_with(
        &policy,
        false,
        lookup(&[("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind")]),
        secret_ok,
    );
    assert_probe(
        &jumpcloud::probes(&no_oidc, Scope::Installation).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "shared_sign_in_required",
    );

    for (settings, use_secret, expected_code, expected_setting) in [
        (
            vec![("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE", key_file)],
            true,
            "workspace_missing",
            "OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE",
        ),
        (
            vec![("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind")],
            true,
            "api_key_file_missing",
            "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE", key_file),
                ("OPEN_COMPLIANCE_JUMPCLOUD_REGION", "ap"),
            ],
            true,
            "invalid_region",
            "OPEN_COMPLIANCE_JUMPCLOUD_REGION",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE", key_file),
            ],
            false,
            "encryption_secret_missing",
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
        ),
    ] {
        let setup = if use_secret {
            jumpcloud::load_with(&policy, true, lookup(&settings), secret_ok)
        } else {
            jumpcloud::load_with(&policy, true, lookup(&settings), secret_none)
        };
        let probes = jumpcloud::probes(&setup, Scope::Installation).await;
        assert_probe(
            &probes[0],
            ProbeId::JumpcloudConnection,
            Status::Failed,
            expected_code,
        );
        assert!(
            probes[0].hint.unwrap().contains(expected_setting),
            "{expected_code}: {:?}",
            probes[0].hint
        );
    }

    let missing_key_file = jumpcloud::load_with(
        &policy,
        true,
        lookup(&[("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind")]),
        secret_ok,
    );
    assert_probe(
        &jumpcloud::probes(&missing_key_file, Scope::Workspace("other")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Skipped,
        "not_enabled",
    );

    let unreadable_secret = jumpcloud::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE", key_file),
        ]),
        || {
            Err(io::Error::other(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE is invalid",
            ))
        },
    );
    assert_probe(
        &jumpcloud::probes(&unreadable_secret, Scope::Workspace("northwind")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "encryption_secret_missing",
    );

    let configured = jumpcloud::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE", key_file),
            ("OPEN_COMPLIANCE_JUMPCLOUD_REGION", "eu"),
        ]),
        secret_ok,
    );
    assert_probe(
        &jumpcloud::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "api_key_unreadable",
    );

    std::fs::write(&key_path, "   \n").unwrap();
    assert_probe(
        &jumpcloud::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "api_key_unreadable",
    );

    std::fs::write(&key_path, "bad key with spaces\n").unwrap();
    assert_probe(
        &jumpcloud::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "api_key_unreadable",
    );

    std::fs::write(&key_path, "bad\x00key\n").unwrap();
    assert_probe(
        &jumpcloud::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "api_key_unreadable",
    );

    let directory_as_key = jumpcloud::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
                directory.path().to_str().unwrap(),
            ),
        ]),
        secret_ok,
    );
    assert_probe(
        &jumpcloud::probes(&directory_as_key, Scope::Workspace("northwind")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Failed,
        "api_key_unreadable",
    );

    let sentinel = "jc-setup-check-sentinel-must-never-leak";
    let bad_sentinel = "jc-setup-check-bad-sentinel\nsecond-line";
    std::fs::write(&key_path, format!("{sentinel}\n")).unwrap();
    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let output = async {
        let ready = jumpcloud::probes(&configured, Scope::Workspace("northwind")).await;
        assert_probe(
            &ready[0],
            ProbeId::JumpcloudConnection,
            Status::Ok,
            "configured",
        );
        assert!(
            ready[0]
                .hint
                .unwrap()
                .contains("OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE")
        );
        std::fs::write(&key_path, bad_sentinel).unwrap();
        let bad = jumpcloud::probes(&configured, Scope::Workspace("northwind")).await;
        assert_probe(
            &bad[0],
            ProbeId::JumpcloudConnection,
            Status::Failed,
            "api_key_unreadable",
        );
        let mut all = ready;
        all.extend(bad);
        serde_json::to_string(&Report::new(all)).unwrap()
    }
    .with_subscriber(subscriber)
    .await;
    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    for secret in [sentinel, "jc-setup-check-bad-sentinel"] {
        assert!(
            !output.contains(secret),
            "probe output leaked a JumpCloud key"
        );
        assert!(!logs.contains(secret), "a log line leaked a JumpCloud key");
    }

    std::fs::write(&key_path, format!("{sentinel}\n")).unwrap();
    assert_probe(
        &jumpcloud::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::JumpcloudConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn rippling_entra_and_okta_probes_never_leak_secrets_to_output_or_logs() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let rippling_secret = "rippling-sentinel-token-must-never-appear";
    let rippling_bad_secret = "rippling-bad-sentinel\nsecond-line";
    let entra_secret = "entra-sentinel-client-secret-must-never-appear";
    let okta_key_pem = String::from_utf8(private_key()).unwrap();
    let okta_bad_secret = "okta-invalid-key-sentinel-must-never-appear";
    let entra_cert_pem = rsa_certificate_pem();

    let rippling_file = directory.path().join("rippling-token");
    let entra_secret_file = directory.path().join("entra-secret");
    let entra_cert_file = directory.path().join("entra-cert.pem");
    let okta_key_file = directory.path().join("okta-key.pem");
    std::fs::write(&rippling_file, rippling_secret).unwrap();
    std::fs::write(&entra_secret_file, entra_secret).unwrap();
    std::fs::write(&entra_cert_file, &entra_cert_pem).unwrap();
    std::fs::write(&okta_key_file, &okta_key_pem).unwrap();

    let mut secrets: Vec<&str> = vec![
        rippling_secret,
        "rippling-bad-sentinel",
        entra_secret,
        okta_bad_secret,
    ];
    secrets.extend(
        okta_key_pem
            .lines()
            .filter(|line| !line.starts_with("-----") && !line.is_empty()),
    );
    secrets.extend(
        entra_cert_pem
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
        let rippling_setup = rippling::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
                    rippling_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(rippling::probes(&rippling_setup, Scope::Installation).await);
        std::fs::write(&rippling_file, rippling_bad_secret).unwrap();
        all.extend(rippling::probes(&rippling_setup, Scope::Installation).await);

        let entra_secret_setup = entra::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_ENTRA_TENANT_ID",
                    "11111111-1111-1111-1111-111111111111",
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_ACCOUNTS",
                    "33333333-3333-3333-3333-333333333333",
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
                    entra_secret_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(entra::probes(&entra_secret_setup, Scope::Installation).await);

        let entra_cert_setup = entra::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_ENTRA_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_ENTRA_TENANT_ID",
                    "11111111-1111-1111-1111-111111111111",
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_ACCOUNTS",
                    "33333333-3333-3333-3333-333333333333",
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
                    "22222222-2222-2222-2222-222222222222",
                ),
                (
                    "OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE",
                    entra_cert_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(entra::probes(&entra_cert_setup, Scope::Installation).await);

        let okta_setup = okta::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_OKTA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_OKTA_ORG_URL", "https://northwind.okta.com"),
                ("OPEN_COMPLIANCE_OKTA_CLIENT_ID", "0oanorthwind0service"),
                (
                    "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE",
                    okta_key_file.to_str().unwrap(),
                ),
            ]),
        );
        all.extend(okta::probes(&okta_setup, Scope::Installation).await);
        std::fs::write(&okta_key_file, okta_bad_secret).unwrap();
        all.extend(okta::probes(&okta_setup, Scope::Installation).await);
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

#[test]
fn compose_forwards_rippling_entra_and_okta_settings_with_secret_overlays() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |file: &str| {
        std::fs::read_to_string(root.join(file)).unwrap_or_else(|error| panic!("{file}: {error}"))
    };
    let compose = read("compose.yaml");
    for setting in [
        "OPEN_COMPLIANCE_ENTRA_WORKSPACE",
        "OPEN_COMPLIANCE_ENTRA_TENANT_ID",
        "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
        "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
        "OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE",
        "OPEN_COMPLIANCE_ENTRA_ACCOUNTS",
        "OPEN_COMPLIANCE_OKTA_WORKSPACE",
        "OPEN_COMPLIANCE_OKTA_ORG_URL",
        "OPEN_COMPLIANCE_OKTA_CLIENT_ID",
        "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE",
        "OPEN_COMPLIANCE_OKTA_KEY_ID",
        "OPEN_COMPLIANCE_RIPPLING_WORKSPACE",
        "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
    ] {
        assert!(
            compose
                .lines()
                .any(|line| line.trim_start().starts_with(&format!("{setting}:"))),
            "compose.yaml does not forward {setting}"
        );
    }
    for retired in [
        "OPEN_COMPLIANCE_RIPPLING_PLATFORMS",
        "OPEN_COMPLIANCE_RIPPLING_MAX_DAYS_SINCE_MDM_SYNC",
    ] {
        assert!(
            !compose.contains(retired),
            "compose.yaml must not forward retired setting {retired}"
        );
    }
    for (overlay, setting, secret_path) in [
        (
            "compose.entra.yaml",
            "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
            "/run/secrets/entra_client_secret",
        ),
        (
            "compose.entra-certificate.yaml",
            "OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE",
            "/run/secrets/entra_client_certificate",
        ),
        (
            "compose.okta.yaml",
            "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE",
            "/run/secrets/okta_private_key",
        ),
        (
            "compose.rippling.yaml",
            "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
            "/run/secrets/rippling_api_token",
        ),
    ] {
        let content = read(overlay);
        assert!(
            content.contains(&format!("{setting}: {secret_path}")),
            "{overlay} does not point {setting} at {secret_path}"
        );
        assert!(
            content.contains(&format!("${{{setting}:?")),
            "{overlay} does not mount host file from {setting}"
        );
    }

    let guide = read("docs/connector-setup.md");
    for expected in [
        "compose.entra.yaml",
        "compose.entra-certificate.yaml",
        "compose.okta.yaml",
        "compose.rippling.yaml",
        "Microsoft Entra ID connection",
        "Okta connection",
        "Rippling connection",
    ] {
        assert!(
            guide.contains(expected),
            "docs/connector-setup.md does not document {expected}"
        );
    }
    for retired in [
        "OPEN_COMPLIANCE_RIPPLING_PLATFORMS",
        "OPEN_COMPLIANCE_RIPPLING_MAX_DAYS_SINCE_MDM_SYNC",
    ] {
        assert!(
            !guide.contains(retired),
            "docs/connector-setup.md still mentions retired setting {retired}"
        );
    }
}

#[tokio::test]
async fn bamboohr_probe_reports_dual_credentials_both_modes_unreadable_and_workspace_scope() {
    let policy = AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("bamboohr-key");
    let token_file = dir.path().join("bamboohr-token");
    let key_secret = "bamboohr-live-probe-key-sentinel-9a8b7c";
    let token_secret = "bamboohr-live-probe-token-sentinel-1d2e3f";

    let disabled = bamboohr::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &bamboohr::probes(&disabled, Scope::Installation).await[0],
        ProbeId::BamboohrConnection,
        Status::Skipped,
        "not_enabled",
    );
    assert_probe(
        &bamboohr::probes(
            &bamboohr::load_with(
                &demo,
                true,
                lookup(&[("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind")]),
            ),
            Scope::Installation,
        )
        .await[0],
        ProbeId::BamboohrConnection,
        Status::Failed,
        "public_demo",
    );
    assert_probe(
        &bamboohr::probes(
            &bamboohr::load_with(
                &policy,
                false,
                lookup(&[("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind")]),
            ),
            Scope::Installation,
        )
        .await[0],
        ProbeId::BamboohrConnection,
        Status::Failed,
        "shared_sign_in_required",
    );
    assert_probe(
        &bamboohr::probes(
            &bamboohr::load_with(
                &policy,
                true,
                lookup(&[
                    ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "bad.host"),
                    (
                        "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
                        key_file.to_str().unwrap(),
                    ),
                ]),
            ),
            Scope::Installation,
        )
        .await[0],
        ProbeId::BamboohrConnection,
        Status::Failed,
        "subdomain_invalid",
    );
    // Dedicated Issue when both credential files are set.
    let dual = bamboohr::load_with(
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
    );
    assert_probe(
        &bamboohr::probes(&dual, Scope::Workspace("northwind")).await[0],
        ProbeId::BamboohrConnection,
        Status::Failed,
        "multiple_credential_files",
    );
    assert_probe(
        &bamboohr::probes(&dual, Scope::Workspace("other")).await[0],
        ProbeId::BamboohrConnection,
        Status::Skipped,
        "not_enabled",
    );

    // API key mode: missing -> invalid (colon) -> valid -> workspace isolation.
    let key_setup = bamboohr::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
            (
                "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
                key_file.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &bamboohr::probes(&key_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::BamboohrConnection,
        Status::Failed,
        "api_key_unreadable",
    );
    std::fs::write(&key_file, "bad:key\n").unwrap();
    assert_probe(
        &bamboohr::probes(&key_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::BamboohrConnection,
        Status::Failed,
        "api_key_unreadable",
    );
    std::fs::write(&key_file, format!("{key_secret}\n")).unwrap();
    let ok_key = bamboohr::probes(&key_setup, Scope::Workspace("northwind")).await;
    assert_probe(
        &ok_key[0],
        ProbeId::BamboohrConnection,
        Status::Ok,
        "api_key_configured",
    );
    assert!(!serde_json::to_string(&ok_key).unwrap().contains(key_secret));
    assert_probe(
        &bamboohr::probes(&key_setup, Scope::Workspace("other")).await[0],
        ProbeId::BamboohrConnection,
        Status::Skipped,
        "not_enabled",
    );

    // OAuth access token mode: missing -> valid.
    let token_setup = bamboohr::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
            (
                "OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE",
                token_file.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &bamboohr::probes(&token_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::BamboohrConnection,
        Status::Failed,
        "access_token_unreadable",
    );
    std::fs::write(&token_file, format!("{token_secret}\n")).unwrap();
    let ok_token = bamboohr::probes(&token_setup, Scope::Workspace("northwind")).await;
    assert_probe(
        &ok_token[0],
        ProbeId::BamboohrConnection,
        Status::Ok,
        "access_token_configured",
    );
    assert!(
        !serde_json::to_string(&ok_token)
            .unwrap()
            .contains(token_secret)
    );
}

#[tokio::test]
async fn deel_probe_reports_missing_unreadable_valid_and_workspace_scope() {
    let policy = AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let token_file = dir.path().join("deel-token");
    let token_secret = "deel-live-probe-token-sentinel-4f5e6d";

    let disabled = deel::load_with(&policy, true, lookup(&[]));
    assert_probe(
        &deel::probes(&disabled, Scope::Installation).await[0],
        ProbeId::DeelConnection,
        Status::Skipped,
        "not_enabled",
    );
    assert_probe(
        &deel::probes(
            &deel::load_with(
                &demo,
                true,
                lookup(&[("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind")]),
            ),
            Scope::Installation,
        )
        .await[0],
        ProbeId::DeelConnection,
        Status::Failed,
        "public_demo",
    );
    assert_probe(
        &deel::probes(
            &deel::load_with(
                &policy,
                false,
                lookup(&[("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind")]),
            ),
            Scope::Installation,
        )
        .await[0],
        ProbeId::DeelConnection,
        Status::Failed,
        "shared_sign_in_required",
    );
    assert_probe(
        &deel::probes(
            &deel::load_with(
                &policy,
                true,
                lookup(&[("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind")]),
            ),
            Scope::Workspace("northwind"),
        )
        .await[0],
        ProbeId::DeelConnection,
        Status::Failed,
        "token_file_missing",
    );

    let setup = deel::load_with(
        &policy,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_DEEL_TOKEN_FILE",
                token_file.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &deel::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::DeelConnection,
        Status::Failed,
        "token_unreadable",
    );
    std::fs::write(&token_file, format!("{token_secret}\n")).unwrap();
    let ok = deel::probes(&setup, Scope::Workspace("northwind")).await;
    assert_probe(&ok[0], ProbeId::DeelConnection, Status::Ok, "configured");
    assert!(!serde_json::to_string(&ok).unwrap().contains(token_secret));
    assert_probe(
        &deel::probes(&setup, Scope::Workspace("other")).await[0],
        ProbeId::DeelConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn hr_probes_fail_when_multiple_hr_connectors_target_same_workspace_and_respect_scope() {
    let policy = AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let rip_file = dir.path().join("rippling-token");
    let bhr_file = dir.path().join("bamboohr-key");
    let deel_file = dir.path().join("deel-token");
    std::fs::write(&rip_file, "rippling-token-value\n").unwrap();
    std::fs::write(&bhr_file, "bamboohr-key-value\n").unwrap();
    std::fs::write(&deel_file, "deel-token-value\n").unwrap();

    let load_rip = |ws: &str| {
        rippling::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", ws),
                (
                    "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
                    rip_file.to_str().unwrap(),
                ),
            ]),
        )
    };
    let load_bhr = |ws: &str| {
        bamboohr::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE", ws),
                ("OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN", "northwind"),
                (
                    "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
                    bhr_file.to_str().unwrap(),
                ),
            ]),
        )
    };
    let load_deel = |ws: &str| {
        deel::load_with(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_DEEL_WORKSPACE", ws),
                (
                    "OPEN_COMPLIANCE_DEEL_TOKEN_FILE",
                    deel_file.to_str().unwrap(),
                ),
            ]),
        )
    };

    // 1. All 4 same-workspace conflict combinations fail with code "multiple_hr_sources" and name
    //    the exact conflicting connectors and setting prefixes.
    let rip_nw = load_rip("northwind");
    let bhr_nw = load_bhr("northwind");
    let deel_nw = load_deel("northwind");
    let off_rip = ConnectorSetup::Disabled;
    let off_bhr = ConnectorSetup::Disabled;
    let off_deel = ConnectorSetup::Disabled;

    for (name, r, b, d, expected_names) in [
        (
            "rippling+bamboohr",
            &rip_nw,
            &bhr_nw,
            &off_deel,
            &["OPEN_COMPLIANCE_RIPPLING_*", "OPEN_COMPLIANCE_BAMBOOHR_*"][..],
        ),
        (
            "rippling+deel",
            &rip_nw,
            &off_bhr,
            &deel_nw,
            &["OPEN_COMPLIANCE_RIPPLING_*", "OPEN_COMPLIANCE_DEEL_*"],
        ),
        (
            "bamboohr+deel",
            &off_rip,
            &bhr_nw,
            &deel_nw,
            &["OPEN_COMPLIANCE_BAMBOOHR_*", "OPEN_COMPLIANCE_DEEL_*"],
        ),
        (
            "all-three",
            &rip_nw,
            &bhr_nw,
            &deel_nw,
            &[
                "OPEN_COMPLIANCE_RIPPLING_*",
                "OPEN_COMPLIANCE_BAMBOOHR_*",
                "OPEN_COMPLIANCE_DEEL_*",
            ],
        ),
    ] {
        let mut rp = rippling::probes(r, Scope::Workspace("northwind")).await;
        let mut bp = bamboohr::probes(b, Scope::Workspace("northwind")).await;
        let mut dp = deel::probes(d, Scope::Workspace("northwind")).await;
        apply_hr_workspace_conflicts(
            r,
            b,
            d,
            Scope::Workspace("northwind"),
            &mut rp,
            &mut bp,
            &mut dp,
        );
        for (setup_ready, probe, id) in [
            (
                matches!(r, ConnectorSetup::Ready(_)),
                &rp[0],
                ProbeId::RipplingConnection,
            ),
            (
                matches!(b, ConnectorSetup::Ready(_)),
                &bp[0],
                ProbeId::BamboohrConnection,
            ),
            (
                matches!(d, ConnectorSetup::Ready(_)),
                &dp[0],
                ProbeId::DeelConnection,
            ),
        ] {
            if setup_ready {
                assert_probe(probe, id, Status::Failed, "multiple_hr_sources");
                let hint = probe.hint.expect("conflict hint");
                for expected in expected_names {
                    assert!(
                        hint.contains(expected),
                        "{name}: hint missing {expected}: {hint}"
                    );
                }
            } else {
                assert_probe(probe, id, Status::Skipped, "not_enabled");
            }
        }
    }

    // 2. Scope isolation: another workspace ("other") never sees "northwind"'s HR conflict.
    let mut rp_other = rippling::probes(&rip_nw, Scope::Workspace("other")).await;
    let mut bp_other = bamboohr::probes(&bhr_nw, Scope::Workspace("other")).await;
    let mut dp_other = deel::probes(&off_deel, Scope::Workspace("other")).await;
    apply_hr_workspace_conflicts(
        &rip_nw,
        &bhr_nw,
        &off_deel,
        Scope::Workspace("other"),
        &mut rp_other,
        &mut bp_other,
        &mut dp_other,
    );
    assert_probe(
        &rp_other[0],
        ProbeId::RipplingConnection,
        Status::Skipped,
        "not_enabled",
    );
    assert_probe(
        &bp_other[0],
        ProbeId::BamboohrConnection,
        Status::Skipped,
        "not_enabled",
    );
    assert_probe(
        &dp_other[0],
        ProbeId::DeelConnection,
        Status::Skipped,
        "not_enabled",
    );

    // 3. Different workspaces in the same deployment remain Ok.
    let rip_a = load_rip("ws-a");
    let bhr_b = load_bhr("ws-b");
    let deel_c = load_deel("ws-c");
    let mut rp_all = rippling::probes(&rip_a, Scope::Installation).await;
    let mut bp_all = bamboohr::probes(&bhr_b, Scope::Installation).await;
    let mut dp_all = deel::probes(&deel_c, Scope::Installation).await;
    apply_hr_workspace_conflicts(
        &rip_a,
        &bhr_b,
        &deel_c,
        Scope::Installation,
        &mut rp_all,
        &mut bp_all,
        &mut dp_all,
    );
    assert_probe(
        &rp_all[0],
        ProbeId::RipplingConnection,
        Status::Ok,
        "configured",
    );
    assert_probe(
        &bp_all[0],
        ProbeId::BamboohrConnection,
        Status::Ok,
        "api_key_configured",
    );
    assert_probe(
        &dp_all[0],
        ProbeId::DeelConnection,
        Status::Ok,
        "configured",
    );
}
