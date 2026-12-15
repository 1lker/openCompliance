use std::collections::HashSet;

use open_compliance_core::server_secret::EncryptionSecret;

use super::*;

#[test]
fn every_connection_names_its_own_settings_once() {
    let mut providers = Vec::new();
    let mut names = HashSet::new();
    let mut keys = HashSet::new();
    for connection in CONNECTIONS {
        assert!(
            !providers.contains(&connection.provider),
            "{:?} twice",
            connection.provider
        );
        providers.push(connection.provider);
        assert!(
            names.insert(connection.startup_name),
            "{} twice",
            connection.startup_name
        );
        assert!(
            connection.workspace.ends_with("_WORKSPACE"),
            "{}",
            connection.workspace
        );
        assert!(
            !connection.fields.is_empty(),
            "{} has no fields",
            connection.startup_name
        );
        for key in connection.keys() {
            assert!(key.starts_with("OPEN_COMPLIANCE_"), "{key}");
            assert!(keys.insert(key), "{key} is named twice");
        }
        for field in connection.fields {
            assert_eq!(
                field.secret,
                field.key.ends_with("_FILE"),
                "{}: a secret is a file setting",
                field.key
            );
            assert!(!field.label.is_empty(), "{} has no label", field.key);
        }
        assert_eq!(
            registry::provider_named(connection.provider.as_str()),
            Some(connection.provider)
        );
    }
    assert_eq!(registry::provider_named("email_domain"), None);
}

#[test]
fn a_secret_is_bound_to_its_provider_and_setting() {
    let secret = EncryptionSecret::from_bytes(&[7; 32]);
    let datadog = connection(Provider::Datadog).expect("Datadog connects from the app");
    let rows = validate(
        datadog,
        &[(
            "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE".into(),
            Change::Set("  key-1\n".into()),
        )],
        Some(&secret),
    )
    .expect("a key is accepted");
    let sealed = rows[0].1.clone().expect("a secret is sealed");
    assert!(secret.can_open(
        Purpose::ConnectorSetting,
        &aad(Provider::Datadog, "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE"),
        &sealed
    ));
    assert!(!secret.can_open(
        Purpose::ConnectorSetting,
        &aad(Provider::Datadog, "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE"),
        &sealed
    ));
    assert!(!secret.can_open(
        Purpose::ConnectorSetting,
        &aad(Provider::Okta, "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE"),
        &sealed
    ));
    assert_eq!(rows[0].2, None, "a secret is never stored as text");
}

#[test]
fn a_save_refuses_what_the_form_does_not_hold() {
    let secret = EncryptionSecret::from_bytes(&[7; 32]);
    let datadog = connection(Provider::Datadog).expect("Datadog connects from the app");
    let refused = |key: &str, change: Change, secret: Option<&EncryptionSecret>| {
        validate(datadog, &[(key.to_owned(), change)], secret).expect_err("refused")
    };
    assert_eq!(
        refused(
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
            Change::Set("/etc/passwd".into()),
            Some(&secret)
        ),
        SaveError::UnknownSetting("OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE".into())
    );
    assert_eq!(
        refused(
            "OPEN_COMPLIANCE_OKTA_ORG_URL",
            Change::Set("https://example.okta.com".into()),
            Some(&secret)
        ),
        SaveError::UnknownSetting("OPEN_COMPLIANCE_OKTA_ORG_URL".into()),
        "a setting of another connector"
    );
    assert_eq!(
        refused(
            "OPEN_COMPLIANCE_DATADOG_WORKSPACE",
            Change::Set("other".into()),
            Some(&secret)
        ),
        SaveError::UnknownSetting("OPEN_COMPLIANCE_DATADOG_WORKSPACE".into()),
        "the app fills in the workspace"
    );
    assert_eq!(
        refused(
            "OPEN_COMPLIANCE_DATADOG_SITE",
            Change::Set("  ".into()),
            Some(&secret)
        ),
        SaveError::InvalidValue("OPEN_COMPLIANCE_DATADOG_SITE".into())
    );
    assert_eq!(
        refused(
            "OPEN_COMPLIANCE_DATADOG_SITE",
            Change::Set("datadoghq.com\nX=1".into()),
            Some(&secret)
        ),
        SaveError::InvalidValue("OPEN_COMPLIANCE_DATADOG_SITE".into())
    );
    assert_eq!(
        refused(
            "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
            Change::Set("key".into()),
            None
        ),
        SaveError::NoEncryptionSecret
    );
    assert_eq!(
        refused(
            "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
            Change::Set("k".repeat(MAX_SECRET_BYTES + 1)),
            Some(&secret)
        ),
        SaveError::InvalidValue("OPEN_COMPLIANCE_DATADOG_API_KEY_FILE".into())
    );
}

fn row(provider: &str, setting: &str, value: Option<&str>, sealed: Option<Vec<u8>>) -> Row {
    Row {
        provider: provider.into(),
        setting: setting.into(),
        value: value.map(str::to_owned),
        sealed_value: sealed,
    }
}

/// One test drives `install`, because the installed settings are the process's own.
#[test]
fn saved_settings_reach_the_connector_and_a_turned_off_connector_reads_as_unset() {
    let secret = EncryptionSecret::from_bytes(&[9; 32]);
    let directory = tempfile::tempdir().expect("temporary directory");
    let runtime = directory.path().join("connectors");
    let sealed = secret
        .seal_for(
            Purpose::ConnectorSetting,
            &aad(Provider::Datadog, "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE"),
            b"api-key",
        )
        .expect("sealed");
    let wrong = EncryptionSecret::from_bytes(&[1; 32])
        .seal_for(
            Purpose::ConnectorSetting,
            &aad(Provider::Datadog, "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE"),
            b"app-key",
        )
        .expect("sealed");
    let rows = [
        row(
            "datadog",
            "OPEN_COMPLIANCE_DATADOG_WORKSPACE",
            Some("ws-1"),
            None,
        ),
        row(
            "datadog",
            "OPEN_COMPLIANCE_DATADOG_SITE",
            Some("datadoghq.eu"),
            None,
        ),
        row(
            "datadog",
            "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
            None,
            Some(sealed),
        ),
        row(
            "datadog",
            "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
            None,
            Some(wrong),
        ),
        // A row naming a setting outside the connector's form is never installed.
        row(
            "datadog",
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
            Some("/tmp/x"),
            None,
        ),
        row(
            "okta",
            "OPEN_COMPLIANCE_OKTA_ORG_URL",
            Some("https://example.okta.com"),
            None,
        ),
    ];

    let applied = install(&rows, &["okta".into()], Some(&secret), &runtime);

    assert_eq!(applied.unreadable, ["OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE"]);
    assert_eq!(
        config::setting("OPEN_COMPLIANCE_DATADOG_WORKSPACE").as_deref(),
        Some("ws-1")
    );
    assert_eq!(
        config::setting("OPEN_COMPLIANCE_DATADOG_SITE").as_deref(),
        Some("datadoghq.eu")
    );
    assert_eq!(
        config::setting("OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE"),
        None
    );
    assert_eq!(
        config::setting("OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE"),
        None
    );
    assert_eq!(
        config::setting("OPEN_COMPLIANCE_OKTA_ORG_URL"),
        None,
        "Okta is turned off"
    );
    let path = config::setting("OPEN_COMPLIANCE_DATADOG_API_KEY_FILE").expect("a file for the key");
    assert_eq!(fs::read_to_string(&path).expect("readable"), "api-key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode(Path::new(&path)), 0o600);
        assert_eq!(mode(&runtime), 0o700);
    }

    // A reload writes the files again from scratch: a secret no longer saved leaves no file.
    let applied = install(&rows[..2], &[], Some(&secret), &runtime);
    assert!(applied.unreadable.is_empty());
    assert!(!Path::new(&path).exists());
    assert_eq!(
        config::setting("OPEN_COMPLIANCE_DATADOG_API_KEY_FILE"),
        None
    );
    assert_eq!(
        config::setting("OPEN_COMPLIANCE_OKTA_ORG_URL"),
        None,
        "Okta has no saved row now"
    );

    install(&[], &[], None, &runtime);
    assert_eq!(config::setting("OPEN_COMPLIANCE_DATADOG_SITE"), None);
}
