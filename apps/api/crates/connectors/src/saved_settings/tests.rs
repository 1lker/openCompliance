use open_compliance_core::server_secret::EncryptionSecret;

use super::*;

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
