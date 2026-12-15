use super::*;

#[test]
fn sealed_credentials_are_bound_to_workspace_and_endpoint() {
    let secret = EncryptionSecret::from_bytes(&[42; 32]);
    let purpose = Purpose::ConnectorSetting;
    let sealed = secret
        .seal_for(
            purpose,
            &aad("one", "https://example.test", false),
            b"synthetic",
        )
        .unwrap();
    assert!(secret.can_open(purpose, &aad("one", "https://example.test", false), &sealed));
    assert!(!secret.can_open(purpose, &aad("two", "https://example.test", false), &sealed));
    assert!(!secret.can_open(purpose, &aad("one", "https://other.test", false), &sealed));
    assert!(!secret.can_open(purpose, &aad("one", "https://example.test", true), &sealed));
    let member = Member::new("one", "operator", access::Role::Operator, &[]);
    let view = Settings {
        sealed_key: Some(sealed),
        ..Default::default()
    }
    .view(member);
    let value = json!(view.0);
    assert_eq!(value["hasKey"], true);
    assert!(value.get("apiKey").is_none() && value.get("sealedKey").is_none());
}
