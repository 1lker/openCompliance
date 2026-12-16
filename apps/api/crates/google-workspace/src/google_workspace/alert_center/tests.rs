use std::{process::Command, sync::OnceLock};

use serde_json::json;

use super::*;

struct TestRsaKeyPair {
    private_pem: String,
}

fn test_rsa_keypair() -> &'static TestRsaKeyPair {
    static PAIR: OnceLock<TestRsaKeyPair> = OnceLock::new();
    PAIR.get_or_init(|| {
        let priv_out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey must be available");
        assert!(priv_out.status.success(), "openssl genpkey failed");
        TestRsaKeyPair {
            private_pem: String::from_utf8(priv_out.stdout).unwrap(),
        }
    })
}

fn service_account_json(token_uri: Option<&str>) -> String {
    let pair = test_rsa_keypair();
    let mut obj = json!({
        "type": "service_account",
        "client_email": "alert-reader@northwind-sec.iam.gserviceaccount.com",
        "private_key": pair.private_pem,
    });
    if let Some(uri) = token_uri {
        obj["token_uri"] = json!(uri);
    }
    obj.to_string()
}

#[test]
fn service_account_key_validates_format_blocks_ssrf_token_uri_and_redacts_debug() {
    let key = ServiceAccountKey::from_json(&service_account_json(None)).unwrap();
    assert_eq!(
        key.client_email(),
        "alert-reader@northwind-sec.iam.gserviceaccount.com"
    );
    let debug_text = format!("{key:?}");
    assert!(debug_text.contains("alert-reader@northwind-sec.iam.gserviceaccount.com"));
    assert!(!debug_text.contains("BEGIN PRIVATE KEY"));

    // Accepts Google's documented token URIs.
    assert!(ServiceAccountKey::from_json(&service_account_json(Some(TOKEN_URI))).is_ok());
    assert!(
        ServiceAccountKey::from_json(&service_account_json(Some(
            "https://accounts.google.com/o/oauth2/token"
        )))
        .is_ok()
    );

    // Rejects arbitrary token_uri (SSRF protection).
    assert_eq!(
        ServiceAccountKey::from_json(&service_account_json(Some("https://evil.example/token")))
            .unwrap_err(),
        AlertCenterError::Configuration
    );

    // Rejects wrong credential type, invalid email, and invalid private key.
    let pair = test_rsa_keypair();
    let wrong_type = json!({
        "type": "authorized_user",
        "client_email": "alert-reader@northwind-sec.iam.gserviceaccount.com",
        "private_key": pair.private_pem,
    })
    .to_string();
    assert_eq!(
        ServiceAccountKey::from_json(&wrong_type).unwrap_err(),
        AlertCenterError::Configuration
    );

    let bad_email = json!({
        "type": "service_account",
        "client_email": "not-an-email",
        "private_key": pair.private_pem,
    })
    .to_string();
    assert_eq!(
        ServiceAccountKey::from_json(&bad_email).unwrap_err(),
        AlertCenterError::Configuration
    );

    let bad_key = json!({
        "type": "service_account",
        "client_email": "alert-reader@northwind-sec.iam.gserviceaccount.com",
        "private_key": "not-a-pem-key",
    })
    .to_string();
    assert_eq!(
        ServiceAccountKey::from_json(&bad_key).unwrap_err(),
        AlertCenterError::Configuration
    );

    // AccessToken redacts Debug.
    let token = AccessToken::new("ya29.secret-alert-token".to_owned()).unwrap();
    assert!(!format!("{token:?}").contains("secret-alert-token"));
}
