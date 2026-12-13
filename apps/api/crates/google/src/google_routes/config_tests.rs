use std::{fs, path::PathBuf};

use super::*;

const SECRET: &str = "google-client-secret-sentinel";

struct SecretFile(PathBuf);

impl SecretFile {
    fn new(name: &str, content: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "google-config-{name}-{}",
            crate::access::random_token().unwrap()
        ));
        fs::write(&path, content).unwrap();
        Self(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for SecretFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn load(
    policy: &access::AccessPolicy,
    shared_oidc: bool,
    settings: &[(&str, &str)],
) -> io::Result<Option<Arc<Config>>> {
    let read = |key: &str| {
        settings
            .iter()
            .find(|(candidate, _)| *candidate == key)
            .map(|(_, value)| (*value).to_owned())
    };
    Config::from_settings(policy, shared_oidc, &read)
}

/// The refusal and its message, which must never hold a value of a setting or the file.
fn refusal(result: io::Result<Option<Arc<Config>>>) -> (ConfigError, String) {
    let Err(error) = result else {
        panic!("the settings must be refused");
    };
    let message = error.to_string();
    assert!(!message.contains(SECRET), "{message}");
    assert!(!message.contains("C01northwind"), "{message}");
    assert!(!message.contains("google-config-"), "{message}");
    (
        ConfigError::of(&error).expect("a refused setting is a ConfigError"),
        message,
    )
}

fn setting(error: ConfigError) -> &'static str {
    match error {
        ConfigError::Setting { setting, .. } => setting,
        other => panic!("expected a setting refusal, got {other:?}"),
    }
}

#[test]
fn each_refused_google_workspace_setting_is_named_without_its_value() {
    let policy = access::AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let secret = SecretFile::new("secret", SECRET);
    let empty = SecretFile::new("empty", "  \n");
    let missing = format!("{}-missing", secret.path());
    let valid = [
        (WORKSPACE, "northwind"),
        (CUSTOMER, "C01northwind"),
        (CLIENT_ID, "client.apps.googleusercontent.com"),
        (CLIENT_SECRET_FILE, secret.path()),
    ];
    let with = |key: &'static str, value: &'static str| {
        let mut settings: Vec<(&str, &str)> = valid
            .iter()
            .copied()
            .filter(|(candidate, _)| *candidate != key)
            .collect();
        settings.push((key, value));
        settings
    };

    assert!(load(&policy, true, &[]).unwrap().is_none());
    assert!(load(&policy, true, &valid).unwrap().is_some());

    let demo = access::AccessPolicy::new("http://localhost:3000", true, true).unwrap();
    assert_eq!(
        refusal(load(&demo, true, &valid)).0,
        ConfigError::PublicDemo
    );
    let (unshared, message) = refusal(load(&policy, false, &valid));
    assert_eq!(unshared, ConfigError::SignInRequired);
    assert!(message.contains("shared OIDC sign-in"), "{message}");

    for key in [WORKSPACE, CUSTOMER, CLIENT_ID, CLIENT_SECRET_FILE] {
        let settings: Vec<_> = valid
            .iter()
            .copied()
            .filter(|(candidate, _)| *candidate != key)
            .collect();
        let (error, message) = refusal(load(&policy, true, &settings));
        assert_eq!(setting(error), key);
        assert!(
            message.starts_with(key) && message.contains("required"),
            "{message}"
        );
    }

    for (key, value) in [
        (WORKSPACE, "demo"),
        (WORKSPACE, "Not A Workspace"),
        (CUSTOMER, "my_customer"),
        (CUSTOMER, "C01 north"),
        (USER_IDS, "user-1,user-1"),
    ] {
        let (error, message) = refusal(load(&policy, true, &with(key, value)));
        assert_eq!(setting(error), key, "{key}={value:?}");
        assert!(message.starts_with(key), "{message}");
    }

    let unreadable = [
        (WORKSPACE, "northwind"),
        (CUSTOMER, "C01northwind"),
        (CLIENT_ID, "client.apps.googleusercontent.com"),
        (CLIENT_SECRET_FILE, missing.as_str()),
    ];
    let (error, message) = refusal(load(&policy, true, &unreadable));
    assert_eq!(setting(error), CLIENT_SECRET_FILE);
    assert!(message.contains("could not be read"), "{message}");
    let blank = [
        (WORKSPACE, "northwind"),
        (CUSTOMER, "C01northwind"),
        (CLIENT_ID, "client.apps.googleusercontent.com"),
        (CLIENT_SECRET_FILE, empty.path()),
    ];
    assert_eq!(
        setting(refusal(load(&policy, true, &blank)).0),
        CLIENT_SECRET_FILE
    );
    assert_eq!(
        setting(refusal(load(&policy, true, &with(CLIENT_ID, " "))).0),
        CLIENT_ID
    );

    let mut only_file = valid.to_vec();
    only_file.push((ALERT_CENTER_CREDENTIALS_FILE, "/run/secrets/alert-center"));
    assert_eq!(
        setting(refusal(load(&policy, true, &only_file)).0),
        ALERT_CENTER_DELEGATED_ADMIN
    );
    let mut only_admin = valid.to_vec();
    only_admin.push((ALERT_CENTER_DELEGATED_ADMIN, "admin@northwind.example"));
    assert_eq!(
        setting(refusal(load(&policy, true, &only_admin)).0),
        ALERT_CENTER_CREDENTIALS_FILE
    );
    let mut bad_admin = only_file.clone();
    bad_admin.push((ALERT_CENTER_DELEGATED_ADMIN, "not-an-email"));
    assert_eq!(
        setting(refusal(load(&policy, true, &bad_admin)).0),
        ALERT_CENTER_DELEGATED_ADMIN
    );

    // A lone setting still turns the connector on, so the missing ones are named.
    let (error, _) = refusal(load(&policy, true, &[(USER_IDS, "user-1")]));
    assert_eq!(setting(error), WORKSPACE);
}
