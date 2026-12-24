//! Unit and synthetic HTTP tests for the KnowBe4 Reporting API connector (`IAN-556`).
//! No test calls a live KnowBe4 server.

use std::{
    io::Write,
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::Utc;
use open_compliance_google_workspace::portable::digest;

use super::{
    Config,
    client::{ApiKey, parse_region_origin},
    observe,
    rules::{self},
    test_support::{FakeKnowBe4, northwind_roster, secret_file_with, settings_with},
};
use crate::{access::AccessPolicy, connector_contract::portable};

const WORKSPACE: &str = "northwind";
const FAST_BACKOFF: Duration = Duration::from_millis(1);

fn verify_portable(
    config: &Config,
    collected: &super::Collected,
) -> (portable::Bundle, portable::Verification) {
    let check = rules::result(
        WORKSPACE,
        config.base_url(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert!(portable::fits(WORKSPACE, &check));
    let bundle = portable::export(WORKSPACE, &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let expected = digest(&bytes);
    let verified =
        portable::verify_judged(bytes.as_slice(), &expected, [rules::RULE], &[rules::JUDGE])
            .unwrap();
    assert_eq!(verified.outcome, check.outcome());
    (bundle, verified)
}

fn env_reader(values: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let values: Vec<(String, String)> = values
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    move |key| {
        values
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
    }
}

#[test]
fn config_accepts_all_five_regional_origins_and_refuses_unsafe_or_incomplete_settings() {
    let policy = AccessPolicy::new("https://app.northwind.example", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();

    // Unset -> None.
    assert!(
        Config::from_settings(&policy, true, env_reader(&[]))
            .unwrap()
            .is_none()
    );

    // All five official regional HTTPS origins accepted.
    for (url, label) in [
        ("https://us.api.knowbe4.com", "us"),
        ("https://eu.api.knowbe4.com/", "eu"),
        ("https://ca.api.knowbe4.com", "ca"),
        ("https://uk.api.knowbe4.com", "uk"),
        ("https://de.api.knowbe4.com", "de"),
    ] {
        let config = Config::from_settings(
            &policy,
            true,
            env_reader(&[
                ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_KNOWBE4_BASE_URL", url),
                ("OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE", "/run/secrets/kb4"),
            ]),
        )
        .unwrap()
        .unwrap();
        assert_eq!(config.region_label(), label);
        assert_eq!(config.base_url(), url.trim_end_matches('/'));
        assert_eq!(config.target_name(), format!("KnowBe4 ({label})"));
        let debug = format!("{config:?}");
        assert!(!debug.contains("/run/secrets/kb4"));
    }

    // Rejects public demo and missing shared OIDC.
    let valid_env = env_reader(&[
        ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
            "https://us.api.knowbe4.com",
        ),
        ("OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE", "/run/secrets/kb4"),
    ]);
    assert!(Config::from_settings(&demo, true, &valid_env).is_err());
    assert!(Config::from_settings(&policy, false, &valid_env).is_err());

    // Rejects demo workspace, non-official host, HTTP, path, query, fragment, port, userinfo.
    for bad_url in [
        "http://us.api.knowbe4.com",
        "https://us.api.knowbe4.com/v1",
        "https://us.api.knowbe4.com?foo=bar",
        "https://us.api.knowbe4.com#frag",
        "https://us.api.knowbe4.com:443",
        "https://user:pass@us.api.knowbe4.com",
        "https://evil.api.knowbe4.com",
        "https://training.knowbe4.com",
    ] {
        assert!(parse_region_origin(bad_url).is_none(), "{bad_url}");
    }

    assert!(
        Config::from_settings(
            &policy,
            true,
            env_reader(&[
                ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "demo"),
                (
                    "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
                    "https://us.api.knowbe4.com",
                ),
                ("OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE", "/run/secrets/kb4"),
            ]),
        )
        .is_err()
    );

    // ApiKey rejects empty, whitespace, internal spaces, control chars, and redacts Debug.
    assert!(ApiKey::new("").is_none());
    assert!(ApiKey::new("   \n\t").is_none());
    assert!(ApiKey::new("bad token").is_none());
    assert!(ApiKey::new("bad\ntoken").is_none());
    assert!(ApiKey::new("bad\x07token").is_none());
    let key = ApiKey::new("  valid-token-xyz\r\n").unwrap();
    assert_eq!(format!("{key:?}"), "ApiKey(..)");
    assert!(!format!("{key:?}").contains("valid-token-xyz"));
}

#[derive(Clone, Default)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn secrets_never_appear_in_receipts_exports_debug_or_logs() {
    let now = Utc::now();
    let fake = FakeKnowBe4::start().await;
    let unique_secret = "kb4-super-secret-sentinel-91ab42ef";
    fake.expect_key(unique_secret);
    fake.serve_all_completed(now);

    let (_dir, file) = secret_file_with(&format!("{unique_secret}\n"));
    let config = Config::fixture_with_backoff(WORKSPACE, fake.origin.clone(), file, FAST_BACKOFF);
    let settings = settings_with(Some(365), Some(30), Some(vec!["elena@northwind.example"]));

    let sink = LogSink::default();
    let sink_clone = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || sink_clone.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let collected = observe(
        &config,
        Some(northwind_roster(now)),
        &settings,
        super::deadline(),
    )
    .await;
    let (bundle, _) = verify_portable(&config, &collected);

    let failed_check = |inputs: &rules::Inputs| {
        rules::result(
            WORKSPACE,
            config.base_url(),
            &config.target_name(),
            inputs,
            &rules::assess(inputs, &settings),
            &settings,
            collected.started_at,
        )
    };
    let mut inputs = collected.receipt.inputs.clone();
    inputs.enrollments[0].status = Some("Past Due".to_owned());
    inputs.enrollments.remove(2);
    let failed = failed_check(&inputs);
    assert_eq!(
        failed
            .failing_resources()
            .iter()
            .map(|resource| (resource.id.as_str(), resource.name.as_str()))
            .collect::<Vec<_>>(),
        [
            ("user/101", "alice@northwind.example"),
            ("user/104", "dev@northwind.example")
        ]
    );
    inputs.users.retain(|user| user.id != 104);
    assert!(failed_check(&inputs).failing_resources().is_empty());

    assert_eq!(fake.secrets(), vec![unique_secret.to_owned(); 4]);
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let export_json = serde_json::to_string(&bundle).unwrap();
    let config_debug = format!("{config:?}");
    let logs = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();

    for haystack in [&receipt_json, &export_json, &config_debug, &logs] {
        assert!(!haystack.contains(unique_secret));
    }
}
