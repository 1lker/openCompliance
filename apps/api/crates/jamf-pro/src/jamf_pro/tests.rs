//! Unit and fixture tests for Jamf Pro OAuth2 client credentials, pagination, FileVault and
//! anti-malware evaluation, offline receipt replay, tampering checks, URL validation, and
//! secret/token/recovery-key redaction. No test calls a live Jamf Pro server.

use std::{
    collections::BTreeMap,
    io::Write,
    sync::{Arc, Mutex},
};

use super::{
    Config, Failure,
    client::ClientSecret,
    observe,
    rules::{
        self, AntimalwareParameters, AntimalwareStanding, FileVaultParameters, FileVaultStanding,
        Outcome, Receipt, SourceError,
    },
    test_support::{
        CLIENT_ID, CLIENT_SECRET, FakeJamfPro, MAC_ENCRYPTED, MAC_EXCLUDED_GROUP, MAC_UNMANAGED,
        MANAGEMENT_PASSWORD_SENTINEL, RECOVERY_KEY_SENTINEL, antimalware_parameters,
        antimalware_settings_from, antimalware_test_settings, filevault_parameters,
        filevault_settings_from, filevault_test_settings, secret_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, CoverageState, health::HealthState, portable},
};

const WORKSPACE: &str = "northwind";

async fn collect_with(
    fake: &FakeJamfPro,
    fv: &FileVaultParameters,
    am: &AntimalwareParameters,
) -> super::Collected {
    let (_dir, file) = secret_file();
    let config = Config::fixture(WORKSPACE, fake.origin.clone(), file);
    observe(
        &config,
        &filevault_settings_from(fv),
        &antimalware_settings_from(am),
        super::deadline(),
    )
    .await
}

fn fv_standings(receipt: &Receipt) -> BTreeMap<String, FileVaultStanding> {
    receipt
        .filevault
        .computers
        .iter()
        .map(|c| (c.computer_id.clone(), c.standing))
        .collect()
}

fn am_standings(receipt: &Receipt) -> BTreeMap<String, AntimalwareStanding> {
    receipt
        .antimalware
        .computers
        .iter()
        .map(|c| (c.computer_id.clone(), c.standing))
        .collect()
}

#[tokio::test]
async fn all_managed_macs_encrypted_and_with_approved_app_pass() {
    let fake = FakeJamfPro::start().await;
    fake.all_passing();
    let collected = collect_with(&fake, &filevault_parameters(), &antimalware_parameters()).await;
    let receipt = &collected.receipt;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(receipt.filevault.outcome, Outcome::Passed);
    assert_eq!(receipt.filevault.coverage, CoverageState::Complete);
    assert_eq!(receipt.filevault.in_scope, 1);
    assert_eq!(receipt.filevault.encrypted, 1);
    assert_eq!(receipt.antimalware.outcome, Outcome::Passed);
    assert_eq!(receipt.antimalware.coverage, CoverageState::Complete);
    assert_eq!(receipt.antimalware.in_scope, 1);
    assert_eq!(receipt.antimalware.installed, 1);
    assert_eq!(
        fv_standings(receipt),
        BTreeMap::from([
            (MAC_ENCRYPTED.to_owned(), FileVaultStanding::Encrypted),
            (MAC_EXCLUDED_GROUP.to_owned(), FileVaultStanding::OutOfScope),
            (MAC_UNMANAGED.to_owned(), FileVaultStanding::OutOfScope),
        ])
    );
    assert_eq!(
        am_standings(receipt),
        BTreeMap::from([
            (MAC_ENCRYPTED.to_owned(), AntimalwareStanding::Installed),
            (
                MAC_EXCLUDED_GROUP.to_owned(),
                AntimalwareStanding::OutOfScope
            ),
            (MAC_UNMANAGED.to_owned(), AntimalwareStanding::OutOfScope),
        ])
    );
    assert_eq!(fake.token_hits(), 1);
    assert_eq!(fake.inventory_hits(), 1);
    assert!(fake.queries()[0].contains("sort=id%3Aasc"));
    assert!(fake.queries()[0].contains("section=DISK_ENCRYPTION"));
    assert!(fake.queries()[0].contains("section=APPLICATIONS"));
    assert!(fake.queries()[0].contains("section=GROUP_MEMBERSHIPS"));
    assert!(fake.queries()[0].contains("section=SECURITY"));

    // The register shows what Jamf Pro states and leaves the screen lock, which it does not, open.
    let postures = super::rules::device_postures(&receipt.inputs);
    let mac = postures
        .iter()
        .find(|posture| posture.device_id == MAC_ENCRYPTED)
        .unwrap();
    assert_eq!(
        (
            mac.disk_encrypted,
            mac.screen_lock,
            mac.firewall,
            mac.antivirus
        ),
        (Some(true), None, Some(false), Some(true))
    );
    // An off firewall Jamf Pro never collected is not stated.
    assert!(
        postures
            .iter()
            .filter(|posture| posture.device_id != MAC_ENCRYPTED)
            .all(|posture| posture.firewall.is_none())
    );
    // Without a list of approved applications the antivirus waits for the operator, not for Jamf Pro.
    // A Mac in an excluded group waits for nothing: the settings leave it out, with or without a list.
    let mut unset = receipt.inputs.clone();
    unset.antimalware_parameters.approved_applications = None;
    let reasons = |inputs, id| {
        let posture = super::rules::device_postures(inputs)
            .into_iter()
            .find(|posture| posture.device_id == id)
            .unwrap();
        (posture.antivirus, posture.needs_setup, posture.left_out)
    };
    let antivirus = vec![open_compliance_connectors::device_roster::Setting::Antivirus];
    assert_eq!(
        reasons(&unset, MAC_ENCRYPTED),
        (None, antivirus.clone(), Vec::new())
    );
    for inputs in [&receipt.inputs, &unset] {
        assert_eq!(
            reasons(inputs, MAC_EXCLUDED_GROUP),
            (None, Vec::new(), antivirus.clone())
        );
    }

    let mut inputs = receipt.inputs.clone();
    let mac = inputs
        .computers
        .iter_mut()
        .find(|mac| mac.id == MAC_ENCRYPTED)
        .unwrap();
    mac.filevault_state = Some("UNENCRYPTED".to_owned());
    mac.applications = Some(Vec::new());
    let mut second = mac.clone();
    second.id = "202".to_owned();
    inputs.computers.push(second);
    inputs.expected_total_computers = Some(inputs.computers.len() as u64);
    let checks = |inputs: &rules::Inputs| {
        [
            rules::filevault_result(
                WORKSPACE,
                inputs,
                &rules::assess_filevault(inputs),
                &collected.filevault_settings,
                collected.started_at,
            ),
            rules::antimalware_result(
                WORKSPACE,
                inputs,
                &rules::assess_antimalware(inputs),
                &collected.antimalware_settings,
                collected.started_at,
            ),
        ]
    };
    for check in checks(&inputs) {
        let resources = check.failing_resources();
        assert_eq!(resources.len(), 2);
        assert_eq!(resources[0].id, "computer/101");
        assert_eq!(resources[0].name, "Ana's MacBook Pro");
        assert_eq!(resources[1].id, "computer/202");
    }
    inputs.computers.last_mut().unwrap().report_date = None;
    for check in checks(&inputs) {
        assert_eq!(check.outcome(), Outcome::Failed.contract());
        assert!(check.failing_resources().is_empty());
    }

    // An inventory report dated in the future is unknown, not recent.
    let mut ahead = receipt.inputs.clone();
    for computer in &mut ahead.computers {
        computer.report_date = Some(ahead.observed_at + chrono::Duration::hours(1));
    }
    for check in checks(&ahead) {
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence.contract());
        let replayed = crate::connector_contract::portable::export(WORKSPACE, &check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap();
        assert_eq!(replayed.outcome, check.outcome());
    }
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn no_client_secret_bearer_token_or_recovery_key_reaches_logs_debug_or_receipts() {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let fake = FakeJamfPro::start().await;
    let (_dir, file) = secret_file();
    let config = Config::fixture(WORKSPACE, fake.origin.clone(), file);
    let collected = observe(
        &config,
        &filevault_test_settings(),
        &antimalware_test_settings(),
        super::deadline(),
    )
    .await;
    tracing::info!(?config, "logged jamf pro connector");

    let secret = ClientSecret::new(CLIENT_SECRET).unwrap();
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let fv_check = rules::filevault_result(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.receipt.filevault,
        &collected.filevault_settings,
        collected.started_at,
    );
    let am_check = rules::antimalware_result(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.receipt.antimalware,
        &collected.antimalware_settings,
        collected.started_at,
    );
    let fv_export =
        serde_json::to_string(&portable::export(WORKSPACE, &fv_check).unwrap()).unwrap();
    let am_export =
        serde_json::to_string(&portable::export(WORKSPACE, &am_check).unwrap()).unwrap();
    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    let printed = format!("{config:?} {secret:?}");

    let tokens = fake.issued_tokens();
    assert!(!tokens.is_empty());
    let mut forbidden = vec![
        CLIENT_SECRET.to_owned(),
        RECOVERY_KEY_SENTINEL.to_owned(),
        MANAGEMENT_PASSWORD_SENTINEL.to_owned(),
    ];
    forbidden.extend(tokens);

    for text in [&receipt_json, &fv_export, &am_export, &logs, &printed] {
        for sentinel in &forbidden {
            assert!(!text.contains(sentinel), "leaked {sentinel}");
        }
    }
}

fn env_lookup(values: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let owned: Vec<(String, String)> = values
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |key| {
        owned
            .iter()
            .find_map(|(name, value)| (name == key).then(|| value.clone()))
    }
}

#[test]
fn deployment_settings_validate_https_host_and_reject_ssrf_targets() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let base = [
        ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_JAMF_PRO_URL",
            "https://northwind.jamfcloud.com",
        ),
        ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", CLIENT_ID),
        (
            "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
            "/run/secrets/jamf_secret",
        ),
    ];
    assert!(
        Config::from_settings(&policy, true, env_lookup(&[]))
            .unwrap()
            .is_none()
    );
    let config = Config::from_settings(&policy, true, env_lookup(&base))
        .unwrap()
        .unwrap();
    assert_eq!(config.workspace(), "northwind");
    assert_eq!(config.server_host(), "northwind.jamfcloud.com");
    assert!(!format!("{config:?}").contains("/run/secrets"));

    // Custom port on a valid HTTPS domain (common for on-premises Jamf Pro) is accepted.
    let mut on_prem = base;
    on_prem[1].1 = "https://jamf.northwind.example:8443/";
    let on_prem_cfg = Config::from_settings(&policy, true, env_lookup(&on_prem))
        .unwrap()
        .unwrap();
    assert_eq!(on_prem_cfg.server_host(), "jamf.northwind.example");

    // Refuses without shared OIDC or in public demo mode.
    assert!(Config::from_settings(&policy, false, env_lookup(&base)).is_err());
    let demo = AccessPolicy::new("http://localhost:3000", true, true).unwrap();
    assert!(Config::from_settings(&demo, true, env_lookup(&base)).is_err());

    // Refuses non-HTTPS, path, query, fragment, userinfo, localhost, and IP literals (SSRF).
    for bad_url in [
        "http://northwind.jamfcloud.com",
        "https://northwind.jamfcloud.com/api",
        "https://northwind.jamfcloud.com?foo=bar",
        "https://northwind.jamfcloud.com#frag",
        "https://user:pass@northwind.jamfcloud.com",
        "https://localhost",
        "https://jamf.localhost",
        "https://127.0.0.1",
        "https://169.254.169.254",
        "https://10.0.0.5",
        "https://[::1]",
        "https://intranet",
    ] {
        let mut with_bad = base;
        with_bad[1].1 = bad_url;
        assert!(
            Config::from_settings(&policy, true, env_lookup(&with_bad)).is_err(),
            "must refuse {bad_url}"
        );
    }
}

#[tokio::test]
async fn unreadable_empty_or_invalid_local_secret_file_reports_local_server_error() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing-secret");
    let empty = dir.path().join("empty-secret");
    std::fs::write(&empty, "   \n\t").unwrap();
    let control_char = dir.path().join("invalid-secret");
    std::fs::write(&control_char, "secret\x07value").unwrap();

    for path in [missing, empty, control_char] {
        let fake = FakeJamfPro::start().await;
        let config = Config::fixture(WORKSPACE, fake.origin.clone(), path);
        let collected = observe(
            &config,
            &filevault_test_settings(),
            &antimalware_test_settings(),
            super::deadline(),
        )
        .await;
        assert_eq!(collected.failure, Some(Failure::SecretUnreadable));
        assert_eq!(collected.health.state, HealthState::Degraded);
        assert_eq!(
            collected.health.reason,
            Some(CoverageReason::SourceUnavailable)
        );
        assert_eq!(
            collected.receipt.inputs.computers_error,
            Some(SourceError::SecretUnreadable)
        );
        assert_eq!(
            collected.receipt.filevault.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            collected.receipt.antimalware.outcome,
            Outcome::InsufficientEvidence
        );
        for reason in [
            &collected.receipt.filevault.reason,
            &collected.receipt.antimalware.reason,
        ] {
            let lower = reason.to_ascii_lowercase();
            assert!(
                lower.contains("secret file") && lower.contains("server"),
                "expected local secret file reason, got: {reason}"
            );
            assert!(
                !lower.contains("rejected"),
                "must not claim Jamf Pro rejected credentials, got: {reason}"
            );
        }
        let fv_check = rules::filevault_result(
            WORKSPACE,
            &collected.receipt.inputs,
            &collected.receipt.filevault,
            &collected.filevault_settings,
            collected.started_at,
        );
        let fv_obs = fv_check
            .observations()
            .iter()
            .find(|obs| obs.key == "collection-error")
            .unwrap();
        assert!(fv_obs.detail.to_ascii_lowercase().contains("secret file"));
        assert!(!fv_obs.detail.to_ascii_lowercase().contains("rejected"));
        let am_check = rules::antimalware_result(
            WORKSPACE,
            &collected.receipt.inputs,
            &collected.receipt.antimalware,
            &collected.antimalware_settings,
            collected.started_at,
        );
        let am_obs = am_check
            .observations()
            .iter()
            .find(|obs| obs.key == "collection-error")
            .unwrap();
        assert!(am_obs.detail.to_ascii_lowercase().contains("secret file"));
        assert!(!am_obs.detail.to_ascii_lowercase().contains("rejected"));
        assert_eq!(fake.token_hits(), 0);
        assert_eq!(fake.inventory_hits(), 0);
    }
}
