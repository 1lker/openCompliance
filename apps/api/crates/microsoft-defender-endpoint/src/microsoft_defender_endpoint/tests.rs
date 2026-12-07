//! Unit and synthetic HTTP tests for Microsoft Defender for Endpoint
//! (`microsoft-defender-endpoint-sensor-coverage@1`). No test calls live Microsoft services.

use std::{
    collections::{BTreeMap, HashMap},
    io,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use open_compliance_google_workspace::{
    BACKOFF_DOUBLINGS,
    portable::{MAX_BYTES, digest},
};
use serde_json::{Value, json};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, Failure, FixtureCredentials,
    auth::{self, AccessToken, AuthError, CredentialSource, Credentials, DEFENDER_SCOPE},
    client::{DefenderClient, retry_after},
    deadline, observe,
    rules::{
        self, DEFAULT_MAX_DAYS_SINCE_LAST_SEEN, DEFAULT_MAX_DAYS_URL, EXCLUDED_DEVICE_NAMES,
        EXCLUDED_DEVICE_NAMES_PARAMETER_NAME, Inputs, JUDGE, JudgedInputs,
        MACHINE_READ_ALL_PERMISSION, MAX_DAYS_SINCE_LAST_SEEN, Machine, MatchedBy, Outcome,
        PARAMETERS, RULE, Receipt, Settings, SourceError, Standing, assess,
    },
    test_support::{
        AAD_NOT_ONBOARDED, AAD_ONBOARDED, AAD_STALE, CLIENT_ID, CLIENT_SECRET,
        DEV_INSUFFICIENT_INFO, DEV_NOT_ONBOARDED, DEV_ONBOARDED_AAD, DEV_ONBOARDED_HOST, DEV_PHONE,
        DEV_STALE, DEV_UNMATCHED, DEV_UNSUPPORTED, FakeDefender, MDE_ONBOARDED_AAD,
        MDE_ONBOARDED_HOST, MDE_UNMATCHED_EXTRA, Page, TENANT_ID, TokenBehavior,
        confirmed_no_exclusions_settings, default_settings, ec_certificate_file, healthy_roster,
        machine, machines_page, northwind_roster, recorded_roster, rippling_serial_only_roster,
        roster_device, rsa_certificate_file, secret_file, settings_with,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome as ContractOutcome,
        health::HealthState, portable,
    },
    device_roster::Platform,
    test_settings::{Fixed, Settings as TestSettings, Value as SettingValue},
};

const WORKSPACE: &str = "northwind";

fn verify_portable(check: &CheckResult) -> portable::Verification {
    let bundle = portable::export(WORKSPACE, check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    assert!(bytes.len() <= MAX_BYTES, "export exceeded 64 KiB");
    let expected = digest(&bytes);
    portable::verify_judged(bytes.as_slice(), &expected, [RULE], &[JUDGE]).unwrap()
}

fn check_from(collected: &super::Collected) -> CheckResult {
    rules::result(
        WORKSPACE,
        TENANT_ID,
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.test_settings,
        collected.started_at,
    )
}

fn secret_config(fake: &FakeDefender, file: PathBuf) -> Arc<Config> {
    Config::fixture_with_backoff(
        WORKSPACE,
        TENANT_ID,
        CLIENT_ID,
        fake.origin.clone(),
        fake.origin.clone(),
        FixtureCredentials::ClientSecret(file),
        Duration::from_millis(1),
    )
}

fn standings(receipt: &Receipt) -> BTreeMap<String, Standing> {
    receipt
        .assessment
        .computers
        .iter()
        .map(|computer| (computer.device_id.clone(), computer.standing))
        .collect()
}

#[derive(Clone, Default)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogSink {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(self.0.clone())
    }
}

#[test]
fn config_loads_client_secret_and_certificate_and_refuses_invalid_or_demo_settings() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let demo_policy = AccessPolicy::new("http://localhost:3000", true, true).unwrap();
    let map = |pairs: &[(&str, &str)]| {
        let values: HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        move |key: &str| values.get(key).cloned()
    };

    assert!(
        Config::from_settings(&policy, true, map(&[]))
            .unwrap()
            .is_none()
    );

    let secret_env = [
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
            WORKSPACE,
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
            "2B7E9C41-5D3A-4F68-B0C2-71A9E8D4F356",
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
            "4C8E2F17-9A3B-4D61-8E05-B7F2A1C9D340",
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
            "/run/secrets/defender-secret",
        ),
    ];
    let loaded = Config::from_settings(&policy, true, map(&secret_env))
        .unwrap()
        .unwrap();
    assert_eq!(loaded.workspace(), WORKSPACE);
    assert_eq!(loaded.tenant_id(), TENANT_ID);
    assert_eq!(loaded.client_id(), CLIENT_ID);
    assert_eq!(loaded.credential_source(), CredentialSource::ClientSecret);
    assert_eq!(
        loaded.secret_reference().reference(),
        "/run/secrets/defender-secret"
    );

    let cert_env = [
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
            WORKSPACE,
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
            TENANT_ID,
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
            CLIENT_ID,
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
            "/run/secrets/defender.pem",
        ),
    ];
    let cert_loaded = Config::from_settings(&policy, true, map(&cert_env))
        .unwrap()
        .unwrap();
    assert_eq!(
        cert_loaded.credential_source(),
        CredentialSource::ClientCertificate
    );

    assert!(Config::from_settings(&demo_policy, true, map(&secret_env)).is_err());
    assert!(Config::from_settings(&policy, false, map(&secret_env)).is_err());

    let mut both = secret_env.to_vec();
    both.push((
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
        "/run/secrets/defender.pem",
    ));
    assert!(Config::from_settings(&policy, true, map(&both)).is_err());

    let neither = &secret_env[..3];
    assert!(Config::from_settings(&policy, true, map(neither)).is_err());

    let bad_tenant = [
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
            WORKSPACE,
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
            "not-a-guid",
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
            CLIENT_ID,
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
            "/run/secrets/defender-secret",
        ),
    ];
    assert!(Config::from_settings(&policy, true, map(&bad_tenant)).is_err());

    let demo_ws = [
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
            "demo",
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
            TENANT_ID,
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
            CLIENT_ID,
        ),
        (
            "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
            "/run/secrets/defender-secret",
        ),
    ];
    assert!(Config::from_settings(&policy, true, map(&demo_ws)).is_err());
}

#[test]
fn parameters_use_microsoft_seven_day_default_and_unset_exclusions() {
    assert_eq!(PARAMETERS.rule_id, RULE.id);
    assert_eq!(PARAMETERS.parameters.len(), 2);
    let days_default = MAX_DAYS_SINCE_LAST_SEEN.default.unwrap();
    assert_eq!(
        days_default.value,
        Fixed::Days(DEFAULT_MAX_DAYS_SINCE_LAST_SEEN)
    );
    assert_eq!(days_default.version, DEFAULT_MAX_DAYS_URL);
    const {
        assert!(EXCLUDED_DEVICE_NAMES.default.is_none());
        assert!(EXCLUDED_DEVICE_NAMES.ignore_case);
    }
}

#[tokio::test]
async fn all_onboarded_and_recent_within_seven_day_default_passes_even_with_unset_exclusions() {
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    let (_dir, secret) = secret_file();
    let config = secret_config(&fake, secret);
    let collected = observe(&config, Some(healthy_roster()), &default_settings(), deadline()).await;

    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.health.reason, None);
    let assessment = &collected.receipt.assessment;
    assert_eq!(assessment.outcome, Outcome::Passed);
    assert_eq!(assessment.coverage, CoverageState::Complete);
    assert!(assessment.coverage_reasons.is_empty());
    assert!(assessment.missing_parameters.is_empty());
    assert_eq!(assessment.in_scope, 2);
    assert_eq!(assessment.onboarded, 2);
    assert_eq!(
        standings(&collected.receipt),
        BTreeMap::from([
            (DEV_ONBOARDED_AAD.to_owned(), Standing::Onboarded),
            (DEV_ONBOARDED_HOST.to_owned(), Standing::Onboarded),
            (DEV_PHONE.to_owned(), Standing::OutOfScope),
        ])
    );

    let by_id: BTreeMap<&str, &rules::ComputerResult> = assessment
        .computers
        .iter()
        .map(|item| (item.device_id.as_str(), item))
        .collect();
    assert_eq!(
        by_id[DEV_ONBOARDED_AAD].matched_by,
        Some(MatchedBy::EntraDeviceId)
    );
    assert_eq!(
        by_id[DEV_ONBOARDED_AAD].matched_machine_id.as_deref(),
        Some(MDE_ONBOARDED_AAD)
    );
    assert_eq!(
        by_id[DEV_ONBOARDED_HOST].matched_by,
        Some(MatchedBy::Hostname)
    );
    assert_eq!(
        by_id[DEV_ONBOARDED_HOST].matched_machine_id.as_deref(),
        Some(MDE_ONBOARDED_HOST)
    );

    let form = fake.last_token_form().unwrap();
    assert_eq!(form.get("scope").map(String::as_str), Some(DEFENDER_SCOPE));

    assert_eq!(
        collected.receipt.replay(&collected.receipt.settings),
        collected.receipt.assessment
    );
    let verified = verify_portable(&check_from(&collected));
    assert_eq!(verified.outcome, ContractOutcome::Passed);
}

#[tokio::test]
async fn northwind_fixture_gives_each_stated_per_computer_standing_and_fails() {
    let fake = FakeDefender::start().await;
    let (_dir, secret) = secret_file();
    let config = secret_config(&fake, secret);
    let collected = observe(
        &config,
        Some(northwind_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;

    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(fake.hits("/api/machines?$top=10000"), 1);
    assert_eq!(fake.hits("/api/machines?$top=10000&$skiptoken=page-2"), 1);

    let assessment = &collected.receipt.assessment;
    assert_eq!(assessment.outcome, Outcome::Failed);
    assert_eq!(assessment.coverage, CoverageState::Complete);
    assert_eq!(assessment.in_scope, 7);
    assert_eq!(assessment.onboarded, 2);
    assert_eq!(assessment.not_onboarded, 2);
    assert_eq!(assessment.stale, 1);
    assert_eq!(assessment.unmatched, 1);
    assert_eq!(assessment.undecided, 1);
    assert_eq!(
        standings(&collected.receipt),
        BTreeMap::from([
            (DEV_ONBOARDED_AAD.to_owned(), Standing::Onboarded),
            (DEV_ONBOARDED_HOST.to_owned(), Standing::Onboarded),
            (DEV_NOT_ONBOARDED.to_owned(), Standing::NotOnboarded),
            (DEV_UNSUPPORTED.to_owned(), Standing::NotOnboarded),
            (DEV_STALE.to_owned(), Standing::Stale),
            (DEV_UNMATCHED.to_owned(), Standing::Unmatched),
            (DEV_INSUFFICIENT_INFO.to_owned(), Standing::OnboardingUnknown),
            (DEV_PHONE.to_owned(), Standing::OutOfScope),
        ])
    );
    assert_eq!(assessment.unmatched_computers.len(), 1);
    assert_eq!(assessment.unmatched_computers[0].device_id, DEV_UNMATCHED);
    assert_eq!(assessment.unmatched_machines.len(), 1);
    assert_eq!(
        assessment.unmatched_machines[0].machine_id,
        MDE_UNMATCHED_EXTRA
    );

    assert_eq!(
        collected.receipt.replay(&collected.receipt.settings),
        collected.receipt.assessment
    );
    let verified = verify_portable(&check_from(&collected));
    assert_eq!(verified.outcome, ContractOutcome::Failed);
}

#[test]
fn individual_failure_stale_boundary_and_undecided_cases_give_stated_outcomes() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    let confirmed = Settings {
        max_days_since_last_seen: 7,
        excluded_device_names: Some(Vec::new()),
    };
    let one_device = roster_device(
        "dev-1",
        Some("laptop-01.corp.example"),
        Some("SN-1"),
        Some(AAD_ONBOARDED),
        Platform::Windows,
    );
    let make_machine = |status: Option<&str>, last_seen: Option<chrono::DateTime<Utc>>| Machine {
        id: "m-1".to_owned(),
        computer_dns_name: Some("laptop-01.corp.example".to_owned()),
        aad_device_id: Some(AAD_ONBOARDED.to_owned()),
        os_platform: Some("Windows11".to_owned()),
        version: Some("23H2".to_owned()),
        onboarding_status: status.map(str::to_owned),
        health_status: Some("Active".to_owned()),
        last_seen,
    };
    let eval = |machines: Vec<Machine>, settings: &Settings| {
        let inputs = Inputs {
            observed_at,
            roster: Some(recorded_roster(vec![one_device.clone()], true)),
            machines,
            machines_error: None,
            missing_permissions: Vec::new(),
        };
        let assessment = assess(&inputs, settings);
        let test_settings = settings_with(Some(settings.max_days_since_last_seen), Some(&[]));
        let check = rules::result(
            WORKSPACE,
            TENANT_ID,
            &inputs,
            &assessment,
            &test_settings,
            observed_at,
        );
        let verified = verify_portable(&check);
        assert_eq!(verified.outcome, assessment.outcome.contract());
        assessment
    };

    // CanBeOnboarded and Unsupported fail.
    for status in ["CanBeOnboarded", "Unsupported"] {
        let assessment = eval(
            vec![make_machine(Some(status), Some(observed_at - ChronoDuration::hours(1)))],
            &confirmed,
        );
        assert_eq!(assessment.outcome, Outcome::Failed, "{status}");
        assert_eq!(assessment.computers[0].standing, Standing::NotOnboarded);
    }

    // Unmatched fails.
    let unmatched = eval(Vec::new(), &confirmed);
    assert_eq!(unmatched.outcome, Outcome::Failed);
    assert_eq!(unmatched.computers[0].standing, Standing::Unmatched);

    // Exact 7-day boundary passes; 7 days + 1 second fails; minor forward clock skew passes.
    let exact_boundary = eval(
        vec![make_machine(
            Some("Onboarded"),
            Some(observed_at - ChronoDuration::days(7)),
        )],
        &confirmed,
    );
    assert_eq!(exact_boundary.outcome, Outcome::Passed);
    assert_eq!(exact_boundary.computers[0].standing, Standing::Onboarded);

    let stale = eval(
        vec![make_machine(
            Some("Onboarded"),
            Some(observed_at - ChronoDuration::days(7) - ChronoDuration::seconds(1)),
        )],
        &confirmed,
    );
    assert_eq!(stale.outcome, Outcome::Failed);
    assert_eq!(stale.computers[0].standing, Standing::Stale);

    let custom_window = Settings {
        max_days_since_last_seen: 3,
        excluded_device_names: Some(Vec::new()),
    };
    let stale_custom = eval(
        vec![make_machine(
            Some("Onboarded"),
            Some(observed_at - ChronoDuration::days(4)),
        )],
        &custom_window,
    );
    assert_eq!(stale_custom.outcome, Outcome::Failed);
    assert_eq!(stale_custom.computers[0].standing, Standing::Stale);

    let forward_skew = eval(
        vec![make_machine(
            Some("Onboarded"),
            Some(observed_at + ChronoDuration::minutes(3)),
        )],
        &confirmed,
    );
    assert_eq!(forward_skew.outcome, Outcome::Passed);

    // InsufficientInfo and missing lastSeen stay undecided.
    let insufficient = eval(
        vec![make_machine(
            Some("InsufficientInfo"),
            Some(observed_at - ChronoDuration::hours(1)),
        )],
        &confirmed,
    );
    assert_eq!(insufficient.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        insufficient.computers[0].standing,
        Standing::OnboardingUnknown
    );

    let missing_last_seen = eval(vec![make_machine(Some("Onboarded"), None)], &confirmed);
    assert_eq!(missing_last_seen.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        missing_last_seen.computers[0].standing,
        Standing::LastSeenUnknown
    );

    // Platform::Other is undecided.
    let unknown_platform = assess(
        &Inputs {
            observed_at,
            roster: Some(recorded_roster(
                vec![roster_device(
                    "dev-other",
                    Some("mystery.corp.example"),
                    None,
                    None,
                    Platform::Other,
                )],
                true,
            )),
            machines: Vec::new(),
            machines_error: None,
            missing_permissions: Vec::new(),
        },
        &confirmed,
    );
    assert_eq!(unknown_platform.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        unknown_platform.computers[0].standing,
        Standing::PlatformUnknown
    );
}

#[test]
fn matching_enforces_exact_fqdn_conflict_safety_and_ambiguity_detection() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    let recent = Some(observed_at - ChronoDuration::hours(2));
    let confirmed = Settings {
        max_days_since_last_seen: 7,
        excluded_device_names: Some(Vec::new()),
    };

    // Short hostname does NOT fuzzy-match FQDN.
    let no_fuzzy = assess(
        &Inputs {
            observed_at,
            roster: Some(recorded_roster(
                vec![roster_device(
                    "d1",
                    Some("laptop-01"),
                    None,
                    None,
                    Platform::Macos,
                )],
                true,
            )),
            machines: vec![Machine {
                id: "m1".to_owned(),
                computer_dns_name: Some("laptop-01.corp.example".to_owned()),
                aad_device_id: None,
                os_platform: Some("macOS".to_owned()),
                version: None,
                onboarding_status: Some("Onboarded".to_owned()),
                health_status: Some("Active".to_owned()),
                last_seen: recent,
            }],
            machines_error: None,
            missing_permissions: Vec::new(),
        },
        &confirmed,
    );
    assert_eq!(no_fuzzy.outcome, Outcome::Failed);
    assert_eq!(no_fuzzy.computers[0].standing, Standing::Unmatched);

    // Case and trailing dot normalize cleanly on exact FQDN.
    let normalized = assess(
        &Inputs {
            observed_at,
            roster: Some(recorded_roster(
                vec![roster_device(
                    "d1",
                    Some("  Laptop-01.Corp.Example. "),
                    None,
                    None,
                    Platform::Macos,
                )],
                true,
            )),
            machines: vec![Machine {
                id: "m1".to_owned(),
                computer_dns_name: Some("laptop-01.corp.example".to_owned()),
                aad_device_id: None,
                os_platform: Some("macOS".to_owned()),
                version: None,
                onboarding_status: Some("Onboarded".to_owned()),
                health_status: Some("Active".to_owned()),
                last_seen: recent,
            }],
            machines_error: None,
            missing_permissions: Vec::new(),
        },
        &confirmed,
    );
    assert_eq!(normalized.outcome, Outcome::Passed);
    assert_eq!(normalized.computers[0].matched_by, Some(MatchedBy::Hostname));

    // Hostname fallback refuses a machine carrying a different non-empty Entra device ID.
    let conflicting_aad = assess(
        &Inputs {
            observed_at,
            roster: Some(recorded_roster(
                vec![roster_device(
                    "d1",
                    Some("shared.corp.example"),
                    None,
                    Some(AAD_ONBOARDED),
                    Platform::Windows,
                )],
                true,
            )),
            machines: vec![Machine {
                id: "m1".to_owned(),
                computer_dns_name: Some("shared.corp.example".to_owned()),
                aad_device_id: Some(AAD_STALE.to_owned()),
                os_platform: Some("Windows11".to_owned()),
                version: None,
                onboarding_status: Some("Onboarded".to_owned()),
                health_status: Some("Active".to_owned()),
                last_seen: recent,
            }],
            machines_error: None,
            missing_permissions: Vec::new(),
        },
        &confirmed,
    );
    assert_eq!(conflicting_aad.outcome, Outcome::Failed);
    assert_eq!(conflicting_aad.computers[0].standing, Standing::Unmatched);

    // Duplicate aadDeviceId across two machines -> Ambiguous.
    let dup_aad = assess(
        &Inputs {
            observed_at,
            roster: Some(recorded_roster(
                vec![roster_device(
                    "d1",
                    Some("win.corp.example"),
                    None,
                    Some(AAD_ONBOARDED),
                    Platform::Windows,
                )],
                true,
            )),
            machines: vec![
                Machine {
                    id: "m1".to_owned(),
                    computer_dns_name: Some("win.corp.example".to_owned()),
                    aad_device_id: Some(AAD_ONBOARDED.to_owned()),
                    os_platform: Some("Windows11".to_owned()),
                    version: None,
                    onboarding_status: Some("Onboarded".to_owned()),
                    health_status: Some("Active".to_owned()),
                    last_seen: recent,
                },
                Machine {
                    id: "m2".to_owned(),
                    computer_dns_name: Some("win-old.corp.example".to_owned()),
                    aad_device_id: Some(AAD_ONBOARDED.to_owned()),
                    os_platform: Some("Windows11".to_owned()),
                    version: None,
                    onboarding_status: Some("Onboarded".to_owned()),
                    health_status: Some("Active".to_owned()),
                    last_seen: recent,
                },
            ],
            machines_error: None,
            missing_permissions: Vec::new(),
        },
        &confirmed,
    );
    assert_eq!(dup_aad.outcome, Outcome::InsufficientEvidence);
    assert_eq!(dup_aad.computers[0].standing, Standing::Ambiguous);

    // Two roster computers colliding on the same Defender machine -> both Ambiguous.
    let cross_collision = assess(
        &Inputs {
            observed_at,
            roster: Some(recorded_roster(
                vec![
                    roster_device("d1", Some("dup.corp.example"), None, None, Platform::Macos),
                    roster_device("d2", Some("dup.corp.example"), None, None, Platform::Macos),
                ],
                true,
            )),
            machines: vec![Machine {
                id: "m1".to_owned(),
                computer_dns_name: Some("dup.corp.example".to_owned()),
                aad_device_id: None,
                os_platform: Some("macOS".to_owned()),
                version: None,
                onboarding_status: Some("Onboarded".to_owned()),
                health_status: Some("Active".to_owned()),
                last_seen: recent,
            }],
            machines_error: None,
            missing_permissions: Vec::new(),
        },
        &confirmed,
    );
    assert_eq!(cross_collision.outcome, Outcome::InsufficientEvidence);
    assert!(
        cross_collision
            .computers
            .iter()
            .all(|computer| computer.standing == Standing::Ambiguous)
    );
}

#[tokio::test]
async fn rippling_serial_only_roster_returns_no_match_key_insufficient_evidence() {
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    let (_dir, secret) = secret_file();
    let config = secret_config(&fake, secret);
    let collected = observe(
        &config,
        Some(rippling_serial_only_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;

    let assessment = &collected.receipt.assessment;
    assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(assessment.coverage, CoverageState::Complete);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(assessment.computers.len(), 1);
    assert_eq!(assessment.computers[0].standing, Standing::NoMatchKey);
    let verified = verify_portable(&check_from(&collected));
    assert_eq!(verified.outcome, ContractOutcome::InsufficientEvidence);
}

#[test]
fn excluded_device_names_unset_invariance_none_and_operator_matching_hostname_or_serial() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    let recent = Some(observed_at - ChronoDuration::hours(2));
    let good_device = roster_device(
        "d-good",
        Some("good.corp.example"),
        Some("SN-GOOD"),
        Some(AAD_ONBOARDED),
        Platform::Windows,
    );
    let bad_by_host = roster_device(
        "d-bad-host",
        Some("kiosk.corp.example"),
        Some("SN-KIOSK"),
        None,
        Platform::Windows,
    );
    let bad_by_serial = roster_device(
        "d-bad-serial",
        Some("lab.corp.example"),
        Some("SN-LAB-99"),
        None,
        Platform::Linux,
    );
    let bad_unexcludable = roster_device(
        "d-bad-aad-only",
        None,
        None,
        Some(AAD_NOT_ONBOARDED),
        Platform::Windows,
    );
    let good_machine = Machine {
        id: "m-good".to_owned(),
        computer_dns_name: Some("good.corp.example".to_owned()),
        aad_device_id: Some(AAD_ONBOARDED.to_owned()),
        os_platform: Some("Windows11".to_owned()),
        version: None,
        onboarding_status: Some("Onboarded".to_owned()),
        health_status: Some("Active".to_owned()),
        last_seen: recent,
    };

    // Unset exclusions with excludable failing computer -> InsufficientEvidence naming excludedDeviceNames.
    let inputs_excludable = Inputs {
        observed_at,
        roster: Some(recorded_roster(
            vec![good_device.clone(), bad_by_host.clone(), bad_by_serial.clone()],
            true,
        )),
        machines: vec![good_machine.clone()],
        machines_error: None,
        missing_permissions: Vec::new(),
    };
    let unset_settings = default_settings();
    let unset_assessment = assess(
        &inputs_excludable,
        &Settings::from_test_settings(&unset_settings).unwrap(),
    );
    assert_eq!(unset_assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        unset_assessment.missing_parameters,
        vec![EXCLUDED_DEVICE_NAMES_PARAMETER_NAME.to_owned()]
    );
    let check = rules::result(
        WORKSPACE,
        TENANT_ID,
        &inputs_excludable,
        &unset_assessment,
        &unset_settings,
        observed_at,
    );
    assert_eq!(
        verify_portable(&check).outcome,
        ContractOutcome::InsufficientEvidence
    );

    // Confirmed empty (State::None) turns the exact same inputs into Failed.
    let none_settings = confirmed_no_exclusions_settings();
    let none_assessment = assess(
        &inputs_excludable,
        &Settings::from_test_settings(&none_settings).unwrap(),
    );
    assert_eq!(none_assessment.outcome, Outcome::Failed);
    let check_none = rules::result(
        WORKSPACE,
        TENANT_ID,
        &inputs_excludable,
        &none_assessment,
        &none_settings,
        observed_at,
    );
    assert_eq!(verify_portable(&check_none).outcome, ContractOutcome::Failed);

    // Operator excluding one by hostname and one by serial number -> remaining computer passes!
    let excluded_settings = settings_with(None, Some(&["KIOSK.corp.example.", "sn-lab-99"]));
    let excluded_assessment = assess(
        &inputs_excludable,
        &Settings::from_test_settings(&excluded_settings).unwrap(),
    );
    assert_eq!(excluded_assessment.outcome, Outcome::Passed);
    assert_eq!(excluded_assessment.excluded, 2);
    assert_eq!(excluded_assessment.in_scope, 1);
    let check_excl = rules::result(
        WORKSPACE,
        TENANT_ID,
        &inputs_excludable,
        &excluded_assessment,
        &excluded_settings,
        observed_at,
    );
    assert_eq!(verify_portable(&check_excl).outcome, ContractOutcome::Passed);

    // Unexcludable failing computer (only entra_device_id, no hostname/serial) fails immediately even with State::Unset.
    let inputs_unexcludable = Inputs {
        observed_at,
        roster: Some(recorded_roster(
            vec![good_device, bad_unexcludable],
            true,
        )),
        machines: vec![good_machine],
        machines_error: None,
        missing_permissions: Vec::new(),
    };
    let unexcl_assessment = assess(
        &inputs_unexcludable,
        &Settings::from_test_settings(&unset_settings).unwrap(),
    );
    assert_eq!(unexcl_assessment.outcome, Outcome::Failed);
    assert!(unexcl_assessment.missing_parameters.is_empty());
    let check_unexcl = rules::result(
        WORKSPACE,
        TENANT_ID,
        &inputs_unexcludable,
        &unexcl_assessment,
        &unset_settings,
        observed_at,
    );
    assert_eq!(verify_portable(&check_unexcl).outcome, ContractOutcome::Failed);
}

#[tokio::test]
async fn page_one_http_404_is_insufficient_evidence_never_pass_or_fail() {
    let fake = FakeDefender::start().await;
    fake.no_machines_404();
    let (_dir, secret) = secret_file();
    let config = secret_config(&fake, secret);
    let collected = observe(
        &config,
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;

    assert_eq!(collected.failure, None);
    assert_eq!(
        collected.receipt.inputs.machines_error,
        Some(SourceError::NoMachinesInRetention)
    );
    assert!(collected.receipt.inputs.machines.is_empty());
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.receipt.assessment.coverage, CoverageState::Unknown);
    assert_eq!(
        collected.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );
    assert_eq!(
        collected.receipt.replay(&collected.receipt.settings),
        collected.receipt.assessment
    );
    let verified = verify_portable(&check_from(&collected));
    assert_eq!(verified.outcome, ContractOutcome::InsufficientEvidence);
}

#[tokio::test]
async fn page_two_http_404_and_invalid_or_cross_origin_or_looping_next_link_are_pagination_gaps() {
    // Page-2 HTTP 404 -> PaginationGap (not NoMachinesInRetention) with Partial coverage.
    let fake = FakeDefender::start().await;
    fake.remove("/api/machines?$top=10000&$skiptoken=page-2");
    let (_dir, secret) = secret_file();
    let config = secret_config(&fake, secret);
    let collected = observe(
        &config,
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;
    assert_eq!(
        collected.receipt.inputs.machines_error,
        Some(SourceError::PaginationGap)
    );
    assert!(!collected.receipt.inputs.machines.is_empty());
    assert_eq!(collected.receipt.assessment.coverage, CoverageState::Partial);
    assert_eq!(
        collected.receipt.assessment.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(collected.health.reason, Some(CoverageReason::PaginationGap));
    assert_eq!(
        verify_portable(&check_from(&collected)).outcome,
        ContractOutcome::InsufficientEvidence
    );

    // Cross-origin, looping, relative, empty, and non-string @odata.nextLink -> PaginationGap.
    let page1_url = fake.link("/api/machines?$top=10000");
    for bad_next in [
        json!("https://attacker.example/api/machines?$skiptoken=2"),
        json!(page1_url),
        json!("/api/machines?$skiptoken=2"),
        json!(""),
        json!(42),
    ] {
        let fake = FakeDefender::start().await;
        fake.set(
            "/api/machines?$top=10000",
            vec![Page::ok(json!({
                "value": [machine(
                    MDE_ONBOARDED_AAD,
                    Some("win-aad-01.corp.example"),
                    Some(AAD_ONBOARDED),
                    "Windows11",
                    "Onboarded",
                    "Active",
                    Some(1),
                )],
                "@odata.nextLink": bad_next,
            }))],
        );
        let (_dir, secret) = secret_file();
        let config = secret_config(&fake, secret);
        let collected = observe(
            &config,
            Some(healthy_roster()),
            &confirmed_no_exclusions_settings(),
            deadline(),
        )
        .await;
        assert_eq!(
            collected.receipt.inputs.machines_error,
            Some(SourceError::PaginationGap),
            "{bad_next}"
        );
        assert_eq!(
            collected.receipt.assessment.outcome,
            Outcome::InsufficientEvidence,
            "{bad_next}"
        );
    }

    // Multi-page deduplication: last occurrence of a machine ID wins.
    let fake = FakeDefender::start().await;
    let page2 = "/api/machines?$top=10000&$skiptoken=dup-page";
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::ok(machines_page(
            vec![machine(
                MDE_ONBOARDED_AAD,
                Some("win-aad-01.corp.example"),
                Some(AAD_ONBOARDED),
                "Windows11",
                "CanBeOnboarded",
                "Inactive",
                Some(1),
            )],
            Some(fake.link(page2)),
        ))],
    );
    fake.set(
        page2,
        vec![Page::ok(machines_page(
            vec![
                machine(
                    MDE_ONBOARDED_AAD,
                    Some("win-aad-01.corp.example"),
                    Some(AAD_ONBOARDED),
                    "Windows11",
                    "Onboarded",
                    "Active",
                    Some(1),
                ),
                machine(
                    MDE_ONBOARDED_HOST,
                    Some("mac-host-02.corp.example"),
                    None,
                    "macOS",
                    "Onboarded",
                    "Active",
                    Some(1),
                ),
            ],
            None,
        ))],
    );
    let (_dir, secret) = secret_file();
    let config = secret_config(&fake, secret);
    let collected = observe(
        &config,
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
}

#[tokio::test]
async fn rate_limit_429_retries_within_budget_and_fails_closed_beyond_budget() {
    let now = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    assert_eq!(retry_after("12", now), Some(Duration::from_secs(12)));
    assert_eq!(
        retry_after("Mon, 07 Dec 2026 12:00:30 GMT", now),
        Some(Duration::from_secs(30))
    );
    assert_eq!(
        retry_after("Mon, 07 Dec 2026 11:59:00 GMT", now),
        Some(Duration::ZERO)
    );
    assert_eq!(retry_after("not-a-date", now), None);

    // Recovers from transient 429 (both with Retry-After: 0 and without Retry-After header).
    let fake = FakeDefender::start().await;
    let ok_page = Page::ok(machines_page(
        vec![
            machine(
                MDE_ONBOARDED_AAD,
                Some("win-aad-01.corp.example"),
                Some(AAD_ONBOARDED),
                "Windows11",
                "Onboarded",
                "Active",
                Some(1),
            ),
            machine(
                MDE_ONBOARDED_HOST,
                Some("mac-host-02.corp.example"),
                None,
                "macOS",
                "Onboarded",
                "Active",
                Some(1),
            ),
        ],
        None,
    ));
    fake.set(
        "/api/machines?$top=10000",
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("Retry-After", "0"),
            Page::status(StatusCode::TOO_MANY_REQUESTS),
            ok_page,
        ],
    );
    let (_dir, secret) = secret_file();
    let config = secret_config(&fake, secret);
    let recovered = observe(
        &config,
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;
    assert_eq!(recovered.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(fake.hits("/api/machines?$top=10000"), 3);

    // API 429 beyond retry budget -> RateLimited, InsufficientEvidence, Degraded (RateLimit).
    let fake = FakeDefender::start().await;
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
    );
    let (_dir, secret) = secret_file();
    let config = secret_config(&fake, secret);
    let exhausted = observe(
        &config,
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;
    assert_eq!(
        fake.hits("/api/machines?$top=10000"),
        usize::try_from(BACKOFF_DOUBLINGS).unwrap() + 2
    );
    assert_eq!(
        exhausted.receipt.inputs.machines_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(
        exhausted.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(exhausted.health.state, HealthState::Degraded);
    assert_eq!(exhausted.health.reason, Some(CoverageReason::RateLimit));
    assert_eq!(
        verify_portable(&check_from(&exhausted)).outcome,
        ContractOutcome::InsufficientEvidence
    );

    // Token endpoint 429 beyond retry budget -> Failure::RateLimited, Degraded (RateLimit).
    let fake = FakeDefender::start().await;
    fake.set_token_behavior(TokenBehavior::Sequence(vec![Page::status(
        StatusCode::TOO_MANY_REQUESTS,
    )]));
    let (_dir, secret) = secret_file();
    let config = secret_config(&fake, secret);
    let token_throttled = observe(
        &config,
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;
    assert_eq!(token_throttled.failure, Some(Failure::RateLimited));
    assert_eq!(token_throttled.health.state, HealthState::Degraded);
    assert_eq!(
        token_throttled.health.reason,
        Some(CoverageReason::RateLimit)
    );
    assert_eq!(
        token_throttled.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn missing_consent_empty_roles_403_wrong_audience_and_expired_credential_classification() {
    let (_dir, secret) = secret_file();

    // 1. Token AADSTS65001 (missing admin consent) -> ConsentMissing naming Machine.Read.All.
    let fake = FakeDefender::start().await;
    fake.set_token_behavior(TokenBehavior::ConsentMissing);
    let consent = observe(
        &secret_config(&fake, secret.clone()),
        Some(healthy_roster()),
        &default_settings(),
        deadline(),
    )
    .await;
    assert_eq!(consent.failure, Some(Failure::ConsentMissing));
    assert_eq!(
        consent.receipt.inputs.missing_permissions,
        vec![MACHINE_READ_ALL_PERMISSION.to_owned()]
    );
    assert_eq!(consent.health.state, HealthState::Degraded);
    assert_eq!(
        consent.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(
        consent.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    let consent_check = check_from(&consent);
    assert!(
        consent_check
            .observations()
            .iter()
            .any(|fact| fact.detail.contains(MACHINE_READ_ALL_PERMISSION))
    );
    assert_eq!(
        verify_portable(&consent_check).outcome,
        ContractOutcome::InsufficientEvidence
    );

    // 2. API 403 (empty roles / missing Machine.Read.All) -> PermissionDenied naming Machine.Read.All.
    let fake = FakeDefender::start().await;
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::json(
            StatusCode::FORBIDDEN,
            json!({
                "error": {
                    "code": "Forbidden",
                    "message": "Token contains no application roles; Machine.Read.All is required."
                }
            }),
        )],
    );
    let forbidden = observe(
        &secret_config(&fake, secret.clone()),
        Some(healthy_roster()),
        &default_settings(),
        deadline(),
    )
    .await;
    assert_eq!(
        forbidden.receipt.inputs.machines_error,
        Some(SourceError::PermissionDenied)
    );
    assert_eq!(
        forbidden.receipt.inputs.missing_permissions,
        vec![MACHINE_READ_ALL_PERMISSION.to_owned()]
    );
    assert_eq!(forbidden.health.state, HealthState::Degraded);
    assert_eq!(
        forbidden.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    let forbidden_check = check_from(&forbidden);
    assert!(
        forbidden_check
            .observations()
            .iter()
            .any(|fact| fact.detail.contains(MACHINE_READ_ALL_PERMISSION))
    );
    assert_eq!(
        verify_portable(&forbidden_check).outcome,
        ContractOutcome::InsufficientEvidence
    );

    // 3. API 401 and 403 wrong audience -> WrongAudience naming Machine.Read.All and Defender scope.
    for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
        let fake = FakeDefender::start().await;
        fake.set(
            "/api/machines?$top=10000",
            vec![Page::json(
                status,
                json!({
                    "error": {
                        "code": "InvalidAudience",
                        "message": "The token audience is invalid for this API."
                    }
                }),
            )],
        );
        let wrong_aud = observe(
            &secret_config(&fake, secret.clone()),
            Some(healthy_roster()),
            &default_settings(),
            deadline(),
        )
        .await;
        assert_eq!(
            wrong_aud.receipt.inputs.machines_error,
            Some(SourceError::WrongAudience),
            "{status}"
        );
        assert_eq!(
            wrong_aud.receipt.inputs.missing_permissions,
            vec![MACHINE_READ_ALL_PERMISSION.to_owned()]
        );
        assert_eq!(wrong_aud.health.state, HealthState::Degraded);
        assert_eq!(
            wrong_aud.health.reason,
            Some(CoverageReason::MissingPermission)
        );
        let check = check_from(&wrong_aud);
        assert!(check.observations().iter().any(|fact| {
            fact.detail.contains(MACHINE_READ_ALL_PERMISSION)
                && fact.detail.contains(DEFENDER_SCOPE)
        }));
    }

    // 4. Token invalid_client (expired secret) -> Revoked with reason: None (NEVER MissingPermission).
    let fake = FakeDefender::start().await;
    fake.set_token_behavior(TokenBehavior::InvalidClient);
    let refused = observe(
        &secret_config(&fake, secret.clone()),
        Some(healthy_roster()),
        &default_settings(),
        deadline(),
    )
    .await;
    assert_eq!(refused.failure, Some(Failure::TokenRefused));
    assert_eq!(refused.health.state, HealthState::Revoked);
    assert_eq!(refused.health.reason, None);
    assert!(refused.receipt.inputs.missing_permissions.is_empty());

    // 5. API 401 expired token -> SourceError::Unauthorized, Revoked with reason: None.
    let fake = FakeDefender::start().await;
    fake.set_api_override(Some(Page::json(
        StatusCode::UNAUTHORIZED,
        json!({
            "error": {
                "code": "Unauthorized",
                "message": "The bearer token has expired."
            }
        }),
    )));
    let unauthorized = observe(
        &secret_config(&fake, secret.clone()),
        Some(healthy_roster()),
        &default_settings(),
        deadline(),
    )
    .await;
    assert_eq!(
        unauthorized.receipt.inputs.machines_error,
        Some(SourceError::Unauthorized)
    );
    assert_eq!(unauthorized.health.state, HealthState::Revoked);
    assert_eq!(unauthorized.health.reason, None);

    // 6. Transient token errors (temporarily_unavailable / 503) -> Degraded, NEVER Revoked.
    for behavior in [
        TokenBehavior::TemporarilyUnavailable,
        TokenBehavior::ServerError,
    ] {
        let fake = FakeDefender::start().await;
        fake.set_token_behavior(behavior);
        let transient = observe(
            &secret_config(&fake, secret.clone()),
            Some(healthy_roster()),
            &default_settings(),
            deadline(),
        )
        .await;
        assert_eq!(transient.failure, Some(Failure::TokenUnavailable));
        assert_eq!(transient.health.state, HealthState::Degraded);
        assert_eq!(
            transient.health.reason,
            Some(CoverageReason::SourceUnavailable)
        );
    }
}

#[tokio::test]
async fn rsa_ps256_certificate_auth_and_non_rsa_key_and_unreadable_file() {
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    let (_rsa_dir, rsa_path, rsa_pem) = rsa_certificate_file();
    let cert_config = Config::fixture_with_backoff(
        WORKSPACE,
        TENANT_ID,
        CLIENT_ID,
        fake.origin.clone(),
        fake.origin.clone(),
        FixtureCredentials::ClientCertificate(rsa_path),
        Duration::from_millis(1),
    );
    let collected = observe(
        &cert_config,
        Some(healthy_roster()),
        &default_settings(),
        deadline(),
    )
    .await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);

    let form = fake.last_token_form().unwrap();
    assert_eq!(form.get("scope").map(String::as_str), Some(DEFENDER_SCOPE));
    assert_eq!(
        form.get("client_assertion_type").map(String::as_str),
        Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
    );
    let assertion = form.get("client_assertion").unwrap();
    let header = jsonwebtoken::decode_header(assertion).unwrap();
    assert_eq!(header.alg, jsonwebtoken::Algorithm::PS256);
    assert_eq!(header.x5t_s256, auth::thumbprint(&rsa_pem));
    assert_eq!(header.x5t_s256.as_deref().map(str::len), Some(43));
    let claims: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(assertion.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        claims["aud"],
        auth::token_endpoint(&fake.origin, TENANT_ID).as_str()
    );
    assert_eq!(claims["iss"], CLIENT_ID);
    assert_eq!(claims["sub"], CLIENT_ID);
    assert!(claims["exp"].as_i64().unwrap() > Utc::now().timestamp());

    // EC P-256 key classifies specifically as NotRsaKey.
    let (_ec_dir, ec_path, ec_pem) = ec_certificate_file();
    assert_eq!(
        auth::client_assertion(
            &ec_pem,
            CLIENT_ID,
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
        ),
        Err(AuthError::NotRsaKey)
    );
    let ec_config = Config::fixture_with_backoff(
        WORKSPACE,
        TENANT_ID,
        CLIENT_ID,
        fake.origin.clone(),
        fake.origin.clone(),
        FixtureCredentials::ClientCertificate(ec_path),
        Duration::from_millis(1),
    );
    let ec_run = observe(&ec_config, Some(healthy_roster()), &default_settings(), deadline()).await;
    assert_eq!(ec_run.failure, Some(Failure::NotRsaKey));
    assert_eq!(ec_run.health.state, HealthState::Revoked);
    assert_eq!(ec_run.health.reason, None);
    assert_eq!(
        ec_run.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    // Unreadable credential file classifies as CredentialUnreadable.
    let missing_config = secret_config(&fake, PathBuf::from("/nonexistent/defender-secret-file"));
    let missing_run = observe(
        &missing_config,
        Some(healthy_roster()),
        &default_settings(),
        deadline(),
    )
    .await;
    assert_eq!(missing_run.failure, Some(Failure::CredentialUnreadable));
    assert_eq!(missing_run.health.state, HealthState::Revoked);
    assert_eq!(missing_run.health.reason, None);
    assert_eq!(
        verify_portable(&check_from(&missing_run)).outcome,
        ContractOutcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn missing_or_incomplete_roster_is_insufficient_evidence_with_verified_health() {
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    let (_dir, secret) = secret_file();
    let config = secret_config(&fake, secret);

    for roster in [None, Some(recorded_roster(Vec::new(), false))] {
        let collected = observe(&config, roster, &default_settings(), deadline()).await;
        assert_eq!(collected.failure, None);
        assert_eq!(collected.health.state, HealthState::Verified);
        assert_eq!(collected.health.reason, None);
        assert_eq!(
            collected.receipt.assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            collected.receipt.assessment.coverage,
            CoverageState::Unknown
        );
        assert_eq!(
            collected.receipt.assessment.coverage_reasons,
            vec![CoverageReason::SourceUnavailable]
        );
        assert_eq!(
            verify_portable(&check_from(&collected)).outcome,
            ContractOutcome::InsufficientEvidence
        );
    }
}

#[test]
fn judged_inputs_tamper_and_overflow_rejection_and_400_computer_fleet_export() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();

    // consistent() rejects overflow, count/timestamp mismatches, and non-zero unjudged counts.
    let overflow = JudgedInputs {
        judged: true,
        unknown_platform: u32::MAX,
        undecided: 1,
        ..JudgedInputs::default()
    };
    assert!(!overflow.consistent());

    let missing_ts = JudgedInputs {
        judged: true,
        onboarded_excludable: 1,
        oldest_onboarded_excludable_last_seen: None,
        ..JudgedInputs::default()
    };
    assert!(!missing_ts.consistent());

    let unjudged_nonzero = JudgedInputs {
        judged: false,
        failing_excludable: 1,
        ..JudgedInputs::default()
    };
    assert!(!unjudged_nonzero.consistent());

    // Tampering settings on a portable export (widening days to flip Stale -> Passed, or clearing
    // excluded_device_names when excluded > 0) is rejected by JUDGE.
    let stale_inputs = Inputs {
        observed_at,
        roster: Some(recorded_roster(
            vec![
                roster_device(
                    "d-stale",
                    Some("stale.corp.example"),
                    Some("SN-1"),
                    Some(AAD_STALE),
                    Platform::Windows,
                ),
                roster_device(
                    "d-excl",
                    Some("exempt.corp.example"),
                    Some("SN-2"),
                    None,
                    Platform::Macos,
                ),
            ],
            true,
        )),
        machines: vec![Machine {
            id: "m-stale".to_owned(),
            computer_dns_name: Some("stale.corp.example".to_owned()),
            aad_device_id: Some(AAD_STALE.to_owned()),
            os_platform: Some("Windows11".to_owned()),
            version: None,
            onboarding_status: Some("Onboarded".to_owned()),
            health_status: Some("Inactive".to_owned()),
            last_seen: Some(observed_at - ChronoDuration::days(10)),
        }],
        machines_error: None,
        missing_permissions: Vec::new(),
    };
    let settings = settings_with(Some(7), Some(&["exempt.corp.example"]));
    let assessment = assess(
        &stale_inputs,
        &Settings::from_test_settings(&settings).unwrap(),
    );
    assert_eq!(assessment.outcome, Outcome::Failed);
    let check = rules::result(
        WORKSPACE,
        TENANT_ID,
        &stale_inputs,
        &assessment,
        &settings,
        observed_at,
    );
    let mut tampered = portable::export(WORKSPACE, &check).unwrap();
    tampered.record["settings"][0]["value"]["days"] = json!(30);
    assert!(tampered.replay_judged([RULE], &[JUDGE]).is_err());

    let judged_value = serde_json::to_value(JudgedInputs::of(&stale_inputs, &assessment)).unwrap();
    let bad_none_settings = TestSettings::defaults(PARAMETERS.parameters).with(
        EXCLUDED_DEVICE_NAMES.key,
        SettingValue::Names { names: Vec::new() },
    );
    assert_eq!(
        (JUDGE.judge)(&portable::Judged {
            settings: bad_none_settings,
            judged: &judged_value,
            finished_at: observed_at,
        }),
        None
    );

    // 400-computer fleet scale test: portable::fits() <= 64 KiB, prioritizes failing/undecided
    // computers first, appends computers-not-listed, and passes portable::verify_judged().
    let mut devices = Vec::with_capacity(400);
    let mut machines = Vec::with_capacity(400);
    for index in 0..400u32 {
        let id = format!("fleet-dev-{index:04}");
        let host = format!("workstation-{index:04}.corp.example");
        let aad = format!("11111111-1111-4111-8111-{index:012}");
        devices.push(roster_device(
            &id,
            Some(&host),
            Some(&format!("SN-{index:04}")),
            Some(&aad),
            Platform::Windows,
        ));
        let (status, days_ago) = match index {
            0..=4 => ("CanBeOnboarded", 1),
            5..=9 => ("InsufficientInfo", 1),
            _ => ("Onboarded", 1),
        };
        machines.push(Machine {
            id: format!("mde-fleet-{index:04}"),
            computer_dns_name: Some(host),
            aad_device_id: Some(aad),
            os_platform: Some("Windows11".to_owned()),
            version: Some("23H2".to_owned()),
            onboarding_status: Some(status.to_owned()),
            health_status: Some("Active".to_owned()),
            last_seen: Some(observed_at - ChronoDuration::days(days_ago)),
        });
    }
    let fleet_inputs = Inputs {
        observed_at,
        roster: Some(recorded_roster(devices, true)),
        machines,
        machines_error: None,
        missing_permissions: Vec::new(),
    };
    let fleet_test_settings = confirmed_no_exclusions_settings();
    let fleet_assessment = assess(
        &fleet_inputs,
        &Settings::from_test_settings(&fleet_test_settings).unwrap(),
    );
    assert_eq!(fleet_assessment.in_scope, 400);
    assert_eq!(fleet_assessment.not_onboarded, 5);
    assert_eq!(fleet_assessment.undecided, 5);
    assert_eq!(fleet_assessment.onboarded, 390);
    assert_eq!(fleet_assessment.outcome, Outcome::Failed);

    let fleet_check = rules::result(
        WORKSPACE,
        TENANT_ID,
        &fleet_inputs,
        &fleet_assessment,
        &fleet_test_settings,
        observed_at,
    );
    assert!(portable::fits(WORKSPACE, &fleet_check));
    assert!(
        fleet_check
            .observations()
            .iter()
            .any(|fact| fact.key == "computers-not-listed")
    );
    for failing_index in 0..5u32 {
        let key = format!("computer-fleet-dev-{failing_index:04}");
        assert!(
            fleet_check
                .observations()
                .iter()
                .any(|fact| fact.key == key),
            "failing computer {key} should be prioritized over passing ones"
        );
    }
    let verified = verify_portable(&fleet_check);
    assert_eq!(verified.outcome, ContractOutcome::Failed);
}

#[tokio::test]
async fn no_secret_private_key_assertion_or_bearer_token_leaks_to_logs_debug_receipt_or_export() {
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    let (_sec_dir, sec_path) = secret_file();
    let (_rsa_dir, rsa_path, rsa_pem) = rsa_certificate_file();

    let sec_cfg = secret_config(&fake, sec_path.clone());
    let cert_cfg = Config::fixture_with_backoff(
        WORKSPACE,
        TENANT_ID,
        CLIENT_ID,
        fake.origin.clone(),
        fake.origin.clone(),
        FixtureCredentials::ClientCertificate(rsa_path.clone()),
        Duration::from_millis(1),
    );

    let sink = LogSink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let sec_run = observe(&sec_cfg, Some(healthy_roster()), &default_settings(), deadline())
        .with_subscriber(subscriber)
        .await;

    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let cert_run = observe(
        &cert_cfg,
        Some(healthy_roster()),
        &default_settings(),
        deadline(),
    )
    .with_subscriber(subscriber)
    .await;

    let dummy_token = AccessToken::new("super-secret-bearer-sentinel-xyz").unwrap();
    let dummy_client = DefenderClient::new(fake.origin.clone(), fake.origin.clone()).unwrap();
    let dummy_creds = Credentials::ClientSecret {
        client_id: CLIENT_ID.to_owned(),
        file: sec_path,
    };

    let mut inspected = String::new();
    inspected.push_str(&format!("{sec_cfg:?}\n{cert_cfg:?}\n"));
    inspected.push_str(&format!("{dummy_token:?}\n{dummy_client:?}\n{dummy_creds:?}\n"));
    inspected.push_str(&String::from_utf8(sink.0.lock().unwrap().clone()).unwrap());
    inspected.push_str(&serde_json::to_string(&sec_run.receipt).unwrap());
    inspected.push_str(&serde_json::to_string(&cert_run.receipt).unwrap());
    inspected.push_str(
        &serde_json::to_string(&portable::export(WORKSPACE, &check_from(&sec_run)).unwrap())
            .unwrap(),
    );
    inspected.push_str(
        &serde_json::to_string(&portable::export(WORKSPACE, &check_from(&cert_run)).unwrap())
            .unwrap(),
    );

    let key_line = rsa_pem
        .lines()
        .skip_while(|line| !line.contains("PRIVATE KEY"))
        .skip(1)
        .find(|line| !line.starts_with("-----") && line.len() > 20)
        .unwrap()
        .to_owned();
    let mut forbidden = vec![
        CLIENT_SECRET.to_owned(),
        "super-secret-bearer-sentinel-xyz".to_owned(),
        "PRIVATE KEY".to_owned(),
        key_line,
    ];
    let observed_secrets = fake.observed_secrets();
    assert!(observed_secrets.len() >= 4);
    forbidden.extend(observed_secrets);

    for secret in forbidden {
        assert!(
            !inspected.contains(&secret),
            "secret material leaked into debug, log, receipt, or export"
        );
    }
}
