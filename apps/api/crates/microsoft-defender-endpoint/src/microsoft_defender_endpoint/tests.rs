//! Unit and synthetic HTTP tests for Microsoft Defender for Endpoint
//! (`microsoft-defender-endpoint-sensor-coverage@1`). No test calls live Microsoft services.

use open_compliance_core::canonical_json::hex_lower;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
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
use sha2::{Digest, Sha256};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;
use url::Url;

use super::{
    Config, Failure, FixtureCredentials, RuleSettings, alerts_triaged, asset_discovery,
    auth::{
        self, AccessToken, AuthError, CredentialSource, Credentials, DEFENDER_SCOPE, GRAPH_SCOPE,
    },
    client::{
        API_ORIGIN, DefenderClient, PAGE_SIZE, SCAN_HISTORY_PAGE_SIZE,
        VULNERABILITIES_EXPORT_PAGE_SIZE, resolve_next_link, retry_after,
    },
    deadline, edr_telemetry, incidents_handled, observe, observe_all,
    rules::{
        self, ALL_JUDGES, ALL_RULES, DEFAULT_MAX_DAYS_SINCE_LAST_SEEN, DEFAULT_MAX_DAYS_URL,
        DeviceInfoHuntingSummary, EXCLUDED_DEVICE_NAMES, EXCLUDED_DEVICE_NAMES_PARAMETER_NAME,
        Inputs, JUDGE, JudgedInputs, MACHINE_READ_ALL_PERMISSION, MAX_DAYS_SINCE_LAST_SEEN,
        Machine, MatchedBy, Outcome, PARAMETERS, RULE, RULE_VERSION, Receipt,
        SECURITY_ALERT_READ_ALL_PERMISSION, SECURITY_INCIDENT_READ_ALL_PERMISSION, Settings,
        SourceError, Standing, VULNERABILITY_READ_ALL_PERMISSION, assess,
    },
    test_support::{
        AAD_NOT_ONBOARDED, AAD_ONBOARDED, AAD_STALE, ACCESS_TOKEN_PREFIX, CLIENT_ID, CLIENT_SECRET,
        DEV_INSUFFICIENT_INFO, DEV_NOT_ONBOARDED, DEV_ONBOARDED_AAD, DEV_ONBOARDED_HOST, DEV_PHONE,
        DEV_STALE, DEV_UNMATCHED, DEV_UNSUPPORTED, FakeDefender, MDE_ONBOARDED_AAD,
        MDE_ONBOARDED_HOST, MDE_UNMATCHED_EXTRA, Page, TENANT_ID, TokenBehavior,
        confirmed_no_exclusions_settings, default_settings, ec_certificate_file, healthy_roster,
        machine, machines_page, northwind_roster, recorded_roster, rippling_serial_only_roster,
        roster_device, rsa_certificate_file, secret_file, settings_with,
    },
    vuln_freshness,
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

fn readdress_bundle(bundle: &mut portable::Bundle) {
    let mut document = bundle.record.clone();
    document.sort_all_objects();
    let address = Sha256::digest(serde_json::to_vec(&document).unwrap());
    bundle.check_id = format!("{}-{}", RULE.check_prefix, hex_lower(address));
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
    let collected = observe(
        &config,
        Some(healthy_roster()),
        &default_settings(),
        deadline(),
    )
    .await;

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

    let defender_form = fake.token_form_for_scope(DEFENDER_SCOPE).unwrap();
    assert_eq!(
        defender_form.get("scope").map(String::as_str),
        Some(DEFENDER_SCOPE)
    );
    let graph_form = fake.token_form_for_scope(GRAPH_SCOPE).unwrap();
    assert_eq!(
        graph_form.get("scope").map(String::as_str),
        Some(GRAPH_SCOPE)
    );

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
    assert_eq!(fake.hits("/api/machines?$top=10000&$skip=10000"), 0);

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
            (
                DEV_INSUFFICIENT_INFO.to_owned(),
                Standing::OnboardingUnknown
            ),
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
        exposure_level: None,
        device_value: None,
        machine_tags: Vec::new(),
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
            vec![make_machine(
                Some(status),
                Some(observed_at - ChronoDuration::hours(1)),
            )],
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
                exposure_level: None,
                device_value: None,
                machine_tags: Vec::new(),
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
                exposure_level: None,
                device_value: None,
                machine_tags: Vec::new(),
            }],
            machines_error: None,
            missing_permissions: Vec::new(),
        },
        &confirmed,
    );
    assert_eq!(normalized.outcome, Outcome::Passed);
    assert_eq!(
        normalized.computers[0].matched_by,
        Some(MatchedBy::Hostname)
    );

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
                exposure_level: None,
                device_value: None,
                machine_tags: Vec::new(),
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
                    exposure_level: None,
                    device_value: None,
                    machine_tags: Vec::new(),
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
                    exposure_level: None,
                    device_value: None,
                    machine_tags: Vec::new(),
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
                exposure_level: None,
                device_value: None,
                machine_tags: Vec::new(),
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
        exposure_level: None,
        device_value: None,
        machine_tags: Vec::new(),
    };

    // Unset exclusions with excludable failing computer -> InsufficientEvidence naming excludedDeviceNames.
    let inputs_excludable = Inputs {
        observed_at,
        roster: Some(recorded_roster(
            vec![
                good_device.clone(),
                bad_by_host.clone(),
                bad_by_serial.clone(),
            ],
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
    assert_eq!(unset_assessment.coverage, CoverageState::Partial);
    assert_eq!(
        unset_assessment.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    assert!(
        !unset_assessment
            .coverage_reasons
            .contains(&CoverageReason::UnconfirmedRoster)
    );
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
        check.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(check.blocking_settings(), [EXCLUDED_DEVICE_NAMES.key]);
    assert!(check.collection().coverage.complete_for_connection());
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
    assert_eq!(none_assessment.coverage, CoverageState::Complete);
    assert!(none_assessment.coverage_reasons.is_empty());
    let check_none = rules::result(
        WORKSPACE,
        TENANT_ID,
        &inputs_excludable,
        &none_assessment,
        &none_settings,
        observed_at,
    );
    assert!(check_none.collection().coverage.reasons().is_empty());
    assert!(check_none.blocking_settings().is_empty());
    assert_eq!(
        verify_portable(&check_none).outcome,
        ContractOutcome::Failed
    );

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
    assert_eq!(
        verify_portable(&check_excl).outcome,
        ContractOutcome::Passed
    );

    // Unexcludable failing computer (only entra_device_id, no hostname/serial) fails immediately even with State::Unset.
    let inputs_unexcludable = Inputs {
        observed_at,
        roster: Some(recorded_roster(vec![good_device, bad_unexcludable], true)),
        machines: vec![good_machine],
        machines_error: None,
        missing_permissions: Vec::new(),
    };
    let unexcl_assessment = assess(
        &inputs_unexcludable,
        &Settings::from_test_settings(&unset_settings).unwrap(),
    );
    assert_eq!(unexcl_assessment.outcome, Outcome::Failed);
    assert_eq!(unexcl_assessment.coverage, CoverageState::Complete);
    assert!(unexcl_assessment.coverage_reasons.is_empty());
    assert!(unexcl_assessment.missing_parameters.is_empty());
    let check_unexcl = rules::result(
        WORKSPACE,
        TENANT_ID,
        &inputs_unexcludable,
        &unexcl_assessment,
        &unset_settings,
        observed_at,
    );
    assert!(check_unexcl.collection().coverage.reasons().is_empty());
    assert!(check_unexcl.blocking_settings().is_empty());
    assert_eq!(
        verify_portable(&check_unexcl).outcome,
        ContractOutcome::Failed
    );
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
    assert_eq!(
        collected.receipt.assessment.coverage,
        CoverageState::Unknown
    );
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
    // Page-2 HTTP 404 via @odata.nextLink -> PaginationGap (not NoMachinesInRetention) with
    // Partial coverage.
    let fake = FakeDefender::start().await;
    let missing_page2 = "/api/machines?$top=10000&$skiptoken=page-2";
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::ok(machines_page(
            vec![machine(
                MDE_ONBOARDED_AAD,
                Some("win-aad-01.corp.example"),
                Some(AAD_ONBOARDED),
                "Windows11",
                "Onboarded",
                "Active",
                Some(1),
            )],
            Some(fake.link(missing_page2)),
        ))],
    );
    fake.remove(missing_page2);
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
    assert_eq!(
        collected.receipt.assessment.coverage,
        CoverageState::Partial
    );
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

    let form = fake.token_form_for_scope(DEFENDER_SCOPE).unwrap();
    assert_eq!(form.get("scope").map(String::as_str), Some(DEFENDER_SCOPE));
    assert!(fake.token_form_for_scope(GRAPH_SCOPE).is_some());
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
    let ec_run = observe(
        &ec_config,
        Some(healthy_roster()),
        &default_settings(),
        deadline(),
    )
    .await;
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
            exposure_level: None,
            device_value: None,
            machine_tags: Vec::new(),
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
    // 1. Mutating settings without re-addressing fails the SHA-256 content-address check.
    let mut tampered = portable::export(WORKSPACE, &check).unwrap();
    tampered.record["settings"][0]["value"]["days"] = json!(30);
    assert!(tampered.replay_judged([RULE], &[JUDGE]).is_err());

    // 2. Re-addressing check_id passes the SHA-256 check, proving judge_machines itself rejects
    //    the semantic mismatch (days = 30 judges Passed, contradicting recorded Failed); aligning
    //    outcome to Passed confirms every structural check passed and only the judge rejected it.
    readdress_bundle(&mut tampered);
    assert!(tampered.replay_judged([RULE], &[JUDGE]).is_err());
    tampered.record["outcome"] = json!("passed");
    readdress_bundle(&mut tampered);
    assert_eq!(
        tampered.replay_judged([RULE], &[JUDGE]).unwrap().outcome,
        ContractOutcome::Passed
    );

    let judged_value = serde_json::to_value(JudgedInputs::of(&stale_inputs, &assessment)).unwrap();
    let widened_settings = settings_with(Some(30), Some(&["exempt.corp.example"]));
    assert_eq!(
        (JUDGE.judge)(&portable::Judged {
            settings: widened_settings,
            judged: &judged_value,
            finished_at: observed_at,
        }),
        Some(ContractOutcome::Passed)
    );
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
            exposure_level: None,
            device_value: None,
            machine_tags: Vec::new(),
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
    let sec_run = observe(
        &sec_cfg,
        Some(healthy_roster()),
        &default_settings(),
        deadline(),
    )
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
    inspected.push_str(&format!(
        "{dummy_token:?}\n{dummy_client:?}\n{dummy_creds:?}\n"
    ));
    inspected.push_str(&String::from_utf8(sink.0.lock().unwrap().clone()).unwrap());
    inspected.push_str(&serde_json::to_string(&sec_run.receipt).unwrap());
    inspected.push_str(&serde_json::to_string(&cert_run.receipt).unwrap());
    for result in sec_run
        .check_results(WORKSPACE, TENANT_ID)
        .iter()
        .chain(cert_run.check_results(WORKSPACE, TENANT_ID).iter())
    {
        inspected.push_str(
            &serde_json::to_string(&portable::export(WORKSPACE, result).unwrap()).unwrap(),
        );
    }
    assert!(
        !inspected.contains("synthetic-snmp-secret-never-stored"),
        "SNMP authentication parameter must be discarded at the wire boundary"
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

#[test]
fn hostname_fallback_never_steals_machine_from_excluded_or_ambiguous_roster_device() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    let recent = Some(observed_at - ChronoDuration::hours(1));

    // Case A (excluded device protection): d1 is excluded by serial number and owns m1 via AAD_1.
    // Hostname-only sibling d2 sharing the same hostname must NOT steal m1 -> Failed (not Passed).
    let excluded_inputs = Inputs {
        observed_at,
        roster: Some(recorded_roster(
            vec![
                roster_device(
                    "d1-excluded",
                    Some("kiosk.corp.example"),
                    Some("SN-EXEMPT"),
                    Some(AAD_ONBOARDED),
                    Platform::Windows,
                ),
                roster_device(
                    "d2-unprotected",
                    Some("kiosk.corp.example"),
                    None,
                    None,
                    Platform::Windows,
                ),
            ],
            true,
        )),
        machines: vec![Machine {
            id: "m1-kiosk".to_owned(),
            computer_dns_name: Some("kiosk.corp.example".to_owned()),
            aad_device_id: Some(AAD_ONBOARDED.to_owned()),
            os_platform: Some("Windows11".to_owned()),
            version: None,
            onboarding_status: Some("Onboarded".to_owned()),
            health_status: Some("Active".to_owned()),
            last_seen: recent,
            exposure_level: None,
            device_value: None,
            machine_tags: Vec::new(),
        }],
        machines_error: None,
        missing_permissions: Vec::new(),
    };
    let excl_settings = Settings {
        max_days_since_last_seen: 7,
        excluded_device_names: Some(vec!["SN-EXEMPT".to_owned()]),
    };
    let excluded_assessment = assess(&excluded_inputs, &excl_settings);
    assert_eq!(excluded_assessment.outcome, Outcome::Failed);
    let excl_by_id: BTreeMap<&str, Standing> = excluded_assessment
        .computers
        .iter()
        .map(|item| (item.device_id.as_str(), item.standing))
        .collect();
    assert_eq!(excl_by_id["d1-excluded"], Standing::Excluded);
    assert_eq!(excl_by_id["d2-unprotected"], Standing::Unmatched);

    // Case B (ambiguous device protection): d1 matches [m1, m2] ambiguously via AAD_1.
    // Sibling d2 with entra_device_id = None sharing m1's hostname must NOT steal m1 -> Failed
    // (not InsufficientEvidence).
    let ambiguous_inputs = Inputs {
        observed_at,
        roster: Some(recorded_roster(
            vec![
                roster_device(
                    "d1-ambiguous",
                    Some("shared.corp.example"),
                    Some("SN-1"),
                    Some(AAD_ONBOARDED),
                    Platform::Windows,
                ),
                roster_device(
                    "d2-sibling",
                    Some("shared.corp.example"),
                    None,
                    None,
                    Platform::Windows,
                ),
            ],
            true,
        )),
        machines: vec![
            Machine {
                id: "m1-shared".to_owned(),
                computer_dns_name: Some("shared.corp.example".to_owned()),
                aad_device_id: Some(AAD_ONBOARDED.to_owned()),
                os_platform: Some("Windows11".to_owned()),
                version: None,
                onboarding_status: Some("Onboarded".to_owned()),
                health_status: Some("Active".to_owned()),
                last_seen: recent,
                exposure_level: None,
                device_value: None,
                machine_tags: Vec::new(),
            },
            Machine {
                id: "m2-dup-aad".to_owned(),
                computer_dns_name: Some("old.corp.example".to_owned()),
                aad_device_id: Some(AAD_ONBOARDED.to_owned()),
                os_platform: Some("Windows11".to_owned()),
                version: None,
                onboarding_status: Some("Onboarded".to_owned()),
                health_status: Some("Active".to_owned()),
                last_seen: recent,
                exposure_level: None,
                device_value: None,
                machine_tags: Vec::new(),
            },
        ],
        machines_error: None,
        missing_permissions: Vec::new(),
    };
    let confirmed_none = Settings {
        max_days_since_last_seen: 7,
        excluded_device_names: Some(Vec::new()),
    };
    let amb_assessment = assess(&ambiguous_inputs, &confirmed_none);
    assert_eq!(amb_assessment.outcome, Outcome::Failed);
    let amb_by_id: BTreeMap<&str, Standing> = amb_assessment
        .computers
        .iter()
        .map(|item| (item.device_id.as_str(), item.standing))
        .collect();
    assert_eq!(amb_by_id["d1-ambiguous"], Standing::Ambiguous);
    assert_eq!(amb_by_id["d2-sibling"], Standing::Unmatched);

    // Case C (Platform::Other & non-computer protection): hostname-only siblings cannot steal
    // machines whose Entra device ID belongs to an Other or iOS device on the roster.
    let other_ios_inputs = Inputs {
        observed_at,
        roster: Some(recorded_roster(
            vec![
                roster_device(
                    "d-other",
                    Some("other.corp.example"),
                    None,
                    Some(AAD_ONBOARDED),
                    Platform::Other,
                ),
                roster_device(
                    "d-ios",
                    Some("ios.corp.example"),
                    None,
                    Some(AAD_STALE),
                    Platform::Ios,
                ),
                roster_device(
                    "d-win-1",
                    Some("other.corp.example"),
                    None,
                    None,
                    Platform::Windows,
                ),
                roster_device(
                    "d-win-2",
                    Some("ios.corp.example"),
                    None,
                    None,
                    Platform::Windows,
                ),
            ],
            true,
        )),
        machines: vec![
            Machine {
                id: "m-other".to_owned(),
                computer_dns_name: Some("other.corp.example".to_owned()),
                aad_device_id: Some(AAD_ONBOARDED.to_owned()),
                os_platform: Some("Windows11".to_owned()),
                version: None,
                onboarding_status: Some("Onboarded".to_owned()),
                health_status: Some("Active".to_owned()),
                last_seen: recent,
                exposure_level: None,
                device_value: None,
                machine_tags: Vec::new(),
            },
            Machine {
                id: "m-ios".to_owned(),
                computer_dns_name: Some("ios.corp.example".to_owned()),
                aad_device_id: Some(AAD_STALE.to_owned()),
                os_platform: Some("iOS".to_owned()),
                version: None,
                onboarding_status: Some("Onboarded".to_owned()),
                health_status: Some("Active".to_owned()),
                last_seen: recent,
                exposure_level: None,
                device_value: None,
                machine_tags: Vec::new(),
            },
        ],
        machines_error: None,
        missing_permissions: Vec::new(),
    };
    let other_ios_assessment = assess(&other_ios_inputs, &confirmed_none);
    assert_eq!(other_ios_assessment.outcome, Outcome::Failed);
    let other_by_id: BTreeMap<&str, Standing> = other_ios_assessment
        .computers
        .iter()
        .map(|item| (item.device_id.as_str(), item.standing))
        .collect();
    assert_eq!(other_by_id["d-win-1"], Standing::Unmatched);
    assert_eq!(other_by_id["d-win-2"], Standing::Unmatched);

    // Case D (positive preservation): a hostname-only computer (e.g. Jamf Pro) still matches a
    // Defender machine whose aadDeviceId is NOT owned by any device on the roster.
    let jamf_inputs = Inputs {
        observed_at,
        roster: Some(recorded_roster(
            vec![roster_device(
                "d-jamf",
                Some("jamf-mac.corp.example"),
                Some("SN-JAMF"),
                None,
                Platform::Macos,
            )],
            true,
        )),
        machines: vec![Machine {
            id: "m-jamf".to_owned(),
            computer_dns_name: Some("jamf-mac.corp.example".to_owned()),
            aad_device_id: Some(AAD_ONBOARDED.to_owned()),
            os_platform: Some("macOS".to_owned()),
            version: None,
            onboarding_status: Some("Onboarded".to_owned()),
            health_status: Some("Active".to_owned()),
            last_seen: recent,
            exposure_level: None,
            device_value: None,
            machine_tags: Vec::new(),
        }],
        machines_error: None,
        missing_permissions: Vec::new(),
    };
    let jamf_assessment = assess(&jamf_inputs, &confirmed_none);
    assert_eq!(jamf_assessment.outcome, Outcome::Passed);
    assert_eq!(jamf_assessment.computers[0].standing, Standing::Onboarded);
    assert_eq!(
        jamf_assessment.computers[0].matched_by,
        Some(MatchedBy::Hostname)
    );
}

#[tokio::test]
async fn next_link_rejects_fragments_different_port_userinfo_http_downgrade_and_blank_machine_id() {
    // 1. HTTPS -> HTTP downgrade rejected by resolve_next_link.
    let https_origin = Url::parse(API_ORIGIN).unwrap();
    let mut seen = BTreeSet::from([format!("{API_ORIGIN}/api/machines?$top=10000")]);
    assert_eq!(
        resolve_next_link(
            &https_origin,
            &mut seen,
            "http://api.security.microsoft.com/api/machines?$top=10000&$skiptoken=p2",
        ),
        None
    );

    // 2. Fragment loop on page 1 (`#1`) fails immediately on attempt 1 (hits == 1) with
    //    PaginationGap rather than looping until deadline.
    let fake = FakeDefender::start().await;
    let frag_page1 = format!("{}#1", fake.link("/api/machines?$top=10000"));
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::ok(machines_page(
            vec![machine(
                MDE_ONBOARDED_AAD,
                Some("win-aad-01.corp.example"),
                Some(AAD_ONBOARDED),
                "Windows11",
                "Onboarded",
                "Active",
                Some(1),
            )],
            Some(frag_page1),
        ))],
    );
    let (_dir, secret) = secret_file();
    let config = secret_config(&fake, secret.clone());
    let frag_run = observe(
        &config,
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;
    assert_eq!(
        frag_run.receipt.inputs.machines_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(fake.hits("/api/machines?$top=10000"), 1);

    // 3. Fragment cycle across page 2 (`p2#1` -> `p2#2`) stops after fetching page 2 once.
    let fake = FakeDefender::start().await;
    let p2_path = "/api/machines?$top=10000&$skiptoken=frag-p2";
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::ok(machines_page(
            vec![machine(
                MDE_ONBOARDED_AAD,
                Some("win-aad-01.corp.example"),
                Some(AAD_ONBOARDED),
                "Windows11",
                "Onboarded",
                "Active",
                Some(1),
            )],
            Some(format!("{}#1", fake.link(p2_path))),
        ))],
    );
    fake.set(
        p2_path,
        vec![Page::ok(machines_page(
            vec![machine(
                MDE_ONBOARDED_HOST,
                Some("mac-host-02.corp.example"),
                None,
                "macOS",
                "Onboarded",
                "Active",
                Some(1),
            )],
            Some(format!("{}#2", fake.link(p2_path))),
        ))],
    );
    let config = secret_config(&fake, secret.clone());
    let frag_p2 = observe(
        &config,
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;
    assert_eq!(
        frag_p2.receipt.inputs.machines_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(fake.hits(p2_path), 1);

    // 4. Same-host different-port and same-host userinfo next links are rejected as PaginationGap.
    let fake = FakeDefender::start().await;
    let host = fake.origin.host_str().unwrap();
    let port = fake.origin.port().unwrap();
    let other_port = if port == u16::MAX { port - 1 } else { port + 1 };
    for bad_link in [
        format!("http://{host}:{other_port}/api/machines?$top=10000&$skiptoken=2"),
        format!("http://user@{host}:{port}/api/machines?$top=10000&$skiptoken=2"),
        format!("http://user:pass@{host}:{port}/api/machines?$top=10000&$skiptoken=2"),
    ] {
        fake.set(
            "/api/machines?$top=10000",
            vec![Page::ok(machines_page(
                vec![machine(
                    MDE_ONBOARDED_AAD,
                    Some("win-aad-01.corp.example"),
                    Some(AAD_ONBOARDED),
                    "Windows11",
                    "Onboarded",
                    "Active",
                    Some(1),
                )],
                Some(bad_link.clone()),
            ))],
        );
        let config = secret_config(&fake, secret.clone());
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
            "{bad_link}"
        );
    }

    // 5. Blank machine.id on page 1 -> InvalidResponse; blank machine.id on page 2 -> PaginationGap.
    let fake = FakeDefender::start().await;
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::ok(machines_page(
            vec![machine(
                "   ",
                Some("win-aad-01.corp.example"),
                Some(AAD_ONBOARDED),
                "Windows11",
                "Onboarded",
                "Active",
                Some(1),
            )],
            None,
        ))],
    );
    let config = secret_config(&fake, secret.clone());
    let blank_p1 = observe(
        &config,
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;
    assert_eq!(
        blank_p1.receipt.inputs.machines_error,
        Some(SourceError::InvalidResponse)
    );
    assert!(blank_p1.receipt.inputs.machines.is_empty());
    assert_eq!(blank_p1.receipt.assessment.coverage, CoverageState::Unknown);
    assert_eq!(
        blank_p1.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    let fake = FakeDefender::start().await;
    let blank_p2_path = "/api/machines?$top=10000&$skiptoken=blank-id";
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::ok(machines_page(
            vec![machine(
                MDE_ONBOARDED_AAD,
                Some("win-aad-01.corp.example"),
                Some(AAD_ONBOARDED),
                "Windows11",
                "Onboarded",
                "Active",
                Some(1),
            )],
            Some(fake.link(blank_p2_path)),
        ))],
    );
    fake.set(
        blank_p2_path,
        vec![Page::ok(machines_page(
            vec![machine(
                "",
                Some("mac-host-02.corp.example"),
                None,
                "macOS",
                "Onboarded",
                "Active",
                Some(1),
            )],
            None,
        ))],
    );
    let config = secret_config(&fake, secret);
    let blank_p2 = observe(
        &config,
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;
    assert_eq!(
        blank_p2.receipt.inputs.machines_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(blank_p2.receipt.inputs.machines.len(), 1);
    assert_eq!(blank_p2.receipt.assessment.coverage, CoverageState::Partial);
    assert_eq!(
        blank_p2.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn http_200_empty_fails_unlike_404_onboarding_casing_blank_token_and_retry_after() {
    let (_dir, secret) = secret_file();

    // 1. HTTP 200 {"value": []} is a clean empty listing -> Failed against non-empty roster
    //    (unlike HTTP 404 which stays InsufficientEvidence).
    let fake = FakeDefender::start().await;
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::ok(machines_page(Vec::new(), None))],
    );
    let config = secret_config(&fake, secret.clone());
    let empty_ok = observe(
        &config,
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;
    assert_eq!(empty_ok.receipt.inputs.machines_error, None);
    assert_eq!(empty_ok.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(
        empty_ok.receipt.assessment.coverage,
        CoverageState::Complete
    );
    assert_eq!(empty_ok.receipt.assessment.unmatched, 2);
    assert_eq!(
        verify_portable(&check_from(&empty_ok)).outcome,
        ContractOutcome::Failed
    );

    // 2. onboardingStatus case folding, blank, None, and unrecognized values.
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    let recent = Some(observed_at - ChronoDuration::hours(1));
    let confirmed_none = Settings {
        max_days_since_last_seen: 7,
        excluded_device_names: Some(Vec::new()),
    };
    for (status, expected_standing, expected_outcome) in [
        (Some("onboarded"), Standing::Onboarded, Outcome::Passed),
        (Some("  ONBOARDED  "), Standing::Onboarded, Outcome::Passed),
        (
            Some("canbeonboarded"),
            Standing::NotOnboarded,
            Outcome::Failed,
        ),
        (Some("unsupported"), Standing::NotOnboarded, Outcome::Failed),
        (
            Some(""),
            Standing::OnboardingUnknown,
            Outcome::InsufficientEvidence,
        ),
        (
            Some("   "),
            Standing::OnboardingUnknown,
            Outcome::InsufficientEvidence,
        ),
        (
            None,
            Standing::OnboardingUnknown,
            Outcome::InsufficientEvidence,
        ),
        (
            Some("Pending"),
            Standing::OnboardingUnknown,
            Outcome::InsufficientEvidence,
        ),
    ] {
        let inputs = Inputs {
            observed_at,
            roster: Some(recorded_roster(
                vec![roster_device(
                    "d1",
                    Some("pc.corp.example"),
                    None,
                    Some(AAD_ONBOARDED),
                    Platform::Windows,
                )],
                true,
            )),
            machines: vec![Machine {
                id: "m1".to_owned(),
                computer_dns_name: Some("pc.corp.example".to_owned()),
                aad_device_id: Some(AAD_ONBOARDED.to_owned()),
                os_platform: Some("Windows11".to_owned()),
                version: None,
                onboarding_status: status.map(str::to_owned),
                health_status: Some("Active".to_owned()),
                last_seen: recent,
                exposure_level: None,
                device_value: None,
                machine_tags: Vec::new(),
            }],
            machines_error: None,
            missing_permissions: Vec::new(),
        };
        let assessment = assess(&inputs, &confirmed_none);
        assert_eq!(
            assessment.computers[0].standing, expected_standing,
            "{status:?}"
        );
        assert_eq!(assessment.outcome, expected_outcome, "{status:?}");
    }

    // 3. Token endpoint returning 200 with blank access_token -> TokenUnavailable (Degraded).
    let fake = FakeDefender::start().await;
    fake.set_token_behavior(TokenBehavior::Sequence(vec![Page::ok(json!({
        "token_type": "Bearer",
        "expires_in": 3599,
        "access_token": "   ",
    }))]));
    let blank_token = observe(
        &secret_config(&fake, secret.clone()),
        Some(healthy_roster()),
        &default_settings(),
        deadline(),
    )
    .await;
    assert_eq!(blank_token.failure, Some(Failure::TokenUnavailable));
    assert_eq!(blank_token.health.state, HealthState::Degraded);
    assert_eq!(
        blank_token.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );

    // 4. Retry-After exceeding remaining deadline stops immediately on attempt 1 with RateLimited.
    let fake = FakeDefender::start().await;
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS).header("Retry-After", "3600")],
    );
    let short_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let too_long = observe(
        &secret_config(&fake, secret),
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        short_deadline,
    )
    .await;
    assert_eq!(fake.hits("/api/machines?$top=10000"), 1);
    assert_eq!(
        too_long.receipt.inputs.machines_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(
        too_long.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
}

#[test]
fn zero_in_scope_complete_rosters_verify_portably() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    let cases = [
        (
            "empty roster",
            Vec::new(),
            confirmed_no_exclusions_settings(),
        ),
        (
            "mobile only",
            vec![roster_device(
                DEV_PHONE,
                Some("iphone-08"),
                Some("SN-PHONE"),
                None,
                Platform::Ios,
            )],
            confirmed_no_exclusions_settings(),
        ),
        (
            "all excluded",
            vec![
                roster_device(
                    "d1",
                    Some("kiosk-1.corp.example"),
                    Some("SN-1"),
                    None,
                    Platform::Windows,
                ),
                roster_device(
                    "d2",
                    Some("kiosk-2.corp.example"),
                    Some("SN-2"),
                    None,
                    Platform::Macos,
                ),
            ],
            settings_with(None, Some(&["kiosk-1.corp.example", "SN-2"])),
        ),
    ];

    for (label, devices, test_settings) in cases {
        let inputs = Inputs {
            observed_at,
            roster: Some(recorded_roster(devices, true)),
            machines: Vec::new(),
            machines_error: None,
            missing_permissions: Vec::new(),
        };
        let settings = Settings::from_test_settings(&test_settings).unwrap();
        let assessment = assess(&inputs, &settings);
        assert_eq!(assessment.in_scope, 0, "{label}");
        assert_eq!(assessment.outcome, Outcome::InsufficientEvidence, "{label}");
        assert_eq!(assessment.coverage, CoverageState::Complete, "{label}");
        let check = rules::result(
            WORKSPACE,
            TENANT_ID,
            &inputs,
            &assessment,
            &test_settings,
            observed_at,
        );
        assert_eq!(
            verify_portable(&check).outcome,
            ContractOutcome::InsufficientEvidence,
            "{label}"
        );
    }
}

#[test]
fn receipt_replay_detects_settings_regression_from_decided_to_undecided() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();

    // 1. Failing run with State::None -> clearing exclusions to State::Unset makes replay
    //    InsufficientEvidence.
    let failing_inputs = Inputs {
        observed_at,
        roster: Some(recorded_roster(
            vec![roster_device(
                "d1",
                Some("kiosk.corp.example"),
                Some("SN-1"),
                None,
                Platform::Windows,
            )],
            true,
        )),
        machines: Vec::new(),
        machines_error: None,
        missing_permissions: Vec::new(),
    };
    let receipt = Receipt::new(
        failing_inputs,
        Settings {
            max_days_since_last_seen: 7,
            excluded_device_names: Some(Vec::new()),
        },
    );
    assert_eq!(receipt.assessment.outcome, Outcome::Failed);
    let unset = Settings::from_test_settings(&default_settings()).unwrap();
    assert_eq!(
        receipt.replay(&unset).outcome,
        Outcome::InsufficientEvidence
    );

    // 2. Passing run with max_days = 30 and State::Unset (10-day-old excludable machine) ->
    //    tightening max_days to 7 with State::Unset makes replay InsufficientEvidence.
    let stale_after_tighten = Inputs {
        observed_at,
        roster: Some(recorded_roster(
            vec![roster_device(
                "d1",
                Some("laptop.corp.example"),
                Some("SN-1"),
                Some(AAD_ONBOARDED),
                Platform::Windows,
            )],
            true,
        )),
        machines: vec![Machine {
            id: "m1".to_owned(),
            computer_dns_name: Some("laptop.corp.example".to_owned()),
            aad_device_id: Some(AAD_ONBOARDED.to_owned()),
            os_platform: Some("Windows11".to_owned()),
            version: None,
            onboarding_status: Some("Onboarded".to_owned()),
            health_status: Some("Active".to_owned()),
            last_seen: Some(observed_at - ChronoDuration::days(10)),
            exposure_level: None,
            device_value: None,
            machine_tags: Vec::new(),
        }],
        machines_error: None,
        missing_permissions: Vec::new(),
    };
    let wide_receipt = Receipt::new(
        stale_after_tighten,
        Settings {
            max_days_since_last_seen: 30,
            excluded_device_names: None,
        },
    );
    assert_eq!(wide_receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(
        wide_receipt.replay(&unset).outcome,
        Outcome::InsufficientEvidence
    );
}

fn defender_filler_machine(index: usize, recent: &str) -> Value {
    json!({
        "id": format!("mde-filler-{index:05}"),
        "computerDnsName": format!("filler-{index:05}.corp.example"),
        "aadDeviceId": null,
        "osPlatform": "Windows11",
        "version": "23H2",
        "onboardingStatus": "Onboarded",
        "healthStatus": "Active",
        "lastSeen": recent,
    })
}

fn defender_onboarded_aad() -> Value {
    machine(
        MDE_ONBOARDED_AAD,
        Some("win-aad-01.corp.example"),
        Some(AAD_ONBOARDED),
        "Windows11",
        "Onboarded",
        "Active",
        Some(1),
    )
}

fn defender_onboarded_host() -> Value {
    machine(
        MDE_ONBOARDED_HOST,
        Some("mac-host-02.corp.example"),
        None,
        "macOS",
        "Onboarded",
        "Active",
        Some(2),
    )
}

fn exact_full_page_defender_fleet() -> Vec<Value> {
    let recent = (Utc::now() - ChronoDuration::hours(1)).to_rfc3339();
    let mut fleet = Vec::with_capacity(PAGE_SIZE);
    fleet.push(defender_onboarded_aad());
    for index in 1..(PAGE_SIZE - 1) {
        fleet.push(defender_filler_machine(index, &recent));
    }
    fleet.push(defender_onboarded_host());
    assert_eq!(fleet.len(), PAGE_SIZE);
    fleet
}

#[tokio::test]
async fn top_and_skip_pagination_reads_fleet_larger_than_one_page() {
    let (_dir, secret) = secret_file();
    let recent = (Utc::now() - ChronoDuration::hours(1)).to_rfc3339();
    // 2 * PAGE_SIZE + 1 = 20,001 machines across 3 $top/$skip pages with no @odata.nextLink:
    // managed computers on pages 1 and 3 are both found -> Complete + Passed.
    let mut multipage_fleet = Vec::with_capacity(PAGE_SIZE * 2 + 1);
    multipage_fleet.push(defender_onboarded_aad());
    for index in 1..(PAGE_SIZE * 2) {
        multipage_fleet.push(defender_filler_machine(index, &recent));
    }
    multipage_fleet.push(defender_onboarded_host());
    assert_eq!(multipage_fleet.len(), PAGE_SIZE * 2 + 1);

    let fake = FakeDefender::start().await;
    fake.set_fleet(multipage_fleet);
    let config = secret_config(&fake, secret);
    let multipage = observe(
        &config,
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;
    assert_eq!(fake.hits(&format!("/api/machines?$top={PAGE_SIZE}")), 1);
    assert_eq!(
        fake.hits(&format!("/api/machines?$top={PAGE_SIZE}&$skip={PAGE_SIZE}")),
        1
    );
    assert_eq!(
        fake.hits(&format!(
            "/api/machines?$top={PAGE_SIZE}&$skip={}",
            PAGE_SIZE * 2
        )),
        1
    );
    assert_eq!(
        fake.hits(&format!(
            "/api/machines?$top={PAGE_SIZE}&$skip={}",
            PAGE_SIZE * 3
        )),
        0
    );
    assert_eq!(multipage.receipt.inputs.machines_error, None);
    assert_eq!(multipage.receipt.inputs.machines.len(), PAGE_SIZE * 2 + 1);
    assert_eq!(
        multipage.receipt.assessment.coverage,
        CoverageState::Complete
    );
    assert_eq!(multipage.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(multipage.health.state, HealthState::Verified);
    assert_eq!(
        verify_portable(&check_from(&multipage)).outcome,
        ContractOutcome::Passed
    );
}

#[tokio::test]
async fn top_and_skip_pagination_reads_fleet_of_exactly_one_full_page() {
    let (_dir, secret) = secret_file();
    let exact_page_fleet = exact_full_page_defender_fleet();

    // Fleet of exactly PAGE_SIZE = 10,000 machines with no @odata.nextLink: client must probe
    // page 2 ($skip=10000), receive an empty page (< PAGE_SIZE), and then record Complete + Passed.
    let exact_fake = FakeDefender::start().await;
    exact_fake.set_fleet(exact_page_fleet);
    let config = secret_config(&exact_fake, secret);
    let exact = observe(
        &config,
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;
    assert_eq!(
        exact_fake.hits(&format!("/api/machines?$top={PAGE_SIZE}")),
        1
    );
    assert_eq!(
        exact_fake.hits(&format!("/api/machines?$top={PAGE_SIZE}&$skip={PAGE_SIZE}")),
        1
    );
    assert_eq!(
        exact_fake.hits(&format!(
            "/api/machines?$top={PAGE_SIZE}&$skip={}",
            PAGE_SIZE * 2
        )),
        0
    );
    assert_eq!(exact.receipt.inputs.machines_error, None);
    assert_eq!(exact.receipt.inputs.machines.len(), PAGE_SIZE);
    assert_eq!(exact.receipt.assessment.coverage, CoverageState::Complete);
    assert_eq!(exact.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(exact.health.state, HealthState::Verified);
    assert_eq!(
        verify_portable(&check_from(&exact)).outcome,
        ContractOutcome::Passed
    );
}

#[tokio::test]
async fn top_and_skip_pagination_fails_closed_on_later_page_errors_and_full_next_link_page() {
    let (_dir, secret) = secret_file();
    let exact_page_fleet = exact_full_page_defender_fleet();

    // Failure on page 2 after a full page (even though both roster computers already appeared
    // on page 1): HTTP 500, HTTP 404, and malformed JSON each fail closed as PaginationGap;
    // persistent HTTP 429 fails closed as RateLimited. Never Complete, never Passed/Failed.
    let page2_path = format!("/api/machines?$top={PAGE_SIZE}&$skip={PAGE_SIZE}");
    for (label, page, expected_error, expected_reason) in [
        (
            "http_500",
            Page::status(StatusCode::INTERNAL_SERVER_ERROR),
            SourceError::PaginationGap,
            CoverageReason::PaginationGap,
        ),
        (
            "http_404",
            Page::status(StatusCode::NOT_FOUND),
            SourceError::PaginationGap,
            CoverageReason::PaginationGap,
        ),
        (
            "malformed_json",
            Page::ok(json!({ "unexpected": true })),
            SourceError::PaginationGap,
            CoverageReason::PaginationGap,
        ),
        (
            "http_429",
            Page::status(StatusCode::TOO_MANY_REQUESTS),
            SourceError::RateLimited,
            CoverageReason::RateLimit,
        ),
    ] {
        let broken = FakeDefender::start().await;
        broken.set_fleet(exact_page_fleet.clone());
        broken.set(&page2_path, vec![page]);
        let config = secret_config(&broken, secret.clone());
        let collected = observe(
            &config,
            Some(healthy_roster()),
            &confirmed_no_exclusions_settings(),
            deadline(),
        )
        .await;
        assert_eq!(
            collected.receipt.inputs.machines_error,
            Some(expected_error),
            "{label}"
        );
        assert_eq!(
            collected.receipt.inputs.machines.len(),
            PAGE_SIZE,
            "{label}"
        );
        assert_eq!(
            collected.receipt.assessment.coverage,
            CoverageState::Partial,
            "{label}"
        );
        assert_eq!(
            collected.receipt.assessment.coverage_reasons,
            vec![expected_reason],
            "{label}"
        );
        assert_eq!(
            collected.receipt.assessment.outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
        assert_eq!(collected.health.state, HealthState::Degraded, "{label}");
        assert_eq!(collected.health.reason, Some(expected_reason), "{label}");
        assert_eq!(
            verify_portable(&check_from(&collected)).outcome,
            ContractOutcome::InsufficientEvidence,
            "{label}"
        );
    }

    // Full page reached via @odata.nextLink with no further @odata.nextLink fails closed as
    // PaginationGap rather than assuming completion.
    let next_link_full = FakeDefender::start().await;
    let next_p2 = format!("/api/machines?$top={PAGE_SIZE}&$skiptoken=full-p2");
    next_link_full.set(
        &format!("/api/machines?$top={PAGE_SIZE}"),
        vec![Page::ok(machines_page(
            vec![defender_onboarded_aad()],
            Some(next_link_full.link(&next_p2)),
        ))],
    );
    next_link_full.set(
        &next_p2,
        vec![Page::ok(machines_page(exact_page_fleet, None))],
    );
    let config = secret_config(&next_link_full, secret);
    let truncated_next_link = observe(
        &config,
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;
    assert_eq!(
        truncated_next_link.receipt.inputs.machines_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        truncated_next_link.receipt.assessment.coverage,
        CoverageState::Partial
    );
    assert_eq!(
        truncated_next_link.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn unset_exclusions_on_excludable_failure_records_setting_not_set_and_keeps_run_complete() {
    let fake = FakeDefender::start().await;
    fake.set(
        &format!("/api/machines?$top={PAGE_SIZE}"),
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
                    Some(10),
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
        &default_settings(),
        deadline(),
    )
    .await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.health.reason, None);
    let assessment = &collected.receipt.assessment;
    assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(assessment.coverage, CoverageState::Partial);
    assert_eq!(
        assessment.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    assert!(
        !assessment
            .coverage_reasons
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    assert_eq!(
        assessment.missing_parameters,
        vec![EXCLUDED_DEVICE_NAMES_PARAMETER_NAME.to_owned()]
    );
    let check = check_from(&collected);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(check.blocking_settings(), [EXCLUDED_DEVICE_NAMES.key]);
    assert!(check.collection().coverage.complete_for_connection());
    assert!(super::run_complete(
        &collected,
        std::slice::from_ref(&check)
    ));
    assert!(super::run_complete(
        &collected,
        &collected.check_results(WORKSPACE, TENANT_ID)
    ));
    assert_eq!(
        verify_portable(&check).outcome,
        ContractOutcome::InsufficientEvidence
    );

    // Missing device roster is a real coverage gap, not SettingNotSet, and marks the run
    // incomplete.
    let missing_roster = observe(&config, None, &default_settings(), deadline()).await;
    let missing_check = check_from(&missing_roster);
    assert_eq!(
        missing_check.collection().coverage.reasons(),
        [CoverageReason::SourceUnavailable]
    );
    assert!(missing_check.blocking_settings().is_empty());
    assert!(
        !missing_check
            .collection()
            .coverage
            .complete_for_connection()
    );
    assert!(!super::run_complete(
        &missing_roster,
        std::slice::from_ref(&missing_check)
    ));
}

#[tokio::test]
async fn multi_mdm_incomplete_roster_names_only_incomplete_source_and_legacy_single_receipt_replays()
 {
    let now = Utc::now();
    let fake = FakeDefender::start().await;
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::ok(machines_page(
            vec![machine(
                "mde-legacy-1",
                Some("legacy-mac.corp.example"),
                None,
                "macOS",
                "Onboarded",
                "Active",
                Some(1),
            )],
            None,
        ))],
    );
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(
        WORKSPACE,
        TENANT_ID,
        CLIENT_ID,
        fake.origin.clone(),
        fake.origin.clone(),
        FixtureCredentials::ClientSecret(secret_path),
    );
    let settings = confirmed_no_exclusions_settings();

    // Multi-MDM incomplete subset: assessment.roster_source names ONLY Kandji (Iru) while the
    // CheckResult observation names Kandji (Iru) and all active contributing MDMs.
    let multi_incomplete = crate::device_roster::Recorded {
        provider: crate::connector_contract::Provider::Intune,
        providers: vec![
            crate::connector_contract::Provider::Intune,
            crate::connector_contract::Provider::Kandji,
        ],
        incomplete_providers: vec![crate::connector_contract::Provider::Kandji],
        roster: crate::device_roster::Roster {
            as_of: now - ChronoDuration::minutes(10),
            complete: false,
            devices: Vec::new(),
        },
    };
    let collected = observe(&config, Some(multi_incomplete), &settings, deadline()).await;
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.assessment.roster_source.as_deref(),
        Some("Kandji (Iru)")
    );
    let check = check_from(&collected);
    let detail = check
        .observations()
        .iter()
        .find(|obs| obs.key == "summary")
        .map(|obs| obs.detail.as_str())
        .unwrap();
    assert_eq!(
        detail,
        "The latest device roster from Kandji (Iru) is incomplete (active device connectors: Microsoft Intune, Kandji (Iru)), so endpoint coverage is undecided."
    );

    // Legacy single-MDM JSON receipt (without `providers` / `incompleteProviders`) replays cleanly.
    let single_roster = recorded_roster(
        vec![roster_device(
            "dev-legacy-1",
            Some("legacy-mac.corp.example"),
            Some("SN-LEGACY-01"),
            None,
            Platform::Macos,
        )],
        true,
    );
    let collected_single = observe(&config, Some(single_roster), &settings, deadline()).await;
    let mut legacy_json = serde_json::to_value(&collected_single.receipt).unwrap();
    let roster_obj = legacy_json["inputs"]["roster"].as_object_mut().unwrap();
    assert!(!roster_obj.contains_key("providers"));
    assert!(!roster_obj.contains_key("incompleteProviders"));
    let replayed: Receipt = serde_json::from_value(legacy_json).unwrap();
    let replayed_assessment = replayed.replay(&replayed.settings);
    assert_eq!(replayed_assessment.outcome, Outcome::Passed);
    assert_eq!(
        replayed_assessment.roster_source.as_deref(),
        Some("Rippling")
    );
    assert_eq!(
        replayed.replay_versioned(&replayed.settings),
        Some(replayed_assessment)
    );
}

#[tokio::test]
async fn graph_and_mde_companion_endpoints_honor_headers_pagination_wire_scrubbing_and_audience() {
    let now = Utc::now();
    let recent = (now - ChronoDuration::hours(2)).to_rfc3339();
    let old = (now - ChronoDuration::hours(48)).to_rfc3339();
    let fake = FakeDefender::start().await;
    fake.all_onboarded();

    // 1. Paginated Graph alerts_v2 with Prefer header on every page and free-text stripped.
    let alerts_p1 = "/v1.0/security/alerts_v2?$filter=serviceSource%20eq%20%27microsoftDefenderForEndpoint%27%20and%20status%20ne%20%27resolved%27";
    let alerts_p2 = "/v1.0/security/alerts_v2?$skiptoken=alerts-p2";
    fake.set(
        alerts_p1,
        vec![Page::ok(json!({
            "value": [{
                "id": "alert-001",
                "incidentId": "inc-101",
                "title": "Suspicious PowerShell",
                "serviceSource": "microsoftDefenderForEndpoint",
                "severity": "high",
                "status": "new",
                "createdDateTime": old,
                "lastUpdateDateTime": recent,
                "description": "FREE-TEXT-SECRET-DESCRIPTION-NEVER-STORED",
                "comments": [{"comment": "FREE-TEXT-COMMENT-NEVER-STORED"}],
                "evidence": [{"@odata.type": "#microsoft.graph.security.processEvidence"}]
            }],
            "@odata.nextLink": fake.link(alerts_p2)
        }))],
    );
    fake.set(
        alerts_p2,
        vec![Page::ok(json!({
            "value": [{
                "id": "alert-002",
                "incidentId": "inc-102",
                "title": "Non-MDE alert",
                "serviceSource": "microsoftDefenderForOffice365",
                "severity": "high",
                "status": "new",
                "createdDateTime": old,
                "lastUpdateDateTime": recent
            }]
        }))],
    );

    // 2. Paginated Graph incidents with $expand=alerts, omitted $top, and Prefer header on every page.
    let inc_p1 = "/v1.0/security/incidents?$filter=status%20ne%20%27redirected%27&$expand=alerts";
    let inc_p2 = "/v1.0/security/incidents?$skiptoken=inc-p2";
    fake.set(
        inc_p1,
        vec![Page::ok(json!({
            "value": [{
                "id": "inc-101",
                "displayName": "Endpoint incident",
                "severity": "high",
                "status": "active",
                "assignedTo": null,
                "createdDateTime": old,
                "lastUpdateDateTime": recent,
                "comments": [{"comment": "INCIDENT-COMMENT-NEVER-STORED"}],
                "alerts": [{"serviceSource": "microsoftDefenderForEndpoint"}]
            }],
            "@odata.nextLink": fake.link(inc_p2)
        }))],
    );
    fake.set(
        inc_p2,
        vec![Page::ok(json!({
            "value": [{
                "id": "inc-102",
                "displayName": "Resolved incident",
                "severity": "medium",
                "status": "resolved",
                "assignedTo": "analyst@northwind.example",
                "classification": "truePositive",
                "determination": "malware",
                "createdDateTime": old,
                "lastUpdateDateTime": recent,
                "alerts": [{"serviceSource": "microsoftDefenderForOffice365"}]
            }]
        }))],
    );

    // 3. Paginated SoftwareVulnerabilitiesByMachine using pageSize=50000 and no $top.
    let sw_p1 = format!(
        "/api/machines/SoftwareVulnerabilitiesByMachine?pageSize={VULNERABILITIES_EXPORT_PAGE_SIZE}"
    );
    let sw_p2 = "/api/machines/SoftwareVulnerabilitiesByMachine?$skiptoken=sw-p2";
    fake.set(
        &sw_p1,
        vec![Page::ok(json!({
            "value": [{"id": "sv-1", "deviceId": MDE_ONBOARDED_AAD, "lastSeen": recent}],
            "@odata.nextLink": fake.link(sw_p2)
        }))],
    );
    fake.set(
        sw_p2,
        vec![Page::ok(json!({
            "value": [{"id": "sv-2", "deviceId": MDE_ONBOARDED_HOST, "lastSeen": recent}]
        }))],
    );

    let mut rule_settings = RuleSettings::with_sensor_coverage(confirmed_no_exclusions_settings());
    rule_settings.alerts_triaged = TestSettings::defaults(alerts_triaged::PARAMETERS.parameters)
        .with(
            alerts_triaged::MIN_SEVERITY.key,
            SettingValue::Label {
                label: "high".to_owned(),
            },
        )
        .with(
            alerts_triaged::HIGH_TRIAGE_SLA_HOURS.key,
            SettingValue::Label {
                label: "4".to_owned(),
            },
        )
        .with(
            alerts_triaged::MAX_IN_PROGRESS_HOURS.key,
            SettingValue::Label {
                label: "72".to_owned(),
            },
        );
    rule_settings.asset_discovery = TestSettings::defaults(asset_discovery::PARAMETERS.parameters)
        .with(
            asset_discovery::REQUIRE_AUTHENTICATED_NETWORK_SCANS.key,
            SettingValue::Label {
                label: "true".to_owned(),
            },
        );
    rule_settings.incidents_handled =
        TestSettings::defaults(incidents_handled::PARAMETERS.parameters)
            .with(
                incidents_handled::MIN_INCIDENT_SEVERITY.key,
                SettingValue::Label {
                    label: "high".to_owned(),
                },
            )
            .with(
                incidents_handled::MAX_INITIAL_RESPONSE_HOURS.key,
                SettingValue::Label {
                    label: "4".to_owned(),
                },
            )
            .with(
                incidents_handled::MAX_RESOLUTION_HOURS.key,
                SettingValue::Label {
                    label: "72".to_owned(),
                },
            )
            .with(
                incidents_handled::MDE_ONLY_INCIDENTS.key,
                SettingValue::Label {
                    label: "true".to_owned(),
                },
            );
    rule_settings.edr_telemetry = TestSettings::defaults(edr_telemetry::PARAMETERS.parameters)
        .with(
            edr_telemetry::MAX_LAST_SEEN_STALENESS_HOURS.key,
            SettingValue::Label {
                label: "168".to_owned(),
            },
        )
        .with(
            edr_telemetry::CONFIRM_EDR_LICENSING.key,
            SettingValue::Label {
                label: "true".to_owned(),
            },
        );
    rule_settings.vuln_freshness = TestSettings::defaults(vuln_freshness::PARAMETERS.parameters)
        .with(
            vuln_freshness::MAX_DB_AGE_DAYS.key,
            SettingValue::Days { days: 14 },
        );

    let (_dir, secret) = secret_file();
    let config = secret_config(&fake, secret);
    let collected = observe_all(&config, Some(healthy_roster()), &rule_settings, deadline()).await;

    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.hunting_permission_granted, Some(false));

    // Prefer: include-unknown-enum-members sent on every Graph alerts & incidents page.
    for path in [alerts_p1, alerts_p2, inc_p1, inc_p2] {
        let prefers = fake.prefer_headers(path);
        assert_eq!(
            prefers,
            vec![Some("include-unknown-enum-members".to_owned())],
            "missing Prefer header on {path}"
        );
    }
    assert_eq!(fake.hits(&sw_p1), 1);
    assert_eq!(fake.hits(sw_p2), 1);

    // Every one of the 6 check results exports within 64 KiB and verifies portably under ALL_JUDGES.
    let results = collected.check_results(WORKSPACE, TENANT_ID);
    assert_eq!(results.len(), 6);
    let outcomes: BTreeMap<&str, ContractOutcome> = results
        .iter()
        .map(|check| {
            let bundle = portable::export(WORKSPACE, check).unwrap();
            let bytes = serde_json::to_vec(&bundle).unwrap();
            assert!(bytes.len() <= MAX_BYTES, "export exceeded 64 KiB");
            let expected = digest(&bytes);
            let verified =
                portable::verify_judged(bytes.as_slice(), &expected, ALL_RULES, &ALL_JUDGES)
                    .unwrap();
            (check.collection().rule.id, verified.outcome)
        })
        .collect();

    assert_eq!(outcomes[RULE.id], ContractOutcome::Passed);
    assert_eq!(outcomes[alerts_triaged::RULE.id], ContractOutcome::Failed);
    assert_eq!(outcomes[asset_discovery::RULE.id], ContractOutcome::Passed);
    assert_eq!(
        outcomes[incidents_handled::RULE.id],
        ContractOutcome::Failed
    );
    assert_eq!(outcomes[edr_telemetry::RULE.id], ContractOutcome::Passed);
    assert_eq!(outcomes[vuln_freshness::RULE.id], ContractOutcome::Passed);

    // Wire scrubbing: SNMP secrets and free-text descriptions/comments never appear in the receipt.
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    for forbidden in [
        "synthetic-snmp-secret-never-stored",
        "FREE-TEXT-SECRET-DESCRIPTION-NEVER-STORED",
        "FREE-TEXT-COMMENT-NEVER-STORED",
        "INCIDENT-COMMENT-NEVER-STORED",
    ] {
        assert!(!receipt_json.contains(forbidden), "leaked {forbidden}");
    }

    // SoftwareVulnerabilitiesByMachine pagination counts aggregated across both pages.
    let sw_summary = collected
        .receipt
        .vuln_freshness
        .as_ref()
        .unwrap()
        .inputs
        .software_vulnerabilities
        .as_ref()
        .unwrap();
    assert_eq!(sw_summary.pages_read, 2);
    assert_eq!(sw_summary.record_count, 2);
    assert_eq!(sw_summary.distinct_device_count, 2);
}

#[tokio::test]
async fn graph_token_errors_and_optional_hunting_403_and_preview_404_classify_health_accurately() {
    let (_dir, secret) = secret_file();

    // 1. Optional ThreatHunting.Read.All returns 403 by default in FakeDefender; health stays Verified.
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    let config = secret_config(&fake, secret.clone());
    let run = observe_all(
        &config,
        Some(healthy_roster()),
        &RuleSettings::with_sensor_coverage(confirmed_no_exclusions_settings()),
        deadline(),
    )
    .await;
    assert_eq!(run.health.state, HealthState::Verified);
    assert_eq!(run.receipt.hunting_permission_granted, Some(false));
    // With max_db_age_days unset, /api/vulnerabilities is not queried.
    assert_eq!(
        run.receipt
            .vuln_freshness
            .as_ref()
            .unwrap()
            .inputs
            .vulnerabilities_queried_since,
        None
    );

    // 2. Graph token 401/Refused -> Revoked (reason: None) even though MDE succeeded.
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    fake.set_graph_token_behavior(Some(TokenBehavior::InvalidClient));
    let graph_refused = observe_all(
        &secret_config(&fake, secret.clone()),
        Some(healthy_roster()),
        &RuleSettings::defaults(),
        deadline(),
    )
    .await;
    assert_eq!(graph_refused.failure, None);
    assert_eq!(graph_refused.graph_failure, Some(Failure::TokenRefused));
    assert_eq!(
        graph_refused.receipt.graph_failure,
        Some(Failure::TokenRefused)
    );
    assert_eq!(graph_refused.health.state, HealthState::Revoked);
    assert_eq!(graph_refused.health.reason, None);
    assert_eq!(
        graph_refused
            .receipt
            .alerts_triaged
            .as_ref()
            .unwrap()
            .inputs
            .alerts_error,
        Some(SourceError::Authentication)
    );

    // 3. Graph alerts_v2 403 -> Degraded(MissingPermission) naming SecurityAlert.Read.All.
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    fake.set(
        "/v1.0/security/alerts_v2?$filter=serviceSource%20eq%20%27microsoftDefenderForEndpoint%27%20and%20status%20ne%20%27resolved%27",
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    let graph_403 = observe_all(
        &secret_config(&fake, secret.clone()),
        Some(healthy_roster()),
        &RuleSettings::defaults(),
        deadline(),
    )
    .await;
    assert_eq!(graph_403.health.state, HealthState::Degraded);
    assert_eq!(
        graph_403.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(
        graph_403
            .receipt
            .alerts_triaged
            .as_ref()
            .unwrap()
            .inputs
            .missing_permissions,
        vec![SECURITY_ALERT_READ_ALL_PERMISSION.to_owned()]
    );
    assert!(
        graph_403
            .receipt
            .incidents_handled
            .as_ref()
            .unwrap()
            .inputs
            .missing_permissions
            .is_empty()
    );

    // 4. Graph incidents cross-origin @odata.nextLink -> PaginationGap and Degraded(PaginationGap).
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    fake.set(
        "/v1.0/security/incidents?$filter=status%20ne%20%27redirected%27",
        vec![Page::ok(json!({
            "value": [],
            "@odata.nextLink": "https://evil.example/v1.0/security/incidents?$skiptoken=leak"
        }))],
    );
    let graph_gap = observe_all(
        &secret_config(&fake, secret.clone()),
        Some(healthy_roster()),
        &RuleSettings::defaults(),
        deadline(),
    )
    .await;
    assert_eq!(
        graph_gap
            .receipt
            .incidents_handled
            .as_ref()
            .unwrap()
            .inputs
            .incidents_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(graph_gap.health.state, HealthState::Degraded);
    assert_eq!(graph_gap.health.reason, Some(CoverageReason::PaginationGap));

    // 5. Preview DeviceAuthenticatedScanDefinitions 404 keeps health Verified when
    //    require_authenticated_network_scans is false, and degrades when required/unset.
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    fake.set(
        "/api/DeviceAuthenticatedScanDefinitions",
        vec![Page::status(StatusCode::NOT_FOUND)],
    );
    let mut opt_out = RuleSettings::defaults();
    opt_out.asset_discovery = TestSettings::defaults(asset_discovery::PARAMETERS.parameters).with(
        asset_discovery::REQUIRE_AUTHENTICATED_NETWORK_SCANS.key,
        SettingValue::Label {
            label: "false".to_owned(),
        },
    );
    let opted_out_run = observe_all(
        &secret_config(&fake, secret.clone()),
        Some(healthy_roster()),
        &opt_out,
        deadline(),
    )
    .await;
    assert_eq!(opted_out_run.health.state, HealthState::Verified);
    assert_eq!(
        opted_out_run
            .receipt
            .asset_discovery
            .as_ref()
            .unwrap()
            .inputs
            .scan_definitions_error,
        Some(SourceError::EndpointNotFound)
    );

    let required_run = observe_all(
        &secret_config(&fake, secret.clone()),
        Some(healthy_roster()),
        &RuleSettings::defaults(),
        deadline(),
    )
    .await;
    assert_eq!(required_run.health.state, HealthState::Degraded);
    assert_eq!(
        required_run.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );

    // 6. SoftwareVulnerabilitiesByMachine 403 names Vulnerability.Read.All and degrades health.
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    fake.set(
        &format!(
            "/api/machines/SoftwareVulnerabilitiesByMachine?pageSize={VULNERABILITIES_EXPORT_PAGE_SIZE}"
        ),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    let vuln_403 = observe_all(
        &secret_config(&fake, secret),
        Some(healthy_roster()),
        &RuleSettings::defaults(),
        deadline(),
    )
    .await;
    assert_eq!(vuln_403.health.state, HealthState::Degraded);
    assert_eq!(
        vuln_403.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(
        vuln_403
            .receipt
            .vuln_freshness
            .as_ref()
            .unwrap()
            .inputs
            .missing_permissions,
        vec![VULNERABILITY_READ_ALL_PERMISSION.to_owned()]
    );

    // 7. Expanded incident with missing/null/blank alert serviceSource never fails open as NonMde.
    let now = Utc::now();
    let recent = (now - ChronoDuration::hours(1)).to_rfc3339();
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    fake.set(
        "/v1.0/security/incidents?$filter=status%20ne%20%27redirected%27&$expand=alerts",
        vec![Page::ok(json!({
            "value": [{
                "id": "inc-unknown-src",
                "displayName": "Alert missing serviceSource",
                "severity": "high",
                "status": "active",
                "assignedTo": "analyst@northwind.example",
                "createdDateTime": recent,
                "lastUpdateDateTime": recent,
                "alerts": [{"serviceSource": null}, {"serviceSource": "   "}, {}]
            }]
        }))],
    );
    let mut mde_only = RuleSettings::defaults();
    mde_only.incidents_handled = TestSettings::defaults(incidents_handled::PARAMETERS.parameters)
        .with(
            incidents_handled::MIN_INCIDENT_SEVERITY.key,
            SettingValue::Label {
                label: "high".to_owned(),
            },
        )
        .with(
            incidents_handled::MAX_INITIAL_RESPONSE_HOURS.key,
            SettingValue::Label {
                label: "4".to_owned(),
            },
        )
        .with(
            incidents_handled::MAX_RESOLUTION_HOURS.key,
            SettingValue::Label {
                label: "72".to_owned(),
            },
        )
        .with(
            incidents_handled::MDE_ONLY_INCIDENTS.key,
            SettingValue::Label {
                label: "true".to_owned(),
            },
        );
    let (_dir2, secret2) = secret_file();
    let unknown_src_run = observe_all(
        &secret_config(&fake, secret2),
        Some(healthy_roster()),
        &mde_only,
        deadline(),
    )
    .await;
    let inc_receipt = unknown_src_run.receipt.incidents_handled.as_ref().unwrap();
    assert_eq!(
        inc_receipt.inputs.incidents[0].alert_service_sources,
        Some(vec!["unknown".to_owned()])
    );
    assert_eq!(
        inc_receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
}

async fn fixture_client_and_tokens(
    fake: &FakeDefender,
    secret_path: PathBuf,
) -> (DefenderClient, AccessToken, AccessToken) {
    let client = DefenderClient::new(fake.origin.clone(), fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let credentials = Credentials::ClientSecret {
        client_id: CLIENT_ID.to_owned(),
        file: secret_path,
    };
    let defender_token = client
        .token(TENANT_ID, &credentials, deadline())
        .await
        .unwrap();
    let graph_token = client
        .graph_token(TENANT_ID, &credentials, deadline())
        .await
        .unwrap();
    (client, defender_token, graph_token)
}

#[tokio::test]
async fn scan_history_sends_scan_definition_ids_array_and_enforces_contract() {
    let (_dir, secret) = secret_file();
    let fake = FakeDefender::start().await;
    fake.all_onboarded();

    // 1. Live client sends {"ScanDefinitionIds": ["scan-def-001"]} with $top=10000.
    let history_path = format!(
        "/api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId?$top={SCAN_HISTORY_PAGE_SIZE}"
    );
    let collected = observe_all(
        &secret_config(&fake, secret.clone()),
        Some(healthy_roster()),
        &RuleSettings::defaults(),
        deadline(),
    )
    .await;
    assert_eq!(fake.hits(&history_path), 1);
    assert_eq!(
        fake.scan_history_requests(),
        vec![json!({ "ScanDefinitionIds": ["scan-def-001"] })]
    );
    let asset = collected.receipt.asset_discovery.as_ref().unwrap();
    assert_eq!(asset.inputs.scan_definitions.len(), 1);
    assert_eq!(asset.inputs.scan_definitions[0].history_error, None);
    assert_eq!(asset.inputs.scan_definitions[0].history.len(), 1);

    // 2. FakeDefender rejects singular scanDefinitionId, malformed bodies, and bad $top with 400.
    let bearer = fake
        .observed_secrets()
        .into_iter()
        .find(|secret| secret.starts_with(ACCESS_TOKEN_PREFIX) && !secret.contains("graph-"))
        .unwrap();
    let raw_http = reqwest::Client::new();
    let history_url = fake.origin.join(&history_path).unwrap();
    for bad_body in [
        json!({ "scanDefinitionId": "scan-def-001" }),
        json!({ "scanDefinitionId": "scan-def-001", "ScanDefinitionIds": ["scan-def-001"] }),
        json!({ "ScanDefinitionIds": "scan-def-001" }),
        json!({ "ScanDefinitionIds": [] }),
        json!({ "ScanDefinitionIds": [123] }),
        json!({ "ScanDefinitionIds": ["   "] }),
        json!(["scan-def-001"]),
    ] {
        let resp = raw_http
            .post(history_url.clone())
            .bearer_auth(&bearer)
            .json(&bad_body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "expected HTTP 400 for body {bad_body}"
        );
    }
    for bad_query in [
        "/api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId?$top=0",
        "/api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId?$top=10001",
    ] {
        let resp = raw_http
            .post(fake.origin.join(bad_query).unwrap())
            .bearer_auth(&bearer)
            .json(&json!({ "ScanDefinitionIds": ["scan-def-001"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "expected HTTP 400 for query {bad_query}"
        );
    }
    let valid_resp = raw_http
        .post(history_url)
        .bearer_auth(&bearer)
        .json(&json!({ "ScanDefinitionIds": ["SCAN-DEF-001"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(valid_resp.status(), reqwest::StatusCode::OK);
    let valid_json: Value = valid_resp.json().await.unwrap();
    assert_eq!(
        valid_json["value"][0]["ScanDefinitionIds"],
        json!("scan-def-001")
    );

    // 3. Row ID correlation: case-insensitive match across documented keys, skips mismatched IDs,
    //    accepts omitted/null on single-ID request, and rejects non-string IDs as InvalidResponse.
    let now = Utc::now();
    let recent = (now - ChronoDuration::hours(2)).to_rfc3339();
    let fake = FakeDefender::start().await;
    fake.set_scan_definitions(
        vec![json!({
            "id": "scan-def-001",
            "scanType": "SNMPv3",
            "isActive": true,
            "intervalInHours": 168
        })],
        HashMap::new(),
    );
    fake.set(
        &history_path,
        vec![Page::ok(json!({
            "value": [
                {
                    "ScanDefinitionIds": "SCAN-DEF-001",
                    "LastScanned": recent,
                    "ScanStatus": "Completed"
                },
                {
                    "scanDefinitionId": "scan-def-001",
                    "LastScanned": recent,
                    "ScanStatus": "Partial Success"
                },
                {
                    "ScanDefinitionIds": "other-def-999",
                    "LastScanned": recent,
                    "ScanStatus": "Fail"
                },
                {
                    "LastScanned": recent,
                    "ScanStatus": "Completed"
                },
                {
                    "ScanDefinitionIds": null,
                    "LastScanned": recent,
                    "ScanStatus": "Completed"
                }
            ]
        }))],
    );
    let (client, token, _) = fixture_client_and_tokens(&fake, secret.clone()).await;
    let correlated = client
        .authenticated_scan_definitions(&token, deadline())
        .await;
    assert_eq!(correlated.error, None);
    assert_eq!(correlated.items[0].history_error, None);
    assert_eq!(correlated.items[0].history.len(), 4);
    assert!(
        correlated.items[0]
            .history
            .iter()
            .all(|entry| entry.scan_status.as_deref() != Some("Fail"))
    );

    for bad_id in [json!(["scan-def-001"]), json!(42)] {
        fake.set(
            &history_path,
            vec![Page::ok(json!({
                "value": [{
                    "ScanDefinitionIds": bad_id,
                    "LastScanned": recent,
                    "ScanStatus": "Completed"
                }]
            }))],
        );
        let invalid = client
            .authenticated_scan_definitions(&token, deadline())
            .await;
        assert_eq!(
            invalid.items[0].history_error,
            Some(SourceError::InvalidResponse),
            "non-string row ID {bad_id} must fail closed"
        );
    }

    // 4. Pre-filter page_len pagination: a full 10,000-row page containing only mismatched IDs
    //    must still advance to $skip=10000 and read matching rows on page 2.
    let history_skip = format!(
        "/api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId?$top={SCAN_HISTORY_PAGE_SIZE}&$skip={SCAN_HISTORY_PAGE_SIZE}"
    );
    let mismatched_page: Vec<Value> = (0..SCAN_HISTORY_PAGE_SIZE)
        .map(|_| {
            json!({
                "ScanDefinitionIds": "other-def",
                "LastScanned": recent,
                "ScanStatus": "Completed"
            })
        })
        .collect();
    let fake = FakeDefender::start().await;
    fake.set_scan_definitions(
        vec![json!({
            "id": "scan-def-001",
            "scanType": "SNMPv3",
            "isActive": true,
            "intervalInHours": 168
        })],
        HashMap::new(),
    );
    fake.set(
        &history_path,
        vec![Page::ok(json!({ "value": mismatched_page }))],
    );
    fake.set(
        &history_skip,
        vec![Page::ok(json!({
            "value": [{
                "ScanDefinitionIds": "scan-def-001",
                "LastScanned": recent,
                "ScanStatus": "Completed"
            }]
        }))],
    );
    let (client, token, _) = fixture_client_and_tokens(&fake, secret.clone()).await;
    let skipped = client
        .authenticated_scan_definitions(&token, deadline())
        .await;
    assert_eq!(fake.hits(&history_path), 1);
    assert_eq!(fake.hits(&history_skip), 1);
    assert_eq!(skipped.error, None);
    assert_eq!(skipped.items[0].history_error, None);
    assert_eq!(skipped.items[0].history.len(), 1);

    // 5. @odata.nextLink pagination on scan history.
    let next_path =
        "/api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId?$skiptoken=p2";
    let fake = FakeDefender::start().await;
    fake.set_scan_definitions(
        vec![json!({
            "id": "scan-def-001",
            "scanType": "SNMPv3",
            "isActive": true,
            "intervalInHours": 168
        })],
        HashMap::new(),
    );
    fake.set(
        &history_path,
        vec![Page::ok(json!({
            "value": [{
                "ScanDefinitionIds": "scan-def-001",
                "LastScanned": recent,
                "ScanStatus": "Completed"
            }],
            "@odata.nextLink": fake.link(next_path)
        }))],
    );
    fake.set(
        next_path,
        vec![Page::ok(json!({
            "value": [{
                "ScanDefinitionIds": "scan-def-001",
                "LastScanned": recent,
                "ScanStatus": "Completed"
            }]
        }))],
    );
    let (client, token, _) = fixture_client_and_tokens(&fake, secret).await;
    let next_linked = client
        .authenticated_scan_definitions(&token, deadline())
        .await;
    assert_eq!(fake.hits(next_path), 1);
    assert_eq!(next_linked.items[0].history_error, None);
    assert_eq!(next_linked.items[0].history.len(), 2);
}

#[tokio::test]
async fn graph_only_token_failure_preserves_defender_run_failure_null() {
    let (_dir, secret) = secret_file();

    for (behavior, expected_graph_failure, expected_health, expected_reason) in [
        (
            TokenBehavior::ConsentMissing,
            Failure::ConsentMissing,
            HealthState::Degraded,
            Some(CoverageReason::MissingPermission),
        ),
        (
            TokenBehavior::InvalidClient,
            Failure::TokenRefused,
            HealthState::Revoked,
            None,
        ),
        (
            TokenBehavior::TemporarilyUnavailable,
            Failure::TokenUnavailable,
            HealthState::Degraded,
            Some(CoverageReason::SourceUnavailable),
        ),
    ] {
        let fake = FakeDefender::start().await;
        fake.all_onboarded();
        fake.set_graph_token_behavior(Some(behavior));
        let collected = observe_all(
            &secret_config(&fake, secret.clone()),
            Some(healthy_roster()),
            &RuleSettings::with_sensor_coverage(confirmed_no_exclusions_settings()),
            deadline(),
        )
        .await;
        assert_eq!(collected.failure, None);
        assert_eq!(collected.graph_failure, Some(expected_graph_failure));
        assert_eq!(
            collected.receipt.graph_failure,
            Some(expected_graph_failure)
        );
        assert_eq!(collected.receipt.inputs.machines_error, None);
        assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
        assert_eq!(collected.health.state, expected_health);
        assert_eq!(collected.health.reason, expected_reason);
        assert!(!super::run_complete(
            &collected,
            &collected.check_results(WORKSPACE, TENANT_ID)
        ));
    }

    // Global Defender token failure sets failure and leaves graph_failure None (Graph not called).
    let fake = FakeDefender::start().await;
    fake.set_token_behavior(TokenBehavior::InvalidClient);
    let defender_refused = observe_all(
        &secret_config(&fake, secret),
        Some(healthy_roster()),
        &RuleSettings::defaults(),
        deadline(),
    )
    .await;
    assert_eq!(defender_refused.failure, Some(Failure::TokenRefused));
    assert_eq!(defender_refused.graph_failure, None);
    assert_eq!(defender_refused.receipt.graph_failure, None);
    assert_eq!(defender_refused.health.state, HealthState::Revoked);
    assert_eq!(defender_refused.health.reason, None);
}

#[tokio::test]
async fn hunting_query_401_sets_health_revoked_while_403_and_500_stay_verified() {
    let (_dir, secret) = secret_file();
    let unauthorized_page = Page::json(
        StatusCode::UNAUTHORIZED,
        json!({
            "error": {
                "code": "Unauthorized",
                "message": "The bearer token has expired."
            }
        }),
    );

    // 1. HTTP 401 on first hunting query -> Revoked (reason: None) and auth_error populated.
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    fake.set(
        "/v1.0/security/runHuntingQuery",
        vec![unauthorized_page.clone()],
    );
    let run_401 = observe_all(
        &secret_config(&fake, secret.clone()),
        Some(healthy_roster()),
        &RuleSettings::defaults(),
        deadline(),
    )
    .await;
    assert_eq!(run_401.health.state, HealthState::Revoked);
    assert_eq!(run_401.health.reason, None);
    assert_eq!(run_401.receipt.hunting_permission_granted, None);

    let (client, _, graph_token) = fixture_client_and_tokens(&fake, secret.clone()).await;
    let dev_hunting = client
        .run_hunting_device_info(&graph_token, 14, deadline())
        .await;
    assert_eq!(dev_hunting.auth_error, Some(SourceError::Unauthorized));
    assert_eq!(dev_hunting.permission_granted, None);
    let kb_hunting = client.run_hunting_tvm_kb(&graph_token, deadline()).await;
    assert_eq!(kb_hunting.auth_error, Some(SourceError::Unauthorized));
    assert_eq!(kb_hunting.permission_granted, None);

    // 2. HTTP 403 on first hunting query and HTTP 401 on second hunting query -> Revoked.
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    fake.set(
        "/v1.0/security/runHuntingQuery",
        vec![
            Page::status(StatusCode::FORBIDDEN),
            unauthorized_page.clone(),
        ],
    );
    let second_401 = observe_all(
        &secret_config(&fake, secret.clone()),
        Some(healthy_roster()),
        &RuleSettings::defaults(),
        deadline(),
    )
    .await;
    assert_eq!(second_401.health.state, HealthState::Revoked);
    assert_eq!(second_401.health.reason, None);

    // 3. HTTP 403 on alerts_v2 + HTTP 401 on runHuntingQuery -> Revoked overrides MissingPermission.
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    fake.set(
        "/v1.0/security/alerts_v2?$filter=serviceSource%20eq%20%27microsoftDefenderForEndpoint%27%20and%20status%20ne%20%27resolved%27",
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake.set(
        "/v1.0/security/runHuntingQuery",
        vec![unauthorized_page.clone()],
    );
    let mixed = observe_all(
        &secret_config(&fake, secret.clone()),
        Some(healthy_roster()),
        &RuleSettings::defaults(),
        deadline(),
    )
    .await;
    assert_eq!(mixed.health.state, HealthState::Revoked);
    assert_eq!(mixed.health.reason, None);

    // 4. HTTP 403, 404, 429, and 500 on optional runHuntingQuery keep health Verified.
    for (status, expected_granted) in [
        (StatusCode::FORBIDDEN, Some(false)),
        (StatusCode::NOT_FOUND, None),
        (StatusCode::TOO_MANY_REQUESTS, None),
        (StatusCode::INTERNAL_SERVER_ERROR, None),
    ] {
        let fake = FakeDefender::start().await;
        fake.all_onboarded();
        fake.set("/v1.0/security/runHuntingQuery", vec![Page::status(status)]);
        let run = observe_all(
            &secret_config(&fake, secret.clone()),
            Some(healthy_roster()),
            &RuleSettings::defaults(),
            deadline(),
        )
        .await;
        assert_eq!(run.health.state, HealthState::Verified, "status {status}");
        assert_eq!(run.health.reason, None, "status {status}");
        assert_eq!(
            run.receipt.hunting_permission_granted, expected_granted,
            "status {status}"
        );
    }

    // 5. Graph alerts_v2 and incidents: HTTP 401 -> Revoked, HTTP 500 -> Degraded(SourceUnavailable).
    for (path, is_alerts) in [
        (
            "/v1.0/security/alerts_v2?$filter=serviceSource%20eq%20%27microsoftDefenderForEndpoint%27%20and%20status%20ne%20%27resolved%27",
            true,
        ),
        (
            "/v1.0/security/incidents?$filter=status%20ne%20%27redirected%27",
            false,
        ),
    ] {
        let fake = FakeDefender::start().await;
        fake.all_onboarded();
        fake.set(path, vec![unauthorized_page.clone()]);
        let run_unauth = observe_all(
            &secret_config(&fake, secret.clone()),
            Some(healthy_roster()),
            &RuleSettings::defaults(),
            deadline(),
        )
        .await;
        assert_eq!(run_unauth.health.state, HealthState::Revoked, "{path}");
        assert_eq!(run_unauth.health.reason, None, "{path}");
        if is_alerts {
            assert_eq!(
                run_unauth
                    .receipt
                    .alerts_triaged
                    .as_ref()
                    .unwrap()
                    .inputs
                    .alerts_error,
                Some(SourceError::Unauthorized)
            );
        } else {
            assert_eq!(
                run_unauth
                    .receipt
                    .incidents_handled
                    .as_ref()
                    .unwrap()
                    .inputs
                    .incidents_error,
                Some(SourceError::Unauthorized)
            );
        }

        let fake = FakeDefender::start().await;
        fake.all_onboarded();
        fake.set(path, vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)]);
        let run_500 = observe_all(
            &secret_config(&fake, secret.clone()),
            Some(healthy_roster()),
            &RuleSettings::defaults(),
            deadline(),
        )
        .await;
        assert_eq!(run_500.health.state, HealthState::Degraded, "{path}");
        assert_eq!(
            run_500.health.reason,
            Some(CoverageReason::SourceUnavailable),
            "{path}"
        );
    }
}

#[tokio::test]
async fn page_two_auth_permission_and_licence_errors_are_preserved_across_all_listings() {
    let (_dir, secret) = secret_file();
    let recent = (Utc::now() - ChronoDuration::hours(1)).to_rfc3339();
    let cases = [
        (
            "401_unauthorized",
            Page::json(
                StatusCode::UNAUTHORIZED,
                json!({ "error": { "code": "Unauthorized", "message": "Token expired." } }),
            ),
            SourceError::Unauthorized,
        ),
        (
            "401_wrong_audience",
            Page::json(
                StatusCode::UNAUTHORIZED,
                json!({ "error": { "code": "InvalidAudience", "message": "Wrong audience." } }),
            ),
            SourceError::WrongAudience,
        ),
        (
            "403_permission_denied",
            Page::json(
                StatusCode::FORBIDDEN,
                json!({ "error": { "code": "Forbidden", "message": "Missing role." } }),
            ),
            SourceError::PermissionDenied,
        ),
        (
            "403_out_of_licence",
            Page::json(
                StatusCode::FORBIDDEN,
                json!({ "error": { "code": "Forbidden", "message": "No valid license." } }),
            ),
            SourceError::OutOfLicence,
        ),
        (
            "429_rate_limited",
            Page::status(StatusCode::TOO_MANY_REQUESTS),
            SourceError::RateLimited,
        ),
        (
            "500_pagination_gap",
            Page::status(StatusCode::INTERNAL_SERVER_ERROR),
            SourceError::PaginationGap,
        ),
    ];

    for (label, page2_response, expected) in cases {
        let fake = FakeDefender::start().await;
        let (client, defender_token, graph_token) =
            fixture_client_and_tokens(&fake, secret.clone()).await;

        // 1. machines
        let m_p2 = "/api/machines?$skiptoken=m-p2";
        fake.set(
            &format!("/api/machines?$top={PAGE_SIZE}"),
            vec![Page::ok(machines_page(
                vec![defender_onboarded_aad()],
                Some(fake.link(m_p2)),
            ))],
        );
        fake.set(m_p2, vec![page2_response.clone()]);
        assert_eq!(
            client.machines(&defender_token, deadline()).await.error,
            Some(expected),
            "machines {label}"
        );

        // 2. alerts_v2
        let a_p1 = "/v1.0/security/alerts_v2?$filter=serviceSource%20eq%20%27microsoftDefenderForEndpoint%27%20and%20status%20ne%20%27resolved%27";
        let a_p2 = "/v1.0/security/alerts_v2?$skiptoken=a-p2";
        fake.set(
            a_p1,
            vec![Page::ok(json!({
                "value": [{
                    "id": "alert-p1",
                    "serviceSource": "microsoftDefenderForEndpoint",
                    "severity": "high",
                    "status": "new",
                    "createdDateTime": recent
                }],
                "@odata.nextLink": fake.link(a_p2)
            }))],
        );
        fake.set(a_p2, vec![page2_response.clone()]);
        assert_eq!(
            client.alerts_v2(&graph_token, deadline()).await.error,
            Some(expected),
            "alerts_v2 {label}"
        );

        // 3. incidents
        let i_p1 = "/v1.0/security/incidents?$filter=status%20ne%20%27redirected%27";
        let i_p2 = "/v1.0/security/incidents?$skiptoken=i-p2";
        fake.set(
            i_p1,
            vec![Page::ok(json!({
                "value": [{
                    "id": "inc-p1",
                    "severity": "high",
                    "status": "active",
                    "createdDateTime": recent
                }],
                "@odata.nextLink": fake.link(i_p2)
            }))],
        );
        fake.set(i_p2, vec![page2_response.clone()]);
        assert_eq!(
            client
                .incidents(&graph_token, false, deadline())
                .await
                .error,
            Some(expected),
            "incidents {label}"
        );

        // 4. authenticated_scan_definitions
        let d_p2 = "/api/DeviceAuthenticatedScanDefinitions?$skiptoken=d-p2";
        fake.set(
            "/api/DeviceAuthenticatedScanDefinitions",
            vec![Page::ok(json!({
                "value": [{
                    "id": "scan-def-001",
                    "isActive": true,
                    "intervalInHours": 168
                }],
                "@odata.nextLink": fake.link(d_p2)
            }))],
        );
        fake.set(d_p2, vec![page2_response.clone()]);
        assert_eq!(
            client
                .authenticated_scan_definitions(&defender_token, deadline())
                .await
                .error,
            Some(expected),
            "scan_definitions {label}"
        );

        // 5. scan_history_by_definition
        let h_base = "/api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId";
        let h_p1 = format!("{h_base}?$top={SCAN_HISTORY_PAGE_SIZE}");
        let h_p2 = format!("{h_base}?$skiptoken=h-p2");
        fake.remove("/api/DeviceAuthenticatedScanDefinitions");
        fake.set(
            &h_p1,
            vec![Page::ok(json!({
                "value": [{
                    "ScanDefinitionIds": "scan-def-001",
                    "LastScanned": recent,
                    "ScanStatus": "Completed"
                }],
                "@odata.nextLink": fake.link(&h_p2)
            }))],
        );
        fake.set(&h_p2, vec![page2_response.clone()]);
        let defs = client
            .authenticated_scan_definitions(&defender_token, deadline())
            .await;
        assert_eq!(defs.error, None, "scan_history parent {label}");
        assert_eq!(
            defs.items[0].history_error,
            Some(expected),
            "scan_history {label}"
        );

        // 6. software_vulnerabilities_by_machine
        let sw_p1 = format!(
            "/api/machines/SoftwareVulnerabilitiesByMachine?pageSize={VULNERABILITIES_EXPORT_PAGE_SIZE}"
        );
        let sw_p2 = "/api/machines/SoftwareVulnerabilitiesByMachine?$skiptoken=sw-p2";
        fake.set(
            &sw_p1,
            vec![Page::ok(json!({
                "value": [{
                    "DeviceId": MDE_ONBOARDED_AAD,
                    "LastSeenTimestamp": "2026-12-06 10:00:00.0000000"
                }],
                "@odata.nextLink": fake.link(sw_p2)
            }))],
        );
        fake.set(sw_p2, vec![page2_response]);
        assert_eq!(
            client
                .software_vulnerabilities_by_machine(&defender_token, deadline())
                .await
                .error,
            Some(expected),
            "software_vulnerabilities {label}"
        );
    }

    // End-to-end observe_all: page-2 HTTP 401 on alerts_v2 records Revoked (not PaginationGap).
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    let alerts_p1 = "/v1.0/security/alerts_v2?$filter=serviceSource%20eq%20%27microsoftDefenderForEndpoint%27%20and%20status%20ne%20%27resolved%27";
    let alerts_p2 = "/v1.0/security/alerts_v2?$skiptoken=revoked-p2";
    fake.set(
        alerts_p1,
        vec![Page::ok(json!({
            "value": [{
                "id": "alert-ok-p1",
                "serviceSource": "microsoftDefenderForEndpoint",
                "severity": "high",
                "status": "new",
                "createdDateTime": recent
            }],
            "@odata.nextLink": fake.link(alerts_p2)
        }))],
    );
    fake.set(
        alerts_p2,
        vec![Page::json(
            StatusCode::UNAUTHORIZED,
            json!({ "error": { "code": "Unauthorized", "message": "Token revoked." } }),
        )],
    );
    let collected = observe_all(
        &secret_config(&fake, secret),
        Some(healthy_roster()),
        &RuleSettings::defaults(),
        deadline(),
    )
    .await;
    assert_eq!(
        collected
            .receipt
            .alerts_triaged
            .as_ref()
            .unwrap()
            .inputs
            .alerts_error,
        Some(SourceError::Unauthorized)
    );
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);
}

#[tokio::test]
async fn software_vulnerabilities_export_uses_50k_page_size_and_enforces_page_bounds() {
    assert_eq!(VULNERABILITIES_EXPORT_PAGE_SIZE, 50_000);
    let (_dir, secret) = secret_file();
    let sw_p1 = format!(
        "/api/machines/SoftwareVulnerabilitiesByMachine?pageSize={VULNERABILITIES_EXPORT_PAGE_SIZE}"
    );
    let sw_p2 = "/api/machines/SoftwareVulnerabilitiesByMachine?$skiptoken=sw-p2";
    let sw_p3 = "/api/machines/SoftwareVulnerabilitiesByMachine?$skiptoken=sw-p3";

    // 1. Sends pageSize=50000 without $top and ignores extra unknown columns during deserialization.
    let fake = FakeDefender::start().await;
    fake.set(
        &sw_p1,
        vec![Page::ok(json!({
            "value": [{
                "id": "sv-extra",
                "DeviceId": MDE_ONBOARDED_AAD,
                "FirstSeenTimestamp": "2026-12-01 08:00:00.0000000",
                "LastSeenTimestamp": "2026-12-07 09:15:30.1234560",
                "softwareVendor": "contoso",
                "softwareName": "agent",
                "cvssScore": 9.8,
                "unusedNested": { "a": [1, 2, 3] }
            }]
        }))],
    );
    let (client, token, _) = fixture_client_and_tokens(&fake, secret.clone()).await;
    let res = client
        .software_vulnerabilities_by_machine(&token, deadline())
        .await;
    assert_eq!(fake.hits(&sw_p1), 1);
    assert_eq!(
        fake.hits("/api/machines/SoftwareVulnerabilitiesByMachine?pageSize=200000"),
        0
    );
    assert_eq!(res.error, None);
    let summary = res.summary.unwrap();
    assert_eq!(summary.pages_read, 1);
    assert_eq!(summary.record_count, 1);
    assert_eq!(summary.distinct_device_count, 1);

    // 2. Oversized page 1 (> max_page_bytes via Content-Length) fails closed as ResponseTooLarge.
    let capped_p1 = DefenderClient::new(fake.origin.clone(), fake.origin.clone())
        .unwrap()
        .with_vulnerabilities_export_limits(64, 10);
    let over_p1 = capped_p1
        .software_vulnerabilities_by_machine(&token, deadline())
        .await;
    assert_eq!(over_p1.error, Some(SourceError::ResponseTooLarge));
    assert_eq!(over_p1.summary, None);

    // 3. Oversized page 2 (> max_page_bytes) fails closed as ResponseTooLarge with page-1 summary.
    let fake = FakeDefender::start().await;
    fake.set(
        &sw_p1,
        vec![Page::ok(json!({
            "value": [{"DeviceId": "d1"}],
            "@odata.nextLink": fake.link(sw_p2)
        }))],
    );
    fake.set(
        sw_p2,
        vec![Page::ok(json!({
            "value": [{
                "DeviceId": "d2",
                "padding": "x".repeat(512)
            }]
        }))],
    );
    let (_, token, _) = fixture_client_and_tokens(&fake, secret.clone()).await;
    let capped_p2 = DefenderClient::new(fake.origin.clone(), fake.origin.clone())
        .unwrap()
        .with_vulnerabilities_export_limits(256, 10);
    let over_p2 = capped_p2
        .software_vulnerabilities_by_machine(&token, deadline())
        .await;
    assert_eq!(over_p2.error, Some(SourceError::ResponseTooLarge));
    assert_eq!(over_p2.summary.as_ref().unwrap().pages_read, 1);

    // 4. Chunked response (no Content-Length) exceeding max_page_bytes aborts streaming cleanly.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 1024];
            let _ = io::Read::read(&mut stream, &mut req_buf);
            let head = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: application/json\r\n",
                "Transfer-Encoding: chunked\r\n",
                "Connection: close\r\n\r\n",
            );
            let _ = io::Write::write_all(&mut stream, head.as_bytes());
            let chunk = vec![b' '; 256];
            let chunk_head = format!("{:x}\r\n", chunk.len());
            let _ = io::Write::write_all(&mut stream, chunk_head.as_bytes());
            let _ = io::Write::write_all(&mut stream, &chunk);
            let _ = io::Write::write_all(&mut stream, b"\r\n0\r\n\r\n");
            let _ = io::Write::flush(&mut stream);
        }
    });
    let chunked_origin = Url::parse(&format!("http://{addr}")).unwrap();
    let chunked_client = DefenderClient::new(chunked_origin.clone(), chunked_origin)
        .unwrap()
        .with_vulnerabilities_export_limits(128, 10);
    let chunked_token = AccessToken::new("chunked-test-token").unwrap();
    let chunked_res = chunked_client
        .software_vulnerabilities_by_machine(&chunked_token, deadline())
        .await;
    server_handle.join().unwrap();
    assert_eq!(chunked_res.error, Some(SourceError::ResponseTooLarge));
    assert_eq!(chunked_res.summary, None);

    // 5. Max-pages cap: @odata.nextLink on page == max_pages stops without requesting page 3.
    let fake = FakeDefender::start().await;
    fake.set(
        &sw_p1,
        vec![Page::ok(json!({
            "value": [{"DeviceId": "d1"}],
            "@odata.nextLink": fake.link(sw_p2)
        }))],
    );
    fake.set(
        sw_p2,
        vec![Page::ok(json!({
            "value": [{"DeviceId": "d2"}],
            "@odata.nextLink": fake.link(sw_p3)
        }))],
    );
    fake.set(
        sw_p3,
        vec![Page::ok(json!({ "value": [{"DeviceId": "d3"}] }))],
    );
    let (_, token, _) = fixture_client_and_tokens(&fake, secret).await;
    let capped_pages = DefenderClient::new(fake.origin.clone(), fake.origin.clone())
        .unwrap()
        .with_vulnerabilities_export_limits(64 * 1024, 2);
    let truncated = capped_pages
        .software_vulnerabilities_by_machine(&token, deadline())
        .await;
    assert_eq!(truncated.error, Some(SourceError::PaginationGap));
    assert_eq!(truncated.summary.as_ref().unwrap().pages_read, 2);
    assert_eq!(fake.hits(sw_p3), 0);

    // Exactly max_pages with no further @odata.nextLink succeeds cleanly.
    fake.set(
        sw_p2,
        vec![Page::ok(json!({ "value": [{"DeviceId": "d2"}] }))],
    );
    let exact = capped_pages
        .software_vulnerabilities_by_machine(&token, deadline())
        .await;
    assert_eq!(exact.error, None);
    assert_eq!(exact.summary.as_ref().unwrap().pages_read, 2);
}

#[tokio::test]
async fn software_vulnerabilities_parses_microsoft_space_separated_timestamps() {
    let (_dir, secret) = secret_file();
    let fake = FakeDefender::start().await;

    // 1. Default FakeDefender fixture uses DeviceId + FirstSeenTimestamp + LastSeenTimestamp
    //    in space-separated UTC format and populates latest_seen_at cleanly.
    let (client, token, _) = fixture_client_and_tokens(&fake, secret).await;
    let default_res = client
        .software_vulnerabilities_by_machine(&token, deadline())
        .await;
    assert_eq!(default_res.error, None);
    let default_summary = default_res.summary.unwrap();
    assert_eq!(default_summary.distinct_device_count, 1);
    assert!(default_summary.latest_seen_at.is_some());

    // 2. Microsoft Learn exact 7-fractional-digit space-separated UTC timestamp on a row carrying
    //    both FirstSeenTimestamp and LastSeenTimestamp (no serde duplicate-field failure).
    fake.set_software_vulnerabilities(vec![json!({
        "DeviceId": "dev-exact",
        "FirstSeenTimestamp": "2020-11-01 08:00:00.0000000",
        "LastSeenTimestamp": "2020-11-03 10:13:34.8476880"
    })]);
    let exact = client
        .software_vulnerabilities_by_machine(&token, deadline())
        .await;
    assert_eq!(exact.error, None);
    assert_eq!(
        exact.summary.unwrap().latest_seen_at,
        Some(
            Utc.with_ymd_and_hms(2020, 11, 3, 10, 13, 34).unwrap()
                + ChronoDuration::nanoseconds(847_688_000)
        )
    );

    // 3. Mix of PascalCase, camelCase, whole-second space-separated UTC, and RFC 3339 fallbacks.
    fake.set_software_vulnerabilities(vec![
        json!({
            "DeviceId": "dev-a",
            "FirstSeenTimestamp": "2020-11-01 08:00:00.0000000",
            "LastSeenTimestamp": "2020-11-03 10:13:34.8476880"
        }),
        json!({
            "deviceId": "dev-b",
            "firstSeenTimestamp": "2020-11-02 09:00:00",
            "lastSeenTimestamp": "2020-11-04 12:30:45"
        }),
        json!({
            "MachineId": "dev-a",
            "lastSeen": "2020-10-15T00:00:00Z"
        }),
    ]);
    let mixed = client
        .software_vulnerabilities_by_machine(&token, deadline())
        .await;
    assert_eq!(mixed.error, None);
    let summary = mixed.summary.unwrap();
    assert_eq!(summary.record_count, 3);
    assert_eq!(summary.distinct_device_count, 2);
    assert_eq!(
        summary.latest_seen_at,
        Some(Utc.with_ymd_and_hms(2020, 11, 4, 12, 30, 45).unwrap())
    );
}

#[tokio::test]
async fn scan_history_403_populates_asset_missing_permissions() {
    let (_dir, secret) = secret_file();
    let history_path = format!(
        "/api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId?$top={SCAN_HISTORY_PAGE_SIZE}"
    );

    // 1. Scan-history 403 and 401 WrongAudience populate asset_missing_permissions when
    //    require_authenticated_network_scans is true or unset.
    for (page, expected_err) in [
        (
            Page::status(StatusCode::FORBIDDEN),
            SourceError::PermissionDenied,
        ),
        (
            Page::json(
                StatusCode::UNAUTHORIZED,
                json!({ "error": { "code": "InvalidAudience", "message": "Invalid audience." } }),
            ),
            SourceError::WrongAudience,
        ),
    ] {
        for require_setting in [None, Some("true")] {
            let fake = FakeDefender::start().await;
            fake.all_onboarded();
            fake.set(&history_path, vec![page.clone()]);
            let mut settings = RuleSettings::defaults();
            if let Some(label) = require_setting {
                settings.asset_discovery =
                    TestSettings::defaults(asset_discovery::PARAMETERS.parameters).with(
                        asset_discovery::REQUIRE_AUTHENTICATED_NETWORK_SCANS.key,
                        SettingValue::Label {
                            label: label.to_owned(),
                        },
                    );
            }
            let collected = observe_all(
                &secret_config(&fake, secret.clone()),
                Some(healthy_roster()),
                &settings,
                deadline(),
            )
            .await;
            let asset = collected.receipt.asset_discovery.as_ref().unwrap();
            assert_eq!(
                asset.inputs.scan_definitions[0].history_error,
                Some(expected_err)
            );
            assert_eq!(
                asset.inputs.missing_permissions,
                vec![MACHINE_READ_ALL_PERMISSION.to_owned()],
                "require={require_setting:?} err={expected_err:?}"
            );
            assert_eq!(collected.health.state, HealthState::Degraded);
            assert_eq!(
                collected.health.reason,
                Some(CoverageReason::MissingPermission)
            );
            let asset_check = collected
                .check_results(WORKSPACE, TENANT_ID)
                .into_iter()
                .find(|check| check.collection().rule.id == asset_discovery::RULE.id)
                .unwrap();
            assert!(
                asset_check
                    .observations()
                    .iter()
                    .any(|obs| obs.key == format!("permission-{MACHINE_READ_ALL_PERMISSION}"))
            );
        }
    }

    // 2. When require_authenticated_network_scans is false, scan-history 403 does not populate
    //    asset_missing_permissions or degrade health.
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    fake.set(&history_path, vec![Page::status(StatusCode::FORBIDDEN)]);
    let mut opt_out = RuleSettings::defaults();
    opt_out.asset_discovery = TestSettings::defaults(asset_discovery::PARAMETERS.parameters).with(
        asset_discovery::REQUIRE_AUTHENTICATED_NETWORK_SCANS.key,
        SettingValue::Label {
            label: "false".to_owned(),
        },
    );
    let collected = observe_all(
        &secret_config(&fake, secret),
        Some(healthy_roster()),
        &opt_out,
        deadline(),
    )
    .await;
    let asset = collected.receipt.asset_discovery.as_ref().unwrap();
    assert!(asset.inputs.missing_permissions.is_empty());
    assert_eq!(collected.health.state, HealthState::Verified);
}

#[tokio::test]
async fn expanded_alerts_next_link_sets_alerts_truncated() {
    let (_dir, secret) = secret_file();
    let recent = (Utc::now() - ChronoDuration::hours(1)).to_rfc3339();
    let fake = FakeDefender::start().await;
    let expanded_path =
        "/v1.0/security/incidents?$filter=status%20ne%20%27redirected%27&$expand=alerts";
    let unexpanded_path = "/v1.0/security/incidents?$filter=status%20ne%20%27redirected%27";
    let payload = json!({
        "value": [
            {
                "id": "inc-truncated",
                "severity": "high",
                "status": "active",
                "createdDateTime": recent,
                "alerts": [{ "serviceSource": "microsoftDefenderForOffice365" }],
                "alerts@odata.nextLink": "https://graph.microsoft.com/v1.0/security/incidents/inc-truncated/alerts?$skiptoken=2"
            },
            {
                "id": "inc-null-next",
                "severity": "high",
                "status": "active",
                "createdDateTime": recent,
                "alerts": [{ "serviceSource": "microsoftDefenderForEndpoint" }],
                "alerts@odata.nextLink": null
            },
            {
                "id": "inc-complete",
                "severity": "high",
                "status": "active",
                "createdDateTime": recent,
                "alerts": [{ "serviceSource": "microsoftDefenderForEndpoint" }]
            }
        ]
    });
    fake.set(expanded_path, vec![Page::ok(payload.clone())]);
    fake.set(unexpanded_path, vec![Page::ok(payload)]);

    let (client, _, graph_token) = fixture_client_and_tokens(&fake, secret).await;
    let expanded = client.incidents(&graph_token, true, deadline()).await;
    assert_eq!(expanded.error, None);
    assert_eq!(expanded.items.len(), 3);
    assert!(expanded.items[0].alerts_truncated);
    assert!(!expanded.items[1].alerts_truncated);
    assert!(!expanded.items[2].alerts_truncated);

    let unexpanded = client.incidents(&graph_token, false, deadline()).await;
    assert_eq!(unexpanded.error, None);
    assert!(unexpanded.items.iter().all(|item| !item.alerts_truncated));
}

#[tokio::test]
async fn control_char_only_id_is_rejected_by_wire_parser() {
    let (_dir, secret) = secret_file();
    let recent = (Utc::now() - ChronoDuration::hours(1)).to_rfc3339();
    let fake = FakeDefender::start().await;
    let (client, defender_token, graph_token) = fixture_client_and_tokens(&fake, secret).await;

    // 1. machines: control-char-only ID rejected on page 1 as InvalidResponse and page 2 as PaginationGap.
    let machines_p1 = format!("/api/machines?$top={PAGE_SIZE}");
    fake.set(
        &machines_p1,
        vec![Page::ok(machines_page(
            vec![machine(
                "\u{0007}\u{0000}",
                Some("ctrl.corp.example"),
                None,
                "Windows11",
                "Onboarded",
                "Active",
                Some(1),
            )],
            None,
        ))],
    );
    let m1 = client.machines(&defender_token, deadline()).await;
    assert_eq!(m1.error, Some(SourceError::InvalidResponse));
    assert!(m1.items.is_empty());

    let machines_p2 = "/api/machines?$skiptoken=ctrl-p2";
    fake.set(
        &machines_p1,
        vec![Page::ok(machines_page(
            vec![machine(
                " \u{0007}mde-clean\u{0000} ",
                Some("ok.corp.example"),
                None,
                "Windows11",
                "Onboarded",
                "Active",
                Some(1),
            )],
            Some(fake.link(machines_p2)),
        ))],
    );
    fake.set(
        machines_p2,
        vec![Page::ok(machines_page(
            vec![machine(
                "\u{001f}",
                Some("bad.corp.example"),
                None,
                "Windows11",
                "Onboarded",
                "Active",
                Some(1),
            )],
            None,
        ))],
    );
    let m2 = client.machines(&defender_token, deadline()).await;
    assert_eq!(m2.error, Some(SourceError::PaginationGap));
    assert_eq!(m2.items.len(), 1);
    assert_eq!(m2.items[0].id, "mde-clean");

    // 2. alerts_v2, incidents, authenticated_scan_definitions, and recent_vulnerabilities reject control-char-only IDs.
    fake.set(
        "/v1.0/security/alerts_v2?$filter=serviceSource%20eq%20%27microsoftDefenderForEndpoint%27%20and%20status%20ne%20%27resolved%27",
        vec![Page::ok(json!({
            "value": [{
                "id": "\u{0007}",
                "serviceSource": "microsoftDefenderForEndpoint",
                "severity": "high",
                "status": "new",
                "createdDateTime": recent
            }]
        }))],
    );
    assert_eq!(
        client.alerts_v2(&graph_token, deadline()).await.error,
        Some(SourceError::InvalidResponse)
    );

    fake.set(
        "/v1.0/security/incidents?$filter=status%20ne%20%27redirected%27",
        vec![Page::ok(json!({
            "value": [{
                "id": "\u{0000}\u{001b}",
                "severity": "high",
                "status": "active",
                "createdDateTime": recent
            }]
        }))],
    );
    assert_eq!(
        client
            .incidents(&graph_token, false, deadline())
            .await
            .error,
        Some(SourceError::InvalidResponse)
    );

    fake.set(
        "/api/DeviceAuthenticatedScanDefinitions",
        vec![Page::ok(json!({
            "value": [{ "id": "\u{0007}", "isActive": true, "intervalInHours": 168 }]
        }))],
    );
    assert_eq!(
        client
            .authenticated_scan_definitions(&defender_token, deadline())
            .await
            .error,
        Some(SourceError::InvalidResponse)
    );

    fake.set_vulnerabilities(vec![json!({
        "id": "\u{0007}",
        "updatedOn": recent
    })]);
    let cutoff = Utc::now() - ChronoDuration::days(7);
    assert_eq!(
        client
            .recent_vulnerabilities(&defender_token, cutoff, deadline())
            .await
            .error,
        Some(SourceError::InvalidResponse)
    );
}

#[tokio::test]
async fn hunting_device_info_kql_scopes_unmanaged_count_and_maxif_timestamp() {
    let (_dir, secret) = secret_file();
    let fake = FakeDefender::start().await;
    fake.set_hunting_enabled(true);
    let expected_ts = Utc.with_ymd_and_hms(2026, 12, 6, 10, 0, 0).unwrap();
    fake.set(
        "/v1.0/security/runHuntingQuery",
        vec![
            Page::ok(json!({
                "results": [{
                    "totalDevices": 5,
                    "unmanagedDevices": 2,
                    "newestTimestamp": expected_ts.to_rfc3339()
                }]
            })),
            Page::ok(json!({
                "results": [{
                    "totalDevices": 3,
                    "unmanagedDevices": 0,
                    "newestTimestamp": null
                }]
            })),
        ],
    );
    let (client, _, graph_token) = fixture_client_and_tokens(&fake, secret).await;

    let first = client
        .run_hunting_device_info(&graph_token, 14, deadline())
        .await;
    assert_eq!(first.permission_granted, Some(true));
    assert_eq!(first.auth_error, None);
    assert_eq!(
        first.value,
        Some(DeviceInfoHuntingSummary {
            total_devices: 5,
            unmanaged_devices: 2,
            newest_timestamp: Some(expected_ts),
        })
    );

    let queries = fake.hunting_queries();
    assert_eq!(queries.len(), 1);
    let kql = &queries[0];
    assert!(kql.contains("DeviceInfo | where Timestamp >= ago(14d)"));
    assert!(kql.contains(
        "unmanagedDevices=dcountif(DeviceId, OnboardingStatus in ('Can be onboarded', 'Unsupported', 'Insufficient info'))"
    ));
    assert!(kql.contains(
        "newestTimestamp=maxif(Timestamp, OnboardingStatus in ('Can be onboarded', 'Unsupported', 'Insufficient info'))"
    ));
    assert!(!kql.contains("OnboardingStatus != 'Onboarded'"));
    assert!(!kql.contains("max(Timestamp)"));

    let empty_unmanaged = client
        .run_hunting_device_info(&graph_token, 14, deadline())
        .await;
    assert_eq!(empty_unmanaged.permission_granted, Some(true));
    assert_eq!(empty_unmanaged.auth_error, None);
    assert_eq!(
        empty_unmanaged.value,
        Some(DeviceInfoHuntingSummary {
            total_devices: 3,
            unmanaged_devices: 0,
            newest_timestamp: None,
        })
    );
}

#[tokio::test]
async fn graph_incidents_403_degrades_health_and_records_missing_permission() {
    let (_dir, secret) = secret_file();

    for (expand_label, incidents_path) in [
        (
            None,
            "/v1.0/security/incidents?$filter=status%20ne%20%27redirected%27",
        ),
        (
            Some("true"),
            "/v1.0/security/incidents?$filter=status%20ne%20%27redirected%27&$expand=alerts",
        ),
    ] {
        let fake = FakeDefender::start().await;
        fake.all_onboarded();
        fake.set(
            incidents_path,
            vec![Page::json(
                StatusCode::FORBIDDEN,
                json!({
                    "error": {
                        "code": "Forbidden",
                        "message": "Missing SecurityIncident.Read.All application permission."
                    }
                }),
            )],
        );
        let mut settings = RuleSettings::defaults();
        if let Some(label) = expand_label {
            settings.incidents_handled =
                TestSettings::defaults(incidents_handled::PARAMETERS.parameters).with(
                    incidents_handled::MDE_ONLY_INCIDENTS.key,
                    SettingValue::Label {
                        label: label.to_owned(),
                    },
                );
        }
        let collected = observe_all(
            &secret_config(&fake, secret.clone()),
            Some(healthy_roster()),
            &settings,
            deadline(),
        )
        .await;

        assert_eq!(collected.failure, None);
        assert_eq!(collected.graph_failure, None);
        assert_eq!(collected.health.state, HealthState::Degraded);
        assert_eq!(
            collected.health.reason,
            Some(CoverageReason::MissingPermission)
        );
        let inc = collected.receipt.incidents_handled.as_ref().unwrap();
        assert_eq!(
            inc.inputs.incidents_error,
            Some(SourceError::PermissionDenied)
        );
        assert_eq!(
            inc.inputs.missing_permissions,
            vec![SECURITY_INCIDENT_READ_ALL_PERMISSION.to_owned()]
        );
        assert_eq!(inc.assessment.outcome, Outcome::InsufficientEvidence);
        assert!(
            collected
                .receipt
                .alerts_triaged
                .as_ref()
                .unwrap()
                .inputs
                .missing_permissions
                .is_empty()
        );

        let inc_check = collected
            .check_results(WORKSPACE, TENANT_ID)
            .into_iter()
            .find(|check| check.collection().rule.id == incidents_handled::RULE.id)
            .unwrap();
        assert!(
            inc_check
                .observations()
                .iter()
                .any(|obs| obs.key == format!("permission-{SECURITY_INCIDENT_READ_ALL_PERMISSION}"))
        );
        let bundle = portable::export(WORKSPACE, &inc_check).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let expected = digest(&bytes);
        let verified =
            portable::verify_judged(bytes.as_slice(), &expected, ALL_RULES, &ALL_JUDGES).unwrap();
        assert_eq!(verified.outcome, ContractOutcome::InsufficientEvidence);
    }
}

#[test]
fn legacy_single_rule_receipt_json_deserializes_and_replays_without_new_fields() {
    let legacy_json = json!({
        "ruleVersion": RULE_VERSION,
        "settings": {
            "maxDaysSinceLastSeen": 7,
            "excludedDeviceNames": []
        },
        "inputs": {
            "observedAt": "2026-12-07T12:00:00Z",
            "roster": {
                "provider": "rippling",
                "roster": {
                    "asOf": "2026-12-07T11:55:00Z",
                    "complete": true,
                    "devices": [{
                        "id": "dev-legacy-1",
                        "serialNumber": "SN-LEGACY-01",
                        "hostname": "legacy-mac.corp.example",
                        "entraDeviceId": null,
                        "platform": "macos",
                        "sourcePlatform": "Macos"
                    }]
                }
            },
            "machines": [{
                "id": "mde-legacy-1",
                "computerDnsName": "legacy-mac.corp.example",
                "aadDeviceId": null,
                "osPlatform": "macOS",
                "version": "15.1",
                "onboardingStatus": "Onboarded",
                "healthStatus": "Active",
                "lastSeen": "2026-12-07T11:00:00Z"
            }],
            "machinesError": null,
            "missingPermissions": []
        },
        "assessment": {
            "outcome": "passed",
            "coverage": "complete",
            "coverageReasons": [],
            "missingParameters": [],
            "rosterSource": "Rippling",
            "rosterAsOf": "2026-12-07T11:55:00Z",
            "inScope": 1,
            "onboarded": 1,
            "notOnboarded": 0,
            "stale": 0,
            "unmatched": 0,
            "undecided": 0,
            "excluded": 0,
            "computers": [{
                "deviceId": "dev-legacy-1",
                "name": "legacy-mac.corp.example",
                "serialNumber": "SN-LEGACY-01",
                "entraDeviceId": null,
                "platform": "macos",
                "matchedMachineId": "mde-legacy-1",
                "matchedBy": "hostname",
                "onboardingStatus": "Onboarded",
                "healthStatus": "Active",
                "lastSeen": "2026-12-07T11:00:00Z",
                "standing": "onboarded",
                "reason": "Onboarded and last seen within window."
            }],
            "unmatchedComputers": [],
            "unmatchedMachines": []
        }
    });

    let root = legacy_json.as_object().unwrap();
    for omitted in [
        "alertsTriaged",
        "assetDiscovery",
        "incidentsHandled",
        "edrTelemetry",
        "vulnFreshness",
        "huntingPermissionGranted",
        "graphFailure",
    ] {
        assert!(!root.contains_key(omitted), "unexpected field {omitted}");
    }
    let machine_obj = legacy_json["inputs"]["machines"][0].as_object().unwrap();
    for omitted in ["exposureLevel", "deviceValue", "machineTags"] {
        assert!(
            !machine_obj.contains_key(omitted),
            "unexpected machine field {omitted}"
        );
    }

    let receipt: Receipt = serde_json::from_value(legacy_json).unwrap();
    assert!(receipt.alerts_triaged.is_none());
    assert!(receipt.asset_discovery.is_none());
    assert!(receipt.incidents_handled.is_none());
    assert!(receipt.edr_telemetry.is_none());
    assert!(receipt.vuln_freshness.is_none());
    assert!(receipt.hunting_permission_granted.is_none());
    assert!(receipt.graph_failure.is_none());
    assert_eq!(receipt.inputs.machines[0].exposure_level, None);
    assert_eq!(receipt.inputs.machines[0].device_value, None);
    assert!(receipt.inputs.machines[0].machine_tags.is_empty());

    let replayed = receipt.replay(&receipt.settings);
    assert_eq!(replayed.outcome, Outcome::Passed);
    assert_eq!(replayed.roster_source.as_deref(), Some("Rippling"));
    assert_eq!(receipt.replay_versioned(&receipt.settings), Some(replayed));
}
