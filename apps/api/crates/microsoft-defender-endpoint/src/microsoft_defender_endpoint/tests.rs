//! Unit and synthetic HTTP tests for Microsoft Defender for Endpoint
//! (`microsoft-defender-endpoint-sensor-coverage@1`). No test calls live Microsoft services.

use std::{
    collections::HashMap,
    io,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use open_compliance_google_workspace::portable::{MAX_BYTES, digest};
use serde_json::json;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, Failure, FixtureCredentials,
    auth::{AccessToken, CredentialSource, Credentials, DEFENDER_SCOPE},
    client::{DefenderClient, PAGE_SIZE},
    deadline, observe,
    rules::{self, JUDGE, MACHINE_READ_ALL_PERMISSION, Outcome, RULE, SourceError},
    test_support::{
        AAD_ONBOARDED, CLIENT_ID, CLIENT_SECRET, FakeDefender, MDE_ONBOARDED_AAD,
        MDE_ONBOARDED_HOST, Page, TENANT_ID, TokenBehavior, confirmed_no_exclusions_settings,
        default_settings, healthy_roster, machine, machines_page, rsa_certificate_file,
        secret_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome as ContractOutcome,
        health::HealthState, portable,
    },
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

    // The `$skip` listing states no total. A machine that left it while the pages were read moved
    // one never read onto the first page: a second look finds it, and the list has a gap.
    let numbered = |n: usize| {
        machine(
            &format!("{n:040x}"),
            Some("win.corp.example"),
            None,
            "Windows11",
            "Onboarded",
            "Active",
            Some(1),
        )
    };
    let page = |from: usize| {
        let machines = (from..from + PAGE_SIZE).map(numbered).collect();
        Page::ok(machines_page(machines, None))
    };
    let fake = FakeDefender::start().await;
    fake.set("/api/machines?$top=10000", vec![page(0), page(1)]);
    fake.set(
        "/api/machines?$top=10000&$skip=10000",
        vec![Page::ok(machines_page(Vec::new(), None))],
    );
    let (_dir, secret) = secret_file();
    let collected = observe(
        &secret_config(&fake, secret),
        Some(healthy_roster()),
        &confirmed_no_exclusions_settings(),
        deadline(),
    )
    .await;
    let inputs = &collected.receipt.inputs;
    assert_eq!(inputs.machines.len(), PAGE_SIZE + 1);
    assert_eq!(inputs.machines_error, Some(SourceError::PaginationGap));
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

    assert_eq!(sec_run.receipt.assessment.outcome, Outcome::Passed);
    // A lastSeen in the future is unknown, not recent.
    let mut ahead = sec_run.receipt.inputs.clone();
    for machine in &mut ahead.machines {
        machine.last_seen = Some(ahead.observed_at + chrono::Duration::hours(1));
    }
    assert_eq!(
        rules::assess(
            &ahead,
            &rules::Settings::from_test_settings(&sec_run.test_settings).unwrap()
        )
        .outcome,
        Outcome::InsufficientEvidence
    );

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
