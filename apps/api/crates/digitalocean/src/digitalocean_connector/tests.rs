//! Comprehensive unit tests for the DigitalOcean read-only connector:
//! - Pass, Fail, and InsufficientEvidence (missing scope naming exact scopes, paid-plan/invite-only
//!   gates, pagination/rate-limit gaps, and unset parameters) for ALL 32 automated rules
//! - Offline replay verification (`Receipt::replay()` AND `portable::Bundle::replay(rules::RULES)`)
//! - Secret redaction across `Debug`, `Display`, receipts, observations, and `tracing` logs
//! - Multi-page pagination (`links.pages.next` and `page_token`), SSRF protection, 429 retries,
//!   401 vs 403 vs 402 classification, and `Config::load_with` validation.

use std::{
    io,
    sync::{Arc, Mutex},
};

use axum::http::StatusCode;
use chrono::{Duration, Utc};
use serde_json::json;
use tokio::time::Instant;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, TokenSeal,
    client::{AccessToken, DigitaloceanClient, request_deadline},
    rules::*,
    test_support::{
        CANARY_APP_ENV_VALUE, CANARY_DB_PASSWORD, CANARY_MONITORING_PASSWORD, FakeDigitalocean,
        Page, TOKEN, full_parameters, passing_inputs, token_file,
    },
};
use crate::{
    connector_contract::{
        CoverageReason, Outcome, RuleIdentity, health::HealthState, portable,
        untested::passes_once_stopped,
    },
    server_secret::EncryptionSecret,
};

fn eval(rule: RuleIdentity, inputs: &Inputs) -> crate::connector_contract::CheckResult {
    let finished = inputs.observed_at;
    let started = finished - Duration::seconds(2);
    evaluate_one("northwind", rule, inputs, started, finished)
}

fn assert_replayable(result: &crate::connector_contract::CheckResult) {
    let bundle = portable::export("northwind", result).expect("export connector bundle");
    let verified = bundle
        .replay(RULES.iter().copied())
        .expect("portable Bundle::replay must succeed");
    assert_eq!(verified.outcome, result.outcome());
}

fn assert_missing_scope_names(
    result: &crate::connector_contract::CheckResult,
    expected_scope: &str,
) {
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert!(
        result
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission),
        "expected MissingPermission for {}, got {:?}",
        result.collection().rule.id,
        result.collection().coverage.reasons()
    );
    let combined: String = result
        .observations()
        .iter()
        .map(|o| o.detail.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        combined.contains(expected_scope),
        "expected observation to name scope '{expected_scope}' for {}, got: {combined}",
        result.collection().rule.id
    );
    assert_replayable(result);
}

// ============================================================================
// 1. Catalog, rule identity, and least-privilege scope invariants
// ============================================================================

// ============================================================================
// 2. All 32 rules: Pass, Fail, and InsufficientEvidence (scope / plan / gap)
// ============================================================================

#[test]
fn rule_29_app_platform_secrets_encrypted() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(APP_PLATFORM_SECRETS_ENCRYPTED, &inputs).outcome(),
        Outcome::Passed
    );

    // No app proves nothing about apps, so it does not pass; an unread list stays undecided (below).
    let mut none = passing_inputs(now);
    none.apps.clear();
    assert_eq!(
        eval(APP_PLATFORM_SECRETS_ENCRYPTED, &none).outcome(),
        Outcome::NotApplicable
    );

    // Fail: sensitive key stored as GENERAL plaintext
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.apps[0].env_vars.push(AppEnvVarMeta {
        component_name: "api".to_owned(),
        key: "STRIPE_API_KEY".to_owned(),
        scope: "RUN_TIME".to_owned(),
        env_type: "GENERAL".to_owned(),
    });
    let fail = eval(APP_PLATFORM_SECRETS_ENCRYPTED, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    let mut second = fail_inputs.apps[0].clone();
    second.id = "app-2".to_owned();
    second.name = "worker".to_owned();
    fail_inputs.apps.push(second);
    let both = eval(APP_PLATFORM_SECRETS_ENCRYPTED, &fail_inputs);
    assert_eq!(
        both.failing_resources()
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>(),
        ["app/app-1", "app/app-2"]
    );
    assert_replayable(&both);
    fail_inputs.apps_error = Some(SourceError::PaginationGap);
    let partial = eval(APP_PLATFORM_SECRETS_ENCRYPTED, &fail_inputs);
    assert_eq!(partial.outcome(), Outcome::Failed);
    assert!(partial.failing_resources().is_empty());
    fail_inputs.apps_error = None;
    fail_inputs.apps[1].id.clear();
    assert!(
        eval(APP_PLATFORM_SECRETS_ENCRYPTED, &fail_inputs)
            .failing_resources()
            .is_empty()
    );

    // InsufficientEvidence: secretKeyPatterns unset
    let mut unset = passing_inputs(now);
    unset.parameters.secret_key_patterns = None;
    assert_eq!(
        eval(APP_PLATFORM_SECRETS_ENCRYPTED, &unset).outcome(),
        Outcome::InsufficientEvidence
    );

    // InsufficientEvidence: missing app:read
    let mut missing = passing_inputs(now);
    missing.apps.clear();
    missing.apps_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(APP_PLATFORM_SECRETS_ENCRYPTED, &missing), "app:read");
}

#[test]
fn rule_30_secrets_manager_rotation_hygiene() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(SECRETS_MANAGER_ROTATION_HYGIENE, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: active secret updated_at older than 90 days
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.secrets_metadata[0].updated_at = Some(now - Duration::days(150));
    let fail = eval(SECRETS_MANAGER_ROTATION_HYGIENE, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    assert_eq!(fail.failing_resources()[0].id, "secret/nyc3/stripe-api-key");
    let mut unknown = fail_inputs.secrets_metadata[0].clone();
    unknown.name = "other".to_owned();
    unknown.created_at = None;
    unknown.updated_at = None;
    fail_inputs.secrets_metadata.push(unknown);
    let mixed = eval(SECRETS_MANAGER_ROTATION_HYGIENE, &fail_inputs);
    assert_eq!(mixed.outcome(), Outcome::Failed);
    assert!(mixed.failing_resources().is_empty());

    // InsufficientEvidence (OutOfLicence): Secrets Manager unused (0 secrets) — NEVER Fail!
    let mut unused = passing_inputs(now);
    unused.secrets_metadata.clear();
    let res = eval(SECRETS_MANAGER_ROTATION_HYGIENE, &unused);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    assert_replayable(&res);

    // InsufficientEvidence: missing security:read (NEVER names secret:read!)
    let mut missing = passing_inputs(now);
    missing.secrets_metadata.clear();
    missing.secrets_error = Some(SourceError::PermissionDenied);
    let miss_res = eval(SECRETS_MANAGER_ROTATION_HYGIENE, &missing);
    assert_missing_scope_names(&miss_res, "security:read");
    for obs in miss_res.observations() {
        assert!(!obs.detail.contains("secret:read"));
    }
}

// ============================================================================
// 3. HTTP client: end-to-end collection, multi-page pagination, SSRF, 429,
//    error classification, and secret redaction
// ============================================================================

#[derive(Clone, Default)]
struct LogCapture(Arc<Mutex<Vec<u8>>>);

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogCapture {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(self.0.clone())
    }
}

#[tokio::test]
async fn end_to_end_collect_redacts_all_secrets_and_never_calls_secret_value_endpoint() {
    let fake = FakeDigitalocean::start().await;
    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let token = AccessToken::parse(TOKEN).expect("parse PAT");

    // Capture tracing logs while verifying & collecting
    let capture = LogCapture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // Verify Debug/Display redaction on token, seal, and config
    let secret = EncryptionSecret::from_bytes(&[42; 32]);
    let seal = TokenSeal::new(&secret);
    let (_pat_dir, pat_path) = token_file();
    let cfg = Config::fixture("northwind", fake.origin.clone(), pat_path);
    tracing::info!(?token, %token, ?seal, ?cfg, "testing redaction");
    assert_eq!(format!("{token:?}"), "AccessToken(..)");
    assert_eq!(format!("{token}"), "AccessToken(..)");
    assert_eq!(format!("{seal:?}"), "TokenSeal(..)");
    assert!(!format!("{cfg:?}").contains(TOKEN));

    // Seal & open round-trip + AAD binding check
    let sealed = seal.seal("northwind", "team-northwind-1", &token).unwrap();
    assert_eq!(
        seal.open("northwind", "team-northwind-1", &sealed),
        Some(token.clone())
    );
    assert!(seal.open("other-ws", "team-northwind-1", &sealed).is_none());
    assert!(seal.open("northwind", "other-team", &sealed).is_none());

    let started = Utc::now();
    let inputs = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    let finished = Utc::now().max(inputs.observed_at);

    // Confirm GET /v2/security/secrets/{secret} and unused DOKS /upgrades were NEVER requested
    assert_eq!(fake.hits("/v2/security/secrets/stripe-api-key"), 0);
    assert_eq!(fake.hits("/v2/kubernetes/clusters/doks-prod-1/upgrades"), 0);
    assert_eq!(fake.hits("/v2/security/secrets?per_page=200&page=1"), 1);
    assert_eq!(inputs.secrets_metadata[0].version, "3");
    assert_eq!(inputs.vpcs[0].members[0].tags, vec!["prod".to_owned()]);

    let receipt = Receipt::new(inputs.clone());
    assert_eq!(receipt.replay(), receipt);
    let results = evaluate_all("northwind", &inputs, started, finished);
    assert_eq!(results.len(), 32);
    for result in &results {
        assert_eq!(
            result.outcome(),
            Outcome::Passed,
            "end-to-end rule {} failed: {}",
            result.collection().rule.id,
            result.description()
        );
        assert_replayable(result);
    }

    // Secret redaction check across serialized receipt, observations, and tracing logs
    let receipt_json = serde_json::to_string(&receipt).unwrap();
    let results_json = serde_json::to_string(&results).unwrap();
    let logs = String::from_utf8_lossy(&capture.0.lock().unwrap()).into_owned();
    for secret_needle in [
        TOKEN,
        CANARY_APP_ENV_VALUE,
        CANARY_DB_PASSWORD,
        CANARY_MONITORING_PASSWORD,
        "must-never-be-stored",
        "secret-pass",
    ] {
        assert!(
            !receipt_json.contains(secret_needle),
            "secret leaked into receipt JSON: {secret_needle}"
        );
        assert!(
            !results_json.contains(secret_needle),
            "secret leaked into check results JSON: {secret_needle}"
        );
        assert!(
            !logs.contains(secret_needle),
            "secret leaked into tracing logs: {secret_needle}"
        );
    }
}

#[tokio::test]
async fn multi_page_pagination_ssrf_guard_and_rate_limit_retry() {
    let fake = FakeDigitalocean::start().await;
    let client = DigitaloceanClient::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(std::time::Duration::from_millis(5));
    let token = AccessToken::parse(TOKEN).unwrap();

    // Multi-page firewalls across 2 pages, with first request returning 429 + Retry-After: 0
    fake.set(
        "/v2/firewalls?per_page=200&page=1",
        vec![
            Page::status(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "id": "too_many_requests", "message": "API Rate limit exceeded." }),
            )
            .header("Retry-After", "0"),
            Page::ok(json!({
                "firewalls": [{
                    "id": "fw-p1",
                    "name": "fw-page-1",
                    "status": "succeeded",
                    "droplet_ids": [201],
                    "tags": ["prod"],
                    "inbound_rules": []
                }],
                "links": { "pages": { "next": fake.link("/v2/firewalls?per_page=200&page=2") } },
                "meta": { "total": 2 }
            })),
        ],
    );
    fake.set(
        "/v2/firewalls?per_page=200&page=2",
        vec![Page::ok(json!({
            "firewalls": [{
                "id": "fw-p2",
                "name": "fw-page-2",
                "status": "succeeded",
                "droplet_ids": [],
                "tags": [],
                "inbound_rules": [{
                    "protocol": "tcp",
                    "ports": "22",
                    "action": "allow",
                    "sources": { "addresses": ["0.0.0.0/0"] }
                }]
            }],
            "meta": { "total": 2 }
        }))],
    );

    // Token-based multi-page Insights destinations (exercises clearing page_token and advancing
    // page_num from pagination.page rather than re-fetching page 2)
    fake.set(
        "/v2/insights/log-export/destinations?pagination.per_page=200&pagination.page=1",
        vec![Page::ok(json!({
            "destinations": [{
                "uuid": "dest-1",
                "name": "Dest 1",
                "endpoint": "https://logs1.northwind.example/otlp",
                "enabled": true,
                "status": { "delivery_status": "DELIVERY_STATUS_ACTIVE" }
            }],
            "pagination": { "next_page_token": "tok-page-2" }
        }))],
    );
    fake.set(
        "/v2/insights/log-export/destinations?pagination.per_page=200&page_token=tok-page-2",
        vec![Page::ok(json!({
            "destinations": [{
                "uuid": "dest-siem-1",
                "name": "Dest 2",
                "endpoint": "https://logs2.northwind.example/otlp",
                "enabled": true,
                "status": { "delivery_status": "DELIVERY_STATUS_ACTIVE" }
            }],
            "pagination": { "page": 2, "pages": 3 }
        }))],
    );
    fake.set(
        "/v2/insights/log-export/destinations?pagination.per_page=200&pagination.page=3",
        vec![Page::ok(json!({
            "destinations": [{
                "uuid": "dest-siem-2",
                "name": "Dest 3",
                "endpoint": "https://logs3.northwind.example/otlp",
                "enabled": true,
                "status": { "delivery_status": "DELIVERY_STATUS_ACTIVE" }
            }],
            "pagination": { "page": 3, "pages": 3 }
        }))],
    );

    let inputs = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(inputs.firewalls.len(), 2);
    assert_eq!(inputs.firewalls_error, None);
    assert_eq!(fake.hits("/v2/firewalls?per_page=200&page=1"), 2);
    assert_eq!(fake.hits("/v2/firewalls?per_page=200&page=2"), 1);
    assert_eq!(inputs.insights_log_export_error, None);
    let dest_uuids: Vec<&str> = inputs
        .insights_log_destinations
        .iter()
        .map(|d| d.uuid.as_str())
        .collect();
    assert_eq!(dest_uuids, vec!["dest-1", "dest-siem-1", "dest-siem-2"]);
    assert_eq!(
        fake.hits("/v2/insights/log-export/destinations?pagination.per_page=200&pagination.page=2"),
        0
    );
    assert_eq!(
        fake.hits("/v2/insights/log-export/destinations?pagination.per_page=200&pagination.page=3"),
        1
    );
    assert_eq!(
        eval(FIREWALL_NO_OPEN_ADMIN_PORTS, &inputs).outcome(),
        Outcome::Failed
    );

    // SSRF guard: off-origin next link MUST abort with PaginationGap
    fake.set(
        "/v2/firewalls?per_page=200&page=1",
        vec![Page::ok(json!({
            "firewalls": [{
                "id": "fw-p1",
                "name": "fw-page-1",
                "status": "succeeded",
                "droplet_ids": [],
                "tags": [],
                "inbound_rules": []
            }],
            "links": { "pages": { "next": "https://evil.example/v2/firewalls?page=2" } },
            "meta": { "total": 2 }
        }))],
    );
    let ssrf_inputs = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(
        ssrf_inputs.firewalls_error,
        Some(SourceError::PaginationGap)
    );
    let fw_res = eval(FIREWALL_NO_OPEN_ADMIN_PORTS, &ssrf_inputs);
    assert_eq!(fw_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        fw_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::PaginationGap)
    );

    // An empty findings list is zero findings. A filtered answer without the list is decided from
    // the whole scan, and a scan that states no list anywhere is not zero findings.
    assert_eq!(
        eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &inputs).outcome(),
        Outcome::Passed
    );
    let latest = "/v2/security/scans/latest";
    let scan = |findings: Option<serde_json::Value>| {
        let mut scan = json!({
            "id": "scan-100",
            "status": "COMPLETED",
            "created_at": inputs.cspm_latest_scan.as_ref().unwrap().created_at
        });
        if let Some(findings) = findings {
            scan["findings"] = findings;
        }
        Page::ok(json!({ "scan": scan }))
    };
    let finding =
        |severity: &str| json!([{ "rule_uuid": "r-1", "name": "Open", "severity": severity }]);
    let forbidden = Page::status(StatusCode::FORBIDDEN, json!({ "id": "forbidden" }));
    let not_stated = Some(SourceError::NotStated);
    for (whole, critical, error, outcome) in [
        (
            scan(None),
            scan(None),
            not_stated,
            Outcome::InsufficientEvidence,
        ),
        (
            scan(Some(finding("LOW"))),
            scan(None),
            None,
            Outcome::Passed,
        ),
        (
            scan(Some(finding("HIGH"))),
            scan(None),
            None,
            Outcome::Failed,
        ),
        (
            scan(Some(finding(""))),
            scan(None),
            not_stated,
            Outcome::InsufficientEvidence,
        ),
        // A severity the filtered answer does not repeat is the one asked for.
        (
            scan(None),
            scan(Some(finding(""))),
            not_stated,
            Outcome::Failed,
        ),
        // A read that failed is reported before a list that was left out.
        (
            forbidden,
            scan(None),
            Some(SourceError::PermissionDenied),
            Outcome::InsufficientEvidence,
        ),
    ] {
        fake.set(&format!("{latest}?per_page=200&page=1"), vec![whole]);
        fake.set(
            &format!("{latest}?severity=CRITICAL&per_page=200&page=1"),
            vec![critical],
        );
        fake.set(
            &format!("{latest}?severity=HIGH&per_page=200&page=1"),
            vec![scan(None)],
        );
        fake.set(
            "/v2/security/scans/scan-100/findings/r-1/affected_resources?per_page=200&page=1",
            vec![Page::ok(json!({ "affected_resources": [] }))],
        );
        let found = client
            .collect(
                &token,
                "team-northwind-1",
                "Northwind",
                full_parameters(),
                Instant::now() + std::time::Duration::from_secs(30),
            )
            .await;
        assert_eq!(found.cspm_findings_error, error);
        let result = eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &found);
        assert_eq!(result.outcome(), outcome);
        if error == not_stated {
            assert_eq!(
                result.collection().coverage.reasons(),
                &[CoverageReason::NotStated]
            );
        }
        // A list that was left out is no fault of the connection; a refused read is.
        let state = if error == Some(SourceError::PermissionDenied) {
            HealthState::Degraded
        } else {
            HealthState::Verified
        };
        let mut otherwise_complete = passing_inputs(Utc::now());
        otherwise_complete.cspm_findings_error = found.cspm_findings_error;
        assert_eq!(otherwise_complete.health().state, state);
    }

    // A firewall deleted while the pages are read lowers the total and moves another one, never
    // read, onto the first page.
    let firewall = json!({
        "id": "fw-p1", "name": "fw-page-1", "status": "succeeded",
        "droplet_ids": [], "tags": [], "inbound_rules": []
    });
    fake.set(
        "/v2/firewalls?per_page=200&page=1",
        vec![Page::ok(json!({
            "firewalls": [firewall],
            "links": { "pages": { "next": fake.link("/v2/firewalls?per_page=200&page=2") } },
            "meta": { "total": 2 }
        }))],
    );
    fake.set(
        "/v2/firewalls?per_page=200&page=2",
        vec![Page::ok(json!({ "firewalls": [], "meta": { "total": 1 } }))],
    );
    let shrunk = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(shrunk.firewalls_error, Some(SourceError::PaginationGap));
    assert_eq!(
        eval(FIREWALL_NO_OPEN_ADMIN_PORTS, &shrunk).outcome(),
        Outcome::InsufficientEvidence
    );
}

// ============================================================================
// 4. Regression tests for PR #319 review findings
// ============================================================================

#[test]
fn numeric_parameter_bounds_reject_u32_max_and_replay_never_panics() {
    type ParamCase = (&'static str, fn(&mut Parameters));

    let now = Utc::now();
    assert!(full_parameters().validate(now).is_ok());

    let cases: &[ParamCase] = &[
        ("invalid_max_spaces_key_age_days", |p| {
            p.max_spaces_key_age_days = Some(u32::MAX);
        }),
        ("invalid_min_rsa_key_bits", |p| {
            p.min_rsa_key_bits = Some(u32::MAX);
        }),
        ("invalid_min_rsa_key_bits", |p| {
            p.min_rsa_key_bits = Some(0);
        }),
        ("invalid_min_log_retention_days", |p| {
            p.min_log_retention_days = Some(u32::MAX);
        }),
        ("invalid_max_microvm_token_lifetime_days", |p| {
            p.max_microvm_token_lifetime_days = Some(u32::MAX);
        }),
        ("invalid_eol_warning_days", |p| {
            p.eol_warning_days = Some(u32::MAX);
        }),
        ("invalid_max_backup_age_hours", |p| {
            p.max_backup_age_hours = Some(u32::MAX);
        }),
        ("invalid_min_certificate_validity_days", |p| {
            p.min_certificate_validity_days = Some(u32::MAX);
        }),
        ("invalid_max_droplet_backup_age_days", |p| {
            p.max_droplet_backup_age_days = Some(u32::MAX);
        }),
        ("invalid_max_volume_snapshot_age_days", |p| {
            p.max_volume_snapshot_age_days = Some(u32::MAX);
        }),
        ("invalid_max_secret_age_days", |p| {
            p.max_secret_age_days = Some(u32::MAX);
        }),
        ("invalid_max_scan_age_days", |p| {
            p.max_scan_age_days = Some(u32::MAX);
        }),
        ("invalid_max_finding_age_days", |p| {
            p.max_finding_age_days = Some(u32::MAX);
        }),
    ];

    for &(expected_err, mutate) in cases {
        let mut params = full_parameters();
        mutate(&mut params);
        assert_eq!(
            params.validate(now).map_err(|code| code.as_str()),
            Err(expected_err)
        );
    }

    // Stored/replayed receipt with u32::MAX in EVERY numeric parameter must never panic
    let mut extreme = passing_inputs(now);
    extreme.parameters.max_spaces_key_age_days = Some(u32::MAX);
    extreme.parameters.min_rsa_key_bits = Some(u32::MAX);
    extreme.parameters.min_log_retention_days = Some(u32::MAX);
    extreme.parameters.max_microvm_token_lifetime_days = Some(u32::MAX);
    extreme.parameters.eol_warning_days = Some(u32::MAX);
    extreme.parameters.max_backup_age_hours = Some(u32::MAX);
    extreme.parameters.min_certificate_validity_days = Some(u32::MAX);
    extreme.parameters.max_droplet_backup_age_days = Some(u32::MAX);
    extreme.parameters.max_volume_snapshot_age_days = Some(u32::MAX);
    extreme.parameters.max_secret_age_days = Some(u32::MAX);
    extreme.parameters.max_scan_age_days = Some(u32::MAX);
    extreme.parameters.max_finding_age_days = Some(u32::MAX);

    let receipt = Receipt::new(extreme.clone());
    assert_eq!(receipt.replay(), receipt);
    let results = evaluate_all("northwind", &extreme, now - Duration::seconds(2), now);
    assert_eq!(results.len(), 32);
    for r in &results {
        assert_replayable(r);
    }
    assert_eq!(
        eval(DATABASE_SUPPORTED_VERSION, &extreme).outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        eval(CERTIFICATES_VALID_AND_NOT_EXPIRING, &extreme).outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        eval(DATABASE_BACKUPS_PRESENT, &extreme).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn redirect_refusal_path_segment_validation_and_offline_replay_tamper_detection() {
    // 319-42: HTTP 3xx redirect must be refused (Policy::none())
    let fake = FakeDigitalocean::start().await;
    fake.set(
        "/v2/account",
        vec![
            Page::status(StatusCode::FOUND, json!({}))
                .header("Location", &fake.link("/v2/redirect-target")),
        ],
    );
    fake.set(
        "/v2/redirect-target",
        vec![Page::ok(json!({ "account": { "uuid": "evil" } }))],
    );
    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let token = AccessToken::parse(TOKEN).unwrap();
    assert_eq!(
        client.verify_account(&token, request_deadline()).await,
        Err(SourceError::Unavailable)
    );
    assert_eq!(fake.hits("/v2/redirect-target"), 0);

    // 319-46: build_url rejects empty, ".", and ".." path segments
    for bad in ["", ".", ".."] {
        assert_eq!(
            client.build_url(&["v2", "vpcs", bad, "members"], &[]),
            Err(SourceError::InvalidResponse)
        );
    }

    // A pass says it passed over the Droplets that are off, for every test that skips them.
    let mut in_use = passing_inputs(Utc::now());
    let mut droplet = in_use.droplets[0].clone();
    droplet.id = 202;
    droplet.features.clear();
    droplet.tags.clear();
    droplet.latest_backup_at = None;
    in_use.droplets.push(droplet);
    let mut off = in_use.clone();
    off.droplets[1].status = "off".to_owned();
    let results = |inputs: &Inputs| {
        let all = RULES.iter().map(|rule| eval(*rule, inputs));
        all.collect::<Vec<_>>()
    };
    let stopped = passes_once_stopped(&results(&in_use), &results(&off));
    assert_eq!(stopped.len(), 3, "{stopped:?}");

    // 319-42: offline replay tamper detection
    let sha256_digest = |bytes: &[u8]| -> String {
        let hash = ring::digest::digest(&ring::digest::SHA256, bytes);
        let mut out = String::from("sha256:");
        for byte in hash.as_ref() {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    };
    let now = Utc::now();
    let inputs = passing_inputs(now);
    let mut unfiltered = passing_inputs(now);
    unfiltered.firewalls.clear();
    assert_eq!(
        eval(FIREWALL_NO_OPEN_ADMIN_PORTS, &unfiltered).outcome(),
        Outcome::InsufficientEvidence,
        "a public Droplet without any Cloud Firewall must not pass"
    );
    let result = eval(FIREWALL_NO_OPEN_ADMIN_PORTS, &inputs);
    let mut bundle = portable::export("northwind", &result).expect("export");
    let raw = serde_json::to_vec(&bundle).expect("serialize");
    let digest = sha256_digest(&raw);
    assert!(portable::verify(raw.as_slice(), &digest, RULES.iter().copied()).is_ok());
    assert!(portable::verify(raw.as_slice(), "sha256:0000", RULES.iter().copied()).is_err());

    // Tamper with outcome inside record -> portable::verify MUST reject even with recomputed digest
    bundle.record["outcome"] = json!("failed");
    let tampered = serde_json::to_vec(&bundle).expect("serialize tampered");
    let tampered_digest = sha256_digest(&tampered);
    assert!(
        portable::verify(tampered.as_slice(), &tampered_digest, RULES.iter().copied()).is_err()
    );
}

// ============================================================================
// 5. Connector facts audit (IAN-548) behavior tests: F-11..F-16, F-46..F-53, F-87
// ============================================================================
