//! Comprehensive unit and fake-HTTP tests for the Heroku read-only connector.

use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use chrono::Utc;
use serde_json::json;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, TokenSeal,
    client::{AccessToken, Heroku, SourceError, redact_drain_url, redact_endpoint_url},
    collect_with_token,
    rules::{
        APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED, CONNECTOR_NO_STALE_SSH_KEYS,
        CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED, ENTERPRISE_AUDIT_ARCHIVES_RETAINED,
        ENTERPRISE_AUDIT_TRAIL_ACTIVE, LEAVERS_REMOVED, PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED,
        Parameters, RULES, Receipt, SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING, SSO_CONFIGURED,
        STALE_TEAM_INVITATIONS, TEAM_ADDON_CONTROLS_ENFORCED, evaluate_all,
    },
    test_support::{
        DRAIN_SECRET, FakeHeroku, OAUTH_LIST_SECRET, Page, TELEMETRY_HEADER_SECRET, TOKEN,
        northwind_hr_roster, northwind_parameters, northwind_passing_inputs, write_token_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CheckResult, CoverageReason, Outcome, health::HealthState, portable},
    connector_inventory::SecretReference,
    server_secret::EncryptionSecret,
};

fn find_rule<'a>(results: &'a [CheckResult], rule_id: &str) -> &'a CheckResult {
    results
        .iter()
        .find(|result| result.collection().rule.id == rule_id)
        .unwrap_or_else(|| panic!("missing result for {rule_id}"))
}

fn assert_portable_replay(results: &[CheckResult]) {
    for result in results {
        let bundle = portable::export("northwind", result).expect("export check bundle");
        let verified = bundle.replay(RULES.iter().copied()).unwrap_or_else(|err| {
            panic!(
                "portable replay failed for {}: {err}",
                result.collection().rule.id
            )
        });
        assert_eq!(verified.outcome, result.outcome());
        assert_eq!(verified.check_id, bundle.check_id);
    }
}

// ============================================================================
// 1. Catalog, RuleIdentity, Scope, Config & TokenSeal invariants
// ============================================================================

#[test]
fn config_loading_enforces_private_mode_oidc_encryption_secret_and_token_file() {
    let private_policy = AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let demo_policy = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let secret = || Ok(Some(EncryptionSecret::from_bytes(&[9; 32])));
    let no_secret = || Ok(None);

    // Unset returns Ok(None).
    assert!(
        Config::load_with(&private_policy, true, &|_| None, no_secret)
            .unwrap()
            .is_none()
    );

    let dir = tempfile::tempdir().unwrap();
    let valid_path = write_token_file(dir.path(), &format!("{TOKEN}\n"));
    let valid_path_str = valid_path.display().to_string();

    let valid_env = |key: &str| match key {
        "OPEN_COMPLIANCE_HEROKU_WORKSPACE" => Some("northwind".to_owned()),
        "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE" => Some(valid_path_str.clone()),
        _ => None,
    };

    // Public demo refused.
    assert!(Config::load_with(&demo_policy, true, &valid_env, secret).is_err());
    // Missing shared OIDC refused.
    assert!(Config::load_with(&private_policy, false, &valid_env, secret).is_err());
    // Missing encryption secret refused.
    assert!(Config::load_with(&private_policy, true, &valid_env, no_secret).is_err());
    // Demo workspace refused.
    let demo_ws = |key: &str| match key {
        "OPEN_COMPLIANCE_HEROKU_WORKSPACE" => Some("demo".to_owned()),
        "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE" => Some(valid_path_str.clone()),
        _ => None,
    };
    assert!(Config::load_with(&private_policy, true, &demo_ws, secret).is_err());

    // Missing token file env var when workspace is set -> refused naming the setting.
    let no_token_env = |key: &str| match key {
        "OPEN_COMPLIANCE_HEROKU_WORKSPACE" => Some("northwind".to_owned()),
        _ => None,
    };
    let err = Config::load_with(&private_policy, true, &no_token_env, secret).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("OPEN_COMPLIANCE_HEROKU_TOKEN_FILE"),
        "unexpected error: {err}"
    );

    // Token file set without workspace -> refused naming workspace.
    let no_ws_env = |key: &str| match key {
        "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE" => Some(valid_path_str.clone()),
        _ => None,
    };
    let err = Config::load_with(&private_policy, true, &no_ws_env, secret).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("OPEN_COMPLIANCE_HEROKU_WORKSPACE"),
        "unexpected error: {err}"
    );

    // Missing path, directory, empty file, NUL byte, malformed token, and non-regular file refused.
    let missing_path = dir.path().join("does-not-exist").display().to_string();
    let dir_path = dir.path().display().to_string();
    let empty_path = dir.path().join("empty-token");
    std::fs::write(&empty_path, "   \r\n").unwrap();
    let nul_path = dir.path().join("nul-token");
    std::fs::write(&nul_path, b"HRKU-abc\0def").unwrap();
    let bad_token_path = dir.path().join("bad-token");
    std::fs::write(&bad_token_path, "has whitespace inside").unwrap();

    let mut bad_paths = vec![
        missing_path,
        dir_path,
        empty_path.display().to_string(),
        nul_path.display().to_string(),
        bad_token_path.display().to_string(),
    ];
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link_path = dir.path().join("token-symlink");
        symlink(&valid_path, &link_path).unwrap();
        bad_paths.push(link_path.display().to_string());
        if std::path::Path::new("/dev/null").exists() {
            bad_paths.push("/dev/null".to_owned());
        }
    }
    for bad in bad_paths {
        let env = |key: &str| match key {
            "OPEN_COMPLIANCE_HEROKU_WORKSPACE" => Some("northwind".to_owned()),
            "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE" => Some(bad.clone()),
            _ => None,
        };
        let err = Config::load_with(&private_policy, true, &env, secret).unwrap_err();
        assert!(
            err.to_string()
                .starts_with("OPEN_COMPLIANCE_HEROKU_TOKEN_FILE"),
            "unexpected error for {bad}: {err}"
        );
    }

    // Valid configuration succeeds and exposes file SecretReference.
    let cfg = Config::load_with(&private_policy, true, &valid_env, secret)
        .unwrap()
        .unwrap();
    assert_eq!(cfg.workspace(), "northwind");
    assert_eq!(
        cfg.secret_reference(),
        SecretReference::file(valid_path_str)
    );
}

#[test]
fn token_seal_binds_workspace_and_target_aad_and_redacts_debug() {
    let seal = TokenSeal::new(&EncryptionSecret::from_bytes(&[5; 32]));
    let token = AccessToken::parse(TOKEN).unwrap();
    let sealed = seal.seal("northwind", "acc-1", &token).unwrap();
    assert_eq!(
        seal.open("northwind", "acc-1", &sealed),
        Some(token.clone())
    );
    assert_eq!(seal.open("other-ws", "acc-1", &sealed), None);
    assert_eq!(seal.open("northwind", "acc-2", &sealed), None);

    let mut tampered = sealed.clone();
    tampered[0] ^= 0xFF;
    assert_eq!(seal.open("northwind", "acc-1", &tampered), None);

    assert_eq!(format!("{token:?}"), "AccessToken(..)");
    assert_eq!(format!("{seal:?}"), "TokenSeal(..)");
    assert!(!format!("{token:?}").contains(TOKEN));
}

// ============================================================================
// 2. All 28 rules passing + offline replay (Receipt::replay & Bundle::replay)
// ============================================================================

// ============================================================================
// 3. Pass / Fail / InsufficientEvidence tests for EVERY SINGLE ONE of the 28 rules
// ============================================================================

// ============================================================================
// 4. End-to-end HTTP collection, Pagination, 401/402/403/429 & Secret Redaction
// ============================================================================

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(self.0.clone())
    }
}

#[tokio::test]
async fn end_to_end_northwind_collection_passes_all_28_rules_and_redacts_every_secret() {
    let fake = FakeHeroku::start_northwind().await;
    let heroku = Heroku::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = AccessToken::parse(TOKEN).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    let log_buf = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log_buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let collected = collect_with_token(
        &heroku,
        "acc-northwind-1",
        "Northwind Compliance",
        northwind_parameters(),
        Some(northwind_hr_roster(Utc::now())),
        Some(&token),
        deadline,
    )
    .await;

    assert!(collected.failure.is_none());
    assert!(collected.complete);
    assert_eq!(collected.results.len(), 28);
    for result in &collected.results {
        assert_eq!(
            result.outcome(),
            Outcome::Passed,
            "rule {} did not pass: {:?}",
            result.collection().rule.id,
            result.observations()
        );
    }
    assert_portable_replay(&collected.results);
    assert_eq!(collected.receipt.replay(), collected.receipt);

    // Verify ZERO secret leakage across Debug, Receipt JSON, CheckResult JSON, observations, logs!
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let results_json = serde_json::to_string(&collected.results).unwrap();
    let captured_logs = String::from_utf8_lossy(&log_buf.0.lock().unwrap()).into_owned();
    let debug_token = format!("{token:?}");
    let debug_client = format!("{heroku:?}");

    for forbidden in [
        TOKEN,
        DRAIN_SECRET,
        TELEMETRY_HEADER_SECRET,
        OAUTH_LIST_SECRET,
        "d.secret-drain-token-999",
        "HRKU-refresh-secret-999",
        "grant-secret-code-123",
        "secret-archive-sig",
    ] {
        assert!(
            !receipt_json.contains(forbidden),
            "leaked {forbidden} in receipt"
        );
        assert!(
            !results_json.contains(forbidden),
            "leaked {forbidden} in results"
        );
        assert!(
            !captured_logs.contains(forbidden),
            "leaked {forbidden} in logs"
        );
        assert!(
            !debug_token.contains(forbidden),
            "leaked {forbidden} in token Debug"
        );
        assert!(
            !debug_client.contains(forbidden),
            "leaked {forbidden} in client Debug"
        );
    }

    // Verify Cedar log-drain URL credentials stripped cleanly while preserving scheme & host:port.
    let drains = collected
        .receipt
        .inputs
        .app_log_drains
        .get("app-prod-1")
        .unwrap();
    assert_eq!(drains[0].redacted_url, "https://logs.siem.example:8443");
    assert_eq!(drains[0].scheme, "https");
    assert!(!drains[0].has_insecure_fragment);

    // A selection must identify every failure on replay, even after a rename.
    let now = Utc::now();
    let mut inputs = northwind_passing_inputs(now);
    let apps = inputs.team_apps.get_mut("team-nw-1").unwrap();
    apps[0].locked = Some(false);
    apps[2].locked = Some(false);
    let domain = &mut inputs.app_domains.get_mut("app-prod-1").unwrap()[0];
    domain.acm_status = None;
    domain.sni_endpoint_id = None;
    inputs.parameters.approved_collaborator_emails = Some(vec![]);
    inputs.parameters.allowed_collaborator_domains = Some(vec![]);
    let receipt = Receipt::new(inputs.clone());
    let results = receipt.replay_results(now, now);
    assert_portable_replay(&results);
    let locks = "heroku-team-apps-locked";
    for (rule, expected) in [
        (locks, &["app/app-fir-1", "app/app-prod-1"][..]),
        ("heroku-custom-domains-tls-active", &["domain/dom-1"]),
        (
            "heroku-app-collaborators-authorized",
            &["collaborator/col-1"],
        ),
    ] {
        let result = find_rule(&results, rule);
        assert_eq!(result.outcome(), Outcome::Failed);
        assert_eq!(
            result
                .failing_resources()
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            expected
        );
    }
    let apps = inputs.team_apps.get_mut("team-nw-1").unwrap();
    inputs.parameters.production_apps = None;
    apps[0].name = "renamed".to_owned();
    let renamed = evaluate_all(&inputs, now, now);
    let resource = &find_rule(&renamed, locks).failing_resources()[1];
    assert_eq!(resource.id, "app/app-prod-1");
    assert_eq!(resource.name, "renamed");

    inputs.teams_error = Some(SourceError::PaginationGap);
    let partial = evaluate_all(&inputs, now, now);
    let result = find_rule(&partial, locks);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(result.failing_resources().is_empty());
    inputs.teams_error = None;

    // Neither an unknown lock state nor an unsafe identifier may leave a selectable subset.
    for (locked, id) in [
        (None, "app-fir-1"),
        (Some(false), "bad\nid"),
        (Some(false), ""),
    ] {
        let app = &mut inputs.team_apps.get_mut("team-nw-1").unwrap()[2];
        app.locked = locked;
        app.id = id.to_owned();
        let results = evaluate_all(&inputs, now, now);
        let result = find_rule(&results, locks);
        assert_eq!(result.outcome(), Outcome::Failed);
        assert!(result.failing_resources().is_empty());
    }

    let apps = inputs.team_apps.get_mut("team-nw-1").unwrap();
    let template = apps[0].clone();
    *apps = (0..=crate::connector_contract::FAILING_RESOURCES_MAX)
        .map(|index| super::client::TeamApp {
            id: format!("app-{index}"),
            ..template.clone()
        })
        .collect();
    let oversized = evaluate_all(&inputs, now, now);
    let result = find_rule(&oversized, locks);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(result.failing_resources().is_empty());
}

#[test]
fn drain_and_endpoint_redaction_strips_credentials_and_preserves_insecure_flag() {
    let (scheme, host_port, insecure, redacted) = redact_drain_url(
        "syslog+tls://user:s3cr3t@logs.papertrail.example:6514/ingest?token=abc#insecure",
    );
    assert_eq!(scheme, "syslog+tls");
    assert_eq!(host_port, "logs.papertrail.example:6514");
    assert!(insecure);
    assert_eq!(
        redacted,
        "syslog+tls://logs.papertrail.example:6514#insecure"
    );
    assert!(!redacted.contains("user"));
    assert!(!redacted.contains("s3cr3t"));
    assert!(!redacted.contains("token=abc"));

    let (ep_scheme, ep_redacted) =
        redact_endpoint_url("https://apiuser:topsecret@otlp.siem.example:4318/v1/logs?k=v");
    assert_eq!(ep_scheme, "https");
    assert_eq!(ep_redacted, "https://otlp.siem.example:4318");
    assert!(!ep_redacted.contains("topsecret"));
}

#[tokio::test]
async fn minimal_viewer_preset_records_insufficient_evidence_never_failed_on_403() {
    let fake = FakeHeroku::start_northwind().await;
    // Simulate minimal strictly read-only RBAC preset: Team viewer + Enterprise view.
    let forbidden = || {
        vec![Page::status(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Requires higher role",
        )]
    };
    fake.set("/teams/northwind-prod/identity-providers", forbidden());
    fake.set("/teams/northwind-prod/addons", forbidden());
    fake.set("/teams/northwind-prod/allowed-addon-services", forbidden());
    fake.set("/apps/app-prod-1/addons", forbidden());
    fake.set("/apps/app-prod-1/sni-endpoints", forbidden());
    fake.set("/apps/app-prod-1/log-drains", forbidden());
    fake.set("/enterprise-accounts/ent-nw-1/archives", forbidden());
    fake.set("/oauth/authorizations", forbidden());
    fake.set("/account/keys", forbidden());

    let heroku = Heroku::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = AccessToken::parse(TOKEN).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    let collected = collect_with_token(
        &heroku,
        "acc-northwind-1",
        "Northwind Viewer",
        northwind_parameters(),
        Some(northwind_hr_roster(Utc::now())),
        Some(&token),
        deadline,
    )
    .await;

    assert!(collected.failure.is_none());
    assert!(
        collected.complete,
        "documented minimal Team viewer + Enterprise view preset must stay complete"
    );
    assert_eq!(collected.health.state, HealthState::Verified);
    for result in &collected.results {
        assert_ne!(
            result.outcome(),
            Outcome::Failed,
            "minimal viewer preset must NEVER fail rule {} on 403",
            result.collection().rule.id
        );
    }
    for perm_gated in [
        SSO_CONFIGURED.id,
        ENTERPRISE_AUDIT_TRAIL_ACTIVE.id,
        ENTERPRISE_AUDIT_ARCHIVES_RETAINED.id,
        SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING.id,
        APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED.id,
        TEAM_ADDON_CONTROLS_ENFORCED.id,
    ] {
        let res = find_rule(&collected.results, perm_gated);
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
        assert!(
            res.collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission)
        );
    }
    assert_portable_replay(&collected.results);
}

// ============================================================================
// 5. Bounds, Vendor Schemas, 3VL, Export Trimming, Transport & Security Tests
// ============================================================================

#[test]
fn parameters_validate_bounds_and_u32_max_replay_never_panics_or_ooms() {
    let now = Utc::now();
    assert!(northwind_parameters().validate(now).is_ok());

    let cases: Vec<(Parameters, &str)> = vec![
        (
            Parameters {
                min_ipv4_prefix_length: Some(33),
                ..Parameters::default()
            },
            "invalid_min_ipv4_prefix_length",
        ),
        (
            Parameters {
                min_ipv4_prefix_length: Some(u8::MAX),
                ..Parameters::default()
            },
            "invalid_min_ipv4_prefix_length",
        ),
        (
            Parameters {
                min_archive_months: Some(u32::MAX),
                ..Parameters::default()
            },
            "invalid_min_archive_months",
        ),
        (
            Parameters {
                leaver_grace_days: Some(u32::MAX),
                ..Parameters::default()
            },
            "invalid_leaver_grace_days",
        ),
        (
            Parameters {
                max_pending_invitation_days: Some(u32::MAX),
                ..Parameters::default()
            },
            "invalid_max_pending_invitation_days",
        ),
        (
            Parameters {
                max_token_age_days: Some(u32::MAX),
                ..Parameters::default()
            },
            "invalid_max_token_age_days",
        ),
        (
            Parameters {
                max_ssh_key_age_days: Some(u32::MAX),
                ..Parameters::default()
            },
            "invalid_max_ssh_key_age_days",
        ),
        (
            Parameters {
                min_cert_days_remaining: Some(u32::MAX),
                ..Parameters::default()
            },
            "invalid_min_cert_days_remaining",
        ),
        (
            Parameters {
                min_team_admins: Some(5),
                max_team_admins: Some(2),
                ..Parameters::default()
            },
            "invalid_team_admin_bounds",
        ),
        (
            Parameters {
                min_enterprise_managers: Some(4),
                max_enterprise_managers: Some(1),
                ..Parameters::default()
            },
            "invalid_enterprise_manager_bounds",
        ),
    ];
    for (params, expected_err) in cases {
        assert_eq!(
            params.validate(now).map_err(|code| code.as_str()),
            Err(expected_err)
        );
    }

    // Admin/manager bounds accept u32::MAX when min <= max (no arbitrary cap).
    let huge_counts = Parameters {
        min_team_admins: Some(1),
        max_team_admins: Some(u32::MAX),
        min_enterprise_managers: Some(1),
        max_enterprise_managers: Some(u32::MAX),
        ..Parameters::default()
    };
    assert!(huge_counts.validate(now).is_ok());

    // Offline evaluation & replay with u32::MAX on every numeric parameter never panics or OOMs.
    let mut extreme = northwind_passing_inputs(now);
    extreme.parameters.min_archive_months = Some(u32::MAX);
    extreme.parameters.leaver_grace_days = Some(u32::MAX);
    extreme.parameters.max_pending_invitation_days = Some(u32::MAX);
    extreme.parameters.max_token_age_days = Some(u32::MAX);
    extreme.parameters.max_ssh_key_age_days = Some(u32::MAX);
    extreme.parameters.min_cert_days_remaining = Some(u32::MAX);
    extreme.parameters.min_ipv4_prefix_length = Some(u8::MAX);
    extreme.parameters.max_team_admins = Some(u32::MAX);
    extreme.parameters.max_enterprise_managers = Some(u32::MAX);

    let results = evaluate_all(&extreme, now, now);
    assert_eq!(results.len(), 28);
    for rule_id in [
        LEAVERS_REMOVED.id,
        ENTERPRISE_AUDIT_ARCHIVES_RETAINED.id,
        STALE_TEAM_INVITATIONS.id,
        CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED.id,
        CONNECTOR_NO_STALE_SSH_KEYS.id,
        PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED.id,
        SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING.id,
    ] {
        let res = find_rule(&results, rule_id);
        assert_eq!(
            res.outcome(),
            Outcome::InsufficientEvidence,
            "expected {rule_id} to return InsufficientEvidence on u32::MAX"
        );
    }
    let receipt = Receipt::new(extreme);
    assert_eq!(receipt.replay(), receipt);
}

#[tokio::test]
async fn client_refuses_redirects_dot_segments_and_handles_pagination_and_body_timeouts() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let parsed = AccessToken::parse_and_wipe(format!("  {TOKEN}\n")).unwrap();
    assert_eq!(parsed.sealable(), TOKEN.as_bytes());
    assert!(!format!("{parsed:?}").contains(TOKEN));
    assert_eq!(AccessToken::from_opened(TOKEN.as_bytes()), Some(parsed));
    assert!(AccessToken::parse("   ").is_none());
    assert!(AccessToken::parse("bad\0token").is_none());
    assert!(AccessToken::parse("bad token").is_none());
    assert!(AccessToken::parse(&"a".repeat(8193)).is_none());

    let fake = FakeHeroku::start_northwind().await;
    let heroku = Heroku::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = AccessToken::parse(TOKEN).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    // 1. HTTP 3xx redirect refused by Policy::none() without following Location.
    fake.set(
        "/account",
        vec![Page::redirect(StatusCode::FOUND, "/stacks")],
    );
    let stacks_before = fake.hits("/stacks");
    assert_eq!(
        heroku.account(&token, deadline).await,
        Err(SourceError::InvalidResponse)
    );
    assert_eq!(fake.hits("/stacks"), stacks_before);

    // 2. Empty, ".", and ".." path segments rejected before any HTTP call.
    for bad_seg in ["", ".", ".."] {
        assert_eq!(
            heroku.team_members(bad_seg, &token, deadline).await.error,
            Some(SourceError::InvalidResponse)
        );
        assert_eq!(
            heroku
                .space_inbound_ruleset(bad_seg, &token, deadline)
                .await,
            Err(SourceError::InvalidResponse)
        );
    }

    // 3. FakeHeroku enforces GET only (405) and ?day=YYYY-MM-DD on /events (400).
    let raw_http = reqwest::Client::new();
    let post_resp = raw_http
        .post(fake.origin.join("account").unwrap())
        .header("Accept", super::client::HEROKU_ACCEPT)
        .header("Authorization", format!("Bearer {TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    let bad_events_resp = raw_http
        .get(
            fake.origin
                .join("enterprise-accounts/ent-nw-1/events")
                .unwrap(),
        )
        .header("Accept", super::client::HEROKU_ACCEPT)
        .header("Authorization", format!("Bearer {TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_events_resp.status(), StatusCode::BAD_REQUEST);

    // 4. Page 2+ HTTP 401 preserves SourceError::Authentication (not PaginationGap).
    fake.set_range(
        "/stacks",
        None,
        vec![Page::partial(
            json!([{"id": "stk-1", "name": "heroku-24", "state": "public", "default": true}]),
            "id ]stk-1..; max=1",
        )],
    );
    fake.set_range(
        "/stacks",
        Some("id ]stk-1..; max=1"),
        vec![Page::status(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "revoked mid-pagination",
        )],
    );
    let page2_auth = heroku.stacks(&token, deadline).await;
    assert_eq!(page2_auth.error, Some(SourceError::Authentication));

    // 5. Stalled 403 body respects deadline timeout_at.
    let listener_403 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_403 = listener_403.local_addr().unwrap();
    let srv_403 = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener_403.accept().await {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\n")
                .await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    let client_403 = Heroku::new(url::Url::parse(&format!("http://{addr_403}")).unwrap())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let short_deadline = tokio::time::Instant::now() + Duration::from_millis(150);
    let started = tokio::time::Instant::now();
    assert_eq!(
        client_403.account(&token, short_deadline).await,
        Err(SourceError::Unavailable)
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    srv_403.abort();

    // 6. Stalled 200 body after a 429 preserves SourceError::RateLimited.
    let listener_rl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_rl = listener_rl.local_addr().unwrap();
    let srv_rl = tokio::spawn(async move {
        // Request 1: 429 Retry-After: 0
        if let Ok((mut s1, _)) = listener_rl.accept().await {
            let mut buf = [0u8; 512];
            let _ = s1.read(&mut buf).await;
            let _ = s1
                .write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .await;
        }
        // Request 2: 200 headers with stalled body
        if let Ok((mut s2, _)) = listener_rl.accept().await {
            let mut buf = [0u8; 512];
            let _ = s2.read(&mut buf).await;
            let _ = s2
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
                .await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    let client_rl = Heroku::new(url::Url::parse(&format!("http://{addr_rl}")).unwrap())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let rl_deadline = tokio::time::Instant::now() + Duration::from_millis(250);
    assert_eq!(
        client_rl.account(&token, rl_deadline).await,
        Err(SourceError::RateLimited)
    );
    srv_rl.abort();
}

// ============================================================================
// 6. Connector facts audit regression tests (F-06..F-09, F-35, F-37, F-38)
// ============================================================================
