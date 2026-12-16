//! Comprehensive unit tests for the MongoDB Atlas read-only connector:
//! - Pass, Fail, and InsufficientEvidence coverage for all 25 shipped rules
//! - Offline `Receipt::replay()` and `portable::Bundle::replay(rules::RULES)` for all 25 rules
//! - Secret redaction across `Debug`, receipts, observations, and captured `tracing` logs
//! - Multi-page pagination, pagination gap, HTTP 429 Retry-After, 401 vs 403 classification
//! - Single-call caching of `GET /api/atlas/v2/orgs/{orgId}/settings`
//! - Versioned `Accept` headers and non-use of deprecated or write-role endpoints

use std::{
    collections::BTreeSet,
    io,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use axum::http::StatusCode;
use chrono::{Duration, Utc};
use serde_json::json;
use tokio::time::Instant;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, Failure, TokenSeal,
    client::{
        ACCEPT_2023_01_01, ACCEPT_2024_08_05, ACCEPT_2024_11_13, ACCEPT_2025_02_19, BearerToken,
        ClientSecret, MongodbAtlas,
    },
    deadline, observe_with_secret, routes,
    rules::{
        self, CATALOG, Inputs, Parameters, RULES, Receipt, RestoreScopeLevel, SourceError,
        V1_RULES, evaluate_all, evaluate_all_v1_for_test,
    },
    test_support::{
        ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, CLUSTER_NAME, FLEX_NAME, FakeMongodbAtlas,
        GROUP_ID, ORG_ID, ORG_NAME, Page, compliant_hr_roster, compliant_parameters, paged,
        paged_with_next, paged_without_count,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, LiveProbeOutcome, Outcome, Provider,
        health::HealthState, portable,
    },
    hr_roster::{Person, Recorded, Roster, Status},
    server_secret::EncryptionSecret,
};

const WORKSPACE: &str = "northwind";

fn temp_secret_file(contents: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("atlas-secret");
    std::fs::write(&path, contents).unwrap();
    (dir, path)
}

async fn collect_with(
    fake: &FakeMongodbAtlas,
    params: Parameters,
    roster: Option<Recorded>,
) -> super::Collected {
    let (_dir, secret_path) = temp_secret_file(CLIENT_SECRET);
    let config = Config::fixture(
        WORKSPACE,
        fake.origin.clone(),
        Some(ORG_ID),
        Some(CLIENT_ID),
        secret_path,
    );
    observe_with_secret(
        &config,
        ORG_ID,
        ORG_NAME,
        CLIENT_ID,
        ClientSecret::parse(CLIENT_SECRET),
        params,
        roster,
        deadline(),
    )
    .await
}

fn find_result<'a>(results: &'a [CheckResult], rule_id: &str) -> &'a CheckResult {
    results
        .iter()
        .find(|result| result.collection().rule.id == rule_id)
        .unwrap_or_else(|| panic!("missing result for {rule_id}"))
}

fn has_reason(result: &CheckResult, reason: CoverageReason) -> bool {
    result.collection().coverage.reasons().contains(&reason)
}

fn observation_text(result: &CheckResult) -> String {
    result
        .observations()
        .iter()
        .map(|obs| format!("{}: {}", obs.label, obs.detail))
        .collect::<Vec<_>>()
        .join("\n")
}

fn eval_single(inputs: &Inputs, rule_id: &str) -> CheckResult {
    let results = evaluate_all(inputs, inputs.observed_at, inputs.observed_at);
    find_result(&results, rule_id).clone()
}

// =============================================================================
// 1. Catalog, Rules & Deployment Config Tests
// =============================================================================

#[test]
fn catalog_and_rules_ship_exact_25_read_only_rules_and_exclude_elevated_write_rules() {
    assert_eq!(RULES.len(), 25);
    assert_eq!(CATALOG.len(), 25);

    let excluded = [
        "mongodb-atlas-database-auditing-enabled",
        "mongodb-atlas-federated-sso-enforced",
        "mongodb-atlas-log-and-event-export-enabled",
        "mongodb-atlas-backup-compliance-policy",
    ];

    let v2_ids: BTreeSet<&str> = V1_RULES.iter().map(|rule| rule.id).collect();
    assert_eq!(V1_RULES.len(), 6);

    let mut ids = BTreeSet::new();
    let mut prefixes = BTreeSet::new();
    for (rule, entry) in RULES.iter().zip(CATALOG.iter()) {
        assert_eq!(rule.id, entry.rule.id);
        assert_eq!(rule.provider, Provider::MongodbAtlas);
        assert!(rule.record_addressed);
        let expected_version = if v2_ids.contains(rule.id) {
            format!("{}@2", rule.id)
        } else {
            format!("{}@1", rule.id)
        };
        assert_eq!(rule.version, expected_version);
        if v2_ids.contains(rule.id) {
            assert_eq!(entry.versions.len(), 2);
            assert!(entry.knows_version(&format!("{}@1", rule.id)));
        }
        assert!(ids.insert(rule.id), "duplicate rule id: {}", rule.id);
        assert!(
            prefixes.insert(rule.check_prefix),
            "duplicate check_prefix: {}",
            rule.check_prefix
        );
        assert!(
            !excluded.contains(&rule.id),
            "excluded rule shipped: {}",
            rule.id
        );
        assert!(!entry.resource_scope.is_empty());
        assert!(!entry.how_to_fix.is_empty());
        assert!(entry.knows_version(rule.version));
    }
}

#[test]
fn config_load_enforces_private_mode_shared_oidc_secret_file_and_encryption_secret() {
    let private_policy = AccessPolicy::new("https://compliance.example/", false, false).unwrap();
    let demo_policy = AccessPolicy::new("http://127.0.0.1:3000/", true, true).unwrap();
    let enc_secret = || Ok(Some(EncryptionSecret::from_bytes(&[9; 32])));
    let no_secret = || Ok(None);

    // Unset -> None
    assert!(
        Config::load_with(&private_policy, true, &|_| None, enc_secret)
            .unwrap()
            .is_none()
    );

    let (dir, secret_path) = temp_secret_file(&format!("{CLIENT_SECRET}\n"));
    let secret_path_str = secret_path.display().to_string();

    let lookup = |key: &str| match key {
        "OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE" => Some("northwind".to_owned()),
        "OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID" => Some(ORG_ID.to_owned()),
        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID" => Some(CLIENT_ID.to_owned()),
        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE" => Some(secret_path_str.clone()),
        _ => None,
    };

    // Public demo refused
    assert!(Config::load_with(&demo_policy, true, &lookup, enc_secret).is_err());
    // Missing shared OIDC refused
    assert!(Config::load_with(&private_policy, false, &lookup, enc_secret).is_err());
    // Missing encryption secret refused
    assert!(Config::load_with(&private_policy, true, &lookup, no_secret).is_err());

    // Missing OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE refused (319-1)
    let without_file = |key: &str| match key {
        "OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE" => Some("northwind".to_owned()),
        "OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID" => Some(ORG_ID.to_owned()),
        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID" => Some(CLIENT_ID.to_owned()),
        _ => None,
    };
    let missing_err = Config::load_with(&private_policy, true, &without_file, enc_secret)
        .unwrap_err()
        .to_string();
    assert!(missing_err.contains("OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE"));
    assert!(!missing_err.contains("regular file"));

    // Missing file on disk refused
    let nonexistent = dir.path().join("does-not-exist").display().to_string();
    let bad_missing = |key: &str| match key {
        "OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE" => Some("northwind".to_owned()),
        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE" => Some(nonexistent.clone()),
        _ => None,
    };
    assert!(Config::load_with(&private_policy, true, &bad_missing, enc_secret).is_err());

    // Directory (non-regular file) refused
    let dir_str = dir.path().display().to_string();
    let bad_dir = |key: &str| match key {
        "OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE" => Some("northwind".to_owned()),
        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE" => Some(dir_str.clone()),
        _ => None,
    };
    assert!(Config::load_with(&private_policy, true, &bad_dir, enc_secret).is_err());

    // Symlink (non-regular via O_NOFOLLOW) refused
    #[cfg(unix)]
    {
        let link_path = dir.path().join("secret-link");
        std::os::unix::fs::symlink(&secret_path, &link_path).unwrap();
        let link_str = link_path.display().to_string();
        let bad_link = |key: &str| match key {
            "OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE" => Some("northwind".to_owned()),
            "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE" => Some(link_str.clone()),
            _ => None,
        };
        assert!(Config::load_with(&private_policy, true, &bad_link, enc_secret).is_err());
    }

    // Empty/whitespace-only secret file refused
    let empty_path = dir.path().join("empty-secret");
    std::fs::write(&empty_path, "\n\r\n").unwrap();
    let empty_str = empty_path.display().to_string();
    let bad_empty = |key: &str| match key {
        "OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE" => Some("northwind".to_owned()),
        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE" => Some(empty_str.clone()),
        _ => None,
    };
    assert!(Config::load_with(&private_policy, true, &bad_empty, enc_secret).is_err());

    // clientId containing ':' refused per RFC 7617 section 2 (319-1)
    let colon_client = |key: &str| match key {
        "OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE" => Some("northwind".to_owned()),
        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID" => Some("bad:client".to_owned()),
        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE" => Some(secret_path_str.clone()),
        _ => None,
    };
    assert!(Config::load_with(&private_policy, true, &colon_client, enc_secret).is_err());

    // Valid load succeeds with file SecretReference
    let loaded = Config::load_with(&private_policy, true, &lookup, enc_secret)
        .unwrap()
        .unwrap();
    assert_eq!(loaded.workspace(), "northwind");
    assert_eq!(loaded.org_id(), Some(ORG_ID));
    assert_eq!(loaded.client_id(), Some(CLIENT_ID));
    assert_eq!(loaded.secret_reference().reference(), secret_path_str);
}

#[test]
fn token_seal_binds_workspace_and_org_id_aad() {
    let seal = TokenSeal::new(&EncryptionSecret::from_bytes(&[5; 32]));
    let secret = ClientSecret::parse(CLIENT_SECRET).unwrap();
    let sealed = seal.seal("ws-a", ORG_ID, &secret).unwrap();
    assert_eq!(seal.open("ws-a", ORG_ID, &sealed), Some(secret));
    assert_eq!(seal.open("ws-b", ORG_ID, &sealed), None);
    assert_eq!(seal.open("ws-a", "other-org", &sealed), None);
}

// =============================================================================
// 2. End-to-End Compliant Collection, Caching, Headers, Replay & Redaction
// =============================================================================

#[tokio::test]
async fn compliant_org_caches_org_settings_once_uses_versioned_accept_and_replays_offline() {
    let fake = FakeMongodbAtlas::start().await;
    let collected = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;

    assert_eq!(collected.failure, None);
    assert!(collected.complete);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.results.len(), 25);

    // Org settings MUST be cached and called exactly ONCE per run.
    assert_eq!(
        fake.hits(&format!("/api/atlas/v2/orgs/{ORG_ID}/settings")),
        1
    );

    // Verify per-resource Accept version headers were sent.
    assert!(
        fake.accept_headers(&format!("/api/atlas/v2/orgs/{ORG_ID}/settings"))
            .iter()
            .all(|h| h == ACCEPT_2023_01_01)
    );
    assert!(
        fake.accept_headers(&format!("/api/atlas/v2/orgs/{ORG_ID}/users"))
            .iter()
            .all(|h| h == ACCEPT_2025_02_19)
    );
    assert!(
        fake.accept_headers(&format!("/api/atlas/v2/orgs/{ORG_ID}/serviceAccounts"))
            .iter()
            .all(|h| h == ACCEPT_2024_08_05)
    );
    assert!(
        fake.accept_headers(&format!("/api/atlas/v2/groups/{GROUP_ID}/clusters"))
            .iter()
            .all(|h| h == ACCEPT_2024_08_05)
    );
    assert!(
        fake.accept_headers(&format!("/api/atlas/v2/groups/{GROUP_ID}/flexClusters"))
            .iter()
            .all(|h| h == ACCEPT_2024_11_13)
    );

    // Verify deprecated, unused, and excluded elevated-role endpoints are NEVER called.
    let called = fake.all_paths_called();
    for forbidden in [
        "/serverless",
        "/privateIpMode",
        "/api/atlas/v2/clusters",
        "/auditLog",
        "/federationSettings",
        "/logIntegrations",
        "/pushBasedLogExport",
        "/backupCompliancePolicy",
        &format!("/serviceAccounts/{CLIENT_ID}/groups"),
        &format!("/groups/{GROUP_ID}/events"),
    ] {
        assert!(
            !called.iter().any(|path| path.contains(forbidden)),
            "forbidden/unused endpoint called: {forbidden} in {called:?}"
        );
    }

    // Verify endpoints whose Atlas OpenAPI v2 spec omits `includeCount` never sent `includeCount`,
    // and `/orgs/{orgId}/events` sent explicit `eventType` filter query parameters.
    for path in [
        format!("/api/atlas/v2/orgs/{ORG_ID}/serviceAccounts"),
        format!("/api/atlas/v2/groups/{GROUP_ID}/serviceAccounts"),
        format!("/api/atlas/v2/groups/{GROUP_ID}/mongoDBVersions"),
    ] {
        let queries = fake.queries(&path);
        assert!(!queries.is_empty(), "expected at least one call to {path}");
        assert!(
            queries.iter().all(|q| !q.contains("includeCount")),
            "undeclared includeCount sent to {path}: {queries:?}"
        );
    }
    let org_event_queries = fake.queries(&format!("/api/atlas/v2/orgs/{ORG_ID}/events"));
    assert!(
        org_event_queries.iter().all(|q| q.contains("eventType=")),
        "expected filtered eventType queries on /orgs/{{orgId}}/events: {org_event_queries:?}"
    );
    // Verify `mongoDBVersions` decoded MdbAvailableVersion objects and deduplicated `"8.0"`.
    assert_eq!(
        collected.receipt.inputs.groups[0].supported_mongodb_versions,
        vec!["7.0".to_owned(), "8.0".to_owned(), "9.0".to_owned()]
    );

    // 24 ORG_READ_ONLY rules pass; Rule 22 (backup-restore-tested) returns InsufficientEvidence
    // with MissingPermission naming Project Backup Manager on M10+ clusters!
    for result in &collected.results {
        let rule_id = result.collection().rule.id;
        if rule_id == rules::BACKUP_RESTORE_TESTED.id {
            assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
            assert!(has_reason(result, CoverageReason::MissingPermission));
            assert!(
                observation_text(result).contains("Project Backup Manager"),
                "expected Project Backup Manager in observations: {}",
                observation_text(result)
            );
        } else {
            assert_eq!(
                result.outcome(),
                Outcome::Passed,
                "expected {rule_id} to pass, got {:?} ({})",
                result.outcome(),
                result.description()
            );
            assert_eq!(
                result.collection().coverage.state(),
                CoverageState::Complete
            );
        }
    }

    // Offline Receipt::replay() determinism + JSON round-trip.
    assert_eq!(collected.receipt.replay(), collected.receipt);
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let roundtripped: Receipt = serde_json::from_str(&receipt_json).unwrap();
    assert_eq!(roundtripped.replay(), collected.receipt);

    // Offline portable::Bundle::replay(RULES) for ALL 25 CheckResults!
    for result in &collected.results {
        let bundle = portable::export(WORKSPACE, result).unwrap();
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

#[derive(Clone, Default)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogSink {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn secrets_and_tokens_never_leak_in_debug_receipts_observations_or_logs() {
    let fake = FakeMongodbAtlas::start().await;
    let secret = ClientSecret::parse(CLIENT_SECRET).unwrap();
    let bearer = BearerToken::parse(ACCESS_TOKEN).unwrap();
    let seal = TokenSeal::new(&EncryptionSecret::from_bytes(&[3; 32]));
    let (_dir, secret_path) = temp_secret_file(CLIENT_SECRET);
    let config = Config::fixture(
        WORKSPACE,
        fake.origin.clone(),
        Some(ORG_ID),
        Some(CLIENT_ID),
        secret_path,
    );

    assert_eq!(format!("{secret:?}"), "ClientSecret(..)");
    assert_eq!(format!("{bearer:?}"), "BearerToken(..)");
    assert_eq!(format!("{seal:?}"), "TokenSeal(..)");
    let config_debug = format!("{config:?}");
    assert!(!config_debug.contains(CLIENT_SECRET));
    assert!(!config_debug.contains(ACCESS_TOKEN));

    let sink = LogSink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let collected = observe_with_secret(
        &config,
        ORG_ID,
        ORG_NAME,
        CLIENT_ID,
        Some(secret),
        compliant_parameters(),
        Some(compliant_hr_roster()),
        deadline(),
    )
    .await;

    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let results_json = serde_json::to_string(&collected.results).unwrap();
    let logs = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();

    for haystack in [&receipt_json, &results_json, &logs] {
        assert!(!haystack.contains(CLIENT_SECRET), "client_secret leaked!");
        assert!(!haystack.contains(ACCESS_TOKEN), "bearer token leaked!");
        assert!(
            !haystack.contains("should_never_be_stored"),
            "maskedSecretValue leaked!"
        );
    }
}

// =============================================================================
// 3. Multi-Page Pagination, PaginationGap, 429 Retry-After, 401 vs 403
// =============================================================================

#[tokio::test]
async fn pagination_follows_multiple_pages_and_mid_page_error_yields_pagination_gap() {
    let fake = FakeMongodbAtlas::start().await;
    let now = Utc::now().to_rfc3339();
    fake.set_ok(
        &format!("/api/atlas/v2/orgs/{ORG_ID}/users"),
        paged_with_next(
            vec![json!({
                "id": "usr-p1",
                "username": "owner@northwind.example",
                "orgMembershipStatus": "ACTIVE",
                "lastAuth": now,
                "roles": { "orgRoles": ["ORG_OWNER"], "groupRoleAssignments": [] }
            })],
            2,
            &format!("{}/api/atlas/v2/orgs/{ORG_ID}/users?pageNum=2", fake.origin),
        ),
    );
    fake.set_ok(
        &format!("/api/atlas/v2/orgs/{ORG_ID}/users?pageNum=2"),
        paged(vec![json!({
            "id": "usr-p2",
            "username": "second@northwind.example",
            "orgMembershipStatus": "ACTIVE",
            "lastAuth": now,
            "roles": { "orgRoles": ["ORG_MEMBER"], "groupRoleAssignments": [] }
        })]),
    );

    let collected = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(collected.receipt.inputs.org_users.len(), 2);
    assert_eq!(collected.receipt.inputs.org_users_error, None);
    assert_eq!(
        find_result(&collected.results, rules::ORG_USERS_ALLOWED_DOMAINS.id).outcome(),
        Outcome::Passed
    );

    // Now break page 2 with HTTP 500 -> PaginationGap -> InsufficientEvidence (never Passed!).
    fake.set(
        &format!("/api/atlas/v2/orgs/{ORG_ID}/users?pageNum=2"),
        vec![Page::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": 500 }),
        )],
    );
    let broken = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(
        broken.receipt.inputs.org_users_error,
        Some(SourceError::PaginationGap)
    );
    let domain_res = find_result(&broken.results, rules::ORG_USERS_ALLOWED_DOMAINS.id);
    assert_eq!(domain_res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(domain_res, CoverageReason::PaginationGap));
}

#[tokio::test]
async fn rate_limit_429_respects_retry_after_and_401_is_authentication_not_permission() {
    let fake = FakeMongodbAtlas::start().await;
    // First hit returns 429 with Retry-After: 0, second hit succeeds!
    fake.set(
        &format!("/api/atlas/v2/orgs/{ORG_ID}/resourcePolicies"),
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS, json!({ "error": 429 }))
                .header("Retry-After", "0"),
            Page::ok(json!([{ "id": "rp-1", "name": "baseline" }])),
        ],
    );
    let ok = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(
        find_result(&ok.results, rules::RESOURCE_POLICY_COMPLIANCE.id).outcome(),
        Outcome::Passed
    );

    // Exhausted 429 with Retry-After exceeding deadline -> RateLimited -> CoverageReason::RateLimit.
    fake.set(
        &format!("/api/atlas/v2/orgs/{ORG_ID}/resourcePolicies"),
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS, json!({ "error": 429 }))
                .header("Retry-After", "99999"),
        ],
    );
    let limited = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(
        limited.receipt.inputs.resource_policies_error,
        Some(SourceError::RateLimited)
    );
    let rp_res = find_result(&limited.results, rules::RESOURCE_POLICY_COMPLIANCE.id);
    assert_eq!(rp_res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(rp_res, CoverageReason::RateLimit));

    // HTTP 401 on token exchange -> Failure::TokenRefused & SourceError::Authentication (never PermissionDenied).
    fake.revoke();
    let auth_fail = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(auth_fail.failure, Some(Failure::TokenRefused));
    assert_eq!(
        auth_fail.receipt.inputs.org_settings_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(auth_fail.health.state, HealthState::Revoked);
}

// =============================================================================
// 4. Per-Rule Pass / Fail / InsufficientEvidence Tests for ALL 25 Rules
// =============================================================================

async fn baseline_inputs() -> Inputs {
    let fake = FakeMongodbAtlas::start().await;
    collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster()))
        .await
        .receipt
        .inputs
}

#[tokio::test]
async fn rule_01_org_mfa_required_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    let passed = eval_single(&base, rules::ORG_MFA_REQUIRED.id);
    assert_eq!(passed.outcome(), Outcome::Passed);
    let desc_lower = passed.description().to_ascii_lowercase();
    assert!(
        !desc_lower.contains("for all users"),
        "passed description must not overclaim MFA for federated SSO users: {}",
        passed.description()
    );
    assert!(
        desc_lower.contains("atlas-managed"),
        "passed description must scope MFA to Atlas-managed users: {}",
        passed.description()
    );

    // Fail: multiFactorAuthRequired == false
    let mut fail = base.clone();
    fail.org_settings
        .as_mut()
        .unwrap()
        .multi_factor_auth_required = Some(false);
    assert_eq!(
        eval_single(&fail, rules::ORG_MFA_REQUIRED.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: unresolved ORG_USERS_WITHOUT_MFA event newer than ALL_ORG_USERS_HAVE_MFA
    let mut unresolved = base.clone();
    unresolved.mfa_events.push(rules::ActivityEvent {
        id: "evt-without".to_owned(),
        created: base.observed_at - Duration::minutes(5),
        event_type_name: "ORG_USERS_WITHOUT_MFA".to_owned(),
        username: None,
        user_id: None,
        api_key_id: None,
        remote_address: None,
        group_id: None,
    });
    assert_eq!(
        eval_single(&unresolved, rules::ORG_MFA_REQUIRED.id).outcome(),
        Outcome::InsufficientEvidence
    );

    // InsufficientEvidence: HTTP 403 PermissionDenied
    let mut denied = base;
    denied.org_settings_error = Some(SourceError::PermissionDenied);
    let res = eval_single(&denied, rules::ORG_MFA_REQUIRED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::MissingPermission));
}

#[tokio::test]
async fn rule_02_org_owners_bounded_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::ORG_OWNERS_BOUNDED.id).outcome(),
        Outcome::Passed
    );

    // Fail: programmatic Service Account holds ORG_OWNER
    let mut fail = base.clone();
    fail.org_service_accounts[0]
        .atlas_roles
        .push("ORG_OWNER".to_owned());
    assert_eq!(
        eval_single(&fail, rules::ORG_OWNERS_BOUNDED.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: bounds unset
    let mut unset = base.clone();
    unset.parameters.min_org_owners = None;
    assert_eq!(
        eval_single(&unset, rules::ORG_OWNERS_BOUNDED.id).outcome(),
        Outcome::InsufficientEvidence
    );

    // InsufficientEvidence: missing ORG_READ_ONLY on /serviceAccounts
    let mut denied = base;
    denied.org_service_accounts_error = Some(SourceError::PermissionDenied);
    let res = eval_single(&denied, rules::ORG_OWNERS_BOUNDED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::MissingPermission));
}

#[tokio::test]
async fn rule_03_leavers_removed_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::LEAVERS_REMOVED.id).outcome(),
        Outcome::Passed
    );

    // Fail: terminated person still ACTIVE in Atlas past grace period
    let mut fail = base.clone();
    fail.org_users.push(rules::OrgUser {
        id: "usr-leaver".to_owned(),
        username: "departed@northwind.example".to_owned(),
        org_membership_status: "ACTIVE".to_owned(),
        ..Default::default()
    });
    assert_eq!(
        eval_single(&fail, rules::LEAVERS_REMOVED.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: no HR roster
    let mut no_hr = base.clone();
    no_hr.hr_roster = None;
    assert_eq!(
        eval_single(&no_hr, rules::LEAVERS_REMOVED.id).outcome(),
        Outcome::InsufficientEvidence
    );

    // InsufficientEvidence: incomplete HR roster
    let mut partial_hr = base.clone();
    partial_hr.hr_roster.as_mut().unwrap().complete = false;
    let res = eval_single(&partial_hr, rules::LEAVERS_REMOVED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::PaginationGap));

    // InsufficientEvidence: leaver_grace_days unset
    let mut unset = base.clone();
    unset.parameters.leaver_grace_days = None;
    let res = eval_single(&unset, rules::LEAVERS_REMOVED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert!(!has_reason(&res, CoverageReason::UnconfirmedRoster));
    assert_eq!(res.blocking_settings(), ["Leaver grace days"]);
    let bundle = portable::export(WORKSPACE, &res).expect("export leavers result");
    let verified = bundle
        .replay(RULES.iter().copied())
        .expect("replay leavers result");
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence);

    // NotApplicable: complete HR roster with zero leavers
    let mut no_leavers = base;
    no_leavers.hr_roster = Some(Roster {
        as_of: no_leavers.observed_at,
        complete: true,
        people: vec![Person {
            id: "emp-1".to_owned(),
            status: Status::Active,
            source_status: "ACTIVE".to_owned(),
            start_date: None,
            end_date: None,
            work_email: Some("owner@northwind.example".to_owned()),
            manager_id: None,
            department: None,
            title: None,
            sources: Vec::new(),
            country: None,
            candidate_id: None,
            screening: None,
        }],
        sources: Vec::new(),
        conflicts: Vec::new(),
    });
    assert_eq!(
        eval_single(&no_leavers, rules::LEAVERS_REMOVED.id).outcome(),
        Outcome::NotApplicable
    );
}

#[tokio::test]
async fn rule_03_leavers_removed_supports_multi_hr_provenance_conflicts_and_all_conflicting_roster()
{
    use chrono::NaiveDate;

    let base = baseline_inputs().await;
    let now = base.observed_at;
    let past = now.date_naive() - Duration::days(10);
    let mk_person = |id: &str, status: Status, end: Option<NaiveDate>, email: &str| Person {
        id: id.to_owned(),
        status,
        source_status: format!("{status:?}"),
        start_date: None,
        end_date: end,
        work_email: Some(email.to_owned()),
        manager_id: None,
        department: None,
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    };
    let eval_with = |latest: crate::hr_roster::Latest| {
        let mut inputs = base.clone();
        let (recorded, conflicts) = latest.into_parts();
        if let Some(rec) = recorded {
            inputs.hr_roster_provider = Some(rec.provider);
            inputs.hr_roster = Some(rec.roster);
        } else {
            inputs.hr_roster_provider = None;
            inputs.hr_roster = None;
        }
        inputs.hr_roster_conflicts = conflicts;
        let receipt = Receipt::new(inputs);
        let round_trip: Receipt =
            serde_json::from_value(serde_json::to_value(&receipt).unwrap()).unwrap();
        let res = eval_single(&round_trip.inputs, rules::LEAVERS_REMOVED.id);
        let bundle = portable::export(WORKSPACE, &res).expect("export leavers result");
        let verified = bundle
            .replay(RULES.iter().copied())
            .expect("replay leavers result");
        assert_eq!(verified.outcome, res.outcome());
        res
    };

    // 1. Two active HR sources (BambooHR + Deel): per-person provenance + active-overrides-leaver -> Pass
    let composed = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("b-owner", Status::Active, None, "owner@northwind.example"),
                    mk_person(
                        "b-gone",
                        Status::Leaver,
                        Some(past),
                        "b-gone@northwind.example",
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person(
                        "d-owner",
                        Status::Leaver,
                        Some(past),
                        "owner@northwind.example",
                    ),
                    mk_person(
                        "d-gone",
                        Status::Leaver,
                        Some(past),
                        "d-gone@northwind.example",
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let pass = eval_with(composed);
    assert_eq!(pass.outcome(), Outcome::Passed);
    assert!(
        pass.observations()
            .iter()
            .any(|o| o.key == "summary" && o.detail.contains("BambooHR and Deel"))
    );
    assert!(
        pass.observations()
            .iter()
            .any(|o| o.detail.contains("b-gone@northwind.example") && o.detail.contains("BambooHR"))
    );
    assert!(
        pass.observations()
            .iter()
            .any(|o| o.detail.contains("d-gone@northwind.example") && o.detail.contains("Deel"))
    );

    // 2. Conflicting person emits hr-roster-conflict-0, prevents false Pass -> InsufficientEvidence,
    //    and preserves Failed when a non-conflicting leaver still holds Atlas access.
    let conflicted = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person(
                        "b-gone",
                        Status::Leaver,
                        Some(past),
                        "b-gone@northwind.example",
                    ),
                    mk_person("b-carol", Status::Active, None, "carol@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d-carol",
                    Status::NotStarted,
                    None,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let conf = eval_with(conflicted);
    assert_eq!(conf.outcome(), Outcome::InsufficientEvidence);
    assert!(
        conf.observations().iter().any(
            |o| o.key == "hr-roster-conflict-0" && o.detail.contains("carol@northwind.example")
        )
    );

    let conflicted_fail = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person(
                        "b-owner",
                        Status::Leaver,
                        Some(past),
                        "owner@northwind.example",
                    ),
                    mk_person("b-carol", Status::Active, None, "carol@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d-carol",
                    Status::NotStarted,
                    None,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    assert_eq!(eval_with(conflicted_fail).outcome(), Outcome::Failed);

    // 3. All-conflicting roster (people.is_empty() && !conflicts.is_empty()) -> InsufficientEvidence
    //    with hr-roster-conflict-0 (not NotApplicable).
    let all_conflicted = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "b-carol",
                    Status::Active,
                    None,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d-carol",
                    Status::NotStarted,
                    None,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let all_conf = eval_with(all_conflicted);
    assert_eq!(all_conf.outcome(), Outcome::InsufficientEvidence);
    assert!(
        all_conf
            .observations()
            .iter()
            .any(|o| o.key == "hr-roster-conflict-0")
    );

    // 4. Incomplete source in multi-HR composition names the incomplete HR system.
    let partial = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "b-owner",
                    Status::Active,
                    None,
                    "owner@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            false,
            Roster {
                as_of: now,
                complete: false,
                people: Vec::new(),
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let partial_res = eval_with(partial);
    assert_eq!(partial_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        partial_res
            .observations()
            .iter()
            .any(|o| o.key == "gap-hr-roster-incomplete"
                && o.detail.contains("BambooHR and Deel")
                && o.detail.contains("Deel"))
    );
}

#[tokio::test]
async fn rule_04_org_api_access_list_required_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::ORG_API_ACCESS_LIST_REQUIRED.id).outcome(),
        Outcome::Passed
    );

    // Fail: wildcard CIDR on Service Account accessList
    let mut fail = base.clone();
    fail.org_service_accounts[0]
        .access_list
        .push(rules::AccessListEntry {
            cidr_block: Some("0.0.0.0/0".to_owned()),
            ..Default::default()
        });
    assert_eq!(
        eval_single(&fail, rules::ORG_API_ACCESS_LIST_REQUIRED.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: permission denied reading SA accessList
    let mut denied = base;
    denied.org_service_accounts[0].access_list_error = Some(SourceError::PermissionDenied);
    let res = eval_single(&denied, rules::ORG_API_ACCESS_LIST_REQUIRED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::MissingPermission));
}

#[tokio::test]
async fn rule_05_database_users_least_privilege_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::DATABASE_USERS_LEAST_PRIVILEGE.id).outcome(),
        Outcome::Passed
    );

    // Fail: custom role transitively inherits atlasAdmin
    let mut fail = base.clone();
    fail.groups[0].custom_db_roles.push(rules::CustomDbRole {
        role_name: "superCustom".to_owned(),
        inherited_roles: vec![rules::CustomDbRoleInherited {
            role_name: "atlasAdmin".to_owned(),
            database_name: "admin".to_owned(),
        }],
    });
    fail.groups[0].database_users[0]
        .atlas_roles
        .push(rules::DatabaseUserRole {
            role_name: "superCustom".to_owned(),
            database_name: "admin".to_owned(),
            collection_name: None,
        });
    assert_eq!(
        eval_single(&fail, rules::DATABASE_USERS_LEAST_PRIVILEGE.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: customDBRoles unreadable
    let mut gap = base;
    gap.groups[0].custom_db_roles_error = Some(SourceError::PermissionDenied);
    let res = eval_single(&gap, rules::DATABASE_USERS_LEAST_PRIVILEGE.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::MissingPermission));
}

#[tokio::test]
async fn rule_06_org_users_allowed_domains_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::ORG_USERS_ALLOWED_DOMAINS.id).outcome(),
        Outcome::Passed
    );

    // Fail: personal gmail.com account
    let mut fail = base.clone();
    fail.org_users.push(rules::OrgUser {
        id: "usr-personal".to_owned(),
        username: "contractor@gmail.com".to_owned(),
        org_membership_status: "ACTIVE".to_owned(),
        ..Default::default()
    });
    assert_eq!(
        eval_single(&fail, rules::ORG_USERS_ALLOWED_DOMAINS.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: allowedEmailDomains unset
    let mut unset = base;
    unset.parameters.allowed_email_domains = None;
    assert_eq!(
        eval_single(&unset, rules::ORG_USERS_ALLOWED_DOMAINS.id).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn rule_07_inactive_users_and_stale_invites_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::INACTIVE_USERS_AND_STALE_INVITES.id).outcome(),
        Outcome::Passed
    );

    // Fail: stale pending invitation
    let mut fail = base.clone();
    fail.org_users.push(rules::OrgUser {
        id: "usr-pending".to_owned(),
        username: "pending@northwind.example".to_owned(),
        org_membership_status: "PENDING".to_owned(),
        invitation_created_at: Some(base.observed_at - Duration::days(30)),
        ..Default::default()
    });
    assert_eq!(
        eval_single(&fail, rules::INACTIVE_USERS_AND_STALE_INVITES.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: missing lastAuth for older active user
    let mut missing_auth = base.clone();
    missing_auth.org_users[0].last_auth = None;
    missing_auth.org_users[0].created_at = Some(base.observed_at - Duration::days(200));
    assert_eq!(
        eval_single(&missing_auth, rules::INACTIVE_USERS_AND_STALE_INVITES.id).outcome(),
        Outcome::InsufficientEvidence
    );

    // InsufficientEvidence: thresholds unset
    let mut unset = base;
    unset.parameters.max_user_inactivity_days = None;
    assert_eq!(
        eval_single(&unset, rules::INACTIVE_USERS_AND_STALE_INVITES.id).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn rule_08_service_account_secret_hygiene_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::SERVICE_ACCOUNT_SECRET_HYGIENE.id).outcome(),
        Outcome::Passed
    );

    // Fail: unapproved legacy HTTP Digest API key
    let mut fail = base.clone();
    fail.org_api_keys.push(rules::ApiKey {
        id: "legacy-key-1".to_owned(),
        public_key: "pub123".to_owned(),
        ..Default::default()
    });
    assert_eq!(
        eval_single(&fail, rules::SERVICE_ACCOUNT_SECRET_HYGIENE.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: parameters unset
    let mut unset = base;
    unset.parameters.max_secret_validity_hours = None;
    assert_eq!(
        eval_single(&unset, rules::SERVICE_ACCOUNT_SECRET_HYGIENE.id).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn rule_09_database_users_auth_method_enforces_all_tiers_including_m0_and_flex() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::DATABASE_USERS_AUTH_METHOD.id).outcome(),
        Outcome::Passed
    );

    // Fail: static SCRAM user on dedicated M10+ (8.0.4) project
    let mut fail = base.clone();
    fail.groups[0].database_users.push(rules::DatabaseUser {
        username: "static-user".to_owned(),
        database_name: "admin".to_owned(),
        x509_type: "NONE".to_owned(),
        aws_iam_type: "NONE".to_owned(),
        ldap_auth_type: "NONE".to_owned(),
        oidc_auth_type: "NONE".to_owned(),
        ..Default::default()
    });
    assert_eq!(
        eval_single(&fail, rules::DATABASE_USERS_AUTH_METHOD.id).outcome(),
        Outcome::Failed
    );

    // F-55: Free (M0) project with passwordless $external auth (X.509 or AWS IAM) passes!
    let mut m0_x509 = base.clone();
    m0_x509.groups[0].clusters[0].tier = "M0".to_owned();
    m0_x509.groups[0].clusters[0].provider_names = vec!["TENANT".to_owned()];
    assert_eq!(
        eval_single(&m0_x509, rules::DATABASE_USERS_AUTH_METHOD.id).outcome(),
        Outcome::Passed
    );

    let mut m0_iam = m0_x509.clone();
    m0_iam.groups[0].database_users = vec![rules::DatabaseUser {
        username: "arn:aws:iam::111122223333:role/atlas-reader".to_owned(),
        database_name: "$external".to_owned(),
        x509_type: "NONE".to_owned(),
        aws_iam_type: "ROLE".to_owned(),
        ldap_auth_type: "NONE".to_owned(),
        oidc_auth_type: "NONE".to_owned(),
        ..Default::default()
    }];
    assert_eq!(
        eval_single(&m0_iam, rules::DATABASE_USERS_AUTH_METHOD.id).outcome(),
        Outcome::Passed
    );

    // F-55: Free (M0) project with unapproved static SCRAM user FAILS (no erroneous M10+ gate!).
    let mut m0_scram = fail.clone();
    m0_scram.groups[0].clusters[0].tier = "M0".to_owned();
    m0_scram.groups[0].clusters[0].provider_names = vec!["TENANT".to_owned()];
    assert_eq!(
        eval_single(&m0_scram, rules::DATABASE_USERS_AUTH_METHOD.id).outcome(),
        Outcome::Failed
    );

    // F-55: Flex-only project passes with AWS IAM $external and fails on unapproved static SCRAM!
    let mut flex_iam = m0_iam;
    flex_iam.groups[0].clusters.clear();
    flex_iam.groups[0].flex_clusters.push(rules::FlexCluster {
        id: "flx-auth-1".to_owned(),
        name: FLEX_NAME.to_owned(),
        ..Default::default()
    });
    assert_eq!(
        eval_single(&flex_iam, rules::DATABASE_USERS_AUTH_METHOD.id).outcome(),
        Outcome::Passed
    );

    let mut flex_scram = flex_iam.clone();
    flex_scram.groups[0]
        .database_users
        .push(rules::DatabaseUser {
            username: "flex-static".to_owned(),
            database_name: "admin".to_owned(),
            x509_type: "NONE".to_owned(),
            aws_iam_type: "NONE".to_owned(),
            ldap_auth_type: "NONE".to_owned(),
            oidc_auth_type: "NONE".to_owned(),
            ..Default::default()
        });
    assert_eq!(
        eval_single(&flex_scram, rules::DATABASE_USERS_AUTH_METHOD.id).outcome(),
        Outcome::Failed
    );

    // Approved static SCRAM user passes on Flex too.
    flex_scram.parameters.approved_scram_db_users = Some(vec!["flex-static".to_owned()]);
    assert_eq!(
        eval_single(&flex_scram, rules::DATABASE_USERS_AUTH_METHOD.id).outcome(),
        Outcome::Passed
    );

    // InsufficientEvidence: unreadable databaseUsers returns MissingPermission.
    let mut denied = base;
    denied.groups[0].database_users.clear();
    denied.groups[0].database_users_error = Some(SourceError::PermissionDenied);
    let res = eval_single(&denied, rules::DATABASE_USERS_AUTH_METHOD.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::MissingPermission));
}

#[tokio::test]
async fn rule_10_org_session_timeouts_and_support_access_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::ORG_SESSION_TIMEOUTS_AND_SUPPORT_ACCESS.id).outcome(),
        Outcome::Passed
    );

    // Fail: idle timeout null (disabled on Commercial)
    let mut fail = base.clone();
    fail.org_settings
        .as_mut()
        .unwrap()
        .custom_session_timeouts
        .as_mut()
        .unwrap()
        .idle_session_timeout_in_seconds = None;
    assert_eq!(
        eval_single(&fail, rules::ORG_SESSION_TIMEOUTS_AND_SUPPORT_ACCESS.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: thresholds unset
    let mut unset = base;
    unset.parameters.max_idle_session_timeout_seconds = None;
    assert_eq!(
        eval_single(&unset, rules::ORG_SESSION_TIMEOUTS_AND_SUPPORT_ACCESS.id).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn rule_11_control_plane_events_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(
            &base,
            rules::CONTROL_PLANE_EVENTS_NO_UNREMEDIATED_WEAKENING.id
        )
        .outcome(),
        Outcome::Passed
    );

    // Fail: unremediated ORG_TWO_FACTOR_AUTH_OPTIONAL within lookback window
    let mut fail = base.clone();
    fail.org_security_events.push(rules::ActivityEvent {
        id: "evt-weak-1".to_owned(),
        created: base.observed_at - Duration::days(2),
        event_type_name: "ORG_TWO_FACTOR_AUTH_OPTIONAL".to_owned(),
        username: Some("owner@northwind.example".to_owned()),
        user_id: None,
        api_key_id: None,
        remote_address: None,
        group_id: None,
    });
    assert_eq!(
        eval_single(
            &fail,
            rules::CONTROL_PLANE_EVENTS_NO_UNREMEDIATED_WEAKENING.id
        )
        .outcome(),
        Outcome::Failed
    );

    // Remediated by newer ORG_TWO_FACTOR_AUTH_REQUIRED -> Passed!
    let mut remediated = fail;
    remediated.org_security_events.push(rules::ActivityEvent {
        id: "evt-fix-1".to_owned(),
        created: base.observed_at - Duration::days(1),
        event_type_name: "ORG_TWO_FACTOR_AUTH_REQUIRED".to_owned(),
        username: Some("owner@northwind.example".to_owned()),
        user_id: None,
        api_key_id: None,
        remote_address: None,
        group_id: None,
    });
    assert_eq!(
        eval_single(
            &remediated,
            rules::CONTROL_PLANE_EVENTS_NO_UNREMEDIATED_WEAKENING.id
        )
        .outcome(),
        Outcome::Passed
    );

    // InsufficientEvidence: lookbackDays unset
    let mut unset = base;
    unset.parameters.lookback_days = None;
    assert_eq!(
        eval_single(
            &unset,
            rules::CONTROL_PLANE_EVENTS_NO_UNREMEDIATED_WEAKENING.id
        )
        .outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn rule_12_ip_access_list_no_wildcard_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::IP_ACCESS_LIST_NO_WILDCARD.id).outcome(),
        Outcome::Passed
    );

    // Fail: 0.0.0.0/0 wildcard entry
    let mut fail = base.clone();
    fail.groups[0].ip_access_list.push(rules::AccessListEntry {
        cidr_block: Some("0.0.0.0/0".to_owned()),
        ..Default::default()
    });
    assert_eq!(
        eval_single(&fail, rules::IP_ACCESS_LIST_NO_WILDCARD.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: 403 reading accessList
    let mut denied = base;
    denied.groups[0].ip_access_list_error = Some(SourceError::PermissionDenied);
    let res = eval_single(&denied, rules::IP_ACCESS_LIST_NO_WILDCARD.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::MissingPermission));
}

#[tokio::test]
async fn rule_13_tls_min_version_and_ciphers_pass_fail_and_m0_flex_tier_gate() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::TLS_MIN_VERSION_AND_CIPHERS.id).outcome(),
        Outcome::Passed
    );

    // Fail: TLS1_2 when TLS1_3 required
    let mut fail = base.clone();
    fail.parameters.minimum_tls_protocol = Some("TLS1_3".to_owned());
    assert_eq!(
        eval_single(&fail, rules::TLS_MIN_VERSION_AND_CIPHERS.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence (OutOfLicence): M0 cluster (no processArgs) -> NEVER fail!
    let mut m0 = base;
    m0.groups[0].clusters[0].tier = "M0".to_owned();
    m0.groups[0].clusters[0].provider_names = vec!["TENANT".to_owned()];
    let res = eval_single(&m0, rules::TLS_MIN_VERSION_AND_CIPHERS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::OutOfLicence));
}

#[tokio::test]
async fn rule_14_cloud_backups_enabled_pass_fail_and_m0_tier_gate() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::CLOUD_BACKUPS_ENABLED.id).outcome(),
        Outcome::Passed
    );

    // Fail: M10+ dedicated cluster has backupEnabled == false
    let mut fail = base.clone();
    fail.groups[0].clusters[0].backup_enabled = Some(false);
    assert_eq!(
        eval_single(&fail, rules::CLOUD_BACKUPS_ENABLED.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence (OutOfLicence): Free M0 cluster without backup add-on -> NEVER fail!
    let mut m0 = fail;
    m0.groups[0].clusters[0].tier = "M0".to_owned();
    m0.groups[0].clusters[0].provider_names = vec!["TENANT".to_owned()];
    let res = eval_single(&m0, rules::CLOUD_BACKUPS_ENABLED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::OutOfLicence));
}

#[tokio::test]
async fn rule_15_supported_mongodb_version_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::SUPPORTED_MONGODB_VERSION.id).outcome(),
        Outcome::Passed
    );

    // Fail: EOL MongoDB 6.0 absent from mongoDBVersions
    let mut fail = base.clone();
    fail.groups[0].clusters[0].mongo_db_major_version = Some("6.0".to_owned());
    fail.groups[0].clusters[0].mongo_db_version = Some("6.0.15".to_owned());
    assert_eq!(
        eval_single(&fail, rules::SUPPORTED_MONGODB_VERSION.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: mongoDBVersions endpoint unreadable
    let mut gap = base;
    gap.groups[0].supported_mongodb_versions_error = Some(SourceError::PermissionDenied);
    let res = eval_single(&gap, rules::SUPPORTED_MONGODB_VERSION.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::MissingPermission));
}

#[tokio::test]
async fn rule_16_private_connectivity_pass_fail_and_flex_tier_gate() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::PRIVATE_CONNECTIVITY.id).outcome(),
        Outcome::Passed
    );

    // Fail: no private endpoints and no peers on dedicated M10+ project
    let mut fail = base.clone();
    fail.groups[0].private_endpoints.clear();
    fail.groups[0].network_peers.clear();
    assert_eq!(
        eval_single(&fail, rules::PRIVATE_CONNECTIVITY.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence (OutOfLicence): Flex-only project -> NEVER fail!
    let mut flex_only = fail;
    flex_only.groups[0].clusters.clear();
    flex_only.groups[0].flex_clusters.push(rules::FlexCluster {
        id: "flx-1".to_owned(),
        name: FLEX_NAME.to_owned(),
        ..Default::default()
    });
    let res = eval_single(&flex_only, rules::PRIVATE_CONNECTIVITY.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::OutOfLicence));
}

#[tokio::test]
async fn rule_17_cmk_encryption_at_rest_pass_fail_and_m0_tier_gate() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::CMK_ENCRYPTION_AT_REST.id).outcome(),
        Outcome::Passed
    );

    // Fail: dedicated cluster encryptionAtRestProvider == NONE
    let mut fail = base.clone();
    fail.groups[0].clusters[0].encryption_at_rest_provider = Some("NONE".to_owned());
    assert_eq!(
        eval_single(&fail, rules::CMK_ENCRYPTION_AT_REST.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence (OutOfLicence): Free M0 cluster -> NEVER fail!
    let mut m0 = fail;
    m0.groups[0].clusters[0].tier = "M0".to_owned();
    m0.groups[0].clusters[0].provider_names = vec!["TENANT".to_owned()];
    let res = eval_single(&m0, rules::CMK_ENCRYPTION_AT_REST.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::OutOfLicence));
}

#[tokio::test]
async fn rule_18_backup_pitr_and_retention_pass_fail_and_flex_tier_gate() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::BACKUP_PITR_AND_RETENTION.id).outcome(),
        Outcome::Passed
    );

    // Fail: pitEnabled == false on Atlas Core dedicated cluster
    let mut fail = base.clone();
    fail.groups[0].clusters[0].pit_enabled = Some(false);
    assert_eq!(
        eval_single(&fail, rules::BACKUP_PITR_AND_RETENTION.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence (OutOfLicence): Flex cluster only -> NEVER fail!
    let mut flex = base;
    flex.groups[0].clusters.clear();
    flex.groups[0].flex_clusters.push(rules::FlexCluster {
        id: "flx-1".to_owned(),
        name: FLEX_NAME.to_owned(),
        ..Default::default()
    });
    let res = eval_single(&flex, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::OutOfLicence));
}

#[tokio::test]
async fn rule_19_resource_policy_compliance_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::RESOURCE_POLICY_COMPLIANCE.id).outcome(),
        Outcome::Passed
    );

    // Fail: non-compliant resource reported
    let mut fail = base.clone();
    fail.non_compliant_resources
        .push(rules::NonCompliantResource {
            resource_id: "cls-1".to_owned(),
            resource_name: CLUSTER_NAME.to_owned(),
            resource_type: "CLUSTER".to_owned(),
            violated_policy_ids: vec!["rp-001".to_owned()],
            violated_policy_names: vec!["baseline-guardrails".to_owned()],
        });
    assert_eq!(
        eval_single(&fail, rules::RESOURCE_POLICY_COMPLIANCE.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: zero active resource policies (allow-by-default)
    let mut empty = base;
    empty.resource_policies.clear();
    assert_eq!(
        eval_single(&empty, rules::RESOURCE_POLICY_COMPLIANCE.id).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn rule_20_security_alerts_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED.id).outcome(),
        Outcome::Passed
    );

    // Fail: unacknowledged OPEN CRITICAL alert past maxOpenAlertAgeDays
    let mut fail = base.clone();
    fail.groups[0].open_alerts.push(rules::Alert {
        id: "alrt-1".to_owned(),
        event_type_name: "HOST_EXPOSED".to_owned(),
        severity: Some("CRITICAL".to_owned()),
        status: "OPEN".to_owned(),
        created: base.observed_at - Duration::days(15),
        updated: None,
        acknowledged_until: None,
        acknowledging_username: None,
    });
    assert_eq!(
        eval_single(&fail, rules::SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: parameters unset
    let mut unset = base;
    unset.parameters.required_alert_event_types = None;
    assert_eq!(
        eval_single(&unset, rules::SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED.id).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn rule_21_cluster_termination_protection_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::CLUSTER_TERMINATION_PROTECTION.id).outcome(),
        Outcome::Passed
    );

    // Fail: terminationProtectionEnabled == false on in-scope production cluster
    let mut fail = base.clone();
    fail.groups[0].clusters[0].termination_protection_enabled = Some(false);
    assert_eq!(
        eval_single(&fail, rules::CLUSTER_TERMINATION_PROTECTION.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: no clusters match selector
    let mut no_match = base;
    no_match.parameters.in_scope_projects_or_tags = Some(vec!["env=nonexistent".to_owned()]);
    assert_eq!(
        eval_single(&no_match, rules::CLUSTER_TERMINATION_PROTECTION.id).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn rule_22_backup_restore_tested_flex_pass_fail_and_m10_missing_permission() {
    let fake = FakeMongodbAtlas::start().await;
    let old_created = (Utc::now() - Duration::days(10)).to_rfc3339();
    // Flex-only org passes under strictly ORG_READ_ONLY!
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters"),
        paged(vec![]),
    );
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/flexClusters"),
        paged(vec![json!({
            "id": "flx-01",
            "name": FLEX_NAME,
            "createDate": old_created,
            "mongoDBVersion": "8.0.4",
            "versionReleaseSystem": "CONTINUOUS",
            "terminationProtectionEnabled": true,
            "backupSettings": { "enabled": true }
        })]),
    );
    let flex_pass = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(
        find_result(&flex_pass.results, rules::BACKUP_RESTORE_TESTED.id).outcome(),
        Outcome::Passed
    );

    // Project scopeLevel also passes when at least one cluster in the project completed a restore.
    let mut project_scope_params = compliant_parameters();
    project_scope_params.scope_level = Some(RestoreScopeLevel::Project);
    let proj_pass = collect_with(&fake, project_scope_params, Some(compliant_hr_roster())).await;
    assert_eq!(
        find_result(&proj_pass.results, rules::BACKUP_RESTORE_TESTED.id).outcome(),
        Outcome::Passed
    );

    // Fail: Flex restoreJobs readable, but zero completed restore jobs within review period!
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/flexClusters/{FLEX_NAME}/backup/restoreJobs"),
        paged(vec![]),
    );
    let flex_fail = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(
        find_result(&flex_fail.results, rules::BACKUP_RESTORE_TESTED.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: M10+ dedicated cluster returns HTTP 403 -> MissingPermission naming Project Backup Manager!
    let base = baseline_inputs().await;
    let m10_res = eval_single(&base, rules::BACKUP_RESTORE_TESTED.id);
    assert_eq!(m10_res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&m10_res, CoverageReason::MissingPermission));
    assert!(observation_text(&m10_res).contains("Project Backup Manager"));
}

#[tokio::test]
async fn rule_23_cluster_hardening_process_args_pass_fail_and_tier_gate() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::CLUSTER_HARDENING_PROCESS_ARGS.id).outcome(),
        Outcome::Passed
    );

    // Fail: javascriptEnabled == true
    let mut fail = base.clone();
    fail.groups[0].clusters[0]
        .process_args
        .as_mut()
        .unwrap()
        .javascript_enabled = Some(true);
    assert_eq!(
        eval_single(&fail, rules::CLUSTER_HARDENING_PROCESS_ARGS.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence (OutOfLicence): Flex cluster only -> NEVER fail!
    let mut flex = base;
    flex.groups[0].clusters.clear();
    flex.groups[0].flex_clusters.push(rules::FlexCluster {
        id: "flx-1".to_owned(),
        name: FLEX_NAME.to_owned(),
        ..Default::default()
    });
    let res = eval_single(&flex, rules::CLUSTER_HARDENING_PROCESS_ARGS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::OutOfLicence));
}

#[tokio::test]
async fn rule_24_cmk_private_networking_pass_fail_and_no_cmk_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::CMK_PRIVATE_NETWORKING.id).outcome(),
        Outcome::Passed
    );

    // Fail: AWS KMS enabled with requirePrivateNetworking == false
    let mut fail = base.clone();
    fail.groups[0]
        .encryption_at_rest
        .as_mut()
        .unwrap()
        .aws_kms
        .as_mut()
        .unwrap()
        .require_private_networking = Some(false);
    assert_eq!(
        eval_single(&fail, rules::CMK_PRIVATE_NETWORKING.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence (OutOfLicence): no AWS/Azure CMK enabled
    let mut no_cmk = base;
    no_cmk.groups[0]
        .encryption_at_rest
        .as_mut()
        .unwrap()
        .aws_kms
        .as_mut()
        .unwrap()
        .enabled = Some(false);
    let res = eval_single(&no_cmk, rules::CMK_PRIVATE_NETWORKING.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::OutOfLicence));
}

#[tokio::test]
async fn rule_25_project_ai_and_data_explorer_settings_pass_fail_and_insufficient() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::PROJECT_AI_AND_DATA_EXPLORER_SETTINGS.id).outcome(),
        Outcome::Passed
    );

    // Fail: sample document passing enabled
    let mut fail = base.clone();
    fail.groups[0]
        .settings
        .as_mut()
        .unwrap()
        .is_data_explorer_gen_ai_sample_document_passing_enabled = Some(true);
    assert_eq!(
        eval_single(&fail, rules::PROJECT_AI_AND_DATA_EXPLORER_SETTINGS.id).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: project settings unreadable (HTTP 403)
    let mut denied = base;
    denied.groups[0].settings_error = Some(SourceError::PermissionDenied);
    let res = eval_single(&denied, rules::PROJECT_AI_AND_DATA_EXPLORER_SETTINGS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::MissingPermission));
}

// =============================================================================
// 5. Security, Spec Conformance, 3VL, Bounds, Trimming & Transport Edge Cases
// =============================================================================

#[tokio::test]
async fn connect_request_refuses_raw_client_secret_and_exchange_refuses_colon_client_id() {
    // 319-1: ConnectRequest uses deny_unknown_fields and has no clientSecret field.
    let rejected: Result<routes::ConnectRequest, _> = serde_json::from_value(json!({
        "orgId": ORG_ID,
        "clientId": CLIENT_ID,
        "clientSecret": CLIENT_SECRET
    }));
    assert!(rejected.is_err(), "raw clientSecret must be rejected");

    // 319-1: valid_client_id and exchange_token both refuse ':' per RFC 7617 section 2.
    assert!(!super::valid_client_id("client:with:colon"));
    assert!(super::valid_client_id(CLIENT_ID));

    let fake = FakeMongodbAtlas::start().await;
    let atlas = MongodbAtlas::new(fake.origin.clone()).unwrap();
    let secret = ClientSecret::parse(CLIENT_SECRET).unwrap();
    let err = atlas
        .exchange_token("bad:client", &secret, deadline())
        .await
        .unwrap_err();
    assert_eq!(err, SourceError::Authentication);
    assert_eq!(fake.hits("/api/oauth/token"), 0);
}

#[tokio::test]
async fn parameters_validate_bounds_and_u32_max_never_panics_on_save_or_replay() {
    // 319-3: Every bounded numeric parameter rejects u32::MAX / out-of-range values with an
    // error code naming the parameter.
    type ParamCase = (&'static str, Box<dyn Fn(&mut Parameters)>);
    let cases: Vec<ParamCase> = vec![
        (
            "invalid_leaver_grace_days",
            Box::new(|p| p.leaver_grace_days = Some(u32::MAX)),
        ),
        (
            "invalid_max_user_inactivity_days",
            Box::new(|p| p.max_user_inactivity_days = Some(u32::MAX)),
        ),
        (
            "invalid_max_pending_invite_days",
            Box::new(|p| p.max_pending_invite_days = Some(u32::MAX)),
        ),
        (
            "invalid_max_secret_validity_hours",
            Box::new(|p| p.max_secret_validity_hours = Some(u32::MAX)),
        ),
        (
            "invalid_max_secret_validity_hours",
            Box::new(|p| p.max_secret_validity_hours = Some(7)),
        ),
        (
            "invalid_max_secret_validity_hours",
            Box::new(|p| p.max_secret_validity_hours = Some(8761)),
        ),
        (
            "invalid_max_secret_age_days",
            Box::new(|p| p.max_secret_age_days = Some(u32::MAX)),
        ),
        (
            "invalid_max_unused_secret_days",
            Box::new(|p| p.max_unused_secret_days = Some(u32::MAX)),
        ),
        (
            "invalid_min_cert_days_remaining",
            Box::new(|p| p.min_cert_days_remaining = Some(u32::MAX)),
        ),
        (
            "invalid_max_absolute_session_timeout_seconds",
            Box::new(|p| p.max_absolute_session_timeout_seconds = Some(u32::MAX)),
        ),
        (
            "invalid_max_absolute_session_timeout_seconds",
            Box::new(|p| p.max_absolute_session_timeout_seconds = Some(3599)),
        ),
        (
            "invalid_max_absolute_session_timeout_seconds",
            Box::new(|p| p.max_absolute_session_timeout_seconds = Some(43201)),
        ),
        (
            "invalid_max_idle_session_timeout_seconds",
            Box::new(|p| p.max_idle_session_timeout_seconds = Some(u32::MAX)),
        ),
        (
            "invalid_max_idle_session_timeout_seconds",
            Box::new(|p| p.max_idle_session_timeout_seconds = Some(299)),
        ),
        (
            "invalid_max_idle_session_timeout_seconds",
            Box::new(|p| {
                p.max_absolute_session_timeout_seconds = Some(3600);
                p.max_idle_session_timeout_seconds = Some(7200);
            }),
        ),
        (
            "invalid_lookback_days",
            Box::new(|p| p.lookback_days = Some(u32::MAX)),
        ),
        (
            "invalid_min_allowed_cidr_prefix_length",
            Box::new(|p| p.min_allowed_cidr_prefix_length = Some(u8::MAX)),
        ),
        (
            "invalid_max_snapshot_age_hours",
            Box::new(|p| p.max_snapshot_age_hours = Some(u32::MAX)),
        ),
        (
            "invalid_min_restore_window_days",
            Box::new(|p| p.min_restore_window_days = Some(u32::MAX)),
        ),
        (
            "invalid_min_restore_window_days",
            Box::new(|p| p.min_restore_window_days = Some(0)),
        ),
        (
            "invalid_min_snapshot_retention_days",
            Box::new(|p| p.min_snapshot_retention_days = Some(u32::MAX)),
        ),
        (
            "invalid_max_open_alert_age_days",
            Box::new(|p| p.max_open_alert_age_days = Some(u32::MAX)),
        ),
        (
            "invalid_max_restore_test_age_days",
            Box::new(|p| p.max_restore_test_age_days = Some(u32::MAX)),
        ),
        (
            "invalid_min_org_owners",
            Box::new(|p| {
                p.min_org_owners = Some(u32::MAX);
                p.max_org_owners = Some(5);
            }),
        ),
    ];

    for (expected_err, mutate) in cases {
        let mut params = compliant_parameters();
        mutate(&mut params);
        assert_eq!(
            params.validate().map_err(|code| code.as_str()),
            Err(expected_err)
        );
    }

    // Pure upper count `max_org_owners = u32::MAX` with `min <= max` is valid and safe.
    let mut max_owners_ok = compliant_parameters();
    max_owners_ok.max_org_owners = Some(u32::MAX);
    assert_eq!(max_owners_ok.validate(), Ok(()));

    // Stored/replayed Inputs carrying u32::MAX in EVERY numeric parameter must never panic or OOM.
    let mut extreme = baseline_inputs().await;
    extreme.parameters = Parameters {
        min_org_owners: Some(u32::MAX),
        max_org_owners: Some(u32::MAX),
        leaver_grace_days: Some(u32::MAX),
        max_user_inactivity_days: Some(u32::MAX),
        max_pending_invite_days: Some(u32::MAX),
        max_secret_validity_hours: Some(u32::MAX),
        max_secret_age_days: Some(u32::MAX),
        max_unused_secret_days: Some(u32::MAX),
        min_cert_days_remaining: Some(u32::MAX),
        max_idle_session_timeout_seconds: Some(u32::MAX),
        max_absolute_session_timeout_seconds: Some(u32::MAX),
        lookback_days: Some(u32::MAX),
        min_allowed_cidr_prefix_length: Some(u8::MAX),
        max_snapshot_age_hours: Some(u32::MAX),
        min_restore_window_days: Some(u32::MAX),
        min_snapshot_retention_days: Some(u32::MAX),
        max_open_alert_age_days: Some(u32::MAX),
        max_restore_test_age_days: Some(u32::MAX),
        ..compliant_parameters()
    };
    let receipt = Receipt::new(extreme);
    assert_eq!(receipt.replay(), receipt);
    assert_eq!(receipt.assessments.len(), 25);
}

#[tokio::test]
async fn fail_closed_3vl_for_rules_13_17_23_and_25() {
    let base = baseline_inputs().await;

    // Rule 13 (319-12): omitted tlsCipherConfigMode with empty lists -> InsufficientEvidence.
    let mut r13_missing = base.clone();
    r13_missing.groups[0].clusters[0]
        .process_args
        .as_mut()
        .unwrap()
        .tls_cipher_config_mode = None;
    let res = eval_single(&r13_missing, rules::TLS_MIN_VERSION_AND_CIPHERS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));

    // Rule 13 (319-12): omitted tlsCipherConfigMode with non-empty custom list -> inferred CUSTOM -> Failed.
    let mut r13_inferred = r13_missing.clone();
    r13_inferred.groups[0].clusters[0]
        .process_args
        .as_mut()
        .unwrap()
        .custom_openssl_cipher_config_tls12 =
        vec!["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_owned()];
    assert_eq!(
        eval_single(&r13_inferred, rules::TLS_MIN_VERSION_AND_CIPHERS.id).outcome(),
        Outcome::Failed
    );

    // Rule 13 (319-12): DEFAULT combined with non-empty custom list -> contradictory -> InsufficientEvidence.
    let mut r13_conflict = base.clone();
    r13_conflict.groups[0].clusters[0]
        .process_args
        .as_mut()
        .unwrap()
        .custom_openssl_cipher_config_tls13 = vec!["TLS_AES_256_GCM_SHA384".to_owned()];
    let res = eval_single(&r13_conflict, rules::TLS_MIN_VERSION_AND_CIPHERS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));

    // Rule 17 (319-12): requireSearchNodeCmk=true with enabledForSearchNodes=None -> InsufficientEvidence.
    let mut r17_none = base.clone();
    r17_none.groups[0]
        .encryption_at_rest
        .as_mut()
        .unwrap()
        .enabled_for_search_nodes = None;
    let res = eval_single(&r17_none, rules::CMK_ENCRYPTION_AT_REST.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));

    // Rule 23 (319-12, F-56): javascriptEnabled=None -> InsufficientEvidence (Atlas 8.0+ defaults
    // disabled while pre-8.0 Atlas and self-managed mongod default enabled, and OpenAPI v2 omits a
    // schema default -> fail-closed 3VL).
    let mut r23_none = base.clone();
    r23_none.groups[0].clusters[0]
        .process_args
        .as_mut()
        .unwrap()
        .javascript_enabled = None;
    let res = eval_single(&r23_none, rules::CLUSTER_HARDENING_PROCESS_ARGS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));
    let js_text = observation_text(&res);
    assert!(
        js_text.contains("8.0")
            && !js_text.contains("MongoDB defaults security.javascriptEnabled to true"),
        "expected accurate Atlas 8.0+ vs pre-8.0 default note: {js_text}"
    );

    // Rule 25 (319-12): every one of the 5 GenAI / Data Explorer flags being None -> InsufficientEvidence.
    type GroupSettingsMut = Box<dyn Fn(&mut rules::GroupSettings)>;
    let setters: Vec<GroupSettingsMut> = vec![
        Box::new(|s| s.is_data_explorer_gen_ai_sample_document_passing_enabled = None),
        Box::new(|s| s.is_data_explorer_gen_ai_features_enabled = None),
        Box::new(|s| s.is_cluster_ai_assistant_enabled = None),
        Box::new(|s| s.is_atlas_home_page_ai_assistant_enabled = None),
        Box::new(|s| s.is_data_explorer_enabled = None),
    ];
    for setter in setters {
        let mut r25 = base.clone();
        setter(r25.groups[0].settings.as_mut().unwrap());
        let res = eval_single(&r25, rules::PROJECT_AI_AND_DATA_EXPLORER_SETTINGS.id);
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
        assert!(has_reason(&res, CoverageReason::SourceUnavailable));
    }
}

#[tokio::test]
async fn rule_02_does_not_assert_lower_bound_when_org_users_incomplete() {
    // 319-13: empty org_users + org_users_error with min_org_owners=1 -> InsufficientEvidence, NOT Failed.
    let mut incomplete = baseline_inputs().await;
    incomplete.org_users.clear();
    incomplete.org_users_error = Some(SourceError::PermissionDenied);
    let res = eval_single(&incomplete, rules::ORG_OWNERS_BOUNDED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::MissingPermission));

    // Affirmative upper-bound violation still fails even when org_users_error is present.
    let mut upper_fail = incomplete.clone();
    for idx in 0..4 {
        upper_fail.org_users.push(rules::OrgUser {
            id: format!("usr-own-{idx}"),
            username: format!("owner{idx}@northwind.example"),
            org_membership_status: "ACTIVE".to_owned(),
            org_roles: vec!["ORG_OWNER".to_owned()],
            ..Default::default()
        });
    }
    upper_fail.parameters.approved_org_owner_usernames = None;
    assert_eq!(
        eval_single(&upper_fail, rules::ORG_OWNERS_BOUNDED.id).outcome(),
        Outcome::Failed
    );

    // Affirmative unapproved programmatic ORG_OWNER still fails when org_users_error is present.
    let mut sa_fail = incomplete;
    sa_fail.org_service_accounts[0]
        .atlas_roles
        .push("ORG_OWNER".to_owned());
    assert_eq!(
        eval_single(&sa_fail, rules::ORG_OWNERS_BOUNDED.id).outcome(),
        Outcome::Failed
    );
}

#[tokio::test]
async fn large_population_leavers_and_projects_trim_to_fit_portable_export() {
    // 319-14: 600 NoAccount HR leavers + 5 failing ActiveAfterGrace leavers AND 2,500 projects.
    let mut big = baseline_inputs().await;
    let now = big.observed_at;
    let past_end = (now - Duration::days(30)).date_naive();
    let mut people = Vec::new();
    for idx in 0..600 {
        people.push(Person {
            id: format!("emp-clean-{idx:04}"),
            status: Status::Leaver,
            source_status: "TERMINATED".to_owned(),
            start_date: None,
            end_date: Some(past_end),
            work_email: Some(format!("clean-leaver-{idx:04}@northwind.example")),
            manager_id: None,
            department: None,
            title: None,
            sources: Vec::new(),
            country: None,
            candidate_id: None,
            screening: None,
        });
    }
    for idx in 0..5 {
        let email = format!("active-leaver-{idx}@northwind.example");
        people.push(Person {
            id: format!("emp-fail-{idx}"),
            status: Status::Leaver,
            source_status: "TERMINATED".to_owned(),
            start_date: None,
            end_date: Some(past_end),
            work_email: Some(email.clone()),
            manager_id: None,
            department: None,
            title: None,
            sources: Vec::new(),
            country: None,
            candidate_id: None,
            screening: None,
        });
        big.org_users.push(rules::OrgUser {
            id: format!("usr-fail-{idx}"),
            username: email,
            org_membership_status: "ACTIVE".to_owned(),
            last_auth: Some(now - Duration::hours(1)),
            ..Default::default()
        });
    }
    big.hr_roster = Some(Roster {
        as_of: now,
        complete: true,
        people,
        sources: Vec::new(),
        conflicts: Vec::new(),
    });

    // Add 2,500 projects so requestedScope alone exceeds portable::MAX_BYTES.
    let template_group = big.groups[0].clone();
    for idx in 1..2500 {
        let mut g = template_group.clone();
        g.id = format!("6f00000000000000000{:05}", idx);
        g.name = format!("Project {idx}");
        big.groups.push(g);
    }

    let results = evaluate_all(&big, now, now);
    assert_eq!(results.len(), 25);
    for result in &results {
        assert!(
            portable::fits(WORKSPACE, result),
            "rule {} exceeded portable export cap",
            result.collection().rule.id
        );
        let bundle = portable::export(WORKSPACE, result).unwrap();
        let verified = bundle.replay(RULES.iter().copied()).unwrap();
        assert_eq!(verified.outcome, result.outcome());
    }

    // Rule 3 must keep all 5 failing ActiveAfterGrace leavers ahead of NoAccount rows and include
    // the omitted-count observation.
    let leaver_res = find_result(&results, rules::LEAVERS_REMOVED.id);
    assert_eq!(leaver_res.outcome(), Outcome::Failed);
    let keys: Vec<&str> = leaver_res
        .observations()
        .iter()
        .map(|obs| obs.key.as_str())
        .collect();
    for idx in 0..5 {
        assert!(
            keys.contains(&format!("who-left-0-emp-fail-{idx}").as_str()),
            "failing leaver {idx} dropped during trimming"
        );
    }
    assert!(keys.contains(&"observations-omitted"));

    // A project-scoped rule must collapse requestedScope to org target ID and emit note.
    let ip_res = find_result(&results, rules::IP_ACCESS_LIST_NO_WILDCARD.id);
    assert_eq!(ip_res.collection().run.requested_scope, vec![ORG_ID]);
    assert!(
        ip_res
            .observations()
            .iter()
            .any(|obs| obs.key == "requested-scope-truncated")
    );
}

#[tokio::test]
async fn tier_gated_plan_not_included_and_missing_hr_roster_preserve_complete_verified_health() {
    // 319-16: M0 tier-gated PlanNotIncluded and absent HR roster keep run complete and health Verified.
    let fake = FakeMongodbAtlas::start().await;
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters"),
        paged(vec![json!({
            "id": "cls-m0-01",
            "name": "free-sandbox",
            "clusterType": "REPLICASET",
            "paused": false,
            "backupEnabled": false,
            "mongoDBMajorVersion": "8.0",
            "mongoDBVersion": "8.0.4",
            "terminationProtectionEnabled": true,
            "replicationSpecs": [{
                "regionConfigs": [{
                    "providerName": "TENANT",
                    "backingProviderName": "AWS",
                    "regionName": "US_EAST_1",
                    "electableSpecs": { "instanceSize": "M0" }
                }]
            }]
        })]),
    );
    fake.set(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/encryptionAtRest"),
        vec![Page::status(
            StatusCode::BAD_REQUEST,
            json!({
                "error": 400,
                "errorCode": "CANNOT_USE_ENCRYPTION_AT_REST_TENANT",
                "detail": "Encryption at Rest requires M10+ clusters"
            }),
        )],
    );

    let collected = collect_with(&fake, compliant_parameters(), None).await;
    assert!(
        collected.complete,
        "tier-gated errors and missing HR roster must not fail complete"
    );
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);

    // Individual rule coverage gaps are still recorded accurately.
    let leaver_res = find_result(&collected.results, rules::LEAVERS_REMOVED.id);
    assert_eq!(leaver_res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(leaver_res, CoverageReason::SourceUnavailable));

    let tls_res = find_result(&collected.results, rules::TLS_MIN_VERSION_AND_CIPHERS.id);
    assert_eq!(tls_res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(tls_res, CoverageReason::OutOfLicence));
}

#[tokio::test]
async fn paged_response_omitting_results_fails_closed() {
    // 319-36: HTTP 200 `{}` omitting `results` returns InvalidResponse on page 1 and PaginationGap on page 2.
    let fake = FakeMongodbAtlas::start().await;
    fake.set_ok(&format!("/api/atlas/v2/orgs/{ORG_ID}/users"), json!({}));
    let p1 = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(
        p1.receipt.inputs.org_users_error,
        Some(SourceError::InvalidResponse)
    );

    let now = Utc::now().to_rfc3339();
    fake.set_ok(
        &format!("/api/atlas/v2/orgs/{ORG_ID}/users"),
        paged_with_next(
            vec![json!({
                "id": "usr-p1",
                "username": "owner@northwind.example",
                "orgMembershipStatus": "ACTIVE",
                "lastAuth": now,
                "roles": { "orgRoles": ["ORG_OWNER"], "groupRoleAssignments": [] }
            })],
            2,
            &format!("{}/api/atlas/v2/orgs/{ORG_ID}/users?pageNum=2", fake.origin),
        ),
    );
    fake.set_ok(
        &format!("/api/atlas/v2/orgs/{ORG_ID}/users?pageNum=2"),
        json!({}),
    );
    let p2 = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(
        p2.receipt.inputs.org_users_error,
        Some(SourceError::PaginationGap)
    );
}

#[tokio::test]
async fn rule_19_end_to_end_decodes_documented_violated_policy_metadata() {
    // 319-37: Documented Atlas OpenAPI v2 `ApiAtlasResourcePolicyMetadataView` uses `resourcePolicyId`.
    let fake = FakeMongodbAtlas::start().await;
    fake.set_ok(
        &format!("/api/atlas/v2/orgs/{ORG_ID}/nonCompliantResources"),
        json!([{
            "resourceId": "cls-noncomp-1",
            "resourceName": CLUSTER_NAME,
            "resourceType": "CLUSTER",
            "resourcePoliciesCausingNonCompliance": [{
                "resourcePolicyId": "rp-documented-001",
                "resourcePolicyName": "block-public-access"
            }]
        }]),
    );
    let collected = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    let res = find_result(&collected.results, rules::RESOURCE_POLICY_COMPLIANCE.id);
    assert_eq!(res.outcome(), Outcome::Failed);
    let text = observation_text(res);
    assert!(text.contains("rp-documented-001"), "{text}");
    assert!(text.contains("block-public-access"), "{text}");
}

#[tokio::test]
async fn m0_cluster_with_paid_backup_addon_fetches_snapshots_and_passes_rule_14() {
    // 319-39: M0 cluster with `backupEnabled: true` fetches snapshots and evaluates Rule 14.
    let fake = FakeMongodbAtlas::start().await;
    let recent = (Utc::now() - Duration::hours(2)).to_rfc3339();
    let future = (Utc::now() + Duration::days(30)).to_rfc3339();
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters"),
        paged(vec![json!({
            "id": "cls-m0-backup",
            "name": "m0-backed-up",
            "clusterType": "REPLICASET",
            "paused": false,
            "backupEnabled": true,
            "mongoDBMajorVersion": "8.0",
            "mongoDBVersion": "8.0.4",
            "replicationSpecs": [{
                "regionConfigs": [{
                    "providerName": "TENANT",
                    "backingProviderName": "AWS",
                    "regionName": "US_EAST_1",
                    "electableSpecs": { "instanceSize": "M0" }
                }]
            }]
        })]),
    );
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters/m0-backed-up/backup/snapshots"),
        paged(vec![json!({
            "id": "snap-m0-1",
            "status": "completed",
            "createdAt": recent,
            "expiresAt": future
        })]),
    );
    let collected = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert!(
        fake.hits(&format!(
            "/api/atlas/v2/groups/{GROUP_ID}/clusters/m0-backed-up/backup/snapshots"
        )) >= 1
    );
    assert_eq!(
        find_result(&collected.results, rules::CLOUD_BACKUPS_ENABLED.id).outcome(),
        Outcome::Passed
    );
}

#[tokio::test]
async fn omitted_fields_sa_dedup_and_mixed_project_partial_coverage() {
    // 319-40: Omitted/unknown fields emit InsufficientEvidence(SourceUnavailable).
    let base = baseline_inputs().await;

    let mut r10 = base.clone();
    r10.org_settings.as_mut().unwrap().restrict_employee_access = None;
    let res = eval_single(&r10, rules::ORG_SESSION_TIMEOUTS_AND_SUPPORT_ACCESS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));

    // Unknown/future TLS version TLS1_4 -> SourceUnavailable (not Failed).
    let mut r13_future = base.clone();
    r13_future.groups[0].clusters[0]
        .process_args
        .as_mut()
        .unwrap()
        .minimum_enabled_tls_protocol = Some("TLS1_4".to_owned());
    let res = eval_single(&r13_future, rules::TLS_MIN_VERSION_AND_CIPHERS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));

    let mut r14_none = base.clone();
    r14_none.groups[0].clusters[0].backup_enabled = None;
    let res = eval_single(&r14_none, rules::CLOUD_BACKUPS_ENABLED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));

    let mut r18_pit = base.clone();
    r18_pit.groups[0].clusters[0].pit_enabled = None;
    let res = eval_single(&r18_pit, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));

    let mut r18_win = base.clone();
    r18_win.groups[0].clusters[0]
        .backup_schedule
        .as_mut()
        .unwrap()
        .restore_window_days = None;
    let res = eval_single(&r18_win, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));

    let mut r17_ear = base.clone();
    r17_ear.groups[0].encryption_at_rest = None;
    let res = eval_single(&r17_ear, rules::CMK_ENCRYPTION_AT_REST.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));
    let res24 = eval_single(&r17_ear, rules::CMK_PRIVATE_NETWORKING.id);
    assert_eq!(res24.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res24, CoverageReason::SourceUnavailable));

    let mut r17_prov = base.clone();
    r17_prov.groups[0].clusters[0].encryption_at_rest_provider = None;
    let res = eval_single(&r17_prov, rules::CMK_ENCRYPTION_AT_REST.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));

    let mut r23_redact = base.clone();
    r23_redact.groups[0].clusters[0].redact_client_log_data = None;
    let res = eval_single(&r23_redact, rules::CLUSTER_HARDENING_PROCESS_ARGS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));

    let mut r23_scan = base.clone();
    r23_scan.parameters.require_no_table_scan = Some(true);
    r23_scan.groups[0].clusters[0]
        .process_args
        .as_mut()
        .unwrap()
        .no_table_scan = None;
    let res = eval_single(&r23_scan, rules::CLUSTER_HARDENING_PROCESS_ARGS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));

    let mut r24_priv = base.clone();
    r24_priv.groups[0]
        .encryption_at_rest
        .as_mut()
        .unwrap()
        .aws_kms
        .as_mut()
        .unwrap()
        .require_private_networking = None;
    let res = eval_single(&r24_priv, rules::CMK_PRIVATE_NETWORKING.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));

    // Rule 8 omitted SA timestamps -> InsufficientEvidence(SourceUnavailable).
    let mut r8_ts = base.clone();
    r8_ts.org_service_accounts[0].secrets[0].expires_at = None;
    let res = eval_single(&r8_ts, rules::SERVICE_ACCOUNT_SECRET_HYGIENE.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));

    // Rule 8 deduplicates SAs by client_id across org + project scope.
    let mut r8_dedup = base.clone();
    r8_dedup.org_service_accounts[0].secrets[0].expires_at =
        Some(base.observed_at - Duration::hours(1));
    let dup_sa = r8_dedup.org_service_accounts[0].clone();
    r8_dedup.groups[0].service_accounts.push(dup_sa);
    let res = eval_single(&r8_dedup, rules::SERVICE_ACCOUNT_SECRET_HYGIENE.id);
    assert_eq!(res.outcome(), Outcome::Failed);
    let expired_facts = res
        .observations()
        .iter()
        .filter(|obs| obs.key.starts_with("expired-secret-"))
        .count();
    assert_eq!(expired_facts, 1, "duplicate SA must not be double-counted");

    // Rule 9 omitted cert.not_after -> InsufficientEvidence(SourceUnavailable).
    let mut r9_cert = base.clone();
    r9_cert.groups[0]
        .user_certs
        .get_mut("CN=app-service,OU=prod")
        .unwrap()[0]
        .not_after = None;
    let res = eval_single(&r9_cert, rules::DATABASE_USERS_AUTH_METHOD.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::SourceUnavailable));

    // Mixed readable/unreadable 2-project org records CoverageState::Partial regardless of order.
    let mut bad_group = rules::GroupData {
        id: "6f0000000000000000000099".to_owned(),
        name: "Unreadable Project".to_owned(),
        database_users_error: Some(SourceError::PermissionDenied),
        ip_access_list_error: Some(SourceError::PermissionDenied),
        clusters_error: Some(SourceError::PermissionDenied),
        supported_mongodb_versions_error: Some(SourceError::PermissionDenied),
        alert_configs_error: Some(SourceError::PermissionDenied),
        encryption_at_rest_error: Some(SourceError::PermissionDenied),
        settings_error: Some(SourceError::PermissionDenied),
        ..Default::default()
    };
    let good_group = base.groups[0].clone();
    let mut mixed = base.clone();
    // Put the failing project FIRST to prove observed_any is computed across ALL groups!
    mixed.groups = vec![bad_group.clone(), good_group.clone()];
    for rule_id in [
        rules::DATABASE_USERS_LEAST_PRIVILEGE.id,
        rules::DATABASE_USERS_AUTH_METHOD.id,
        rules::IP_ACCESS_LIST_NO_WILDCARD.id,
        rules::TLS_MIN_VERSION_AND_CIPHERS.id,
        rules::SUPPORTED_MONGODB_VERSION.id,
        rules::SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED.id,
        rules::CMK_PRIVATE_NETWORKING.id,
        rules::PROJECT_AI_AND_DATA_EXPLORER_SETTINGS.id,
    ] {
        let res = eval_single(&mixed, rule_id);
        assert_eq!(
            res.collection().coverage.state(),
            CoverageState::Partial,
            "expected Partial coverage for {rule_id} on mixed readable/unreadable projects"
        );
    }
    bad_group.id = "6f0000000000000000000098".to_owned();
    mixed.groups = vec![good_group, bad_group];
    let res = eval_single(&mixed, rules::PROJECT_AI_AND_DATA_EXPLORER_SETTINGS.id);
    assert_eq!(res.collection().coverage.state(), CoverageState::Partial);
}

#[tokio::test]
async fn error_code_classification_mid_page_auth_deadline_timeout_and_missing_event_created() {
    let fake = FakeMongodbAtlas::start().await;

    // 319-41: Generic detail substring ("m10", "flex") on CLUSTER_NOT_FOUND must NOT be PlanNotIncluded.
    fake.set(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters/{CLUSTER_NAME}/processArgs"),
        vec![Page::status(
            StatusCode::NOT_FOUND,
            json!({
                "error": 404,
                "errorCode": "CLUSTER_NOT_FOUND",
                "detail": "Cluster prod-m10-flex was not found"
            }),
        )],
    );
    let not_tier = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(
        not_tier.receipt.inputs.groups[0].clusters[0].process_args_error,
        Some(SourceError::Unavailable)
    );

    // Structured Atlas tier errorCode -> PlanNotIncluded.
    fake.set(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters/{CLUSTER_NAME}/processArgs"),
        vec![Page::status(
            StatusCode::BAD_REQUEST,
            json!({
                "error": 400,
                "errorCode": "TENANT_CLUSTER_PROCESS_ARGS_NOT_SUPPORTED",
                "detail": "Unsupported"
            }),
        )],
    );
    let tier = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(
        tier.receipt.inputs.groups[0].clusters[0].process_args_error,
        Some(SourceError::PlanNotIncluded)
    );

    // 319-41: Mid-pagination HTTP 401 -> Authentication and HTTP 403 -> PermissionDenied.
    let now = Utc::now().to_rfc3339();
    fake.set_ok(
        &format!("/api/atlas/v2/orgs/{ORG_ID}/users"),
        paged_with_next(
            vec![json!({
                "id": "usr-p1",
                "username": "owner@northwind.example",
                "orgMembershipStatus": "ACTIVE",
                "lastAuth": now,
                "roles": { "orgRoles": ["ORG_OWNER"], "groupRoleAssignments": [] }
            })],
            2,
            &format!("{}/api/atlas/v2/orgs/{ORG_ID}/users?pageNum=2", fake.origin),
        ),
    );
    fake.set(
        &format!("/api/atlas/v2/orgs/{ORG_ID}/users?pageNum=2"),
        vec![Page::status(
            StatusCode::UNAUTHORIZED,
            json!({ "error": 401 }),
        )],
    );
    let p2_401 = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(
        p2_401.receipt.inputs.org_users_error,
        Some(SourceError::Authentication)
    );

    fake.set(
        &format!("/api/atlas/v2/orgs/{ORG_ID}/users?pageNum=2"),
        vec![Page::forbidden("missing role on page 2")],
    );
    let p2_403 = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(
        p2_403.receipt.inputs.org_users_error,
        Some(SourceError::PermissionDenied)
    );

    // 319-41: Missing `created` on events or alerts surfaces as SourceError::InvalidResponse.
    fake.set_ok(
        &format!("/api/atlas/v2/orgs/{ORG_ID}/events"),
        paged(vec![json!({
            "id": "evt-no-created",
            "eventTypeName": "ORG_TWO_FACTOR_AUTH_OPTIONAL"
        })]),
    );
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/alerts"),
        paged(vec![json!({
            "id": "alrt-no-created",
            "eventTypeName": "HOST_EXPOSED",
            "status": "OPEN"
        })]),
    );
    let bad_ts = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(
        bad_ts.receipt.inputs.org_security_events_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        bad_ts.receipt.inputs.groups[0].open_alerts_error,
        Some(SourceError::InvalidResponse)
    );

    // 319-41: Deadline bounds exchange_token and get_bytes sends/reads.
    let slow_fake = FakeMongodbAtlas::start().await;
    slow_fake.set_token_delay(Some(StdDuration::from_millis(250)));
    let atlas = MongodbAtlas::new(slow_fake.origin.clone()).unwrap();
    let secret = ClientSecret::parse(CLIENT_SECRET).unwrap();
    let tight = Instant::now() + StdDuration::from_millis(40);
    assert_eq!(
        atlas
            .exchange_token(CLIENT_ID, &secret, tight)
            .await
            .unwrap_err(),
        SourceError::Unavailable
    );

    slow_fake.set_token_delay(None);
    let token = atlas
        .exchange_token(CLIENT_ID, &secret, deadline())
        .await
        .unwrap();
    slow_fake.set(
        &format!("/api/atlas/v2/orgs/{ORG_ID}"),
        vec![
            Page::ok(json!({ "id": ORG_ID, "name": ORG_NAME }))
                .with_delay(StdDuration::from_millis(250)),
        ],
    );
    let tight_get = Instant::now() + StdDuration::from_millis(40);
    assert_eq!(
        atlas
            .verify_org(&token, ORG_ID, tight_get)
            .await
            .unwrap_err(),
        SourceError::Unavailable
    );
}

#[tokio::test]
async fn redirect_refusal_retry_after_zero_floor_tamper_unknown_tier_and_probe_live() {
    // 319-42: HTTP 3xx redirect refused (Policy::none()); target is never followed.
    let fake = FakeMongodbAtlas::start().await;
    fake.set(
        &format!("/api/atlas/v2/orgs/{ORG_ID}/resourcePolicies"),
        vec![Page::status(StatusCode::FOUND, json!({})).header(
            "Location",
            &format!("{}/api/atlas/v2/redirected", fake.origin),
        )],
    );
    let redir = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(
        redir.receipt.inputs.resource_policies_error,
        Some(SourceError::Unavailable)
    );
    assert_eq!(fake.hits("/api/atlas/v2/redirected"), 0);

    // 319-42: Offline tamper detection on portable bundle and Receipt::replay.
    let ok_result = find_result(&redir.results, rules::ORG_MFA_REQUIRED.id);
    let mut tampered_bundle = portable::export(WORKSPACE, ok_result).unwrap();
    tampered_bundle.record["outcome"] = json!("failed");
    assert!(
        tampered_bundle.replay(RULES.iter().copied()).is_err(),
        "tampered portable bundle must fail verification"
    );
    let mut tampered_receipt = redir.receipt.clone();
    tampered_receipt.assessments[0].summary = "tampered summary".to_owned();
    assert_ne!(tampered_receipt.replay(), tampered_receipt);

    // 319-51: Retry-After: 0 enforces a non-zero backoff floor.
    let retry_fake = FakeMongodbAtlas::start().await;
    retry_fake.set(
        &format!("/api/atlas/v2/orgs/{ORG_ID}"),
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS, json!({ "error": 429 }))
                .header("Retry-After", "0"),
            Page::ok(json!({ "id": ORG_ID, "name": ORG_NAME })),
        ],
    );
    let atlas = MongodbAtlas::new(retry_fake.origin.clone())
        .unwrap()
        .with_backoff_unit(StdDuration::from_millis(50));
    let secret = ClientSecret::parse(CLIENT_SECRET).unwrap();
    let token = atlas
        .exchange_token(CLIENT_ID, &secret, deadline())
        .await
        .unwrap();
    let started = Instant::now();
    let org = atlas.verify_org(&token, ORG_ID, deadline()).await.unwrap();
    assert_eq!(org.id, ORG_ID);
    assert!(
        started.elapsed() >= StdDuration::from_millis(40),
        "Retry-After: 0 must not busy-spin without backoff floor"
    );

    // 319-51: Unknown/empty cluster tier -> InsufficientEvidence(SourceUnavailable) on
    // tier-gated rules, not OutOfLicence/Failed. Rule 9 (F-55) applies across all tiers and
    // therefore passes regardless of omitted cluster tier.
    let mut unknown = baseline_inputs().await;
    unknown.groups[0].clusters[0].tier = String::new();
    unknown.groups[0].clusters[0].provider_names.clear();
    assert_eq!(
        eval_single(&unknown, rules::DATABASE_USERS_AUTH_METHOD.id).outcome(),
        Outcome::Passed
    );
    for rule_id in [
        rules::TLS_MIN_VERSION_AND_CIPHERS.id,
        rules::CLOUD_BACKUPS_ENABLED.id,
        rules::PRIVATE_CONNECTIVITY.id,
        rules::CMK_ENCRYPTION_AT_REST.id,
        rules::BACKUP_PITR_AND_RETENTION.id,
        rules::BACKUP_RESTORE_TESTED.id,
        rules::CLUSTER_HARDENING_PROCESS_ARGS.id,
    ] {
        let res = eval_single(&unknown, rule_id);
        assert_eq!(
            res.outcome(),
            Outcome::InsufficientEvidence,
            "unknown tier on {rule_id} must be InsufficientEvidence"
        );
        assert!(
            has_reason(&res, CoverageReason::SourceUnavailable),
            "unknown tier on {rule_id} must report SourceUnavailable"
        );
    }

    // 319-19/21: Config::probe_live outcomes.
    let probe_fake = FakeMongodbAtlas::start().await;
    let (_dir, secret_path) = temp_secret_file(CLIENT_SECRET);
    let cfg_full = Config::fixture(
        WORKSPACE,
        probe_fake.origin.clone(),
        Some(ORG_ID),
        Some(CLIENT_ID),
        secret_path.clone(),
    );
    assert_eq!(cfg_full.probe_live().await, LiveProbeOutcome::Verified);

    let cfg_file_only = Config::fixture(
        WORKSPACE,
        probe_fake.origin.clone(),
        None,
        None,
        secret_path.clone(),
    );
    assert_eq!(
        cfg_file_only.probe_live().await,
        LiveProbeOutcome::Configured
    );

    probe_fake.set_token_status(Some(StatusCode::UNAUTHORIZED));
    assert_eq!(
        cfg_full.probe_live().await,
        LiveProbeOutcome::CredentialRefused
    );

    probe_fake.set_token_status(Some(StatusCode::SERVICE_UNAVAILABLE));
    assert_eq!(cfg_full.probe_live().await, LiveProbeOutcome::Unreachable);

    std::fs::remove_file(&secret_path).unwrap();
    assert_eq!(
        cfg_full.probe_live().await,
        LiveProbeOutcome::CredentialUnreadable
    );

    // 319-10: Invalid string payload on mongoDBVersions fails closed with InvalidResponse.
    let bad_ver_fake = FakeMongodbAtlas::start().await;
    bad_ver_fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/mongoDBVersions"),
        paged_without_count(vec![json!("8.0")]),
    );
    let bad_ver = collect_with(
        &bad_ver_fake,
        compliant_parameters(),
        Some(compliant_hr_roster()),
    )
    .await;
    assert_eq!(
        bad_ver.receipt.inputs.groups[0].supported_mongodb_versions_error,
        Some(SourceError::InvalidResponse)
    );
}

#[tokio::test]
async fn half_budget_requested_scope_collapses_and_retains_failing_observations() {
    let base = baseline_inputs().await;
    for project_count in [1_600usize, 2_200usize] {
        let mut inputs = base.clone();
        inputs.groups.clear();
        let mut expected_scope = vec![ORG_ID.to_owned()];
        for idx in 0..project_count {
            let id = format!("6f00000000000000000{idx:05}");
            expected_scope.push(id.clone());
            let mut ip_access_list = Vec::new();
            if idx < 100 {
                ip_access_list.push(rules::AccessListEntry {
                    cidr_block: Some("0.0.0.0/0".to_owned()),
                    ..Default::default()
                });
            }
            inputs.groups.push(rules::GroupData {
                id,
                name: format!("Project {idx}"),
                ip_access_list,
                ..Default::default()
            });
        }

        // Confirm requestedScope alone sits in the 55%-95% range of the 64 KiB export cap.
        let scope_bytes = serde_json::to_vec(&expected_scope).unwrap().len();
        assert!(
            (36_045..=62_259).contains(&scope_bytes),
            "scope_bytes={scope_bytes} for {project_count} projects should sit in 55%-95% of 64 KiB"
        );

        let res = eval_single(&inputs, rules::IP_ACCESS_LIST_NO_WILDCARD.id);
        assert_eq!(res.outcome(), Outcome::Failed);
        assert!(
            portable::fits(WORKSPACE, &res),
            "result for {project_count} projects exceeded portable export cap"
        );
        let bundle = portable::export(WORKSPACE, &res).unwrap();
        let verified = bundle.replay(RULES.iter().copied()).unwrap();
        assert_eq!(verified.outcome, Outcome::Failed);

        assert_eq!(
            res.collection().run.requested_scope,
            vec![ORG_ID],
            "requestedScope consuming >50% of budget must collapse to org target ID"
        );
        assert!(
            res.observations()
                .iter()
                .any(|obs| obs.key == "requested-scope-truncated"),
            "expected requested-scope-truncated observation"
        );
        let failing_retained = res
            .observations()
            .iter()
            .filter(|obs| obs.key.starts_with("broad-cidr-"))
            .count();
        assert_eq!(
            failing_retained, 100,
            "all 100 failing observations must be retained once requestedScope collapses"
        );
    }
}

#[tokio::test]
async fn clusters_error_prevents_spurious_out_of_licence_in_rules_9_16_and_20() {
    let base = baseline_inputs().await;

    // 1. Single-project org where all cluster/database-user endpoints return HTTP 403:
    // Rules 9 and 16 must report CoverageState::Unknown with [MissingPermission] only (never
    // promoting to Partial or adding OutOfLicence).
    let mut all_forbidden = base.clone();
    all_forbidden.groups[0].clusters.clear();
    all_forbidden.groups[0].flex_clusters.clear();
    all_forbidden.groups[0].database_users.clear();
    all_forbidden.groups[0].clusters_error = Some(SourceError::PermissionDenied);
    all_forbidden.groups[0].flex_clusters_error = Some(SourceError::PermissionDenied);
    all_forbidden.groups[0].database_users_error = Some(SourceError::PermissionDenied);

    let r9_unknown = eval_single(&all_forbidden, rules::DATABASE_USERS_AUTH_METHOD.id);
    assert_eq!(r9_unknown.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        r9_unknown.collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_eq!(
        r9_unknown.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );

    let r16_unknown = eval_single(&all_forbidden, rules::PRIVATE_CONNECTIVITY.id);
    assert_eq!(r16_unknown.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        r16_unknown.collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_eq!(
        r16_unknown.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );

    // 2. End-to-end collection where `/clusters` returns HTTP 403 while `/alertConfigs`,
    // `/alerts`, `/databaseUsers`, and `/flexClusters` return HTTP 200:
    // Rules 16 and 20 must report MissingPermission without spurious OutOfLicence, while
    // Rule 9 (F-55) evaluates `/databaseUsers` across all tiers without depending on `/clusters`.
    let fake = FakeMongodbAtlas::start().await;
    fake.set(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters"),
        vec![Page::forbidden("Requires Project Read Only")],
    );
    let collected = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;

    let r9_passed = find_result(&collected.results, rules::DATABASE_USERS_AUTH_METHOD.id);
    assert_eq!(r9_passed.outcome(), Outcome::Passed);
    assert_eq!(
        r9_passed.collection().coverage.state(),
        CoverageState::Complete
    );

    for rule_id in [
        rules::PRIVATE_CONNECTIVITY.id,
        rules::SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED.id,
    ] {
        let res = find_result(&collected.results, rule_id);
        assert_eq!(
            res.outcome(),
            Outcome::InsufficientEvidence,
            "{rule_id} must be InsufficientEvidence when /clusters returns 403"
        );
        assert_eq!(
            res.collection().coverage.reasons(),
            &[CoverageReason::MissingPermission],
            "{rule_id} must report MissingPermission without OutOfLicence"
        );
    }
    let r20 = find_result(
        &collected.results,
        rules::SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED.id,
    );
    assert_eq!(r20.collection().coverage.state(), CoverageState::Partial);

    // 3. Rule 20 when `/alertConfigs`, `/alerts`, and `/clusters` all fail -> Unknown.
    let mut alerts_forbidden = base.clone();
    alerts_forbidden.groups[0].clusters.clear();
    alerts_forbidden.groups[0].alert_configs.clear();
    alerts_forbidden.groups[0].open_alerts.clear();
    alerts_forbidden.groups[0].clusters_error = Some(SourceError::PermissionDenied);
    alerts_forbidden.groups[0].alert_configs_error = Some(SourceError::PermissionDenied);
    alerts_forbidden.groups[0].open_alerts_error = Some(SourceError::PermissionDenied);
    let r20_unknown = eval_single(
        &alerts_forbidden,
        rules::SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED.id,
    );
    assert_eq!(r20_unknown.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        r20_unknown.collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_eq!(
        r20_unknown.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );

    // 4. Rule 20 with only non-dedicated required alert types still passes when `/clusters` errors.
    let mut non_dedicated_params = compliant_parameters();
    non_dedicated_params.required_alert_event_types = Some(vec!["HOST_EXPOSED".to_owned()]);
    let non_ded_collected =
        collect_with(&fake, non_dedicated_params, Some(compliant_hr_roster())).await;
    let r20_non_ded = find_result(
        &non_ded_collected.results,
        rules::SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED.id,
    );
    assert_eq!(r20_non_ded.outcome(), Outcome::Passed);
    assert_eq!(
        r20_non_ded.collection().coverage.state(),
        CoverageState::Complete
    );
}

#[tokio::test]
async fn rule_13_custom_cipher_mode_with_empty_arrays_is_insufficient_evidence() {
    let mut params = compliant_parameters();
    params.allow_custom_cipher_config = Some(true);
    params.approved_custom_ciphers = Some(vec!["TLS_AES_256_GCM_SHA384".to_owned()]);

    let path = format!("/api/atlas/v2/groups/{GROUP_ID}/clusters/{CLUSTER_NAME}/processArgs");

    // 1. `tlsCipherConfigMode: "CUSTOM"` omitting both custom cipher arrays -> InsufficientEvidence.
    let fake = FakeMongodbAtlas::start().await;
    fake.set_ok(
        &path,
        json!({
            "minimumEnabledTlsProtocol": "TLS1_2",
            "tlsCipherConfigMode": "CUSTOM",
            "javascriptEnabled": false,
            "noTableScan": true
        }),
    );
    let omitted = collect_with(&fake, params.clone(), Some(compliant_hr_roster())).await;
    let res = find_result(&omitted.results, rules::TLS_MIN_VERSION_AND_CIPHERS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(res, CoverageReason::SourceUnavailable));

    // 2. Explicit empty custom cipher arrays -> InsufficientEvidence.
    fake.set_ok(
        &path,
        json!({
            "minimumEnabledTlsProtocol": "TLS1_2",
            "tlsCipherConfigMode": "CUSTOM",
            "customOpensslCipherConfigTls12": [],
            "customOpensslCipherConfigTls13": [],
            "javascriptEnabled": false,
            "noTableScan": true
        }),
    );
    let empty_arrays = collect_with(&fake, params.clone(), Some(compliant_hr_roster())).await;
    let res = find_result(&empty_arrays.results, rules::TLS_MIN_VERSION_AND_CIPHERS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(res, CoverageReason::SourceUnavailable));

    // 3. Explicit null custom cipher arrays deserialize as absent -> InsufficientEvidence.
    fake.set_ok(
        &path,
        json!({
            "minimumEnabledTlsProtocol": "TLS1_2",
            "tlsCipherConfigMode": "CUSTOM",
            "customOpensslCipherConfigTls12": null,
            "customOpensslCipherConfigTls13": null,
            "javascriptEnabled": false,
            "noTableScan": true
        }),
    );
    let null_arrays = collect_with(&fake, params.clone(), Some(compliant_hr_roster())).await;
    let res = find_result(&null_arrays.results, rules::TLS_MIN_VERSION_AND_CIPHERS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(res, CoverageReason::SourceUnavailable));

    // 4. Positive control: non-empty approved custom cipher suite passes; unapproved fails.
    fake.set_ok(
        &path,
        json!({
            "minimumEnabledTlsProtocol": "TLS1_2",
            "tlsCipherConfigMode": "CUSTOM",
            "customOpensslCipherConfigTls13": ["TLS_AES_256_GCM_SHA384"],
            "javascriptEnabled": false,
            "noTableScan": true
        }),
    );
    let approved = collect_with(&fake, params.clone(), Some(compliant_hr_roster())).await;
    let res = find_result(&approved.results, rules::TLS_MIN_VERSION_AND_CIPHERS.id);
    assert_eq!(res.outcome(), Outcome::Passed);
    assert_eq!(res.collection().coverage.state(), CoverageState::Complete);

    fake.set_ok(
        &path,
        json!({
            "minimumEnabledTlsProtocol": "TLS1_2",
            "tlsCipherConfigMode": "CUSTOM",
            "customOpensslCipherConfigTls13": ["TLS_AES_128_CCM_SHA256"],
            "javascriptEnabled": false,
            "noTableScan": true
        }),
    );
    let unapproved = collect_with(&fake, params, Some(compliant_hr_roster())).await;
    assert_eq!(
        find_result(&unapproved.results, rules::TLS_MIN_VERSION_AND_CIPHERS.id).outcome(),
        Outcome::Failed
    );
}

#[tokio::test]
async fn f17_gcp_private_endpoint_requires_endpoint_group_names_not_service_attachments() {
    let fake = FakeMongodbAtlas::start().await;
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters"),
        paged(vec![json!({
            "id": "cls-gcp-01",
            "name": CLUSTER_NAME,
            "clusterType": "REPLICASET",
            "paused": false,
            "backupEnabled": true,
            "pitEnabled": true,
            "encryptionAtRestProvider": "GCP",
            "effectiveDatabaseEdition": "CORE",
            "mongoDBMajorVersion": "8.0",
            "mongoDBVersion": "8.0.4",
            "versionReleaseSystem": "LTS",
            "terminationProtectionEnabled": true,
            "redactClientLogData": true,
            "replicationSpecs": [{
                "regionConfigs": [{
                    "providerName": "GCP",
                    "regionName": "US_CENTRAL1",
                    "electableSpecs": { "instanceSize": "M30" }
                }]
            }]
        })]),
    );
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/peers?providerName=GCP"),
        paged(vec![]),
    );

    // 1. GCP AVAILABLE endpoint service with Atlas-side serviceAttachmentNames but empty
    // endpointGroupNames (no attached customer VPC endpoint) -> MUST fail!
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/privateEndpoint/GCP/endpointService"),
        json!([{
            "id": "pe-gcp-001",
            "cloudProvider": "GCP",
            "regionName": "US_CENTRAL1",
            "status": "AVAILABLE",
            "serviceAttachmentNames": [
                "projects/atlas-proj/regions/us-central1/serviceAttachments/sa-0"
            ],
            "endpointGroupNames": [],
            "portMappingEnabled": true
        }]),
    );
    let unattached = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    let ep = &unattached.receipt.inputs.groups[0].private_endpoints[0];
    assert_eq!(ep.service_attachment_names.len(), 1);
    assert!(ep.endpoint_group_names.is_empty());
    assert_eq!(
        find_result(&unattached.results, rules::PRIVATE_CONNECTIVITY.id).outcome(),
        Outcome::Failed
    );

    // 2. Same GCP endpoint service once a customer network endpoint group attaches -> Passed!
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/privateEndpoint/GCP/endpointService"),
        json!([{
            "id": "pe-gcp-001",
            "cloudProvider": "GCP",
            "regionName": "US_CENTRAL1",
            "status": "AVAILABLE",
            "serviceAttachmentNames": [
                "projects/atlas-proj/regions/us-central1/serviceAttachments/sa-0"
            ],
            "endpointGroupNames": ["customer-psc-group-1"],
            "portMappingEnabled": true
        }]),
    );
    let attached = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert_eq!(
        attached.receipt.inputs.groups[0].private_endpoints[0].endpoint_group_names,
        vec!["customer-psc-group-1".to_owned()]
    );
    let attached_res = find_result(&attached.results, rules::PRIVATE_CONNECTIVITY.id);
    assert_eq!(attached_res.outcome(), Outcome::Passed);
    assert_eq!(
        attached_res.collection().coverage.state(),
        CoverageState::Complete
    );
    assert_eq!(attached.receipt.replay(), attached.receipt);

    // 3. Backwards-compatible JSONB deserialization when pre-fix receipt omits endpointGroupNames.
    let legacy_ep: rules::PrivateEndpointService = serde_json::from_value(json!({
        "id": "pe-gcp-legacy",
        "cloudProvider": "GCP",
        "status": "AVAILABLE",
        "serviceAttachmentNames": ["projects/p/regions/us-central1/serviceAttachments/sa-0"]
    }))
    .unwrap();
    assert!(legacy_ep.endpoint_group_names.is_empty());
    let mut legacy_inputs = baseline_inputs().await;
    legacy_inputs.groups[0].private_endpoints = vec![legacy_ep];
    legacy_inputs.groups[0].network_peers.clear();
    assert_eq!(
        eval_single(&legacy_inputs, rules::PRIVATE_CONNECTIVITY.id).outcome(),
        Outcome::Failed
    );

    // 4. Blank or whitespace-only endpoint names (GCP endpointGroupNames, AWS interfaceEndpoints,
    // Azure privateEndpoints) must NOT pass private connectivity, nor may non-AVAILABLE status.
    for blank_ep in [
        rules::PrivateEndpointService {
            id: "pe-gcp-blank".to_owned(),
            cloud_provider: "GCP".to_owned(),
            status: "AVAILABLE".to_owned(),
            endpoint_group_names: vec!["".to_owned(), "   ".to_owned()],
            ..Default::default()
        },
        rules::PrivateEndpointService {
            id: "pe-aws-blank".to_owned(),
            cloud_provider: "AWS".to_owned(),
            status: "AVAILABLE".to_owned(),
            interface_endpoints: vec!["   ".to_owned()],
            ..Default::default()
        },
        rules::PrivateEndpointService {
            id: "pe-azure-blank".to_owned(),
            cloud_provider: "AZURE".to_owned(),
            status: "AVAILABLE".to_owned(),
            private_endpoints: vec!["".to_owned()],
            ..Default::default()
        },
        rules::PrivateEndpointService {
            id: "pe-gcp-initiating".to_owned(),
            cloud_provider: "GCP".to_owned(),
            status: "INITIATING".to_owned(),
            endpoint_group_names: vec!["customer-psc-group-1".to_owned()],
            ..Default::default()
        },
    ] {
        let mut blank_inputs = legacy_inputs.clone();
        blank_inputs.groups[0].private_endpoints = vec![blank_ep];
        assert_eq!(
            eval_single(&blank_inputs, rules::PRIVATE_CONNECTIVITY.id).outcome(),
            Outcome::Failed
        );
    }
}

#[tokio::test]
async fn f18_atlas_infinite_backup_enabled_false_preserves_24h_continuous_backups_and_health() {
    let fake = FakeMongodbAtlas::start().await;
    let infinite_cluster = json!({
        "id": "cls-inf-01",
        "name": CLUSTER_NAME,
        "clusterType": "REPLICASET",
        "paused": false,
        "backupEnabled": false,
        "encryptionAtRestProvider": "AWS",
        "effectiveDatabaseEdition": "INFINITE",
        "mongoDBMajorVersion": "8.0",
        "mongoDBVersion": "8.0.4",
        "versionReleaseSystem": "CONTINUOUS",
        "terminationProtectionEnabled": true,
        "redactClientLogData": true,
        "replicationSpecs": [{
            "regionConfigs": [{
                "providerName": "AWS",
                "regionName": "US_EAST_1",
                "electableSpecs": { "instanceSize": "INFINITE" }
            }]
        }]
    });
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters"),
        paged(vec![infinite_cluster]),
    );

    // 1. HTTP 404 on /backup/snapshots and /backup/schedule for Atlas Infinite with
    // backupEnabled: false -> clean empty state, HealthState::Verified, complete = true,
    // Rule 14 passes, and Rule 18 passes when targets <= 1 day (the included 24h window).
    let snaps_path =
        format!("/api/atlas/v2/groups/{GROUP_ID}/clusters/{CLUSTER_NAME}/backup/snapshots");
    let sched_path =
        format!("/api/atlas/v2/groups/{GROUP_ID}/clusters/{CLUSTER_NAME}/backup/schedule");
    fake.set(
        &snaps_path,
        vec![Page::status(
            StatusCode::NOT_FOUND,
            json!({ "error": 404, "reason": "Not Found" }),
        )],
    );
    fake.set(
        &sched_path,
        vec![Page::status(
            StatusCode::NOT_FOUND,
            json!({ "error": 404, "reason": "Not Found" }),
        )],
    );

    let mut params_1d = compliant_parameters();
    params_1d.min_restore_window_days = Some(1);
    params_1d.min_snapshot_retention_days = Some(1);
    params_1d.require_cross_region_copy = Some(false);

    let collected = collect_with(&fake, params_1d.clone(), Some(compliant_hr_roster())).await;
    assert!(
        fake.hits(&snaps_path) >= 1,
        "expected snapshot fetch on Infinite"
    );
    assert!(
        fake.hits(&sched_path) >= 1,
        "expected schedule fetch on Infinite"
    );
    assert_eq!(collected.failure, None);
    assert!(
        collected.complete,
        "Infinite backupEnabled=false 404 must preserve complete=true"
    );
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(
        collected.receipt.inputs.groups[0].clusters[0].backup_snapshots_error,
        None
    );
    assert_eq!(
        collected.receipt.inputs.groups[0].clusters[0].backup_schedule_error,
        None
    );

    let r14 = find_result(&collected.results, rules::CLOUD_BACKUPS_ENABLED.id);
    assert_eq!(r14.outcome(), Outcome::Passed);
    assert_eq!(r14.collection().coverage.state(), CoverageState::Complete);
    assert!(
        observation_text(r14).contains("Additional Backup Retention"),
        "expected Additional Backup Retention observation: {}",
        observation_text(r14)
    );
    let r14_desc = r14.description().to_ascii_lowercase();
    assert!(
        !r14_desc.contains("completed snapshot"),
        "continuous-only Infinite pass must not overclaim a completed snapshot: {}",
        r14.description()
    );
    assert!(
        r14_desc.contains("continuous") && r14_desc.contains("24-hour"),
        "continuous-only Infinite pass must describe 24-hour continuous backups: {}",
        r14.description()
    );

    let r18 = find_result(&collected.results, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(r18.outcome(), Outcome::Passed);
    assert_eq!(r18.collection().coverage.state(), CoverageState::Complete);

    // 1b. Atlas Infinite with backupEnabled: false AND pitEnabled: Some(false) must fail
    // BOTH Rule 14 and Rule 18 without emitting contradictory "always-on continuous" or
    // "meets target" observations.
    let mut pit_off_inputs = collected.receipt.inputs.clone();
    pit_off_inputs.groups[0].clusters[0].pit_enabled = Some(false);
    let r18_pit_off = eval_single(&pit_off_inputs, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(r18_pit_off.outcome(), Outcome::Failed);
    assert_eq!(
        r18_pit_off.collection().coverage.state(),
        CoverageState::Complete
    );
    let r18_pit_off_obs = observation_text(&r18_pit_off);
    assert!(
        r18_pit_off_obs.contains("pitEnabled = false"),
        "expected pitEnabled = false failure observation: {r18_pit_off_obs}"
    );
    assert!(
        !r18_pit_off_obs.contains("meets target")
            && !r18_pit_off_obs.contains("always-on continuous PITR")
            && !r18_pit_off_obs.contains("providing only the included"),
        "must not emit contradictory continuous PITR observations when pitEnabled=false: {r18_pit_off_obs}"
    );
    let r14_pit_off = eval_single(&pit_off_inputs, rules::CLOUD_BACKUPS_ENABLED.id);
    assert_eq!(r14_pit_off.outcome(), Outcome::Failed);
    let r14_pit_off_obs = observation_text(&r14_pit_off);
    assert!(
        !r14_pit_off_obs.contains("remain active") && !r14_pit_off_obs.contains("runs always-on"),
        "must not emit contradictory active-backup observations when pitEnabled=false: {r14_pit_off_obs}"
    );

    // 2. Same Infinite backupEnabled=false cluster fails Rule 18 when restore or retention
    // target exceeds the included 24-hour (1-day) window.
    let mut params_7d = params_1d.clone();
    params_7d.min_restore_window_days = Some(7);
    let mut inputs_7d = collected.receipt.inputs.clone();
    inputs_7d.parameters = params_7d;
    let r18_fail_restore = eval_single(&inputs_7d, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(r18_fail_restore.outcome(), Outcome::Failed);
    assert!(
        observation_text(&r18_fail_restore).contains("Additional Backup Retention"),
        "{}",
        observation_text(&r18_fail_restore)
    );

    let mut inputs_ret_fail = collected.receipt.inputs.clone();
    inputs_ret_fail.parameters.min_restore_window_days = Some(1);
    inputs_ret_fail.parameters.min_snapshot_retention_days = Some(7);
    let r18_fail_ret = eval_single(&inputs_ret_fail, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(r18_fail_ret.outcome(), Outcome::Failed);
    assert!(
        observation_text(&r18_fail_ret).contains("Additional Backup Retention"),
        "{}",
        observation_text(&r18_fail_ret)
    );

    // 3. When snapshots ARE returned on Atlas Infinite, snapshot freshness/failure is evaluated.
    let mut inputs_failed_snap = collected.receipt.inputs.clone();
    inputs_failed_snap.groups[0].clusters[0].backup_snapshots = vec![rules::BackupSnapshot {
        id: "inf-snap-fail".to_owned(),
        status: "failed".to_owned(),
        created_at: Some(inputs_failed_snap.observed_at - Duration::hours(1)),
        ..Default::default()
    }];
    assert_eq!(
        eval_single(&inputs_failed_snap, rules::CLOUD_BACKUPS_ENABLED.id).outcome(),
        Outcome::Failed
    );

    // 4. Real HTTP 500 on /backup/schedule STILL propagates as Unavailable and degrades health!
    fake.set(
        &sched_path,
        vec![Page::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": 500 }),
        )],
    );
    let sched_500 = collect_with(&fake, params_1d.clone(), Some(compliant_hr_roster())).await;
    assert!(!sched_500.complete);
    assert_eq!(sched_500.health.state, HealthState::Degraded);
    assert_eq!(
        sched_500.receipt.inputs.groups[0].clusters[0].backup_schedule_error,
        Some(SourceError::Unavailable)
    );
    let r18_500 = find_result(&sched_500.results, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(r18_500.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(r18_500, CoverageReason::SourceUnavailable));

    // 5. Real HTTP 403 on /backup/snapshots STILL propagates as PermissionDenied and degrades health!
    fake.set(
        &sched_path,
        vec![Page::status(StatusCode::NOT_FOUND, json!({ "error": 404 }))],
    );
    fake.set(&snaps_path, vec![Page::forbidden("missing backup read")]);
    let snap_403 = collect_with(&fake, params_1d, Some(compliant_hr_roster())).await;
    assert!(!snap_403.complete);
    assert_eq!(snap_403.health.state, HealthState::Degraded);
    assert_eq!(
        snap_403.receipt.inputs.groups[0].clusters[0].backup_snapshots_error,
        Some(SourceError::PermissionDenied)
    );
    let r14_403 = find_result(&snap_403.results, rules::CLOUD_BACKUPS_ENABLED.id);
    assert_eq!(r14_403.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(r14_403, CoverageReason::MissingPermission));
}

#[tokio::test]
async fn f19_org_owners_records_programmatic_group_owners_and_project_errors_without_altering_org_coverage()
 {
    // Catalog title narrows claim strictly to Organization Owner enforcement.
    assert!(
        !rules::ORG_OWNERS_BOUNDED.title.contains("Project Owner"),
        "rule title must not claim Project Owner enforcement: {}",
        rules::ORG_OWNERS_BOUNDED.title
    );

    let mut inputs = baseline_inputs().await;
    inputs.groups[0]
        .service_accounts
        .push(rules::ServiceAccount {
            client_id: "mdb_sa_proj_owner_01".to_owned(),
            name: "proj-deployer".to_owned(),
            atlas_roles: vec!["GROUP_OWNER".to_owned()],
            ..Default::default()
        });
    inputs.org_api_keys.push(rules::ApiKey {
        id: "apikey-proj-owner-01".to_owned(),
        public_key: "pub-proj-owner".to_owned(),
        desc: Some("ci-project-owner".to_owned()),
        atlas_roles: vec![rules::RoleAssignment {
            org_id: None,
            group_id: Some(GROUP_ID.to_owned()),
            role_name: "GROUP_OWNER".to_owned(),
        }],
        ..Default::default()
    });

    let res = eval_single(&inputs, rules::ORG_OWNERS_BOUNDED.id);
    assert_eq!(res.outcome(), Outcome::Passed);
    assert_eq!(res.collection().coverage.state(), CoverageState::Complete);
    let text = observation_text(&res);
    assert!(
        text.contains("mdb_sa_proj_owner_01"),
        "expected project SA GROUP_OWNER in informational context: {text}"
    );
    assert!(
        text.contains("apikey-proj-owner-01"),
        "expected API key GROUP_OWNER in informational context: {text}"
    );

    // Project read errors (groups_error, group.users_error, group.service_accounts_error) record
    // informational observations WITHOUT altering ORG_OWNER Complete coverage.
    let mut err_inputs = inputs.clone();
    err_inputs.groups[0].users_error = Some(SourceError::PermissionDenied);
    err_inputs.groups[0].service_accounts_error = Some(SourceError::Unavailable);
    let res_group_errs = eval_single(&err_inputs, rules::ORG_OWNERS_BOUNDED.id);
    assert_eq!(res_group_errs.outcome(), Outcome::Passed);
    assert_eq!(
        res_group_errs.collection().coverage.state(),
        CoverageState::Complete
    );
    let group_err_text = observation_text(&res_group_errs);
    assert!(
        group_err_text.contains("human user context")
            && group_err_text.contains("Service Account context"),
        "expected informational project read error observations: {group_err_text}"
    );

    let mut groups_err_inputs = inputs;
    groups_err_inputs.groups.clear();
    groups_err_inputs.groups_error = Some(SourceError::PermissionDenied);
    let res_groups_err = eval_single(&groups_err_inputs, rules::ORG_OWNERS_BOUNDED.id);
    assert_eq!(res_groups_err.outcome(), Outcome::Passed);
    assert_eq!(
        res_groups_err.collection().coverage.state(),
        CoverageState::Complete
    );
    let groups_err_text = observation_text(&res_groups_err);
    assert!(
        groups_err_text.contains("could not list projects"),
        "expected informational groups_error observation: {groups_err_text}"
    );
    assert!(
        groups_err_text.contains("apikey-proj-owner-01"),
        "expected unlisted-group API key GROUP_OWNER observation: {groups_err_text}"
    );
}

#[tokio::test]
async fn f20_cross_region_copy_verifies_off_region_target_oplogs_and_infinite_out_of_licence() {
    // 1. Multi-region cluster: US_EAST_1 (primary, priority 7) + EU_WEST_1 (secondary, priority 6).
    //    Atlas's built-in "Automatically Sync Copy Regions with Cluster Regions" copies snapshots
    //    and PITR oplogs from the primary region to the secondary cluster region (EU_WEST_1).
    let fake = FakeMongodbAtlas::start().await;
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters"),
        paged(vec![json!({
            "id": "cls-multi-01",
            "name": CLUSTER_NAME,
            "clusterType": "REPLICASET",
            "paused": false,
            "backupEnabled": true,
            "pitEnabled": true,
            "encryptionAtRestProvider": "AWS",
            "effectiveDatabaseEdition": "CORE",
            "mongoDBMajorVersion": "8.0",
            "mongoDBVersion": "8.0.4",
            "versionReleaseSystem": "LTS",
            "terminationProtectionEnabled": true,
            "redactClientLogData": true,
            "replicationSpecs": [{
                "regionConfigs": [
                    {
                        "providerName": "AWS",
                        "regionName": "US_EAST_1",
                        "priority": 7,
                        "electableSpecs": { "instanceSize": "M30", "nodeCount": 3 }
                    },
                    {
                        "providerName": "AWS",
                        "regionName": "eu_west_1",
                        "priority": 6,
                        "electableSpecs": { "instanceSize": "M30", "nodeCount": 2 }
                    },
                    {
                        "providerName": "AWS",
                        "regionName": "US_EAST_1",
                        "priority": 7,
                        "electableSpecs": { "instanceSize": "M30", "nodeCount": 2 }
                    }
                ]
            }]
        })]),
    );
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters/{CLUSTER_NAME}/backup/schedule"),
        json!({
            "restoreWindowDays": 14,
            "policies": [{
                "policyItems": [{
                    "frequencyType": "daily",
                    "frequencyInterval": 1,
                    "retentionUnit": "days",
                    "retentionValue": 35
                }]
            }],
            "copySettings": [{
                "cloudProvider": "AWS",
                "regionName": "EU_WEST_1",
                "shouldCopyOplogs": true
            }]
        }),
    );
    let collected = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    let multi_cluster = &collected.receipt.inputs.groups[0].clusters[0];
    assert_eq!(
        multi_cluster.region_names,
        vec!["EU_WEST_1".to_owned(), "US_EAST_1".to_owned()]
    );
    assert_eq!(
        multi_cluster.primary_region_names,
        vec!["US_EAST_1".to_owned()]
    );
    let multi_secondary_res = find_result(&collected.results, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(
        multi_secondary_res.outcome(),
        Outcome::Passed,
        "copying from primary US_EAST_1 to secondary EU_WEST_1 with shouldCopyOplogs=true must pass"
    );
    assert_eq!(
        multi_secondary_res.collection().coverage.state(),
        CoverageState::Complete
    );

    // 1b. Same multi-region cluster copying ONLY to its primary region US_EAST_1 -> Failed!
    let mut multi_primary_copy = collected.receipt.inputs.clone();
    multi_primary_copy.groups[0].clusters[0]
        .backup_schedule
        .as_mut()
        .unwrap()
        .copy_settings = vec![rules::BackupCopySetting {
        cloud_provider: "AWS".to_owned(),
        region_name: "US_EAST_1".to_owned(),
        should_copy_oplogs: Some(true),
        zone_id: None,
    }];
    assert_eq!(
        eval_single(&multi_primary_copy, rules::BACKUP_PITR_AND_RETENTION.id).outcome(),
        Outcome::Failed
    );

    // 1c. Multi-region cluster omitting priority on electable regionConfigs -> ambiguous primary
    //     region metadata -> fails closed with SourceUnavailable!
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters"),
        paged(vec![json!({
            "id": "cls-multi-noprio",
            "name": CLUSTER_NAME,
            "clusterType": "REPLICASET",
            "paused": false,
            "backupEnabled": true,
            "pitEnabled": true,
            "encryptionAtRestProvider": "AWS",
            "effectiveDatabaseEdition": "CORE",
            "mongoDBMajorVersion": "8.0",
            "mongoDBVersion": "8.0.4",
            "versionReleaseSystem": "LTS",
            "terminationProtectionEnabled": true,
            "redactClientLogData": true,
            "replicationSpecs": [{
                "regionConfigs": [
                    {
                        "providerName": "AWS",
                        "regionName": "US_EAST_1",
                        "electableSpecs": { "instanceSize": "M30" }
                    },
                    {
                        "providerName": "AWS",
                        "regionName": "EU_WEST_1",
                        "electableSpecs": { "instanceSize": "M30" }
                    }
                ]
            }]
        })]),
    );
    let ambiguous = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert!(
        ambiguous.receipt.inputs.groups[0].clusters[0]
            .primary_region_names
            .is_empty()
    );
    let ambiguous_res = find_result(&ambiguous.results, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(ambiguous_res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(ambiguous_res, CoverageReason::SourceUnavailable));

    // 1d. Multi-region replicationSpec with tied highest priority across two distinct electable
    //     regions (US_EAST_1 prio 7, EU_WEST_1 prio 7) -> primary is ambiguous and must fail
    //     closed to SourceUnavailable for BOTH a third-region copy target and a tied-region target.
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters"),
        paged(vec![json!({
            "id": "cls-multi-tied-prio",
            "name": CLUSTER_NAME,
            "clusterType": "REPLICASET",
            "paused": false,
            "backupEnabled": true,
            "pitEnabled": true,
            "encryptionAtRestProvider": "AWS",
            "effectiveDatabaseEdition": "CORE",
            "mongoDBMajorVersion": "8.0",
            "mongoDBVersion": "8.0.4",
            "versionReleaseSystem": "LTS",
            "terminationProtectionEnabled": true,
            "redactClientLogData": true,
            "replicationSpecs": [{
                "zoneId": "66c000000000000000000010",
                "regionConfigs": [
                    {
                        "providerName": "AWS",
                        "regionName": "US_EAST_1",
                        "priority": 7,
                        "electableSpecs": { "instanceSize": "M30", "nodeCount": 2 }
                    },
                    {
                        "providerName": "AWS",
                        "regionName": "EU_WEST_1",
                        "priority": 7,
                        "electableSpecs": { "instanceSize": "M30", "nodeCount": 1 }
                    }
                ]
            }]
        })]),
    );
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters/{CLUSTER_NAME}/backup/schedule"),
        json!({
            "restoreWindowDays": 14,
            "policies": [{
                "policyItems": [{
                    "frequencyType": "daily",
                    "frequencyInterval": 1,
                    "retentionUnit": "days",
                    "retentionValue": 35
                }]
            }],
            "copySettings": [{
                "cloudProvider": "AWS",
                "regionName": "AP_SOUTHEAST_1",
                "shouldCopyOplogs": true,
                "zoneId": "66c000000000000000000010"
            }]
        }),
    );
    let tied_third = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    assert!(
        tied_third.receipt.inputs.groups[0].clusters[0]
            .primary_region_names
            .is_empty(),
        "tied highest priority across distinct electable regions must clear primary_region_names"
    );
    assert!(
        tied_third.receipt.inputs.groups[0].clusters[0]
            .replication_zones
            .is_empty(),
        "tied highest priority across distinct electable regions must clear replication_zones"
    );
    let tied_third_res = find_result(&tied_third.results, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(
        tied_third_res.outcome(),
        Outcome::InsufficientEvidence,
        "tied highest priority with third-region copy must end undecided, not pass"
    );
    assert!(has_reason(
        tied_third_res,
        CoverageReason::SourceUnavailable
    ));

    let mut tied_self_inputs = tied_third.receipt.inputs.clone();
    tied_self_inputs.groups[0].clusters[0]
        .backup_schedule
        .as_mut()
        .unwrap()
        .copy_settings = vec![rules::BackupCopySetting {
        cloud_provider: "AWS".to_owned(),
        region_name: "EU_WEST_1".to_owned(),
        should_copy_oplogs: Some(true),
        zone_id: Some("66c000000000000000000010".to_owned()),
    }];
    let tied_self_res = eval_single(&tied_self_inputs, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(
        tied_self_res.outcome(),
        Outcome::InsufficientEvidence,
        "tied highest priority with tied-region copy must end undecided, not fail"
    );
    assert!(has_reason(
        &tied_self_res,
        CoverageReason::SourceUnavailable
    ));

    let base = baseline_inputs().await;
    assert_eq!(
        base.groups[0].clusters[0].region_names,
        vec!["US_EAST_1".to_owned()]
    );
    assert_eq!(
        base.groups[0].clusters[0].primary_region_names,
        vec!["US_EAST_1".to_owned()]
    );

    // 2. Same-region copySettings ONLY -> Failed (even when shouldCopyOplogs == true)!
    let mut same_region = base.clone();
    same_region.groups[0].clusters[0]
        .backup_schedule
        .as_mut()
        .unwrap()
        .copy_settings = vec![rules::BackupCopySetting {
        cloud_provider: "AWS".to_owned(),
        region_name: "us_east_1".to_owned(),
        should_copy_oplogs: Some(true),
        zone_id: None,
    }];
    assert_eq!(
        eval_single(&same_region, rules::BACKUP_PITR_AND_RETENTION.id).outcome(),
        Outcome::Failed
    );

    // 3. Off-region copySettings with shouldCopyOplogs == Some(false) -> Failed!
    let mut oplogs_false = base.clone();
    oplogs_false.groups[0].clusters[0]
        .backup_schedule
        .as_mut()
        .unwrap()
        .copy_settings = vec![rules::BackupCopySetting {
        cloud_provider: "AWS".to_owned(),
        region_name: "US_WEST_2".to_owned(),
        should_copy_oplogs: Some(false),
        zone_id: None,
    }];
    assert_eq!(
        eval_single(&oplogs_false, rules::BACKUP_PITR_AND_RETENTION.id).outcome(),
        Outcome::Failed
    );

    // 4. Off-region copySettings with shouldCopyOplogs == None -> InsufficientEvidence(SourceUnavailable).
    let mut oplogs_none = base.clone();
    oplogs_none.groups[0].clusters[0]
        .backup_schedule
        .as_mut()
        .unwrap()
        .copy_settings = vec![rules::BackupCopySetting {
        cloud_provider: "AWS".to_owned(),
        region_name: "US_WEST_2".to_owned(),
        should_copy_oplogs: None,
        zone_id: None,
    }];
    let res_none = eval_single(&oplogs_none, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(res_none.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res_none, CoverageReason::SourceUnavailable));

    // 5. Missing/empty primary_region_names -> fail closed with SourceUnavailable.
    let mut missing_regions = base.clone();
    missing_regions.groups[0].clusters[0]
        .primary_region_names
        .clear();
    let res_no_regions = eval_single(&missing_regions, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(res_no_regions.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(
        &res_no_regions,
        CoverageReason::SourceUnavailable
    ));

    // 6. Atlas Infinite with requireCrossRegionCopy == true -> OutOfLicence (NEVER Failed),
    // both with Additional Backup Retention enabled and with backupEnabled == false!
    let mut infinite = base.clone();
    infinite.groups[0].clusters[0].effective_database_edition = Some("INFINITE".to_owned());
    infinite.groups[0].clusters[0]
        .backup_schedule
        .as_mut()
        .unwrap()
        .copy_settings
        .clear();
    let res_inf = eval_single(&infinite, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(res_inf.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res_inf, CoverageReason::OutOfLicence));

    let mut infinite_24h = infinite;
    infinite_24h.groups[0].clusters[0].backup_enabled = Some(false);
    infinite_24h.groups[0].clusters[0].backup_schedule = None;
    infinite_24h.parameters.min_restore_window_days = Some(1);
    infinite_24h.parameters.min_snapshot_retention_days = Some(1);
    let res_inf_24h = eval_single(&infinite_24h, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(res_inf_24h.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res_inf_24h, CoverageReason::OutOfLicence));

    // 7. Off-region copySettings (case-insensitive) with shouldCopyOplogs == Some(true) -> Passed!
    let mut mixed_pass = base;
    mixed_pass.groups[0].clusters[0]
        .backup_schedule
        .as_mut()
        .unwrap()
        .copy_settings = vec![
        rules::BackupCopySetting {
            cloud_provider: "AWS".to_owned(),
            region_name: "US_EAST_1".to_owned(),
            should_copy_oplogs: Some(false),
            zone_id: None,
        },
        rules::BackupCopySetting {
            cloud_provider: "AWS".to_owned(),
            region_name: "us_west_2".to_owned(),
            should_copy_oplogs: Some(true),
            zone_id: None,
        },
    ];
    let res_pass = eval_single(&mixed_pass, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(res_pass.outcome(), Outcome::Passed);
    assert_eq!(
        res_pass.collection().coverage.state(),
        CoverageState::Complete
    );
}

#[tokio::test]
async fn f20_global_cluster_cross_region_copy_verifies_each_zone_by_zone_id() {
    const ZONE_A: &str = "66c000000000000000000001";
    const ZONE_B: &str = "66c000000000000000000002";

    let fake = FakeMongodbAtlas::start().await;
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters"),
        paged(vec![json!({
            "id": "cls-global-01",
            "name": CLUSTER_NAME,
            "clusterType": "GEOSHARDED",
            "paused": false,
            "backupEnabled": true,
            "pitEnabled": true,
            "encryptionAtRestProvider": "AWS",
            "effectiveDatabaseEdition": "CORE",
            "mongoDBMajorVersion": "8.0",
            "mongoDBVersion": "8.0.4",
            "versionReleaseSystem": "LTS",
            "terminationProtectionEnabled": true,
            "redactClientLogData": true,
            "replicationSpecs": [
                {
                    "zoneId": ZONE_A,
                    "regionConfigs": [
                        {
                            "providerName": "AWS",
                            "regionName": "US_EAST_1",
                            "priority": 7,
                            "electableSpecs": { "instanceSize": "M30", "nodeCount": 2 }
                        },
                        {
                            "providerName": "AWS",
                            "regionName": "EU_WEST_1",
                            "priority": 6,
                            "electableSpecs": { "instanceSize": "M30", "nodeCount": 1 }
                        }
                    ]
                },
                {
                    "zoneId": ZONE_B,
                    "regionConfigs": [
                        {
                            "providerName": "AWS",
                            "regionName": "EU_WEST_1",
                            "priority": 7,
                            "electableSpecs": { "instanceSize": "M30", "nodeCount": 2 }
                        },
                        {
                            "providerName": "AWS",
                            "regionName": "US_EAST_1",
                            "priority": 6,
                            "electableSpecs": { "instanceSize": "M30", "nodeCount": 1 }
                        }
                    ]
                }
            ]
        })]),
    );
    // 1) Compliant cross-zone copies: Zone A (primary US_EAST_1) -> EU_WEST_1 and
    //    Zone B (primary EU_WEST_1) -> US_EAST_1, both with shouldCopyOplogs=true -> Passed!
    fake.set_ok(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters/{CLUSTER_NAME}/backup/schedule"),
        json!({
            "restoreWindowDays": 14,
            "policies": [{
                "policyItems": [{
                    "frequencyType": "daily",
                    "frequencyInterval": 1,
                    "retentionUnit": "days",
                    "retentionValue": 35
                }]
            }],
            "copySettings": [
                {
                    "cloudProvider": "AWS",
                    "regionName": "EU_WEST_1",
                    "shouldCopyOplogs": true,
                    "zoneId": ZONE_A
                },
                {
                    "cloudProvider": "AWS",
                    "regionName": "US_EAST_1",
                    "shouldCopyOplogs": true,
                    "zoneId": ZONE_B
                }
            ]
        }),
    );
    let collected = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster())).await;
    let global_cluster = &collected.receipt.inputs.groups[0].clusters[0];
    assert_eq!(
        global_cluster.replication_zones,
        vec![
            rules::ClusterReplicationZone {
                zone_id: Some(ZONE_A.to_owned()),
                primary_region_names: vec!["US_EAST_1".to_owned()],
            },
            rules::ClusterReplicationZone {
                zone_id: Some(ZONE_B.to_owned()),
                primary_region_names: vec!["EU_WEST_1".to_owned()],
            },
        ]
    );
    let cross_zone_pass = find_result(&collected.results, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(
        cross_zone_pass.outcome(),
        Outcome::Passed,
        "compliant per-zone cross-zone copies on a GEOSHARDED cluster must pass"
    );
    assert_eq!(
        cross_zone_pass.collection().coverage.state(),
        CoverageState::Complete
    );

    // 2) Uncopied zone fails: Zone A copies to AP_SOUTHEAST_1 while Zone B has no copySettings.
    let mut uncopied_zone = collected.receipt.inputs.clone();
    uncopied_zone.groups[0].clusters[0]
        .backup_schedule
        .as_mut()
        .unwrap()
        .copy_settings = vec![rules::BackupCopySetting {
        cloud_provider: "AWS".to_owned(),
        region_name: "AP_SOUTHEAST_1".to_owned(),
        should_copy_oplogs: Some(true),
        zone_id: Some(ZONE_A.to_owned()),
    }];
    assert_eq!(
        eval_single(&uncopied_zone, rules::BACKUP_PITR_AND_RETENTION.id).outcome(),
        Outcome::Failed,
        "a Global cluster zone with no off-primary copySettings entry must fail"
    );

    // 3) Copy to own zone's primary fails even if another zone copies to that region.
    let mut same_zone_primary = collected.receipt.inputs.clone();
    same_zone_primary.groups[0].clusters[0]
        .backup_schedule
        .as_mut()
        .unwrap()
        .copy_settings = vec![
        rules::BackupCopySetting {
            cloud_provider: "AWS".to_owned(),
            region_name: "US_EAST_1".to_owned(),
            should_copy_oplogs: Some(true),
            zone_id: Some(ZONE_A.to_owned()),
        },
        rules::BackupCopySetting {
            cloud_provider: "AWS".to_owned(),
            region_name: "US_EAST_1".to_owned(),
            should_copy_oplogs: Some(true),
            zone_id: Some(ZONE_B.to_owned()),
        },
    ];
    assert_eq!(
        eval_single(&same_zone_primary, rules::BACKUP_PITR_AND_RETENTION.id).outcome(),
        Outcome::Failed,
        "a copy targeting a zone's own primary region must not satisfy that zone"
    );

    // 4) Missing zoneId on copySettings fails closed to SourceUnavailable.
    let mut missing_copy_zone = collected.receipt.inputs.clone();
    missing_copy_zone.groups[0].clusters[0]
        .backup_schedule
        .as_mut()
        .unwrap()
        .copy_settings[1]
        .zone_id = None;
    let missing_copy_zone_res =
        eval_single(&missing_copy_zone, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(
        missing_copy_zone_res.outcome(),
        Outcome::InsufficientEvidence,
        "missing copySettings.zoneId on a GEOSHARDED cluster must fail closed"
    );
    assert!(has_reason(
        &missing_copy_zone_res,
        CoverageReason::SourceUnavailable
    ));

    // 5) Missing zoneId on replicationSpecs fails closed to SourceUnavailable.
    let mut missing_spec_zone = collected.receipt.inputs.clone();
    missing_spec_zone.groups[0].clusters[0].replication_zones[1].zone_id = None;
    let missing_spec_zone_res =
        eval_single(&missing_spec_zone, rules::BACKUP_PITR_AND_RETENTION.id);
    assert_eq!(
        missing_spec_zone_res.outcome(),
        Outcome::InsufficientEvidence,
        "missing replicationSpecs.zoneId on a GEOSHARDED cluster must fail closed"
    );
    assert!(has_reason(
        &missing_spec_zone_res,
        CoverageReason::SourceUnavailable
    ));
}

#[tokio::test]
async fn unset_multi_settings_record_exact_blocking_settings() {
    let base = baseline_inputs().await;

    let assert_blocking = |result: &CheckResult, expected: &[&str]| {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::SettingNotSet]
        );
        assert!(!has_reason(result, CoverageReason::UnconfirmedRoster));
        assert_eq!(result.blocking_settings(), expected);
        let bundle = portable::export(WORKSPACE, result).expect("export bundle");
        let verified = bundle
            .replay(RULES.iter().copied())
            .expect("replay bundle offline");
        assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
    };

    // Security alerts: single unset vs both unset.
    let mut alerts = base.clone();
    alerts.parameters.max_open_alert_age_days = None;
    assert_blocking(
        &eval_single(&alerts, rules::SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED.id),
        &["Maximum open alert age"],
    );

    alerts.parameters.required_alert_event_types = None;
    assert_blocking(
        &eval_single(&alerts, rules::SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED.id),
        &["Maximum open alert age", "Required alert event types"],
    );

    let mut only_events = base.clone();
    only_events.parameters.required_alert_event_types = None;
    assert_blocking(
        &eval_single(
            &only_events,
            rules::SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED.id,
        ),
        &["Required alert event types"],
    );

    // Cluster termination protection: exact in-scope projects or tags label.
    let mut term = base.clone();
    term.parameters.in_scope_projects_or_tags = None;
    assert_blocking(
        &eval_single(&term, rules::CLUSTER_TERMINATION_PROTECTION.id),
        &["In-scope projects or tags"],
    );

    // Backup restore tested: individual and combined unset labels.
    let mut restore_age = base.clone();
    restore_age.parameters.max_restore_test_age_days = None;
    assert_blocking(
        &eval_single(&restore_age, rules::BACKUP_RESTORE_TESTED.id),
        &["Maximum restore test age"],
    );

    let mut restore_scope = base.clone();
    restore_scope.parameters.scope_level = None;
    assert_blocking(
        &eval_single(&restore_scope, rules::BACKUP_RESTORE_TESTED.id),
        &["Restore test scope level"],
    );

    restore_age.parameters.scope_level = None;
    assert_blocking(
        &eval_single(&restore_age, rules::BACKUP_RESTORE_TESTED.id),
        &["Maximum restore test age", "Restore test scope level"],
    );

    // Org owners bounded: single missing bound vs inverted bounds.
    let mut owners = base.clone();
    owners.parameters.min_org_owners = None;
    assert_blocking(
        &eval_single(&owners, rules::ORG_OWNERS_BOUNDED.id),
        &["Minimum organization owners"],
    );

    let mut inverted = base;
    inverted.parameters.min_org_owners = Some(5);
    inverted.parameters.max_org_owners = Some(2);
    assert_blocking(
        &eval_single(&inverted, rules::ORG_OWNERS_BOUNDED.id),
        &["Minimum organization owners", "Maximum organization owners"],
    );
}

#[tokio::test]
async fn pre_pr_v1_atlas_receipts_and_bundles_replay_identically_and_reject_tampering() {
    fn assessment_of<'a>(receipt: &'a Receipt, rule_id: &str) -> &'a rules::RuleAssessment {
        receipt
            .assessments
            .iter()
            .find(|assessment| assessment.rule_id == rule_id)
            .unwrap_or_else(|| panic!("missing assessment for {rule_id}"))
    }

    // Build a pre-PR (`70baf547`) JSON receipt where `ruleVersion` was omitted on every assessment
    // and override the bumped rules' pinned pre-PR outcomes/summaries explicitly.
    let make_pinned_legacy_v1_receipt = |inputs: &Inputs,
                                         overrides: &[(
        &str,
        rules::RuleOutcome,
        CoverageState,
        &[CoverageReason],
        &str,
    )]| {
        let mut receipt = Receipt::new(inputs.clone());
        for assessment in &mut receipt.assessments {
            assessment.rule_version = None;
            if let Some((_, outcome, coverage, reasons, summary)) = overrides
                .iter()
                .find(|(rule_id, ..)| *rule_id == assessment.rule_id)
            {
                assessment.outcome = *outcome;
                assessment.coverage = *coverage;
                assessment.coverage_reasons = reasons.to_vec();
                assessment.summary = (*summary).to_owned();
            }
        }
        // Round-trip through JSON to match pre-PR JSONB storage (no `ruleVersion` keys).
        let raw = serde_json::to_string(&receipt).expect("serialize legacy receipt");
        assert!(
            !raw.contains("\"ruleVersion\""),
            "legacy pre-PR receipt JSON must omit ruleVersion"
        );
        serde_json::from_str::<Receipt>(&raw).expect("deserialize legacy receipt")
    };

    // 1) Pre-PR F-17 (GCP serviceAttachmentNames only, endpointGroupNames omitted) + F-20 (empty
    //    regionNames/primaryRegionNames, same-region copySettings with shouldCopyOplogs=false) +
    //    F-59 / F-60 (@1 passing summaries) + database-users-auth-method@1 passing summary.
    let mut f17_f20 = baseline_inputs().await;
    f17_f20.parameters.min_restore_window_days = Some(7);
    f17_f20.parameters.min_snapshot_retention_days = Some(30);
    f17_f20.parameters.require_cross_region_copy = Some(true);
    f17_f20.groups[0].network_peers.clear();
    f17_f20.groups[0].private_endpoints = vec![rules::PrivateEndpointService {
        id: "pe-gcp-legacy".to_owned(),
        cloud_provider: "GCP".to_owned(),
        status: "AVAILABLE".to_owned(),
        service_attachment_names: vec![
            "projects/atlas/regions/us-central1/serviceAttachments/sa-0".to_owned(),
        ],
        endpoint_group_names: Vec::new(),
        ..Default::default()
    }];
    f17_f20.groups[0].clusters[0].region_names.clear();
    f17_f20.groups[0].clusters[0].primary_region_names.clear();
    f17_f20.groups[0].clusters[0].replication_zones.clear();
    f17_f20.groups[0].clusters[0]
        .backup_schedule
        .as_mut()
        .unwrap()
        .copy_settings = vec![rules::BackupCopySetting {
        cloud_provider: "AWS".to_owned(),
        region_name: "US_EAST_1".to_owned(),
        should_copy_oplogs: Some(false),
        zone_id: None,
    }];

    let pinned_f17_f20 = make_pinned_legacy_v1_receipt(
        &f17_f20,
        &[
            (
                "mongodb-atlas-org-mfa-required",
                rules::RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "MongoDB Atlas organization requires MFA for all users with no unresolved ORG_USERS_WITHOUT_MFA events.",
            ),
            (
                "mongodb-atlas-database-users-auth-method",
                rules::RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "All database users across 1 eligible project(s) avoid unapproved static SCRAM passwords and managed X.509 certificates are valid.",
            ),
            (
                "mongodb-atlas-org-session-timeouts-and-support-access",
                rules::RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "Organization session timeouts, support access controls, and security contact meet policy.",
            ),
            (
                "mongodb-atlas-private-connectivity",
                rules::RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "All 1 project(s) with dedicated clusters use AVAILABLE Private Endpoints or Network Peering.",
            ),
            (
                "mongodb-atlas-backup-pitr-and-retention",
                rules::RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "All 1 dedicated M10+ cluster(s) enable PITR and meet restore window (7d) and retention (30d) targets.",
            ),
        ],
    );
    assert_eq!(
        pinned_f17_f20.replay(),
        pinned_f17_f20,
        "pinned 70baf547 F-17/F-20/F-59/F-60 @1 receipt must replay identically"
    );

    // Under @2, the same inputs flip F-17 -> Failed, F-20 -> SourceUnavailable, and carry new
    // F-59/F-60 summaries with explicit @2 ruleVersion tags.
    let v2_f17_f20 = Receipt::new(f17_f20.clone());
    assert_eq!(
        assessment_of(&v2_f17_f20, "mongodb-atlas-private-connectivity")
            .rule_version
            .as_deref(),
        Some("mongodb-atlas-private-connectivity@2")
    );
    assert_eq!(
        assessment_of(&v2_f17_f20, "mongodb-atlas-private-connectivity").outcome,
        rules::RuleOutcome::Failed
    );
    assert_eq!(
        assessment_of(&v2_f17_f20, "mongodb-atlas-backup-pitr-and-retention").outcome,
        rules::RuleOutcome::InsufficientEvidence
    );
    assert_eq!(
        assessment_of(&v2_f17_f20, "mongodb-atlas-backup-pitr-and-retention").coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert!(
        assessment_of(&v2_f17_f20, "mongodb-atlas-org-mfa-required")
            .summary
            .contains("Atlas-managed users")
    );
    assert!(
        assessment_of(
            &v2_f17_f20,
            "mongodb-atlas-org-session-timeouts-and-support-access"
        )
        .summary
        .contains("Public Preview")
    );

    // 2) Pre-PR F-18 (Atlas Infinite backupEnabled=false): @1 Failed on both cloud-backups and
    //    backup-pitr, while @2 passes both against the included 24h window.
    let mut f18_inf = baseline_inputs().await;
    f18_inf.parameters.min_restore_window_days = Some(1);
    f18_inf.parameters.min_snapshot_retention_days = Some(1);
    f18_inf.parameters.require_cross_region_copy = Some(false);
    let cluster = &mut f18_inf.groups[0].clusters[0];
    cluster.effective_database_edition = Some("INFINITE".to_owned());
    cluster.tier = "INFINITE".to_owned();
    cluster.backup_enabled = Some(false);
    cluster.pit_enabled = None;
    cluster.backup_snapshots.clear();
    cluster.backup_schedule = None;

    let pinned_f18 = make_pinned_legacy_v1_receipt(
        &f18_inf,
        &[
            (
                "mongodb-atlas-org-mfa-required",
                rules::RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "MongoDB Atlas organization requires MFA for all users with no unresolved ORG_USERS_WITHOUT_MFA events.",
            ),
            (
                "mongodb-atlas-database-users-auth-method",
                rules::RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "All database users across 1 eligible project(s) avoid unapproved static SCRAM passwords and managed X.509 certificates are valid.",
            ),
            (
                "mongodb-atlas-org-session-timeouts-and-support-access",
                rules::RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "Organization session timeouts, support access controls, and security contact meet policy.",
            ),
            (
                "mongodb-atlas-cloud-backups-enabled",
                rules::RuleOutcome::Failed,
                CoverageState::Complete,
                &[],
                "Cloud Backups check found 1 violation(s) across 1 cluster(s).",
            ),
            (
                "mongodb-atlas-backup-pitr-and-retention",
                rules::RuleOutcome::Failed,
                CoverageState::Complete,
                &[],
                "Backup PITR and retention check found 1 violation(s) across 1 dedicated cluster(s).",
            ),
        ],
    );
    assert_eq!(
        pinned_f18.replay(),
        pinned_f18,
        "pinned 70baf547 F-18 Infinite @1 receipt must replay identically"
    );
    let v2_f18 = Receipt::new(f18_inf);
    assert_eq!(
        assessment_of(&v2_f18, "mongodb-atlas-cloud-backups-enabled").outcome,
        rules::RuleOutcome::Passed
    );
    assert_eq!(
        assessment_of(&v2_f18, "mongodb-atlas-backup-pitr-and-retention").outcome,
        rules::RuleOutcome::Passed
    );

    // 3) Pre-PR F-55 (M0 Free cluster with static SCRAM user): @1 InsufficientEvidence
    //    (OutOfLicence) vs @2 Failed (Complete).
    let mut f55_m0 = baseline_inputs().await;
    f55_m0.groups[0].clusters[0].tier = "M0".to_owned();
    f55_m0.groups[0].clusters[0].provider_names = vec!["TENANT".to_owned()];
    f55_m0.groups[0].clusters[0].backup_enabled = Some(false);
    f55_m0.groups[0].database_users = vec![rules::DatabaseUser {
        username: "legacy-scram".to_owned(),
        database_name: "admin".to_owned(),
        ..Default::default()
    }];
    let pinned_f55 = make_pinned_legacy_v1_receipt(
        &f55_m0,
        &[
            (
                "mongodb-atlas-org-mfa-required",
                rules::RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "MongoDB Atlas organization requires MFA for all users with no unresolved ORG_USERS_WITHOUT_MFA events.",
            ),
            (
                "mongodb-atlas-database-users-auth-method",
                rules::RuleOutcome::InsufficientEvidence,
                CoverageState::Partial,
                &[CoverageReason::OutOfLicence],
                "Database user authentication could not be fully judged (Free/Flex/pre-7.0.11 tier gate, unset cert threshold, missing cert expiry, or unreadable data).",
            ),
            (
                "mongodb-atlas-org-session-timeouts-and-support-access",
                rules::RuleOutcome::Passed,
                CoverageState::Complete,
                &[],
                "Organization session timeouts, support access controls, and security contact meet policy.",
            ),
            (
                "mongodb-atlas-backup-pitr-and-retention",
                rules::RuleOutcome::InsufficientEvidence,
                CoverageState::Partial,
                &[CoverageReason::OutOfLicence],
                "Backup PITR and retention could not be verified for all clusters (Free/Flex tier gate, paused, omitted field, or read error).",
            ),
        ],
    );
    assert_eq!(
        pinned_f55.replay(),
        pinned_f55,
        "pinned 70baf547 F-55 M0 @1 receipt must replay identically"
    );
    let v2_f55 = Receipt::new(f55_m0);
    assert_eq!(
        assessment_of(&v2_f55, "mongodb-atlas-database-users-auth-method").outcome,
        rules::RuleOutcome::Failed
    );

    // 4) Tampering a verdict on a pinned @1 receipt must be detected by Receipt::replay().
    let mut tampered = pinned_f17_f20.clone();
    tampered
        .assessments
        .iter_mut()
        .find(|a| a.rule_id == "mongodb-atlas-private-connectivity")
        .unwrap()
        .outcome = rules::RuleOutcome::Failed;
    assert_ne!(tampered.replay(), tampered);

    // 5) Portable @1 bundles for all 6 bumped rules require V1_RULES and reject tampered verdict
    //    and tampered check_id.
    let all_replayable: Vec<_> = RULES.iter().chain(V1_RULES.iter()).copied().collect();
    let v1_results = evaluate_all_v1_for_test(&f17_f20, f17_f20.observed_at, f17_f20.observed_at);
    for v1_rule in V1_RULES {
        let result = v1_results
            .iter()
            .find(|r| r.collection().rule.id == v1_rule.id)
            .unwrap();
        assert_eq!(result.collection().rule.version, v1_rule.version);
        let bundle = portable::export(WORKSPACE, result).expect("export v1 bundle");
        assert!(
            bundle.replay(RULES.iter().copied()).is_err(),
            "{} must not replay without V1_RULES",
            v1_rule.version
        );
        let verified = bundle
            .replay(all_replayable.iter().copied())
            .unwrap_or_else(|err| panic!("{} must replay with V1_RULES: {err}", v1_rule.version));
        assert_eq!(verified.outcome, result.outcome());

        let mut tampered_verdict = portable::export(WORKSPACE, result).unwrap();
        tampered_verdict.record["outcome"] = if result.outcome() == Outcome::Passed {
            json!("failed")
        } else {
            json!("passed")
        };
        assert!(
            tampered_verdict
                .replay(all_replayable.iter().copied())
                .is_err(),
            "tampered verdict on {} bundle must fail",
            v1_rule.version
        );

        let mut tampered_id = portable::export(WORKSPACE, result).unwrap();
        let flipped = if tampered_id.check_id.ends_with('0') {
            '1'
        } else {
            '0'
        };
        tampered_id.check_id.pop();
        tampered_id.check_id.push(flipped);
        assert!(
            tampered_id.replay(all_replayable.iter().copied()).is_err(),
            "tampered check_id on {} bundle must fail",
            v1_rule.version
        );
    }
}

#[tokio::test]
async fn mongodb_atlas_leavers_multiple_hr_sources_fail_closed_and_replay_legacy_receipts() {
    // 1. Legacy receipt JSON without `hrRosterConflicts` deserializes and replays identically.
    let base = baseline_inputs().await;
    let legacy = rules::Receipt::new(base.clone());
    let legacy_json = serde_json::to_value(&legacy).unwrap();
    assert!(legacy_json["inputs"].get("hrRosterConflicts").is_none());
    let restored: rules::Receipt = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(restored.replay(), legacy);

    // 2. Multiple active HR sources fail closed on mongodb-atlas-leavers-removed and replay cleanly.
    let mut conflict = base;
    conflict.hr_roster = None;
    conflict.hr_roster_provider = None;
    conflict.hr_roster_conflicts = vec![Provider::Bamboohr, Provider::Deel];
    let check = eval_single(&conflict, rules::LEAVERS_REMOVED.id);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        check.description().contains("BambooHR and Deel")
            && check.description().contains("Disconnect"),
        "{}",
        check.description()
    );
    let conflict_receipt = rules::Receipt::new(conflict);
    assert_eq!(conflict_receipt.replay(), conflict_receipt);
    let bundle = portable::export("northwind", &check).unwrap();
    let verified = bundle.replay(RULES.iter().copied()).unwrap();
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
}

#[tokio::test]
async fn oversized_error_and_allowed_not_found_bodies_preserve_status_classification() {
    let fake = FakeMongodbAtlas::start().await;
    let padding = "x".repeat(256);
    fake.set(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/clusters/{CLUSTER_NAME}/backup/schedule"),
        vec![Page::status(
            StatusCode::NOT_FOUND,
            json!({ "errorCode": "CLUSTER_NOT_FOUND", "detail": padding }),
        )],
    );
    fake.set(
        &format!("/api/atlas/v2/orgs/{ORG_ID}"),
        vec![Page::status(
            StatusCode::UNAUTHORIZED,
            json!({ "error": 401, "detail": padding }),
        )],
    );
    fake.set_token_page(Some(Page::status(
        StatusCode::BAD_REQUEST,
        json!({ "error": "invalid_client", "detail": padding }),
    )));

    let client = MongodbAtlas::new(fake.origin.clone()).unwrap();
    let token = BearerToken::parse(ACCESS_TOKEN).unwrap();
    let secret = ClientSecret::parse(CLIENT_SECRET).unwrap();

    open_compliance_core::connector_response_limit::with_limit_for_tests(Some(64), async {
        // Allowed 404 skips reading the oversized body and returns Ok(None).
        let optional: Option<serde_json::Value> = client
            .get_json_optional(
                &token,
                &[
                    "api",
                    "atlas",
                    "v2",
                    "groups",
                    GROUP_ID,
                    "clusters",
                    CLUSTER_NAME,
                    "backup",
                    "schedule",
                ],
                &[],
                ACCEPT_2024_08_05,
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(optional, None);

        // Oversized 401 preserves Authentication instead of ResponseTooLarge.
        assert_eq!(
            client.verify_org(&token, ORG_ID, deadline()).await,
            Err(SourceError::Authentication)
        );

        // Oversized token 400 preserves Authentication instead of ResponseTooLarge.
        assert_eq!(
            client.exchange_token(CLIENT_ID, &secret, deadline()).await,
            Err(SourceError::Authentication)
        );
    })
    .await;
}
