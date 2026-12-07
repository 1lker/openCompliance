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
    sync::{Arc, Mutex},
};

use axum::http::StatusCode;
use chrono::{Duration, Utc};
use serde_json::json;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, Failure, TokenSeal,
    client::{
        ACCEPT_2023_01_01, ACCEPT_2024_08_05, ACCEPT_2024_11_13, ACCEPT_2025_02_19, BearerToken,
        ClientSecret,
    },
    deadline, observe_with_secret,
    rules::{
        self, CATALOG, Inputs, Parameters, RULES, Receipt, RestoreScopeLevel, SourceError,
        evaluate_all,
    },
    test_support::{
        ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, CLUSTER_NAME, FLEX_NAME, FakeMongodbAtlas,
        GROUP_ID, ORG_ID, ORG_NAME, Page, compliant_hr_roster, compliant_parameters, paged,
        paged_with_next,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, Provider, health::HealthState,
        portable,
    },
    hr_roster::{Person, Recorded, Roster, Status},
    server_secret::EncryptionSecret,
};

const WORKSPACE: &str = "northwind";

async fn collect_with(
    fake: &FakeMongodbAtlas,
    params: Parameters,
    roster: Option<Recorded>,
) -> super::Collected {
    let config = Config::fixture(
        WORKSPACE,
        fake.origin.clone(),
        Some(ORG_ID),
        Some(CLIENT_ID),
        None,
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

    let mut ids = BTreeSet::new();
    let mut prefixes = BTreeSet::new();
    for (rule, entry) in RULES.iter().zip(CATALOG.iter()) {
        assert_eq!(rule.id, entry.rule.id);
        assert_eq!(rule.provider, Provider::MongodbAtlas);
        assert!(rule.record_addressed);
        assert_eq!(rule.version, format!("{}@1", rule.id));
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
fn config_load_enforces_private_mode_shared_oidc_and_encryption_secret() {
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

    let lookup = |key: &str| match key {
        "OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE" => Some("northwind".to_owned()),
        "OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID" => Some(ORG_ID.to_owned()),
        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID" => Some(CLIENT_ID.to_owned()),
        _ => None,
    };

    // Public demo refused
    assert!(Config::load_with(&demo_policy, true, &lookup, enc_secret).is_err());
    // Missing shared OIDC refused
    assert!(Config::load_with(&private_policy, false, &lookup, enc_secret).is_err());
    // Missing encryption secret refused
    assert!(Config::load_with(&private_policy, true, &lookup, no_secret).is_err());

    // Valid load succeeds
    let loaded = Config::load_with(&private_policy, true, &lookup, enc_secret)
        .unwrap()
        .unwrap();
    assert_eq!(loaded.workspace(), "northwind");
    assert_eq!(loaded.org_id(), Some(ORG_ID));
    assert!(!loaded.has_secret_file());

    // Secret file path supported via tempfile
    let dir = tempfile::tempdir().unwrap();
    let secret_path = dir.path().join("atlas-secret");
    std::fs::write(&secret_path, format!("{CLIENT_SECRET}\n")).unwrap();
    let secret_path_str = secret_path.display().to_string();
    let with_file = |key: &str| match key {
        "OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE" => Some("northwind".to_owned()),
        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE" => Some(secret_path_str.clone()),
        _ => None,
    };
    let loaded_file = Config::load_with(&private_policy, true, &with_file, enc_secret)
        .unwrap()
        .unwrap();
    assert!(loaded_file.has_secret_file());
    assert_eq!(loaded_file.secret_reference_label(), secret_path_str);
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

    // Verify deprecated and excluded elevated-role endpoints are NEVER called.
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
    ] {
        assert!(
            !called.iter().any(|path| path.contains(forbidden)),
            "forbidden endpoint called: {forbidden} in {called:?}"
        );
    }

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
    let config = Config::fixture(
        WORKSPACE,
        fake.origin.clone(),
        Some(ORG_ID),
        Some(CLIENT_ID),
        None,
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
    assert_eq!(
        eval_single(&base, rules::ORG_MFA_REQUIRED.id).outcome(),
        Outcome::Passed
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
    assert_eq!(
        eval_single(&unset, rules::LEAVERS_REMOVED.id).outcome(),
        Outcome::InsufficientEvidence
    );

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
        }],
    });
    assert_eq!(
        eval_single(&no_leavers, rules::LEAVERS_REMOVED.id).outcome(),
        Outcome::NotApplicable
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
async fn rule_09_database_users_auth_method_pass_fail_and_m0_tier_gate() {
    let base = baseline_inputs().await;
    assert_eq!(
        eval_single(&base, rules::DATABASE_USERS_AUTH_METHOD.id).outcome(),
        Outcome::Passed
    );

    // Fail: static SCRAM user on eligible M10+ (8.0.4) project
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

    // InsufficientEvidence (OutOfLicence): Free M0 cluster only -> NEVER fail SCRAM!
    let mut free_only = fail;
    free_only.groups[0].clusters[0].tier = "M0".to_owned();
    free_only.groups[0].clusters[0].provider_names = vec!["TENANT".to_owned()];
    let res = eval_single(&free_only, rules::DATABASE_USERS_AUTH_METHOD.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(has_reason(&res, CoverageReason::OutOfLicence));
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
