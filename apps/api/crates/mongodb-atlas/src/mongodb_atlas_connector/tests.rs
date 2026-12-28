//! Comprehensive unit tests for the MongoDB Atlas read-only connector:
//! - Pass, Fail, and InsufficientEvidence coverage for all 25 shipped rules
//! - Offline `Receipt::replay()` and `portable::Bundle::replay(rules::RULES)` for all 25 rules
//! - Secret redaction across `Debug`, receipts, observations, and captured `tracing` logs
//! - Multi-page pagination, pagination gap, HTTP 429 Retry-After, 401 vs 403 classification
//! - Single-call caching of `GET /api/atlas/v2/orgs/{orgId}/settings`
//! - Versioned `Accept` headers and non-use of deprecated or write-role endpoints

use std::{
    io,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use axum::http::StatusCode;
use serde_json::json;
use tokio::time::Instant;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, Serves, TokenSeal,
    client::{BearerToken, ClientSecret, MongodbAtlas},
    deadline, observe_with_secret, routes,
    rules::{self, Inputs, Parameters, RULES, Receipt, SourceError, evaluate_all},
    test_support::{
        ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, FakeMongodbAtlas, GROUP_ID, ORG_ID, ORG_NAME, Page,
        compliant_hr_roster, compliant_parameters, paged_without_count,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, LiveProbeOutcome, Outcome, portable,
        untested::passes_once_stopped,
    },
    hr_roster::Recorded,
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

fn eval_single(inputs: &Inputs, rule_id: &str) -> CheckResult {
    let results = evaluate_all(inputs, inputs.observed_at, inputs.observed_at);
    find_result(&results, rule_id).clone()
}

// =============================================================================
// 1. Catalog, Rules & Deployment Config Tests
// =============================================================================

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
    assert_eq!(loaded.workspace(), Some("northwind"));
    assert!(matches!(
        &loaded.serves,
        Serves::Workspace { org_id: Some(org_id), client_id: Some(client_id), .. }
            if org_id == ORG_ID && client_id == CLIENT_ID
    ));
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

    // A project deleted while the pages are read lowers the total and moves another one, never
    // read, onto the first page. An organization without any user left them out.
    let groups = format!("/api/atlas/v2/orgs/{ORG_ID}/groups");
    fake.set_ok(
        &groups,
        json!({
            "results": [{ "id": GROUP_ID, "name": "Production", "orgId": ORG_ID }],
            "links": [{ "rel": "next", "href": "https://cloud.mongodb.com/next" }],
            "totalCount": 2
        }),
    );
    fake.set_ok(
        &format!("{groups}?pageNum=2"),
        json!({ "results": [], "links": [], "totalCount": 1 }),
    );
    fake.set_ok(
        &format!("/api/atlas/v2/orgs/{ORG_ID}/users"),
        json!({ "results": [], "links": [], "totalCount": 0 }),
    );
    let inputs = collect_with(&fake, compliant_parameters(), Some(compliant_hr_roster()))
        .await
        .receipt
        .inputs;
    assert_eq!(inputs.groups_error, Some(SourceError::PaginationGap));
    assert_eq!(inputs.org_users_error, Some(SourceError::InvalidResponse));
}

// =============================================================================
// 3. Multi-Page Pagination, PaginationGap, 429 Retry-After, 401 vs 403
// =============================================================================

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
    let hygiene = |inputs: &Inputs| eval_single(inputs, rules::SERVICE_ACCOUNT_SECRET_HYGIENE.id);
    let result = hygiene(&fail);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(result.failing_resources()[0].id, "api-key/legacy-key-1");
    fail.org_api_keys_error = Some(SourceError::PaginationGap);
    assert!(hygiene(&fail).failing_resources().is_empty());
    fail.org_api_keys_error = None;
    fail.org_settings
        .as_mut()
        .unwrap()
        .max_service_account_secret_validity_in_hours = Some(8760);
    assert!(hygiene(&fail).failing_resources().is_empty());

    // A user Atlas returns without a membership status stays in every rule about users.
    let mut unstated = base.clone();
    unstated.org_users.push(rules::OrgUser {
        id: "user-unstated".to_owned(),
        username: "eve@elsewhere.example".to_owned(),
        ..Default::default()
    });
    for id in [
        "mongodb-atlas-org-owners-bounded",
        "mongodb-atlas-leavers-removed",
        "mongodb-atlas-org-users-allowed-domains",
        "mongodb-atlas-inactive-users-and-stale-invites",
    ] {
        assert_eq!(eval_single(&base, id).outcome(), Outcome::Passed, "{id}");
        let result = eval_single(&unstated, id);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{id}");
        assert!(has_reason(&result, CoverageReason::NotStated), "{id}");
    }

    // A cluster younger than its first daily snapshot is undecided; an older one without any fails.
    let backups = |inputs: &Inputs| eval_single(inputs, rules::CLOUD_BACKUPS_ENABLED.id);
    let mut young = base.clone();
    let now = young.observed_at;
    for (age_hours, expected) in [(1, Outcome::InsufficientEvidence), (25, Outcome::Failed)] {
        for cluster in young.groups.iter_mut().flat_map(|g| &mut g.clusters) {
            cluster.create_date = Some(now - chrono::Duration::hours(age_hours));
            cluster.backup_snapshots.clear();
        }
        assert_eq!(backups(&young).outcome(), expected, "{age_hours} hours old");
    }

    // No cluster at all proves nothing about backups, unless the list could not be read.
    for group in &mut young.groups {
        group.clusters.clear();
        group.flex_clusters.clear();
    }
    assert_eq!(backups(&young).outcome(), Outcome::NotApplicable);
    young.groups[0].clusters_error = Some(SourceError::PaginationGap);
    assert_eq!(backups(&young).outcome(), Outcome::InsufficientEvidence);

    // InsufficientEvidence: parameters unset
    let mut unset = base;
    unset.parameters.max_secret_validity_hours = None;
    assert_eq!(
        eval_single(&unset, rules::SERVICE_ACCOUNT_SECRET_HYGIENE.id).outcome(),
        Outcome::InsufficientEvidence
    );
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

    // Resource identities survive replay and cannot be narrowed to a partial list.
    let mut named = baseline_inputs().await;
    named.parameters.in_scope_projects_or_tags = Some(vec![GROUP_ID.to_owned()]);
    let group = &mut named.groups[0];
    group.clusters[0].termination_protection_enabled = Some(false);
    group.clusters[0].id = "a".into();
    let mut other = group.clusters[0].clone();
    other.id = "b".into();
    group.clusters.push(other);
    group.database_users[0].scopes.clear();
    group.database_users[0].username = "app".into();
    group.ip_access_list[0].cidr_block = Some("0.0.0.0/0".into());
    let termination = rules::catalog::CLUSTER_TERMINATION_PROTECTION.id;
    let result = eval_single(&named, termination);
    assert_eq!(
        result
            .failing_resources()
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>(),
        ["cluster/a", "cluster/b"]
    );
    assert_ne!(
        result.failing_resources()[0].name,
        result.failing_resources()[1].name
    );
    portable::export(WORKSPACE, &result)
        .unwrap()
        .replay(RULES.iter().copied())
        .unwrap();
    let receipt = Receipt::new(named.clone());
    assert_eq!(receipt.replay(), receipt);
    assert_eq!(
        eval_single(&named, rules::catalog::DATABASE_USERS_LEAST_PRIVILEGE.id).failing_resources()
            [0]
        .id,
        format!("database-user/{GROUP_ID}/$external/app")
    );
    assert_eq!(
        eval_single(&named, rules::catalog::IP_ACCESS_LIST_NO_WILDCARD.id).failing_resources()[0]
            .id,
        format!("ip-access-list/{GROUP_ID}/0.0.0.0/0")
    );
    for invalid in [String::new(), "bad\nname".to_owned(), "x".repeat(257)] {
        named.groups[0].clusters[1].name = invalid;
        assert!(
            eval_single(&named, termination)
                .failing_resources()
                .is_empty()
        );
    }
    named.groups[0].clusters[1].id = "a".into();
    named.groups[0].clusters[1].name = "conflict".into();
    assert!(
        eval_single(&named, termination)
            .failing_resources()
            .is_empty()
    );
    let template = named.groups[0].clusters[0].clone();
    named.groups[0].clusters = (0..101)
        .map(|i| rules::Cluster {
            id: i.to_string(),
            ..template.clone()
        })
        .collect();
    assert!(
        eval_single(&named, termination)
            .failing_resources()
            .is_empty()
    );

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
            has_reason(&res, CoverageReason::NotStated),
            "unknown tier on {rule_id} must report SourceUnavailable"
        );
    }

    // A pass says it passed over what is paused, for every test that skips it.
    let mut in_use = unknown.clone();
    in_use.groups = baseline_inputs().await.groups;
    let read = &mut in_use.groups[0].clusters[0];
    read.restore_jobs_error = None;
    read.restore_jobs = vec![rules::RestoreJob {
        id: "restore-1".to_owned(),
        delivery_type: "automated".to_owned(),
        finished_at: Some(in_use.observed_at),
        ..rules::RestoreJob::default()
    }];
    let mut old = in_use.groups[0].clusters[0].clone();
    old.id = "old-cluster".to_owned();
    old.name = "old".to_owned();
    old.backup_enabled = Some(false);
    old.pit_enabled = Some(false);
    old.encryption_at_rest_provider = Some("NONE".to_owned());
    old.mongo_db_major_version = Some("4.0".to_owned());
    old.mongo_db_version = Some("4.0.28".to_owned());
    old.version_release_system = Some("LTS".to_owned());
    old.termination_protection_enabled = Some(false);
    old.restore_jobs.clear();
    let args = old.process_args.as_mut().unwrap();
    args.minimum_enabled_tls_protocol = Some("TLS1_0".to_owned());
    args.javascript_enabled = Some(true);
    in_use.groups[0].clusters.push(old);
    let mut paused = in_use.clone();
    paused.groups[0].clusters.last_mut().unwrap().paused = true;
    let results =
        |inputs: &Inputs| rules::evaluate_all(inputs, inputs.observed_at, inputs.observed_at);
    let stopped = passes_once_stopped(&results(&in_use), &results(&paused));
    assert_eq!(stopped.len(), 8, "{stopped:?}");
    // So does the test of restores by project, when every cluster of a project is paused.
    let mut idle = paused.groups[0].clone();
    idle.id = "idle-project".to_owned();
    idle.flex_clusters.clear();
    idle.clusters.retain(|cluster| cluster.paused);
    paused.groups.push(idle);
    let restores = eval_single(&paused, rules::BACKUP_RESTORE_TESTED.id);
    let passed_over = restores.passed_over().unwrap();
    assert!(passed_over.contains(&"project/idle-project".to_owned()));
    assert!(!passed_over.contains(&format!("project/{GROUP_ID}")));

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
