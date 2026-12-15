//! Comprehensive unit, synthetic-fixture, streaming-transport, private-CA TLS, 64 KiB portable
//! replay, and DB-backed tests for the GitLab connector (IAN-68).

use open_compliance_core::canonical_json::hex_lower;
use std::{
    io::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use chrono::{DateTime, Duration, SubsecRound as _, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use tokio::time::Instant;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, TOKEN_FILE_SETTING, WORKSPACE_SETTING,
    client::{
        AccessToken, ConfigError, GitLabActor, GitLabApprovalRule, GitLabClient,
        GitLabMrApprovalEntry, GitLabMrApprovals, GitLabMrNote, GitLabMrVersion,
        GitLabProjectApprovals, GitLabProtectedBranch, GitLabProtectedBranchRef, Listing,
        SourceError, is_forbidden_non_loopback_ip, is_forbidden_production_ip, link_next_page,
        next_page_number, normalize_base_url, parse_ca_cert_pem, validate_resolved_ips,
    },
    fixture_seal,
    routes::{self, ConnectRequest, RetrospectiveApprovalRequest, ScheduleRequest},
    rules::{
        self, APPROVAL_RULE_ON_PRODUCTION_BRANCH, APPROVAL_RULE_ON_PRODUCTION_BRANCH_V1,
        APPROVAL_RULE_PARAMETERS, APPROVALS_RESET_ON_PUSH, AUTHOR_AND_COMMITTERS_CANNOT_APPROVE,
        ApprovalRuleReading, EMERGENCY_LABEL, JUDGES, MERGED_MR_APPROVED, MERGED_MR_PARAMETERS,
        MergedMrWindowReading, MrApprovalReceipt, MrReceipt, PLAN_UNAVAILABLE_DETAIL,
        ProjectApprovalsReading, REQUIRED_APPROVALS_RANGE, RETROSPECTIVE_APPROVAL_DAYS, RULES,
        RetrospectiveApprovalReceipt, V1_RULES,
    },
    store::{self, ClaimedLease, ConnectInput, ExplicitWindow, RunError, TargetConflict, Trigger},
    test_support::{
        FakeGitLab, FakePage, FakeRawHttpServer, FakeTlsGitLab, RawStreamMode, user_basic,
    },
};
use crate::{
    access::{self, AccessPolicy},
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, Provider,
        health::{self, HealthState},
        portable,
        schedule::LEASE_SECONDS,
    },
    connector_inventory, secret_file,
    server_secret::EncryptionSecret,
    test_settings::{self, Change as SettingChange, Refusal, Settings, Value as SettingValue},
};

fn ts(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .unwrap()
        .with_timezone(&Utc)
}

fn actor(id: u64, username: &str, name: &str) -> GitLabActor {
    GitLabActor {
        id,
        username: username.to_owned(),
        name: name.to_owned(),
    }
}

fn write_token_file(contents: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(contents.as_bytes()).unwrap();
    file.flush().unwrap();
    file
}

fn base_mr() -> MrReceipt {
    MrReceipt {
        project_id: 101,
        mr_iid: 17,
        target_branch: "main".to_owned(),
        author: actor(10, "alice", "Alice Author"),
        merge_user: Some(actor(20, "bob", "Bob Reviewer")),
        head_sha: Some("abc123head".to_owned()),
        merge_commit_sha: Some("merge999sha".to_owned()),
        merged_at: ts("2026-12-01T12:00:00Z"),
        latest_version_head_sha: Some("abc123head".to_owned()),
        latest_version_created_at: Some(ts("2026-12-01T10:00:00Z")),
        labels: Vec::new(),
        approvals_required: Some(1),
        approvals_left: Some(0),
        approvers: vec![MrApprovalReceipt {
            user: actor(20, "bob", "Bob Reviewer"),
            approved_at: Some(ts("2026-12-01T11:00:00Z")),
            approved_commit_sha: Some("abc123head".to_owned()),
        }],
        saw_dismissed_or_reset_note: false,
        approval_rules_overwritten: Some(false),
        approvals_error: None,
        versions_error: None,
        notes_error: None,
        approval_state_error: None,
        observed_at: ts("2026-12-01T13:00:00Z"),
        retrospective_approval: None,
    }
}

fn base_window(mrs: Vec<MrReceipt>) -> MergedMrWindowReading {
    MergedMrWindowReading {
        project_id: 101,
        project_path: "northwind/platform-api".to_owned(),
        production_branch: Some("main".to_owned()),
        window_from: ts("2026-12-01T00:00:00Z"),
        window_until: ts("2026-12-02T00:00:00Z"),
        started_at: ts("2026-12-02T00:05:00Z"),
        finished_at: ts("2026-12-02T00:06:00Z"),
        project_error: None,
        listing_error: None,
        merge_requests: mrs,
    }
}

fn required_approvals_settings(min: u16, max: u16) -> Settings {
    Settings::defaults(&APPROVAL_RULE_PARAMETERS).with(
        REQUIRED_APPROVALS_RANGE.key,
        SettingValue::Range { min, max },
    )
}

fn assert_replays(result: &CheckResult, expected: Outcome) -> portable::Bundle {
    assert_eq!(result.outcome(), expected);
    let bundle = portable::export("northwind", result).unwrap();
    let encoded = serde_json::to_vec(&bundle).unwrap();
    assert!(
        encoded.len() <= portable::MAX_BYTES,
        "portable bundle {} bytes exceeded {} bytes",
        encoded.len(),
        portable::MAX_BYTES
    );
    let verified = bundle.replay_judged(RULES, &JUDGES).unwrap();
    assert_eq!(verified.outcome, expected);
    bundle
}

// ---- 325-1: Startup secret-file config, no raw token in request body, zeroization ----

#[test]
fn config_load_validates_regular_token_file_and_refuses_unsafe_modes() {
    let private_policy = AccessPolicy::new("https://app.northwind.example", false, false).unwrap();
    let demo_policy = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let mut example_policy =
        AccessPolicy::new("https://app.northwind.example", false, false).unwrap();
    example_policy.approval_example = true;
    let secret = || Ok(Some(EncryptionSecret::from_bytes(&[0x33; 32])));

    // Unset deployment -> Ok(None).
    assert!(
        Config::load_with(&private_policy, true, &|_| None, secret)
            .unwrap()
            .is_none()
    );

    let token_file = write_token_file("glpat-startup-valid-token\n");
    let token_path = token_file.path().to_string_lossy().into_owned();
    let lookup_ok = |key: &str| match key {
        WORKSPACE_SETTING => Some("northwind".to_owned()),
        TOKEN_FILE_SETTING => Some(token_path.clone()),
        _ => None,
    };

    // Valid private + OIDC + encryption secret + regular token file -> Ok(Some).
    let loaded = Config::load_with(&private_policy, true, &lookup_ok, secret)
        .unwrap()
        .expect("config should load");
    assert_eq!(loaded.workspace(), "northwind");
    assert_eq!(loaded.token_file(), token_file.path());
    assert!(loaded.secure());

    // Refuses public demo, approval example, missing shared OIDC, missing encryption secret.
    assert!(Config::load_with(&demo_policy, true, &lookup_ok, secret).is_err());
    assert!(Config::load_with(&example_policy, true, &lookup_ok, secret).is_err());
    assert!(Config::load_with(&private_policy, false, &lookup_ok, secret).is_err());
    assert!(Config::load_with(&private_policy, true, &lookup_ok, || Ok(None)).is_err());

    // Refuses demo workspace ID.
    let lookup_demo_ws = |key: &str| match key {
        WORKSPACE_SETTING => Some(access::DEMO_WORKSPACE.to_owned()),
        TOKEN_FILE_SETTING => Some(token_path.clone()),
        _ => None,
    };
    assert!(Config::load_with(&private_policy, true, &lookup_demo_ws, secret).is_err());

    // Refuses missing file, directory, oversized file, blank file, and invalid token content.
    let missing_path = token_file.path().with_extension("does-not-exist");
    let dir_path = token_file.path().parent().unwrap().to_path_buf();
    let empty_file = write_token_file("   \n");
    let invalid_token_file = write_token_file("glpat with spaces\n");
    let oversized_len = usize::try_from(secret_file::MAX_CREDENTIAL_FILE_BYTES).unwrap() + 16;
    let oversized_file = write_token_file(&"a".repeat(oversized_len));

    let mut bad_paths: Vec<PathBuf> = vec![
        missing_path,
        dir_path,
        empty_file.path().to_path_buf(),
        invalid_token_file.path().to_path_buf(),
        oversized_file.path().to_path_buf(),
    ];
    #[cfg(unix)]
    bad_paths.push(PathBuf::from("/dev/null"));

    for bad_path in bad_paths {
        let bad_str = bad_path.to_string_lossy().into_owned();
        let lookup_bad = |key: &str| match key {
            WORKSPACE_SETTING => Some("northwind".to_owned()),
            TOKEN_FILE_SETTING => Some(bad_str.clone()),
            _ => None,
        };
        assert!(
            Config::load_with(&private_policy, true, &lookup_bad, secret).is_err(),
            "expected Config::load_with to refuse token file {bad_str}"
        );
    }
}

#[test]
fn connect_request_rejects_raw_token_and_retro_request_rejects_approved_at() {
    // 325-1: ConnectRequest forbids raw credential fields in JSON.
    let with_token = serde_json::from_value::<ConnectRequest>(json!({
        "baseUrl": "https://gitlab.example",
        "token": "glpat-must-be-rejected",
        "scheduleEnabled": false
    }));
    assert!(
        with_token.is_err(),
        "ConnectRequest must reject JSON bodies carrying a raw token"
    );

    let without_token = serde_json::from_value::<ConnectRequest>(json!({
        "baseUrl": "https://gitlab.example",
        "scheduleEnabled": false
    }));
    assert!(without_token.is_ok());

    // 325-3: RetrospectiveApprovalRequest forbids client-supplied approvedAt.
    let with_approved_at = serde_json::from_value::<RetrospectiveApprovalRequest>(json!({
        "projectId": 101,
        "mergeRequestIid": 17,
        "approverGitlabUsername": "carol",
        "approvedAt": "2020-01-01T00:00:00Z",
        "reason": "Backdated attempt"
    }));
    assert!(
        with_approved_at.is_err(),
        "RetrospectiveApprovalRequest must reject client-supplied approvedAt"
    );

    // 325-34: ScheduleRequest distinguishes omitted, explicit null, and explicit integer.
    let omitted: ScheduleRequest = serde_json::from_value(json!({
        "intervalHours": 24,
        "enabled": true
    }))
    .unwrap();
    assert_eq!(omitted.token_expiry_warning_days, None);

    let cleared: ScheduleRequest = serde_json::from_value(json!({
        "intervalHours": 24,
        "enabled": true,
        "tokenExpiryWarningDays": null
    }))
    .unwrap();
    assert_eq!(cleared.token_expiry_warning_days, Some(None));

    let set_val: ScheduleRequest = serde_json::from_value(json!({
        "intervalHours": 24,
        "enabled": true,
        "tokenExpiryWarningDays": 30
    }))
    .unwrap();
    assert_eq!(set_val.token_expiry_warning_days, Some(Some(30)));
}

// ---- 325-4: Production endpoint SSRF/IP/relative-URL validation ----

#[tokio::test]
async fn production_base_url_blocks_loopback_unspecified_and_link_local_while_allowing_private_rfc1918()
 {
    // Plain HTTP, credentials, query, fragment, traversal -> InvalidBaseUrl.
    for bad_syntax in [
        "http://gitlab.corp.example",
        "https://user:pass@gitlab.corp.example",
        "https://gitlab.corp.example?a=1",
        "https://gitlab.corp.example#frag",
        "https://gitlab.corp.example/../etc",
        "https://gitlab.corp.example/%2e%2e/api",
        "ftp://gitlab.corp.example",
    ] {
        assert_eq!(
            normalize_base_url(bad_syntax, true),
            Err(ConfigError::InvalidBaseUrl),
            "expected InvalidBaseUrl for {bad_syntax}"
        );
    }

    // Loopback, unspecified, link-local / cloud IMDS, IPv4-mapped loopback/IMDS -> ForbiddenAddress.
    for forbidden in [
        "https://localhost",
        "https://gitlab.localhost",
        "https://127.0.0.1",
        "https://127.0.0.1:8443",
        "https://[::1]",
        "https://0.0.0.0",
        "https://[::]",
        "https://169.254.169.254",
        "https://[fe80::1]",
        "https://[::ffff:127.0.0.1]",
        "https://[::ffff:169.254.169.254]",
    ] {
        assert_eq!(
            normalize_base_url(forbidden, true),
            Err(ConfigError::ForbiddenAddress),
            "expected ForbiddenAddress for {forbidden}"
        );
    }

    // SaaS, relative URL path, and RFC 1918 / IPv6 ULA private addresses stay allowed.
    for allowed in [
        ("https://gitlab.com/", "https://gitlab.com"),
        (
            "https://gitlab.corp.example/gitlab/",
            "https://gitlab.corp.example/gitlab",
        ),
        ("https://10.1.2.3", "https://10.1.2.3"),
        ("https://172.16.0.5:8443", "https://172.16.0.5:8443"),
        ("https://192.168.1.10", "https://192.168.1.10"),
        ("https://[fd00::1]", "https://[fd00::1]"),
    ] {
        assert_eq!(
            normalize_base_url(allowed.0, true).as_deref(),
            Ok(allowed.1),
            "expected allowed production URL for {}",
            allowed.0
        );
    }

    // Direct IP checks and resolved-address checks (mixed good + IMDS IP must be rejected).
    assert!(is_forbidden_production_ip(IpAddr::V4(Ipv4Addr::new(
        169, 254, 169, 254
    ))));
    assert!(is_forbidden_production_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(is_forbidden_production_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(!is_forbidden_production_ip(IpAddr::V4(Ipv4Addr::new(
        10, 20, 30, 40
    ))));
    assert!(!is_forbidden_production_ip(IpAddr::V6(
        "fd12:3456::1".parse().unwrap()
    )));

    let good_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)), 443);
    let imds_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 443);
    assert!(validate_resolved_ips(&[good_addr]).is_ok());
    assert_eq!(
        validate_resolved_ips(&[good_addr, imds_addr]),
        Err(ConfigError::ForbiddenAddress)
    );
    assert_eq!(
        validate_resolved_ips(&[]),
        Err(ConfigError::DnsResolutionFailed)
    );

    // Production connect_validated refuses loopback & IMDS even before any HTTP call.
    assert_eq!(
        GitLabClient::connect_validated("https://127.0.0.1:8443", None, true)
            .await
            .unwrap_err(),
        ConfigError::ForbiddenAddress
    );
    assert_eq!(
        GitLabClient::connect_validated("https://169.254.169.254", None, true)
            .await
            .unwrap_err(),
        ConfigError::ForbiddenAddress
    );
}

// ---- 325-11: Tolerant live GitLab REST v4 wire DTOs vs strict receipts ----

#[tokio::test]
async fn live_gitlab_v4_wire_payloads_with_extra_fields_and_nulls_decode_cleanly() {
    let fake = FakeGitLab::start("glpat-wire-v4").await;
    fake.set(
        "/api/v4/projects",
        FakePage::ok(json!([{
            "id": 101,
            "name": "platform-api",
            "path_with_namespace": "northwind/platform-api",
            "default_branch": null,
            "archived": false,
            "visibility": "private",
            "web_url": "https://gitlab.example/northwind/platform-api",
            "namespace": {"id": 9, "name": "northwind", "kind": "group"}
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([{
            "id": 5001,
            "iid": 17,
            "title": "Harden auth",
            "state": "merged",
            "target_branch": "main",
            "source_branch": "feat/auth",
            "sha": null,
            "merge_commit_sha": null,
            "merged_at": "2026-12-01T12:00:00.000Z",
            "author": user_basic(10, "alice", "Alice Author"),
            "merge_user": null,
            "labels": null,
            "web_url": "https://gitlab.example/northwind/platform-api/-/merge_requests/17"
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/approvals",
        FakePage::ok(json!({
            "id": 5001,
            "iid": 17,
            "approved": true,
            "approvals_required": 1,
            "approvals_left": 0,
            "approved_by": null,
            "merge_request_approvers_available": true,
            "multiple_approval_rules_available": true,
            "suggested_approvers": []
        })),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/versions",
        FakePage::ok(json!([{
            "id": 88,
            "head_commit_sha": "abc123head",
            "base_commit_sha": "000base",
            "start_commit_sha": "000start",
            "created_at": "2026-12-01T10:00:00.000Z",
            "state": "collected",
            "real_size": "2"
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/notes",
        FakePage::ok(json!([{
            "id": 901,
            "body": "approved this merge request",
            "author": user_basic(20, "bob", "Bob Reviewer"),
            "created_at": "2026-12-01T11:00:00.000Z",
            "system": true,
            "noteable_type": "MergeRequest",
            "internal": false
        }])),
    );
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::ok(json!({
            "approvals_before_merge": 1,
            "reset_approvals_on_push": true,
            "selective_code_owner_removals": null,
            "merge_requests_author_approval": false,
            "merge_requests_disable_committers_approval": true,
            "disable_overriding_approvers_per_merge_request": true
        })),
    );
    fake.set(
        "/api/v4/projects/101/approval_rules",
        FakePage::ok(json!([{
            "id": 7,
            "name": "Production",
            "rule_type": "regular",
            "approvals_required": 1,
            "applies_to_all_protected_branches": true,
            "protected_branches": null,
            "eligible_approvers": null,
            "users": [user_basic(20, "bob", "Bob Reviewer")],
            "groups": []
        }])),
    );
    fake.set(
        "/api/v4/projects/101/protected_branches",
        FakePage::ok(json!([{
            "id": 3,
            "name": "main",
            "push_access_levels": [{"access_level": 0}],
            "merge_access_levels": [{"access_level": 40}],
            "allow_force_push": false
        }])),
    );

    let client = GitLabClient::connect_validated(&fake.origin, None, false)
        .await
        .unwrap();
    let token = AccessToken::parse("glpat-wire-v4").unwrap();

    let projects = client.list_projects(&token, None).await;
    assert_eq!(projects.error, None);
    assert_eq!(projects.items.len(), 1);
    assert_eq!(projects.items[0].default_branch, None);

    let mrs = client
        .list_merged_merge_requests(&token, 101, "main", ts("2026-12-01T00:00:00Z"), None)
        .await;
    assert_eq!(mrs.error, None);
    assert_eq!(mrs.items.len(), 1);
    assert_eq!(mrs.items[0].sha, None);
    assert_eq!(mrs.items[0].author.username, "alice");
    assert!(mrs.items[0].labels.is_empty());

    let mr_approvals = client
        .merge_request_approvals(&token, 101, 17, None)
        .await
        .unwrap();
    assert!(mr_approvals.approved_by.is_empty());
    assert_eq!(mr_approvals.merge_request_approvers_available, Some(true));

    let versions = client.merge_request_versions(&token, 101, 17, None).await;
    assert_eq!(versions.error, None);
    assert_eq!(
        versions.items[0].head_commit_sha.as_deref(),
        Some("abc123head")
    );

    let notes = client
        .merge_request_system_notes(&token, 101, 17, None)
        .await;
    assert_eq!(notes.error, None);
    assert!(notes.items[0].system);

    let proj_approvals = client.project_approvals(&token, 101, None).await.unwrap();
    assert!(proj_approvals.reset_approvals_on_push);
    assert!(!proj_approvals.selective_code_owner_removals);
    assert_eq!(
        proj_approvals.disable_overriding_approvers_per_merge_request,
        Some(true)
    );

    let rules_list = client.project_approval_rules(&token, 101, None).await;
    assert_eq!(rules_list.error, None);
    assert_eq!(rules_list.items.len(), 1);

    let protected = client.project_protected_branches(&token, 101, None).await;
    assert_eq!(protected.error, None);
    assert_eq!(protected.items[0].name, "main");

    // Non-array top-level payload on array endpoint fails with InvalidResponse.
    fake.set(
        "/api/v4/projects/101/protected_branches",
        FakePage::ok(json!({"unexpected": true})),
    );
    let bad = client.project_protected_branches(&token, 101, None).await;
    assert_eq!(bad.error, Some(SourceError::InvalidResponse));

    // Strict receipt types still enforce deny_unknown_fields.
    let strict_actor = serde_json::from_value::<GitLabActor>(user_basic(10, "alice", "Alice"));
    assert!(strict_actor.is_err());
}

// ---- 325-12 & 325-37: MR head/push timing, server /versions + /notes, overwritten rules, counts ----

#[test]
fn correlate_mr_evidence_uses_server_versions_and_system_notes() {
    let versions = vec![
        GitLabMrVersion {
            id: 1,
            head_commit_sha: Some("v1sha".to_owned()),
            created_at: ts("2026-12-01T08:00:00Z"),
        },
        GitLabMrVersion {
            id: 2,
            head_commit_sha: Some("v2sha".to_owned()),
            created_at: ts("2026-12-01T10:00:00Z"),
        },
    ];

    // 1. CE/Free: /approvals omits approved_at; system note provides server-recorded approval
    //    time after v2 push -> correlates to v2sha.
    let approvals = GitLabMrApprovals {
        approvals_required: Some(1),
        approvals_left: Some(0),
        approved_by: vec![GitLabMrApprovalEntry {
            user: actor(20, "bob", "Bob"),
            approved_at: None,
        }],
        merge_request_approvers_available: None,
        multiple_approval_rules_available: None,
    };
    let notes = vec![GitLabMrNote {
        id: 10,
        body: "approved this merge request".to_owned(),
        author: Some(actor(20, "bob", "Bob")),
        created_at: ts("2026-12-01T11:00:00Z"),
        system: true,
    }];
    let correlated = rules::correlate_mr_evidence(Some(&approvals), &versions, &notes);
    assert_eq!(correlated.latest_version_head_sha.as_deref(), Some("v2sha"));
    assert_eq!(
        correlated.latest_version_created_at,
        Some(ts("2026-12-01T10:00:00Z"))
    );
    assert_eq!(
        correlated.approvers[0].approved_at,
        Some(ts("2026-12-01T11:00:00Z"))
    );
    assert_eq!(
        correlated.approvers[0].approved_commit_sha.as_deref(),
        Some("v2sha")
    );
    assert!(!correlated.saw_dismissed_or_reset_note);

    // 2. Approval at 09:00 before v2 push at 10:00 correlates to v1sha (stale!).
    let stale_notes = vec![GitLabMrNote {
        id: 11,
        body: "approved this merge request".to_owned(),
        author: Some(actor(20, "bob", "Bob")),
        created_at: ts("2026-12-01T09:00:00Z"),
        system: true,
    }];
    let stale = rules::correlate_mr_evidence(Some(&approvals), &versions, &stale_notes);
    assert_eq!(
        stale.approvers[0].approved_commit_sha.as_deref(),
        Some("v1sha")
    );

    // 3. Subsequent unapprove / reset system note clears note timestamp and sets flag.
    let reset_notes = vec![
        GitLabMrNote {
            id: 12,
            body: "approved this merge request".to_owned(),
            author: Some(actor(20, "bob", "Bob")),
            created_at: ts("2026-12-01T09:00:00Z"),
            system: true,
        },
        GitLabMrNote {
            id: 13,
            body: "reset approvals from this merge request by pushing to the branch".to_owned(),
            author: Some(actor(10, "alice", "Alice")),
            created_at: ts("2026-12-01T10:00:01Z"),
            system: true,
        },
    ];
    let reset = rules::correlate_mr_evidence(Some(&approvals), &versions, &reset_notes);
    assert!(reset.saw_dismissed_or_reset_note);
    assert_eq!(reset.approvers[0].approved_at, None);
}

#[test]
fn merged_mr_independent_approval_on_head_passes_and_replays_deterministically() {
    let reading = base_window(vec![base_mr()]);
    let settings = Settings::defaults(&MERGED_MR_PARAMETERS);
    let result = rules::evaluate_merged_mr_approved(&reading, settings);

    let bundle = assert_replays(&result, Outcome::Passed);
    assert_eq!(
        result.collection().coverage.state(),
        CoverageState::Complete
    );
    assert_eq!(result.collection().rule.id, MERGED_MR_APPROVED.id);

    let record_json = serde_json::to_string(&bundle.record).unwrap();
    for expected in [
        "101",
        "17",
        "alice",
        "bob",
        "abc123head",
        "merge999sha",
        "2026-12-01T12:00:00Z",
        "2026-12-01T13:00:00Z",
    ] {
        assert!(
            record_json.contains(expected),
            "receipt missing expected field {expected}: {record_json}"
        );
    }

    let mut tampered = bundle;
    tampered.record["outcome"] = json!("failed");
    assert!(tampered.replay_judged(RULES, &JUDGES).is_err());
}

#[test]
fn merged_mr_self_stale_post_merge_reset_and_missing_timestamp_verdicts() {
    let defaults = Settings::defaults(&MERGED_MR_PARAMETERS);

    // Self-approval -> Failed.
    let mut self_mr = base_mr();
    self_mr.approvers = vec![MrApprovalReceipt {
        user: actor(10, "alice", "Alice Author"),
        approved_at: Some(ts("2026-12-01T11:00:00Z")),
        approved_commit_sha: Some("abc123head".to_owned()),
    }];
    let res_self =
        rules::evaluate_merged_mr_approved(&base_window(vec![self_mr]), defaults.clone());
    assert_replays(&res_self, Outcome::Failed);
    assert!(
        res_self
            .observations()
            .iter()
            .any(|o| o.detail.contains("self-approval"))
    );

    // Approval before later server-side /versions push -> Failed.
    let mut stale_mr = base_mr();
    stale_mr.approvers[0].approved_at = Some(ts("2026-12-01T09:00:00Z"));
    stale_mr.approvers[0].approved_commit_sha = Some("older000sha".to_owned());
    stale_mr.latest_version_created_at = Some(ts("2026-12-01T10:00:00Z"));
    let res_stale =
        rules::evaluate_merged_mr_approved(&base_window(vec![stale_mr]), defaults.clone());
    assert_replays(&res_stale, Outcome::Failed);
    assert!(
        res_stale
            .observations()
            .iter()
            .any(|o| o.detail.contains("before a later push") || o.detail.contains("older commit"))
    );

    // 325-12: Post-merge approval (approved_at > merged_at) -> Failed.
    let mut post_merge_mr = base_mr();
    post_merge_mr.approvers[0].approved_at = Some(ts("2026-12-01T12:30:00Z"));
    let res_post =
        rules::evaluate_merged_mr_approved(&base_window(vec![post_merge_mr]), defaults.clone());
    assert_replays(&res_post, Outcome::Failed);
    assert!(
        res_post
            .observations()
            .iter()
            .any(|o| o.detail.contains("after merge"))
    );

    // 325-12: Missing approved_at NEVER passes retroactively (even with no other issues) ->
    // InsufficientEvidence.
    let mut missing_ts_mr = base_mr();
    missing_ts_mr.approvers[0].approved_at = None;
    missing_ts_mr.approvers[0].approved_commit_sha = None;
    let res_missing =
        rules::evaluate_merged_mr_approved(&base_window(vec![missing_ts_mr]), defaults.clone());
    assert_replays(&res_missing, Outcome::InsufficientEvidence);

    // Dismissed/reset system note with no active valid approval -> Failed.
    let mut reset_mr = base_mr();
    reset_mr.approvers.clear();
    reset_mr.saw_dismissed_or_reset_note = true;
    let res_reset = rules::evaluate_merged_mr_approved(&base_window(vec![reset_mr]), defaults);
    assert_replays(&res_reset, Outcome::Failed);
    assert!(
        res_reset
            .observations()
            .iter()
            .any(|o| o.detail.contains("dismissed or reset"))
    );
}

#[test]
fn approval_rules_overwritten_fails_even_with_valid_approvals_and_unverifiable_counts_return_insufficient()
 {
    let defaults = Settings::defaults(&MERGED_MR_PARAMETERS);

    // 325-37: approval_rules_overwritten == true MUST fail even when valid independent approval
    // exists (evaluated BEFORE passing!).
    let mut overwritten_mr = base_mr();
    overwritten_mr.approval_rules_overwritten = Some(true);
    let res_overwritten =
        rules::evaluate_merged_mr_approved(&base_window(vec![overwritten_mr]), defaults.clone());
    assert_replays(&res_overwritten, Outcome::Failed);
    assert!(
        res_overwritten
            .observations()
            .iter()
            .any(|o| o.detail.contains("overwritten"))
    );

    // 325-37: approval_state_error propagates into coverage & InsufficientEvidence.
    let mut state_err_mr = base_mr();
    state_err_mr.approval_rules_overwritten = None;
    state_err_mr.approval_state_error = Some(SourceError::Unavailable);
    let res_state_err =
        rules::evaluate_merged_mr_approved(&base_window(vec![state_err_mr]), defaults.clone());
    assert_replays(&res_state_err, Outcome::InsufficientEvidence);
    assert_eq!(
        res_state_err.collection().coverage.state(),
        CoverageState::Partial
    );

    // 325-37: required = 2 with 1 verifiable + 1 unverifiable independent approval ->
    // InsufficientEvidence (because verifiable + unverifiable >= required).
    let mut partial_verifiable = base_mr();
    partial_verifiable.approvals_required = Some(2);
    partial_verifiable.approvals_left = Some(0);
    partial_verifiable.approvers = vec![
        MrApprovalReceipt {
            user: actor(20, "bob", "Bob"),
            approved_at: Some(ts("2026-12-01T11:00:00Z")),
            approved_commit_sha: Some("abc123head".to_owned()),
        },
        MrApprovalReceipt {
            user: actor(30, "carol", "Carol"),
            approved_at: None,
            approved_commit_sha: None,
        },
    ];
    let res_unverifiable = rules::evaluate_merged_mr_approved(
        &base_window(vec![partial_verifiable.clone()]),
        defaults.clone(),
    );
    assert_replays(&res_unverifiable, Outcome::InsufficientEvidence);

    // If required = 3 while verifiable + unverifiable = 2 (< 3), still Failed (cannot reach 3).
    partial_verifiable.approvals_required = Some(3);
    let res_short =
        rules::evaluate_merged_mr_approved(&base_window(vec![partial_verifiable]), defaults);
    assert_replays(&res_short, Outcome::Failed);
}

#[test]
fn merged_mr_emergency_label_lifecycle_and_unset_settings() {
    let mut emergency_mr = base_mr();
    emergency_mr.approvers.clear();
    emergency_mr.approvals_left = Some(0);
    emergency_mr.labels = vec!["emergency".to_owned()];
    emergency_mr.merged_at = ts("2026-12-01T12:00:00Z");

    let emergency_settings = Settings::defaults(&MERGED_MR_PARAMETERS)
        .with(
            EMERGENCY_LABEL.key,
            SettingValue::Label {
                label: "emergency".to_owned(),
            },
        )
        .with(
            RETROSPECTIVE_APPROVAL_DAYS.key,
            SettingValue::Days { days: 2 },
        );

    // 1. Inside retro-approval window (1 day after merge, deadline is 2 days): NEVER a pass!
    let mut inside_window = base_window(vec![emergency_mr.clone()]);
    inside_window.finished_at = ts("2026-12-02T12:00:00Z");
    let res_inside = rules::evaluate_merged_mr_approved(&inside_window, emergency_settings.clone());
    assert_replays(&res_inside, Outcome::InsufficientEvidence);

    // 2. Past retro-approval window without retro approval -> Failed.
    let mut past_window = base_window(vec![emergency_mr.clone()]);
    past_window.finished_at = ts("2026-12-04T00:00:00Z");
    let res_past = rules::evaluate_merged_mr_approved(&past_window, emergency_settings.clone());
    assert_replays(&res_past, Outcome::Failed);

    // 3. Independent verified retrospective approval within window -> Passed.
    let mut with_retro = emergency_mr.clone();
    with_retro.retrospective_approval = Some(RetrospectiveApprovalReceipt {
        approver_member_id: "member-carol".to_owned(),
        approver_gitlab_username: Some("carol".to_owned()),
        approver_email: Some("carol@northwind.example".to_owned()),
        approved_at: ts("2026-12-02T10:00:00Z"),
        reason: "Reviewed incident fix post-deploy".to_owned(),
    });
    let mut reading_retro = base_window(vec![with_retro]);
    reading_retro.finished_at = ts("2026-12-04T00:00:00Z");
    let res_retro = rules::evaluate_merged_mr_approved(&reading_retro, emergency_settings.clone());
    assert_replays(&res_retro, Outcome::Passed);

    // 4. 325-48: Missing approver_gitlab_username -> InsufficientEvidence inside deadline,
    //    then MUST transition to Outcome::Failed once observed_at > deadline.
    let mut unverified_retro = emergency_mr.clone();
    unverified_retro.retrospective_approval = Some(RetrospectiveApprovalReceipt {
        approver_member_id: "member-carol".to_owned(),
        approver_gitlab_username: None,
        approver_email: Some("carol@northwind.example".to_owned()),
        approved_at: ts("2026-12-02T10:00:00Z"),
        reason: "Reviewed without GitLab username".to_owned(),
    });
    let mut reading_unverified_inside = base_window(vec![unverified_retro.clone()]);
    reading_unverified_inside.finished_at = ts("2026-12-02T12:00:00Z");
    let res_unverified_inside =
        rules::evaluate_merged_mr_approved(&reading_unverified_inside, emergency_settings.clone());
    assert_replays(&res_unverified_inside, Outcome::InsufficientEvidence);
    assert!(
        res_unverified_inside
            .observations()
            .iter()
            .any(|o| o.detail.contains("cannot be verified") && o.detail.contains("alice"))
    );

    let mut reading_unverified_past = base_window(vec![unverified_retro]);
    reading_unverified_past.finished_at = ts("2026-12-04T00:00:00Z");
    let res_unverified_past =
        rules::evaluate_merged_mr_approved(&reading_unverified_past, emergency_settings.clone());
    assert_replays(&res_unverified_past, Outcome::Failed);

    // 4b. 325-48: Malformed approver_gitlab_username in receipt is Unverifiable (never Independent):
    //     InsufficientEvidence inside deadline, Failed past deadline.
    let mut malformed_retro = emergency_mr.clone();
    malformed_retro.retrospective_approval = Some(RetrospectiveApprovalReceipt {
        approver_member_id: "member-carol".to_owned(),
        approver_gitlab_username: Some("-bad..user".to_owned()),
        approver_email: Some("carol@northwind.example".to_owned()),
        approved_at: ts("2026-12-02T10:00:00Z"),
        reason: "Malformed username in receipt".to_owned(),
    });
    let mut reading_malformed_inside = base_window(vec![malformed_retro.clone()]);
    reading_malformed_inside.finished_at = ts("2026-12-02T12:00:00Z");
    assert_replays(
        &rules::evaluate_merged_mr_approved(&reading_malformed_inside, emergency_settings.clone()),
        Outcome::InsufficientEvidence,
    );
    let mut reading_malformed_past = base_window(vec![malformed_retro]);
    reading_malformed_past.finished_at = ts("2026-12-04T00:00:00Z");
    assert_replays(
        &rules::evaluate_merged_mr_approved(&reading_malformed_past, emergency_settings.clone()),
        Outcome::Failed,
    );

    // 5. Self retrospective approval by author does NOT pass.
    let mut with_self_retro = emergency_mr.clone();
    with_self_retro.retrospective_approval = Some(RetrospectiveApprovalReceipt {
        approver_member_id: "member-alice".to_owned(),
        approver_gitlab_username: Some("alice".to_owned()),
        approver_email: None,
        approved_at: ts("2026-12-02T10:00:00Z"),
        reason: "Self-approved".to_owned(),
    });
    let mut reading_self_retro = base_window(vec![with_self_retro]);
    reading_self_retro.finished_at = ts("2026-12-04T00:00:00Z");
    let res_self_retro =
        rules::evaluate_merged_mr_approved(&reading_self_retro, emergency_settings.clone());
    assert_replays(&res_self_retro, Outcome::Failed);

    // 6. Pre-merge retrospective approval (approved_at < merged_at) is ignored and fails past deadline.
    let mut pre_merge_retro = emergency_mr.clone();
    pre_merge_retro.retrospective_approval = Some(RetrospectiveApprovalReceipt {
        approver_member_id: "member-carol".to_owned(),
        approver_gitlab_username: Some("carol".to_owned()),
        approver_email: None,
        approved_at: ts("2026-12-01T11:00:00Z"),
        reason: "Pre-merge timestamp".to_owned(),
    });
    let mut reading_pre = base_window(vec![pre_merge_retro]);
    reading_pre.finished_at = ts("2026-12-04T00:00:00Z");
    let res_pre = rules::evaluate_merged_mr_approved(&reading_pre, emergency_settings);
    assert_replays(&res_pre, Outcome::Failed);

    // 7. Unset retrospective_approval_days while emergency_label is set -> InsufficientEvidence.
    let missing_days = Settings::defaults(&MERGED_MR_PARAMETERS).with(
        EMERGENCY_LABEL.key,
        SettingValue::Label {
            label: "emergency".to_owned(),
        },
    );
    let missing_days_res =
        rules::evaluate_merged_mr_approved(&base_window(vec![emergency_mr.clone()]), missing_days);
    assert_replays(&missing_days_res, Outcome::InsufficientEvidence);
    assert_eq!(
        missing_days_res.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(
        missing_days_res.blocking_settings(),
        &[RETROSPECTIVE_APPROVAL_DAYS.key]
    );

    // 8. Unset emergency_label while retrospective_approval_days is set -> InsufficientEvidence.
    let missing_label = Settings::defaults(&MERGED_MR_PARAMETERS).with(
        RETROSPECTIVE_APPROVAL_DAYS.key,
        SettingValue::Days { days: 2 },
    );
    let missing_label_res =
        rules::evaluate_merged_mr_approved(&base_window(vec![emergency_mr]), missing_label);
    assert_replays(&missing_label_res, Outcome::InsufficientEvidence);
    assert_eq!(
        missing_label_res.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(
        missing_label_res.blocking_settings(),
        &[EMERGENCY_LABEL.key]
    );
}

#[test]
fn replay_rejects_inconsistent_counts_and_tampering() {
    let result = rules::evaluate_merged_mr_approved(
        &base_window(vec![base_mr()]),
        Settings::defaults(&MERGED_MR_PARAMETERS),
    );
    let bundle = assert_replays(&result, Outcome::Passed);

    let mut bad_count = bundle;
    bad_count.record["judged"]["totalMergeRequests"] = json!(99);
    assert!(bad_count.replay_judged(RULES, &JUDGES).is_err());
}

// ---- 325-14: Portable 64 KiB MAX_BYTES guaranteed across large populations ----

#[test]
fn large_population_exports_fit_portable_max_bytes_and_replay_all_four_rules() {
    let defaults = Settings::defaults(&MERGED_MR_PARAMETERS);

    // 300 passing merged MRs -> must fit <= 64 KiB and replay Passed.
    let many_passing: Vec<MrReceipt> = (1..=300)
        .map(|i| {
            let mut mr = base_mr();
            mr.mr_iid = i;
            mr.head_sha = Some(format!("{i:040x}"));
            mr.merge_commit_sha = Some(format!("{:040x}", i + 1000));
            mr.latest_version_head_sha = mr.head_sha.clone();
            mr.approvers[0].approved_commit_sha = mr.head_sha.clone();
            mr
        })
        .collect();
    let res_pass =
        rules::evaluate_merged_mr_approved(&base_window(many_passing.clone()), defaults.clone());
    assert_replays(&res_pass, Outcome::Passed);
    assert!(
        res_pass
            .observations()
            .iter()
            .any(|o| o.key == "mrs-not-listed"),
        "expected trimming observation when 300 MRs exceed 64 KiB"
    );

    // Mix of 298 passing + 1 failing + 1 insufficient -> Failed, fits <= 64 KiB, replays Failed.
    let mut mixed = many_passing;
    mixed[250].approvers = vec![MrApprovalReceipt {
        user: actor(10, "alice", "Alice Author"),
        approved_at: Some(ts("2026-12-01T11:00:00Z")),
        approved_commit_sha: mixed[250].head_sha.clone(),
    }];
    mixed[260].approvers[0].approved_at = None;
    mixed[260].approvers[0].approved_commit_sha = None;
    let res_mixed = rules::evaluate_merged_mr_approved(&base_window(mixed), defaults);
    assert_replays(&res_mixed, Outcome::Failed);

    // 300 approval rules with 100 eligible approvers each -> fits <= 64 KiB and replays cleanly.
    let many_rules: Vec<GitLabApprovalRule> = (1..=300)
        .map(|i| GitLabApprovalRule {
            id: i,
            name: format!("Production Reviewers Group Rule Number {i:04} With Descriptive Name"),
            rule_type: "regular".to_owned(),
            approvals_required: if i == 300 { 2 } else { 1 },
            applies_to_all_protected_branches: true,
            protected_branches: vec![GitLabProtectedBranchRef {
                name: "main".to_owned(),
            }],
            eligible_approver_ids: (1..=100).collect(),
            eligible_approvers: Vec::new(),
        })
        .collect();
    let rule_reading = ApprovalRuleReading {
        project_id: 101,
        project_path: "northwind/huge-monorepo".to_owned(),
        production_branch: Some("main".to_owned()),
        started_at: ts("2026-12-01T12:00:00Z"),
        finished_at: ts("2026-12-01T12:01:00Z"),
        project_error: None,
        protected_branches: Listing {
            items: vec![GitLabProtectedBranch {
                name: "main".to_owned(),
            }],
            error: None,
        },
        approval_rules: Listing {
            items: many_rules,
            error: None,
        },
        project_approvals_error: None,
        disable_overriding_approvers_per_merge_request: Some(true),
    };
    let rule_pass = rules::evaluate_approval_rule_on_production_branch(
        &rule_reading,
        required_approvals_settings(2, 5),
    );
    assert_replays(&rule_pass, Outcome::Passed);
    let rule_fail = rules::evaluate_approval_rule_on_production_branch(
        &rule_reading,
        required_approvals_settings(3, 5),
    );
    assert_replays(&rule_fail, Outcome::Failed);

    // Project approvals rules also fit <= 64 KiB and replay.
    let approvals_reading = ProjectApprovalsReading {
        project_id: 101,
        project_path: "northwind/huge-monorepo".to_owned(),
        started_at: ts("2026-12-01T12:00:00Z"),
        finished_at: ts("2026-12-01T12:01:00Z"),
        project_error: None,
        approvals: Ok(GitLabProjectApprovals {
            reset_approvals_on_push: true,
            selective_code_owner_removals: false,
            merge_requests_author_approval: false,
            merge_requests_disable_committers_approval: true,
            disable_overriding_approvers_per_merge_request: Some(true),
        }),
    };
    assert_replays(
        &rules::evaluate_author_and_committers_cannot_approve(&approvals_reading),
        Outcome::Passed,
    );
    assert_replays(
        &rules::evaluate_approvals_reset_on_push(&approvals_reading),
        Outcome::Passed,
    );
}

// ---- 325-29: Streaming body cap, mid-body deadline, sequential pagination, Link header ----

#[tokio::test]
async fn transport_enforces_streaming_body_cap_and_mid_body_deadline() {
    let token = AccessToken::parse("glpat-stream-test").unwrap();

    // 1. Chunked response exceeding 8 MiB (no Content-Length) -> ResponseTooLarge.
    let oversized = FakeRawHttpServer::start(RawStreamMode::ChunkedOversized {
        total_bytes: 9 * 1024 * 1024,
    })
    .await;
    let client_over = GitLabClient::connect_validated(&oversized.origin, None, false)
        .await
        .unwrap();
    assert_eq!(
        client_over.inspect_token(&token, None).await.unwrap_err(),
        SourceError::ResponseTooLarge
    );

    // 2. Response headers arrive immediately, body stalls mid-stream -> fails promptly under deadline.
    let stalled = FakeRawHttpServer::start(RawStreamMode::StalledBody {
        stall_duration: StdDuration::from_secs(3),
    })
    .await;
    let client_stalled = GitLabClient::connect_validated(&stalled.origin, None, false)
        .await
        .unwrap();
    let start = Instant::now();
    let deadline = start + StdDuration::from_millis(150);
    assert_eq!(
        client_stalled
            .inspect_token(&token, Some(deadline))
            .await
            .unwrap_err(),
        SourceError::Unavailable
    );
    assert!(
        start.elapsed() < StdDuration::from_secs(2),
        "stalled body download should abort promptly at remaining deadline"
    );
}

#[tokio::test]
async fn pagination_enforces_sequential_pages_and_same_origin_link_header() {
    let origin = "https://gitlab.example";

    // Sequential x-next-page ok; skipped (1 -> 3) or repeated (1 -> 1) -> Err(()).
    let mut ok_headers = HeaderMap::new();
    ok_headers.insert("x-next-page", HeaderValue::from_static("2"));
    assert_eq!(next_page_number(&ok_headers, origin, 1), Ok(Some(2)));

    let mut skipped_headers = HeaderMap::new();
    skipped_headers.insert("x-next-page", HeaderValue::from_static("3"));
    assert_eq!(next_page_number(&skipped_headers, origin, 1), Err(()));

    let mut cycle_headers = HeaderMap::new();
    cycle_headers.insert("x-next-page", HeaderValue::from_static("1"));
    assert_eq!(next_page_number(&cycle_headers, origin, 1), Err(()));

    // Same-origin Link header works when x-next-page is absent; cross-origin Link is rejected.
    let mut link_ok = HeaderMap::new();
    link_ok.insert(
        header::LINK,
        HeaderValue::from_static(
            "<https://gitlab.example/api/v4/projects?page=2&per_page=100>; rel=\"next\"",
        ),
    );
    assert_eq!(link_next_page(&link_ok, origin), Ok(Some(2)));
    assert_eq!(next_page_number(&link_ok, origin, 1), Ok(Some(2)));

    let mut link_cross_origin = HeaderMap::new();
    link_cross_origin.insert(
        header::LINK,
        HeaderValue::from_static(
            "<https://evil.example/api/v4/projects?page=2&per_page=100>; rel=\"next\"",
        ),
    );
    assert_eq!(link_next_page(&link_cross_origin, origin), Err(()));
    assert_eq!(next_page_number(&link_cross_origin, origin, 1), Err(()));

    // Conflicting x-next-page and Link headers -> Err(()).
    let mut conflict = HeaderMap::new();
    conflict.insert("x-next-page", HeaderValue::from_static("2"));
    conflict.insert(
        header::LINK,
        HeaderValue::from_static("<https://gitlab.example/api/v4/projects?page=3>; rel=\"next\""),
    );
    assert_eq!(next_page_number(&conflict, origin, 1), Err(()));

    // End-to-end Link header pagination against FakeGitLab.
    let fake = FakeGitLab::start("glpat-link-pages").await;
    let next_link = format!(
        "<{}/api/v4/projects?membership=true&per_page=100&page=2>; rel=\"next\"",
        fake.origin
    );
    fake.set(
        "/api/v4/projects?membership=true&per_page=100&page=1",
        FakePage::ok(json!([{
            "id": 101,
            "path_with_namespace": "corp/a",
            "default_branch": "main"
        }]))
        .header("link", &next_link),
    );
    fake.set(
        "/api/v4/projects?membership=true&per_page=100&page=2",
        FakePage::ok(json!([{
            "id": 102,
            "path_with_namespace": "corp/b",
            "default_branch": "main"
        }])),
    );
    let client = GitLabClient::connect_validated(&fake.origin, None, false)
        .await
        .unwrap();
    let token = AccessToken::parse("glpat-link-pages").unwrap();
    let listing = client.list_projects(&token, None).await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.items.len(), 2);

    // Cross-origin Link header -> PaginationGap, never follows foreign origin.
    fake.set(
        "/api/v4/projects?membership=true&per_page=100&page=1",
        FakePage::ok(json!([{
            "id": 101,
            "path_with_namespace": "corp/a",
            "default_branch": "main"
        }]))
        .header(
            "link",
            "<https://attacker.example/api/v4/projects?page=2>; rel=\"next\"",
        ),
    );
    let evil = client.list_projects(&token, None).await;
    assert_eq!(evil.error, Some(SourceError::PaginationGap));

    // Silent truncation (x-total-pages=3 with empty x-next-page) -> PaginationGap.
    fake.set(
        "/api/v4/projects?membership=true&per_page=100&page=1",
        FakePage::ok(json!([{
            "id": 101,
            "path_with_namespace": "corp/a",
            "default_branch": "main"
        }]))
        .header("x-next-page", "")
        .header("x-total-pages", "3"),
    );
    let truncated = client.list_projects(&token, None).await;
    assert_eq!(truncated.error, Some(SourceError::PaginationGap));
}

#[tokio::test]
async fn unfinished_pagination_reports_insufficient_evidence_and_never_passes() {
    let fake = FakeGitLab::start("glpat-test-pagination").await;
    fake.set(
        "/api/v4/projects/101/merge_requests?state=merged&target_branch=main&updated_after=2026-12-01T00%3A00%3A00%2B00%3A00&order_by=updated_at&sort=asc&per_page=100&page=1",
        FakePage::ok(json!([{
            "iid": 17,
            "target_branch": "main",
            "sha": "abc123head",
            "merge_commit_sha": "merge999sha",
            "merged_at": "2026-12-01T12:00:00Z",
            "author": user_basic(10, "alice", "Alice"),
            "merge_user": user_basic(20, "bob", "Bob"),
            "labels": []
        }]))
        .header("x-next-page", "2"),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests?state=merged&target_branch=main&updated_after=2026-12-01T00%3A00%3A00%2B00%3A00&order_by=updated_at&sort=asc&per_page=100&page=2",
        FakePage::status(StatusCode::INTERNAL_SERVER_ERROR, json!({"message": "500"})),
    );

    let client = GitLabClient::connect_validated(&fake.origin, None, false)
        .await
        .unwrap();
    let token = AccessToken::parse("glpat-test-pagination").unwrap();
    let listing = client
        .list_merged_merge_requests(&token, 101, "main", ts("2026-12-01T00:00:00Z"), None)
        .await;
    assert_eq!(listing.items.len(), 1);
    assert_eq!(listing.error, Some(SourceError::PaginationGap));

    let mut reading = base_window(vec![base_mr()]);
    reading.listing_error = listing.error;
    let result =
        rules::evaluate_merged_mr_approved(&reading, Settings::defaults(&MERGED_MR_PARAMETERS));
    assert_replays(&result, Outcome::InsufficientEvidence);
    assert_eq!(result.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        result.collection().coverage.reasons(),
        &[CoverageReason::PaginationGap]
    );
}

// ---- 325-22, 325-35, 325-36, 325-44: required_approvals, Free tier, protected_branches 403, PEM ----

#[tokio::test]
async fn approval_rule_unset_required_approvals_free_tier_grape_403_and_protected_branches_403() {
    let fake = FakeGitLab::start("glpat-test-free-tier").await;
    fake.set(
        "/api/v4/projects/101/protected_branches",
        FakePage::ok(json!([{"id": 1, "name": "release/*", "allow_force_push": false}])),
    );
    // 325-35: Standard bare Grape 403 on GitLab.com Free approval endpoints -> PlanUnavailable.
    fake.set(
        "/api/v4/projects/101/approval_rules",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );

    let client = GitLabClient::connect_validated(&fake.origin, None, false)
        .await
        .unwrap();
    let token = AccessToken::parse("glpat-test-free-tier").unwrap();
    let protected = client.project_protected_branches(&token, 101, None).await;
    let rules_listing = client.project_approval_rules(&token, 101, None).await;
    let approvals_res = client.project_approvals(&token, 101, None).await;
    assert_eq!(rules_listing.error, Some(SourceError::PlanUnavailable));
    assert_eq!(approvals_res, Err(SourceError::PlanUnavailable));

    // 325-35: /protected_branches 403 -> ScopeDenied (MissingPermission, Maintainer required),
    // NEVER ProjectUnreachable.
    fake.set(
        "/api/v4/projects/101/protected_branches",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );
    let protected_403 = client.project_protected_branches(&token, 101, None).await;
    assert_eq!(protected_403.error, Some(SourceError::ScopeDenied));

    let free_reading = ApprovalRuleReading {
        project_id: 101,
        project_path: "northwind/free-app".to_owned(),
        production_branch: Some("release/prod".to_owned()),
        started_at: ts("2026-12-01T12:00:00Z"),
        finished_at: ts("2026-12-01T12:01:00Z"),
        project_error: None,
        protected_branches: protected.clone(),
        approval_rules: rules_listing,
        project_approvals_error: approvals_res.err(),
        disable_overriding_approvers_per_merge_request: None,
    };
    let free_result = rules::evaluate_approval_rule_on_production_branch(
        &free_reading,
        required_approvals_settings(1, 5),
    );
    assert_replays(&free_result, Outcome::InsufficientEvidence);
    assert_eq!(
        free_result.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    assert!(
        free_result
            .observations()
            .iter()
            .any(|o| o.detail.contains(PLAN_UNAVAILABLE_DETAIL))
    );

    // Premium/Ultimate with qualifying wildcard protected branch rule.
    let premium_reading = ApprovalRuleReading {
        project_id: 101,
        project_path: "northwind/prod-app".to_owned(),
        production_branch: Some("release/prod".to_owned()),
        started_at: ts("2026-12-01T12:00:00Z"),
        finished_at: ts("2026-12-01T12:01:00Z"),
        project_error: None,
        protected_branches: protected.clone(),
        approval_rules: Listing {
            items: vec![GitLabApprovalRule {
                id: 5,
                name: "Production reviewers".to_owned(),
                rule_type: "regular".to_owned(),
                approvals_required: 2,
                applies_to_all_protected_branches: true,
                protected_branches: vec![GitLabProtectedBranchRef {
                    name: "release/*".to_owned(),
                }],
                eligible_approver_ids: vec![20, 30],
                eligible_approvers: Vec::new(),
            }],
            error: None,
        },
        project_approvals_error: None,
        disable_overriding_approvers_per_merge_request: Some(true),
    };

    // 325-22: Unset required_approvals MUST return InsufficientEvidence naming required_approvals.
    let unset_res = rules::evaluate_approval_rule_on_production_branch(
        &premium_reading,
        Settings::defaults(&APPROVAL_RULE_PARAMETERS),
    );
    assert_replays(&unset_res, Outcome::InsufficientEvidence);
    assert_eq!(
        unset_res.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(
        unset_res.blocking_settings(),
        &[REQUIRED_APPROVALS_RANGE.key]
    );
    assert!(
        unset_res
            .observations()
            .iter()
            .any(|o| o.detail.contains("required_approvals"))
    );

    // 325-22 & 325-44: Invalid bounds (0..=0, 0..=2, 1..=101) rejected by Parameter::accepts and
    // never pass rule evaluation.
    for bad in [
        SettingValue::Range { min: 0, max: 0 },
        SettingValue::Range { min: 0, max: 2 },
        SettingValue::Range { min: 1, max: 101 },
    ] {
        assert!(!REQUIRED_APPROVALS_RANGE.accepts(&bad));
        let res = rules::evaluate_approval_rule_on_production_branch(
            &premium_reading,
            Settings::defaults(&APPROVAL_RULE_PARAMETERS).with(REQUIRED_APPROVALS_RANGE.key, bad),
        );
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    }

    // Valid range 1..=100 passes when rule requires 2; stricter 3..=5 fails.
    assert!(REQUIRED_APPROVALS_RANGE.accepts(&SettingValue::Range { min: 1, max: 100 }));
    assert_replays(
        &rules::evaluate_approval_rule_on_production_branch(
            &premium_reading,
            required_approvals_settings(1, 100),
        ),
        Outcome::Passed,
    );
    assert_replays(
        &rules::evaluate_approval_rule_on_production_branch(
            &premium_reading,
            required_approvals_settings(3, 5),
        ),
        Outcome::Failed,
    );

    // 325-36: production_branch == None -> InsufficientEvidence naming unset production/default branch.
    let mut no_branch = premium_reading;
    no_branch.production_branch = None;
    let res_no_branch = rules::evaluate_approval_rule_on_production_branch(
        &no_branch,
        required_approvals_settings(1, 5),
    );
    assert_replays(&res_no_branch, Outcome::InsufficientEvidence);
    assert!(
        res_no_branch
            .observations()
            .iter()
            .any(|o| o.detail.contains("default_branch") || o.detail.contains("production"))
    );

    // Protected branches 403 -> CoverageReason::MissingPermission (even when /approvals succeeded).
    let mut reading_pb_403 = free_reading;
    reading_pb_403.protected_branches = protected_403;
    reading_pb_403.approval_rules = Listing {
        items: Vec::new(),
        error: None,
    };
    reading_pb_403.project_approvals_error = None;
    reading_pb_403.disable_overriding_approvers_per_merge_request = Some(true);
    let res_pb_403 = rules::evaluate_approval_rule_on_production_branch(
        &reading_pb_403,
        required_approvals_settings(1, 5),
    );
    assert_replays(&res_pb_403, Outcome::InsufficientEvidence);
    assert_eq!(
        res_pb_403.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
}

#[test]
fn author_committers_and_reset_on_push_rules_cover_pass_fail_and_free_tier() {
    let make_reading =
        |approvals: Result<GitLabProjectApprovals, SourceError>| ProjectApprovalsReading {
            project_id: 101,
            project_path: "northwind/api".to_owned(),
            started_at: ts("2026-12-01T12:00:00Z"),
            finished_at: ts("2026-12-01T12:01:00Z"),
            project_error: None,
            approvals,
        };

    let good = make_reading(Ok(GitLabProjectApprovals {
        reset_approvals_on_push: true,
        selective_code_owner_removals: false,
        merge_requests_author_approval: false,
        merge_requests_disable_committers_approval: true,
        disable_overriding_approvers_per_merge_request: Some(true),
    }));
    assert_replays(
        &rules::evaluate_author_and_committers_cannot_approve(&good),
        Outcome::Passed,
    );
    assert_replays(
        &rules::evaluate_approvals_reset_on_push(&good),
        Outcome::Passed,
    );

    let bad = make_reading(Ok(GitLabProjectApprovals {
        reset_approvals_on_push: false,
        selective_code_owner_removals: true,
        merge_requests_author_approval: true,
        merge_requests_disable_committers_approval: true,
        disable_overriding_approvers_per_merge_request: Some(true),
    }));
    assert_replays(
        &rules::evaluate_author_and_committers_cannot_approve(&bad),
        Outcome::Failed,
    );
    let r_reset_fail = rules::evaluate_approvals_reset_on_push(&bad);
    assert_replays(&r_reset_fail, Outcome::Failed);
    assert!(
        r_reset_fail
            .observations()
            .iter()
            .any(|o| o.detail.contains("selective_code_owner_removals"))
    );

    let committer_allowed = make_reading(Ok(GitLabProjectApprovals {
        reset_approvals_on_push: true,
        selective_code_owner_removals: false,
        merge_requests_author_approval: false,
        merge_requests_disable_committers_approval: false,
        disable_overriding_approvers_per_merge_request: Some(true),
    }));
    assert_replays(
        &rules::evaluate_author_and_committers_cannot_approve(&committer_allowed),
        Outcome::Failed,
    );

    let free = make_reading(Err(SourceError::PlanUnavailable));
    let r_author_free = rules::evaluate_author_and_committers_cannot_approve(&free);
    assert_replays(&r_author_free, Outcome::InsufficientEvidence);
    assert_eq!(
        r_author_free.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    assert!(
        r_author_free
            .observations()
            .iter()
            .any(|o| o.detail.contains(PLAN_UNAVAILABLE_DETAIL))
    );
    let r_reset_free = rules::evaluate_approvals_reset_on_push(&free);
    assert_replays(&r_reset_free, Outcome::InsufficientEvidence);
    assert_eq!(
        r_reset_free.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
}

// ---- 325-34 & 325-18: Token expiry warnings & health_change semantics ----

#[test]
fn token_expiry_warning_covers_threshold_and_next_due_without_changing_check_outcomes() {
    let now = ts("2026-12-01T12:00:00Z");
    let expires_in_3_days = Some(now + Duration::days(3));
    let expires_in_30_days = Some(now + Duration::days(30));

    // Inside warning threshold -> warning produced.
    let warning = rules::token_expiry_warning(expires_in_3_days, Some(14), None, now).unwrap();
    assert_eq!(warning.days_remaining, 3);
    assert_eq!(warning.warning_threshold_days, Some(14));
    assert!(!warning.expires_before_next_run);

    // Outside threshold and before next_due -> no warning.
    assert!(
        rules::token_expiry_warning(
            expires_in_30_days,
            Some(14),
            Some(now + Duration::days(1)),
            now,
        )
        .is_none()
    );

    // 325-34: Unset threshold STILL warns when expires_at <= next_due_at.
    let before_next =
        rules::token_expiry_warning(expires_in_3_days, None, Some(now + Duration::days(7)), now)
            .unwrap();
    assert!(before_next.expires_before_next_run);
    assert_eq!(before_next.warning_threshold_days, None);

    // Unset threshold and no upcoming run -> no warning.
    assert!(rules::token_expiry_warning(expires_in_3_days, None, None, now).is_none());

    // 325-18: Revoked always emits reason: None (even mid-run after earlier calls succeeded);
    // Free-tier PlanUnavailable stays Verified; active expiry warning degrades health with reason: None.
    let revoked = rules::health_change(Some(SourceError::Authentication), false);
    assert_eq!(revoked.state, HealthState::Revoked);
    assert_eq!(revoked.reason, None);

    let free_ok = rules::health_change(Some(SourceError::PlanUnavailable), false);
    assert_eq!(free_ok.state, HealthState::Verified);
    assert_eq!(free_ok.reason, None);

    let expiry_degraded = rules::health_change(None, true);
    assert_eq!(expiry_degraded.state, HealthState::Degraded);
    assert_eq!(expiry_degraded.reason, None);
}

#[tokio::test]
async fn project_scope_isolation_reads_project_a_and_reports_project_b_unreachable() {
    let fake = FakeGitLab::start("glpat-project-a-only").await;
    fake.restrict_to_projects(&[101]);
    fake.set(
        "/api/v4/projects/101",
        FakePage::ok(json!({
            "id": 101,
            "path_with_namespace": "corp/project-a",
            "default_branch": "main",
            "archived": false
        })),
    );
    fake.set(
        "/api/v4/projects/202",
        FakePage::ok(json!({
            "id": 202,
            "path_with_namespace": "corp/project-b",
            "default_branch": "main",
            "archived": false
        })),
    );

    let client = GitLabClient::connect_validated(&fake.origin, None, false)
        .await
        .unwrap();
    let token = AccessToken::parse("glpat-project-a-only").unwrap();

    let proj_a = client.get_project(&token, 101, None).await.unwrap();
    assert_eq!(proj_a.path_with_namespace, "corp/project-a");

    let proj_b_err = client.get_project(&token, 202, None).await.unwrap_err();
    assert_eq!(proj_b_err, SourceError::ProjectUnreachable);

    let mut reading_b = base_window(Vec::new());
    reading_b.project_id = 202;
    reading_b.project_path = "project/202".to_owned();
    reading_b.project_error = Some(proj_b_err);
    let result_b =
        rules::evaluate_merged_mr_approved(&reading_b, Settings::defaults(&MERGED_MR_PARAMETERS));
    assert_replays(&result_b, Outcome::InsufficientEvidence);
    assert!(
        result_b
            .observations()
            .iter()
            .any(|o| o.detail.contains("unreachable") && o.detail.contains("202"))
    );
}

#[tokio::test]
async fn self_managed_tls_rejects_untrusted_cert_and_trusts_private_ca_with_pem_headers() {
    let tls = FakeTlsGitLab::start("glpat-self-managed-tls").await;
    let token = AccessToken::parse("glpat-self-managed-tls").unwrap();

    // Without trusting the private CA, TLS verification is ON and MUST fail.
    let untrusted = GitLabClient::connect_validated(&tls.origin, None, false)
        .await
        .unwrap();
    assert_eq!(
        untrusted.inspect_token(&token, None).await.unwrap_err(),
        SourceError::Unavailable
    );

    // 325-44: PEM bundles with # comments, subject=/issuer= headers, and Bag Attributes parse
    // cleanly and succeed TLS verification end-to-end.
    let annotated_pem = format!(
        "# Corporate GitLab Private CA\n\
         subject=CN = Open Compliance GitLab Private Test CA\n\
         issuer=CN = Open Compliance GitLab Private Test CA\n\
         Bag Attributes\n\
             friendlyName: GitLab Internal Root\n\
         {}",
        tls.ca_cert_pem
    );
    assert_eq!(parse_ca_cert_pem(&annotated_pem).unwrap().len(), 1);
    assert_eq!(
        parse_ca_cert_pem("unexpected garbage before pem\n").unwrap_err(),
        ConfigError::InvalidCaCertificate
    );

    let trusted = GitLabClient::connect_validated(&tls.origin, Some(&annotated_pem), false)
        .await
        .unwrap();
    let meta = trusted.inspect_token(&token, None).await.unwrap();
    assert!(meta.has_only_read_api());
    let project = trusted.get_project(&token, 101, None).await.unwrap();
    assert_eq!(project.path_with_namespace, "corp/platform-api");

    assert_eq!(
        GitLabClient::connect_validated(&tls.origin, Some("not a pem cert"), false)
            .await
            .unwrap_err(),
        ConfigError::InvalidCaCertificate
    );
}

#[tokio::test]
async fn http_errors_distinguish_401_403_and_429_and_reject_write_scopes() {
    let fake = FakeGitLab::start("glpat-error-check").await;
    let client = GitLabClient::connect_validated(&fake.origin, None, false)
        .await
        .unwrap();
    let token = AccessToken::parse("glpat-error-check").unwrap();

    fake.force_response(
        StatusCode::UNAUTHORIZED,
        json!({"message": "401 Unauthorized - token expired"}),
    );
    assert_eq!(
        client.inspect_token(&token, None).await.unwrap_err(),
        SourceError::Authentication
    );

    fake.force_response(
        StatusCode::FORBIDDEN,
        json!({"error": "insufficient_scope"}),
    );
    assert_eq!(
        client.inspect_token(&token, None).await.unwrap_err(),
        SourceError::ScopeDenied
    );

    fake.force_response(
        StatusCode::TOO_MANY_REQUESTS,
        json!({"message": "Retry later"}),
    );
    assert_eq!(
        client.inspect_token(&token, None).await.unwrap_err(),
        SourceError::RateLimited
    );

    fake.clear_forced_response();
    fake.set_token_self(2, "overprivileged", &["api"], None, true, false);
    assert!(
        !client
            .inspect_token(&token, None)
            .await
            .unwrap()
            .has_only_read_api()
    );

    fake.set_token_self(
        3,
        "mixed-scopes",
        &["read_api", "write_repository"],
        None,
        true,
        false,
    );
    assert!(
        !client
            .inspect_token(&token, None)
            .await
            .unwrap()
            .has_only_read_api()
    );

    fake.set_token_self(4, "least-priv", &["read_api"], None, true, false);
    assert!(
        client
            .inspect_token(&token, None)
            .await
            .unwrap()
            .has_only_read_api()
    );
}

#[derive(Clone, Default)]
struct LogCapture(Arc<Mutex<Vec<u8>>>);

impl<'a> MakeWriter<'a> for LogCapture {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(self.0.clone())
    }
}

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn token_never_appears_in_debug_receipts_observations_or_logs() {
    let secret = "glpat-SYNTHETIC-SECRET-NEVER-LEAK-987654321";
    let token = AccessToken::parse(secret).unwrap();
    let seal = fixture_seal();
    let sealed = seal
        .seal("northwind", "https://gitlab.example", &token)
        .unwrap();
    assert!(!sealed.windows(secret.len()).any(|w| w == secret.as_bytes()));

    let token_file = write_token_file(secret);
    let config = Config::fixture("northwind", token_file.path().to_path_buf());
    let connect_req: ConnectRequest = serde_json::from_value(json!({
        "baseUrl": "https://gitlab.example",
        "caCertPem": "-----BEGIN CERTIFICATE-----\nsecret-ca\n-----END CERTIFICATE-----",
        "scheduleEnabled": false
    }))
    .unwrap();

    let logs = LogCapture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_ansi(false)
        .finish();

    async {
        tracing::info!(
            ?token,
            ?seal,
            ?config,
            ?connect_req,
            "testing gitlab redaction"
        );
    }
    .with_subscriber(subscriber)
    .await;

    let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(!logged.contains(secret));
    assert!(!logged.contains("secret-ca"));
    assert!(!format!("{token:?}").contains(secret));
    assert!(!format!("{seal:?}").contains(secret));
    assert!(!format!("{config:?}").contains(secret));
    assert!(!format!("{connect_req:?}").contains("secret-ca"));

    // Verify wipe_string zeroes heap bytes used by AccessToken::drop.
    let mut raw = secret.to_owned();
    secret_file::wipe_string(&mut raw);
    assert_eq!(raw.len(), secret.len());
    assert!(raw.bytes().all(|b| b == 0));
    assert!(!raw.contains(secret));

    let result = rules::evaluate_merged_mr_approved(
        &base_window(vec![base_mr()]),
        Settings::defaults(&MERGED_MR_PARAMETERS),
    );
    let exported = serde_json::to_string(&portable::export("northwind", &result).unwrap()).unwrap();
    assert!(!exported.contains(secret));
}

#[test]
fn branch_pattern_matches_exact_and_wildcards() {
    assert!(rules::branch_pattern_matches("main", "main"));
    assert!(!rules::branch_pattern_matches("main", "mainline"));
    assert!(rules::branch_pattern_matches("release/*", "release/1.0"));
    assert!(rules::branch_pattern_matches("*", "anything"));
    assert!(!rules::branch_pattern_matches("release/*", "main"));
}

#[test]
fn upstream_auth_and_scope_errors_map_to_conflict_not_oc_401_or_403() {
    for (error, code) in [
        (SourceError::Authentication, "gitlab_token_refused"),
        (SourceError::ScopeDenied, "gitlab_scope_denied"),
        (
            SourceError::ProjectUnreachable,
            "gitlab_project_unreachable",
        ),
        (SourceError::PlanUnavailable, "gitlab_plan_unavailable"),
    ] {
        let err = routes::map_source_error(error);
        assert_eq!(err.status(), StatusCode::CONFLICT);
        assert_eq!(err.code().as_str(), code);
    }
}

#[test]
fn approval_rule_catalog_covers_all_four_shipped_rules() {
    assert_eq!(RULES.len(), 4);
    assert_eq!(rules::CATALOG.len(), 4);
    assert_eq!(JUDGES.len(), 5);
    assert_eq!(V1_RULES.len(), 1);
    for (rule, entry) in RULES.iter().zip(rules::CATALOG.iter()) {
        assert_eq!(rule.id, entry.rule.id);
        assert!(entry.knows_version(rule.version));
    }
    assert_eq!(
        rules::CATALOG[1].versions[0].version,
        APPROVAL_RULE_ON_PRODUCTION_BRANCH.version
    );
    assert_eq!(
        rules::CATALOG[1].versions[1].version,
        APPROVAL_RULE_ON_PRODUCTION_BRANCH_V1.version
    );
    assert!(REQUIRED_APPROVALS_RANGE.default.is_none());
}

// ---- DB-backed integration tests ----

async fn db_pool_and_workspace(suffix: &str) -> (sqlx::PgPool, String, access::Member) {
    let pool = open_compliance_core::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
        &open_compliance_migrations::MIGRATOR,
    )
    .await;
    let unique = format!(
        "gitlab-test-{suffix}-{}",
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let workspace = unique.chars().take(60).collect::<String>();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member_id, role)
         VALUES ($1, 'op-1', 'operator')
         ON CONFLICT DO NOTHING",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let member = access::Member::new(&workspace, "op-1", access::Role::Operator, &[]);
    (pool, workspace, member)
}

async fn set_required_approvals(pool: &sqlx::PgPool, workspace: &str, min: u16, max: u16) {
    let mut tx = pool.begin().await.unwrap();
    let res = test_settings::change(
        &mut tx,
        workspace,
        APPROVAL_RULE_ON_PRODUCTION_BRANCH.id,
        &REQUIRED_APPROVALS_RANGE,
        SettingChange::Operator {
            value: SettingValue::Range { min, max },
        },
        "op-1",
    )
    .await
    .unwrap();
    assert!(res.is_ok(), "failed to save required_approvals: {res:?}");
    tx.commit().await.unwrap();
}

async fn claim_test_lease(pool: &sqlx::PgPool, workspace: &str) -> ClaimedLease {
    let (claim_fence, lease_until): (i64, DateTime<Utc>) = sqlx::query_as(
        "UPDATE gitlab_connections
         SET lease_until = statement_timestamp() + make_interval(secs => $2),
             claim_fence = claim_fence + 1,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1
         RETURNING claim_fence, lease_until",
    )
    .bind(workspace)
    .bind(f64::from(LEASE_SECONDS))
    .fetch_one(pool)
    .await
    .unwrap();
    ClaimedLease {
        claim_fence,
        lease_until,
    }
}

async fn setup_full_fake_gitlab(token_str: &str) -> FakeGitLab {
    let fake = FakeGitLab::start(token_str).await;
    fake.set(
        "/api/v4/projects",
        FakePage::ok(json!([{
            "id": 101,
            "path_with_namespace": "northwind/platform-api",
            "default_branch": "main",
            "archived": false
        }])),
    );
    fake.set(
        "/api/v4/projects/101",
        FakePage::ok(json!({
            "id": 101,
            "path_with_namespace": "northwind/platform-api",
            "default_branch": "main",
            "archived": false
        })),
    );
    fake.set(
        "/api/v4/projects/101/members/all",
        FakePage::ok(json!([
            user_basic(10, "alice", "Alice"),
            user_basic(20, "bob", "Bob"),
            user_basic(30, "carol", "Carol"),
            user_basic(40, "dave", "Dave"),
            user_basic(50, "elena", "Elena")
        ])),
    );
    fake.set(
        "/api/v4/projects/101/protected_branches",
        FakePage::ok(json!([{"id": 1, "name": "main", "allow_force_push": false}])),
    );
    fake.set(
        "/api/v4/projects/101/approval_rules",
        FakePage::ok(json!([{
            "id": 9,
            "name": "Production",
            "rule_type": "regular",
            "approvals_required": 1,
            "applies_to_all_protected_branches": true,
            "protected_branches": [{"id": 1, "name": "main"}],
            "eligible_approvers": [user_basic(20, "bob", "Bob")]
        }])),
    );
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::ok(json!({
            "reset_approvals_on_push": true,
            "selective_code_owner_removals": false,
            "merge_requests_author_approval": false,
            "merge_requests_disable_committers_approval": true,
            "disable_overriding_approvers_per_merge_request": true
        })),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([{
            "iid": 17,
            "target_branch": "main",
            "sha": "abc123head",
            "merge_commit_sha": "merge999sha",
            "merged_at": "2026-12-01T12:00:00Z",
            "author": user_basic(10, "alice", "Alice"),
            "merge_user": user_basic(20, "bob", "Bob"),
            "labels": []
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/approvals",
        FakePage::ok(json!({
            "approvals_required": 1,
            "approvals_left": 0,
            "approved_by": [{
                "user": user_basic(20, "bob", "Bob"),
                "approved_at": "2026-12-01T11:00:00Z"
            }],
            "merge_request_approvers_available": true,
            "multiple_approval_rules_available": true
        })),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/versions",
        FakePage::ok(json!([{
            "id": 55,
            "head_commit_sha": "abc123head",
            "created_at": "2026-12-01T10:00:00Z"
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/notes",
        FakePage::ok(json!([{
            "id": 77,
            "body": "approved this merge request",
            "author": user_basic(20, "bob", "Bob"),
            "created_at": "2026-12-01T11:00:00Z",
            "system": true
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/approval_state",
        FakePage::ok(json!({"approval_rules_overwritten": false})),
    );
    fake
}

#[allow(clippy::too_many_arguments)]
async fn connect_and_select_project(
    pool: &sqlx::PgPool,
    config: &Config,
    member: &access::Member,
    fake: &FakeGitLab,
    token_str: &str,
    warning_days: Option<i32>,
    interval_hours: Option<i32>,
    schedule_enabled: bool,
) {
    let token = AccessToken::parse(token_str).unwrap();
    let client = GitLabClient::connect_validated(&fake.origin, None, false)
        .await
        .unwrap();
    let meta = client.inspect_token(&token, None).await.unwrap();
    let sealed = config
        .seal()
        .seal(&member.workspace_id, client.base_url(), &token)
        .unwrap();
    let live_proj = client.get_project(&token, 101, None).await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    store::save_connection(
        &mut tx,
        member,
        &ConnectInput {
            base_url: client.base_url(),
            ca_cert_pem: None,
            sealed_token: &sealed,
            token_metadata: &meta,
            token_expiry_warning_days: warning_days,
            interval_hours,
            schedule_enabled,
        },
    )
    .await
    .unwrap()
    .unwrap();
    store::decide_project(
        &mut tx,
        member,
        101,
        "selected",
        Some("main"),
        None,
        Ok(&live_proj),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_window_rerun_reuses_mr_check_while_refreshing_as_of_project_config_checks() {
    let (pool, workspace, member) = db_pool_and_workspace("idempotent").await;
    let token_str = "glpat-db-idempotent";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        Some(14),
        Some(24),
        true,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    let window = ExplicitWindow {
        from: ts("2026-12-01T00:00:00Z"),
        until: ts("2026-12-02T00:00:00Z"),
    };

    let claim1 = claim_test_lease(&pool, &workspace).await;
    let first = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim1 },
        Some(window),
    )
    .await
    .unwrap();
    assert!(first.complete);
    assert_eq!(first.checks.len(), 4);
    assert!(first.checks.iter().all(|c| !c.reused_window));
    assert!(first.checks.iter().all(|c| c.outcome == "passed"));

    // Flip live project config before re-running the exact same MR window (325-13):
    // the MR window check MUST be reused without duplication, while the 3 as-of project config
    // checks MUST re-read and observe the flipped `reset_approvals_on_push = false`.
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::ok(json!({
            "reset_approvals_on_push": false,
            "selective_code_owner_removals": false,
            "merge_requests_author_approval": false,
            "merge_requests_disable_committers_approval": true,
            "disable_overriding_approvers_per_merge_request": true
        })),
    );
    let claim2 = claim_test_lease(&pool, &workspace).await;
    let second = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim2 },
        Some(window),
    )
    .await
    .unwrap();
    assert_eq!(second.checks.len(), 4);
    let mr_check = second
        .checks
        .iter()
        .find(|c| c.rule_id == MERGED_MR_APPROVED.id)
        .unwrap();
    assert!(mr_check.reused_window, "MR window check should be reused");
    let reset_check = second
        .checks
        .iter()
        .find(|c| c.rule_id == APPROVALS_RESET_ON_PUSH.id)
        .unwrap();
    assert!(
        !reset_check.reused_window,
        "as-of project config check must never be cached inside MR windows"
    );
    assert_eq!(reset_check.outcome, "failed");

    // Verify exactly 1 MR check exists in `checks` (no duplicate MR check on rerun).
    let mr_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM connector_check_records
         WHERE workspace_id = $1 AND rule_id = $2",
    )
    .bind(&workspace)
    .bind(MERGED_MR_APPROVED.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(mr_count, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_disconnect_stops_collection_wipes_token_records_not_configured_and_is_idempotent() {
    let (pool, workspace, member) = db_pool_and_workspace("disconnect").await;
    let token_str = "glpat-db-disconnect";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        None,
        Some(24),
        true,
    )
    .await;

    let mut tx = pool.begin().await.unwrap();
    connector_inventory::store::lock(
        &mut tx,
        &workspace,
        Provider::Gitlab,
        std::slice::from_ref(&fake.origin),
        "op-1",
    )
    .await
    .unwrap();
    assert!(
        routes::finish_disconnect(&mut tx, &workspace, "op-1", true)
            .await
            .unwrap()
    );
    // 325-38: Second disconnect when both connection and inventory are already disconnected
    // returns false and emits no duplicate event.
    assert!(
        !routes::finish_disconnect(&mut tx, &workspace, "op-1", false)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();

    // 325-2: Inventory-only disconnect (connection already disconnected, inventory connected)
    // still records HealthState::NotConfigured and "gitlab_disconnected".
    let mut tx2 = pool.begin().await.unwrap();
    connector_inventory::store::set_connected(&mut tx2, &workspace, Provider::Gitlab, true, "op-1")
        .await
        .unwrap();
    assert!(
        routes::finish_disconnect(&mut tx2, &workspace, "op-1", true)
            .await
            .unwrap()
    );
    tx2.commit().await.unwrap();

    let mut conn = pool.acquire().await.unwrap();
    let stored = store::connection(&mut conn, &workspace, false)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.sealed_token.is_none());
    assert!(stored.disconnected_at.is_some());
    assert!(!stored.schedule_enabled);

    // 325-38: HealthState::NotConfigured recorded on disconnect.
    let latest_health = health::latest(&mut conn, &workspace, Provider::Gitlab)
        .await
        .unwrap();
    assert_eq!(latest_health.state, HealthState::NotConfigured);
    assert_eq!(latest_health.reason, None);

    let event_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM access_events WHERE workspace_id = $1 AND kind = 'gitlab_disconnected'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    // Once for initial disconnect + once for inventory-only disconnect; skipped for idempotent second call.
    assert_eq!(event_count, 2);

    // 325-2: run_due_schedules skips disconnected connections.
    assert_eq!(store::run_due_schedules(&pool, &config).await.unwrap(), 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_target_switch_refused_while_connected_and_purges_stale_state_after_disconnect() {
    let (pool, workspace, member) = db_pool_and_workspace("target-switch").await;
    let token_str = "glpat-target-switch";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake_a = setup_full_fake_gitlab(token_str).await;
    let fake_b = setup_full_fake_gitlab(token_str).await;
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake_a,
        token_str,
        None,
        Some(24),
        false,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    // Run once on target A and record a retrospective approval so all child tables have rows.
    let claim = claim_test_lease(&pool, &workspace).await;
    let window = ExplicitWindow {
        from: ts("2026-12-01T00:00:00Z"),
        until: ts("2026-12-02T00:00:00Z"),
    };
    store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim },
        Some(window),
    )
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    store::record_retrospective_approval(&mut tx, &member, 101, 17, "carol", "Emergency fix")
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // 325-5: Switching base_url while connected MUST be refused naming both targets.
    let token = AccessToken::parse(token_str).unwrap();
    let client_b = GitLabClient::connect_validated(&fake_b.origin, None, false)
        .await
        .unwrap();
    let meta_b = client_b.inspect_token(&token, None).await.unwrap();
    let sealed_b = config
        .seal()
        .seal(&workspace, client_b.base_url(), &token)
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let conflict = store::save_connection(
        &mut tx,
        &member,
        &ConnectInput {
            base_url: client_b.base_url(),
            ca_cert_pem: None,
            sealed_token: &sealed_b,
            token_metadata: &meta_b,
            token_expiry_warning_days: None,
            interval_hours: Some(24),
            schedule_enabled: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        conflict,
        Err(TargetConflict {
            current_base_url: fake_a.origin.clone(),
            requested_base_url: fake_b.origin.clone(),
        })
    );

    // Disconnect then switch to target B: purges instance-bound tables while preserving historical
    // `checks` and `gitlab_runs`.
    assert!(
        store::disconnect_by_ids(&mut tx, &workspace, "op-1")
            .await
            .unwrap()
    );
    store::save_connection(
        &mut tx,
        &member,
        &ConnectInput {
            base_url: client_b.base_url(),
            ca_cert_pem: None,
            sealed_token: &sealed_b,
            token_metadata: &meta_b,
            token_expiry_warning_days: None,
            interval_hours: Some(24),
            schedule_enabled: false,
        },
    )
    .await
    .unwrap()
    .unwrap();
    tx.commit().await.unwrap();

    for table in [
        "gitlab_projects",
        "gitlab_collection_checkpoints",
        "gitlab_collection_windows",
        "gitlab_open_emergency_mrs",
        "gitlab_project_identities",
        "gitlab_observed_mrs",
        "gitlab_retrospective_approvals",
    ] {
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM {table} WHERE workspace_id = $1"
        )))
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 0, "target switch must purge {table}");
    }
    let checks_kept: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM checks WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let runs_kept: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM gitlab_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(checks_kept, 4, "historical checks must be preserved");
    assert_eq!(runs_kept, 1, "historical runs must be preserved");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_retrospective_approval_stamps_server_time_preserves_email_and_allows_replacement() {
    let (pool, workspace, member) = db_pool_and_workspace("retro").await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, contact_email)
         VALUES ($1, 'op-1', 'Carol Operator', 'carol@northwind.example')
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET contact_email = EXCLUDED.contact_email",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let before = Utc::now() - Duration::seconds(5);
    let mut tx = pool.begin().await.unwrap();
    let first = store::record_retrospective_approval(
        &mut tx,
        &member,
        101,
        17,
        "carol",
        "Verified production emergency hotfix",
    )
    .await
    .unwrap();
    assert_eq!(first.approver_gitlab_username.as_deref(), Some("carol"));
    assert_eq!(
        first.approver_email.as_deref(),
        Some("carol@northwind.example")
    );
    assert!(first.approved_at >= before);

    // 325-48: A recorded approval can be replaced by a later valid one; it never locks the record.
    let replaced = store::record_retrospective_approval(
        &mut tx,
        &member,
        101,
        17,
        "dave",
        "Replaced with second independent reviewer",
    )
    .await
    .unwrap();
    assert_eq!(replaced.approver_gitlab_username.as_deref(), Some("dave"));
    assert_eq!(replaced.reason, "Replaced with second independent reviewer");
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_429_and_401_stop_immediately_reflect_in_completeness_and_revoked_has_no_reason() {
    let (pool, workspace, member) = db_pool_and_workspace("errors").await;
    let token_str = "glpat-db-errors";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        None,
        Some(24),
        false,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    let window = ExplicitWindow {
        from: ts("2026-12-01T00:00:00Z"),
        until: ts("2026-12-02T00:00:00Z"),
    };

    // 1. 325-13: merge_requests returns [] while /approval_rules returns 429 -> run.complete == false,
    //    health Degraded(RateLimit), top_error preserved.
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([])),
    );
    fake.set(
        "/api/v4/projects/101/approval_rules",
        FakePage::status(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"message": "Retry later"}),
        ),
    );
    let claim1 = claim_test_lease(&pool, &workspace).await;
    let run_429 = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim1 },
        Some(window),
    )
    .await
    .unwrap();
    assert!(
        !run_429.complete,
        "429 on approval_rules must mark run incomplete"
    );
    assert!(
        run_429
            .failure
            .as_deref()
            .is_some_and(|msg| msg.contains("rate limited"))
    );
    let mut conn = pool.acquire().await.unwrap();
    let h_429 = health::latest(&mut conn, &workspace, Provider::Gitlab)
        .await
        .unwrap();
    assert_eq!(h_429.state, HealthState::Degraded);
    assert_eq!(h_429.reason, Some(CoverageReason::RateLimit));

    // 2. 325-13 & 325-18: inspect_token returning 401 stops immediately with 0 project calls
    //    and records HealthState::Revoked with reason: None.
    fake.reset_hits();
    fake.force_response(
        StatusCode::UNAUTHORIZED,
        json!({"message": "401 Unauthorized"}),
    );
    let claim2 = claim_test_lease(&pool, &workspace).await;
    let run_401 = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim2 },
        Some(window),
    )
    .await
    .unwrap();
    assert!(!run_401.complete);
    assert_eq!(
        fake.hits_with_prefix("/api/v4/projects/"),
        0,
        "401 on inspect_token must stop immediately before querying projects"
    );
    let h_401 = health::latest(&mut conn, &workspace, Provider::Gitlab)
        .await
        .unwrap();
    assert_eq!(h_401.state, HealthState::Revoked);
    assert_eq!(h_401.reason, None);

    // 3. 325-18: Mid-run 401 (inspect_token succeeds, then project call returns 401) ALSO records
    //    HealthState::Revoked with reason: None.
    fake.clear_forced_response();
    fake.set(
        "/api/v4/projects/101",
        FakePage::status(
            StatusCode::UNAUTHORIZED,
            json!({"message": "401 Unauthorized"}),
        ),
    );
    let claim_mid_401 = claim_test_lease(&pool, &workspace).await;
    let run_mid_401 = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled {
            claim: claim_mid_401,
        },
        Some(window),
    )
    .await
    .unwrap();
    assert!(!run_mid_401.complete);
    let h_mid_401 = health::latest(&mut conn, &workspace, Provider::Gitlab)
        .await
        .unwrap();
    assert_eq!(h_mid_401.state, HealthState::Revoked);
    assert_eq!(h_mid_401.reason, None);

    // 4. 325-13: inspect_token returning 429 also stops immediately with 0 project calls.
    fake.reset_hits();
    fake.force_response(
        StatusCode::TOO_MANY_REQUESTS,
        json!({"message": "Too many requests"}),
    );
    let claim3 = claim_test_lease(&pool, &workspace).await;
    let run_tok_429 = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim3 },
        Some(window),
    )
    .await
    .unwrap();
    assert!(!run_tok_429.complete);
    assert_eq!(fake.hits_with_prefix("/api/v4/projects/"), 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_open_emergency_mr_advances_checkpoint_and_null_default_branch_skips_mr_query() {
    let (pool, workspace, member) = db_pool_and_workspace("emergency-null").await;
    let token_str = "glpat-db-emg";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        None,
        Some(24),
        false,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    // Configure emergency_label + retrospective_approval_days = 7 and place an unapproved emergency
    // MR merged 1 hour ago (still inside the 7-day retro window -> InsufficientEvidence).
    let mut tx = pool.begin().await.unwrap();
    test_settings::change(
        &mut tx,
        &workspace,
        MERGED_MR_APPROVED.id,
        &EMERGENCY_LABEL,
        SettingChange::Operator {
            value: SettingValue::Label {
                label: "emergency".to_owned(),
            },
        },
        "op-1",
    )
    .await
    .unwrap()
    .unwrap();
    test_settings::change(
        &mut tx,
        &workspace,
        MERGED_MR_APPROVED.id,
        &RETROSPECTIVE_APPROVAL_DAYS,
        SettingChange::Operator {
            value: SettingValue::Days { days: 7 },
        },
        "op-1",
    )
    .await
    .unwrap()
    .unwrap();
    tx.commit().await.unwrap();

    let now = Utc::now();
    let window_from = now - Duration::hours(2);
    let window_until = now - Duration::minutes(5);
    let merged_at = now - Duration::hours(1);
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([{
            "iid": 29,
            "target_branch": "main",
            "sha": "emghead",
            "merge_commit_sha": "emgmerge",
            "merged_at": merged_at.to_rfc3339(),
            "author": user_basic(10, "alice", "Alice"),
            "merge_user": user_basic(10, "alice", "Alice"),
            "labels": ["emergency"]
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/29/approvals",
        FakePage::ok(json!({
            "approvals_required": 1,
            "approvals_left": 1,
            "approved_by": []
        })),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/29/versions",
        FakePage::ok(json!([{
            "id": 1,
            "head_commit_sha": "emghead",
            "created_at": (merged_at - Duration::minutes(10)).to_rfc3339()
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/29/notes",
        FakePage::ok(json!([])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/29/approval_state",
        FakePage::ok(json!({"approval_rules_overwritten": false})),
    );

    // 325-47 / 325-64: Completely read window with open emergency MR returns InsufficientEvidence
    // on the MR check, persists MR !29 in `gitlab_open_emergency_mrs`, and advances the branch
    // checkpoint to `window_until` (relying on carry-forward instead of pinning the checkpoint).
    let claim1 = claim_test_lease(&pool, &workspace).await;
    let res = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim1 },
        Some(ExplicitWindow {
            from: window_from,
            until: window_until,
        }),
    )
    .await
    .unwrap();
    assert!(res.complete);
    let mr_chk = res
        .checks
        .iter()
        .find(|c| c.rule_id == MERGED_MR_APPROVED.id)
        .unwrap();
    assert_eq!(mr_chk.outcome, "insufficient_evidence");
    let checkpoint: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT checkpoint FROM gitlab_collection_checkpoints
         WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_optional(&pool)
    .await
    .unwrap()
    .flatten();
    assert_eq!(
        checkpoint,
        Some(window_until.trunc_subsecs(6)),
        "325-64: checkpoint must advance past persisted open emergency MR !29"
    );
    let open_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM gitlab_open_emergency_mrs
         WHERE workspace_id = $1 AND project_id = 101 AND merge_request_iid = 29",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(open_count, 1);

    // 325-36: Future windowUntil > now is rejected as InvalidWindow.
    let claim_fut = claim_test_lease(&pool, &workspace).await;
    let future_err = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim_fut },
        Some(ExplicitWindow {
            from: now - Duration::hours(1),
            until: now + Duration::hours(2),
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(future_err, RunError::InvalidWindow);

    // 325-36: Project with default_branch: null and unset production_branch makes 0 MR calls
    // and records InsufficientEvidence.
    sqlx::query(
        "UPDATE gitlab_projects SET production_branch = NULL, default_branch = NULL
         WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    fake.set(
        "/api/v4/projects/101",
        FakePage::ok(json!({
            "id": 101,
            "path_with_namespace": "northwind/empty-repo",
            "default_branch": null,
            "archived": false
        })),
    );
    fake.reset_hits();
    let claim_null = claim_test_lease(&pool, &workspace).await;
    let null_res = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim_null },
        Some(ExplicitWindow {
            from: window_from - Duration::hours(2),
            until: window_from,
        }),
    )
    .await
    .unwrap();
    assert_eq!(fake.hits("/api/v4/projects/101/merge_requests"), 0);
    assert_eq!(
        null_res
            .checks
            .iter()
            .find(|c| c.rule_id == MERGED_MR_APPROVED.id)
            .unwrap()
            .outcome,
        "insufficient_evidence"
    );
    assert_eq!(
        null_res
            .checks
            .iter()
            .find(|c| c.rule_id == APPROVAL_RULE_ON_PRODUCTION_BRANCH.id)
            .unwrap()
            .outcome,
        "insufficient_evidence"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_token_expiry_warning_records_degraded_health_and_schedule_preserves_threshold() {
    let (pool, workspace, member) = db_pool_and_workspace("expiry-health").await;
    let token_str = "glpat-db-expiring";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    let soon = (Utc::now() + Duration::days(2))
        .format("%Y-%m-%d")
        .to_string();
    fake.set_token_self(5, "expiring-soon", &["read_api"], Some(&soon), true, false);
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        Some(14),
        Some(24),
        true,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    // Collection run succeeds with passed checks AND records Degraded (reason: None) for expiry.
    let claim = claim_test_lease(&pool, &workspace).await;
    let run = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim },
        Some(ExplicitWindow {
            from: ts("2026-12-01T00:00:00Z"),
            until: ts("2026-12-02T00:00:00Z"),
        }),
    )
    .await
    .unwrap();
    assert!(run.complete);
    assert!(run.checks.iter().all(|c| c.outcome == "passed"));
    assert!(run.token_expiry_warning.is_some());

    let mut conn = pool.acquire().await.unwrap();
    let latest_health = health::latest(&mut conn, &workspace, Provider::Gitlab)
        .await
        .unwrap();
    assert_eq!(latest_health.state, HealthState::Degraded);
    assert_eq!(latest_health.reason, None);

    // 325-34: configure_schedule with None preserves existing token_expiry_warning_days (Some(14)).
    let mut tx = pool.begin().await.unwrap();
    assert!(
        store::configure_schedule(&mut tx, &member, Some(168), true, None)
            .await
            .unwrap()
    );
    let after_keep = store::connection(&mut tx, &workspace, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_keep.token_expiry_warning_days, Some(14));

    // Passing Some(None) clears token_expiry_warning_days, yet expires_at <= next_due_at (168h = 7d
    // > 2d remaining) STILL keeps health Degraded!
    assert!(
        store::configure_schedule(&mut tx, &member, Some(168), true, Some(None))
            .await
            .unwrap()
    );
    let after_clear = store::connection(&mut tx, &workspace, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_clear.token_expiry_warning_days, None);
    let health_next_due = health::latest(&mut tx, &workspace, Provider::Gitlab)
        .await
        .unwrap();
    assert_eq!(health_next_due.state, HealthState::Degraded);
    assert_eq!(health_next_due.reason, None);
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_run_due_schedules_claims_skips_inventory_disconnected_preserves_other_lease_and_splits_catch_up()
 {
    let (pool, workspace, member) = db_pool_and_workspace("scheduler").await;
    let token_str = "glpat-db-sched";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([])),
    );
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        None,
        Some(24),
        true,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    // 325-39: Place checkpoint 60h behind now with 24h interval and due next_due_at ->
    // `run_due_schedules` splits catch-up into 3 bounded windows (24h + 24h + ~12h)!
    let start_cp = Utc::now() - Duration::hours(60);
    sqlx::query(
        "INSERT INTO gitlab_collection_checkpoints (workspace_id, project_id, production_branch, checkpoint)
         VALUES ($1, 101, 'main', $2)
         ON CONFLICT (workspace_id, project_id) DO UPDATE
             SET production_branch = EXCLUDED.production_branch,
                 checkpoint = EXCLUDED.checkpoint",
    )
    .bind(&workspace)
    .bind(start_cp)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE gitlab_connections SET next_due_at = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let ran = store::run_due_schedules(&pool, &config).await.unwrap();
    assert_eq!(ran, 1);

    let window_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM gitlab_collection_windows
         WHERE workspace_id = $1 AND project_id = 101 AND complete = true",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        window_count, 3,
        "60h catch-up with 24h interval must split into 3 bounded windows (24h + 24h + ~12h)"
    );

    let mut conn = pool.acquire().await.unwrap();
    let after = store::connection(&mut conn, &workspace, false)
        .await
        .unwrap()
        .unwrap();
    assert!(
        after.lease_until.is_none(),
        "completed run must release its lease"
    );

    // 325-39: Stale claim_fence cannot clobber an active worker's lease.
    let active_lease = claim_test_lease(&pool, &workspace).await;
    let stale_lease = ClaimedLease {
        claim_fence: active_lease.claim_fence - 1,
        lease_until: active_lease.lease_until,
    };
    let stale_err = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: stale_lease },
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(stale_err, RunError::NotConnected);
    let still_held = store::connection(&mut conn, &workspace, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still_held.lease_until, Some(active_lease.lease_until));

    // 325-2 & 325-39: Inventory-disconnected connection is skipped by run_due_schedules even when
    // gitlab_connections itself looks due and unleased.
    sqlx::query(
        "UPDATE gitlab_connections
         SET lease_until = NULL, next_due_at = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    connector_inventory::store::lock(
        &mut tx,
        &workspace,
        Provider::Gitlab,
        std::slice::from_ref(&fake.origin),
        "op-1",
    )
    .await
    .unwrap();
    connector_inventory::store::set_connected(&mut tx, &workspace, Provider::Gitlab, false, "op-1")
        .await
        .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(
        store::run_due_schedules(&pool, &config).await.unwrap(),
        0,
        "run_due_schedules must skip inventory-disconnected rows"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_project_scope_isolation_and_vendor_parameter_bounds() {
    let (pool, workspace, member) = db_pool_and_workspace("scope-iso").await;
    let token_str = "glpat-db-project-a-only";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    fake.restrict_to_projects(&[101]);

    // 325-22 & 325-44: Verify test_settings refuses out-of-vendor-range required_approvals (0 and >100).
    let mut tx = pool.begin().await.unwrap();
    for bad in [
        SettingValue::Range { min: 0, max: 0 },
        SettingValue::Range { min: 0, max: 1 },
        SettingValue::Range { min: 1, max: 101 },
    ] {
        let refusal = test_settings::change(
            &mut tx,
            &workspace,
            APPROVAL_RULE_ON_PRODUCTION_BRANCH.id,
            &REQUIRED_APPROVALS_RANGE,
            SettingChange::Operator { value: bad },
            "op-1",
        )
        .await
        .unwrap();
        assert_eq!(
            refusal,
            Err(Refusal::OutOfVendorRange("invalid_required_approvals"))
        );
    }
    tx.commit().await.unwrap();
    set_required_approvals(&pool, &workspace, 1, 100).await;

    let token = AccessToken::parse(token_str).unwrap();
    let client = GitLabClient::connect_validated(&fake.origin, None, false)
        .await
        .unwrap();
    let meta = client.inspect_token(&token, None).await.unwrap();
    let sealed = config
        .seal()
        .seal(&workspace, client.base_url(), &token)
        .unwrap();
    let probe_a = client.get_project(&token, 101, None).await;
    let probe_b = client.get_project(&token, 202, None).await;
    assert!(probe_a.is_ok());
    assert_eq!(probe_b, Err(SourceError::ProjectUnreachable));

    let mut tx = pool.begin().await.unwrap();
    store::save_connection(
        &mut tx,
        &member,
        &ConnectInput {
            base_url: client.base_url(),
            ca_cert_pem: None,
            sealed_token: &sealed,
            token_metadata: &meta,
            token_expiry_warning_days: None,
            interval_hours: Some(24),
            schedule_enabled: false,
        },
    )
    .await
    .unwrap()
    .unwrap();
    let saved_a = store::decide_project(
        &mut tx,
        &member,
        101,
        "selected",
        Some("main"),
        None,
        probe_a.as_ref().map_err(|e| *e),
    )
    .await
    .unwrap();
    let saved_b = store::decide_project(
        &mut tx,
        &member,
        202,
        "selected",
        Some("main"),
        None,
        probe_b.as_ref().map_err(|e| *e),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(saved_a.accessible);
    assert!(!saved_b.accessible);

    let window = ExplicitWindow {
        from: ts("2026-12-01T00:00:00Z"),
        until: ts("2026-12-02T00:00:00Z"),
    };
    let claim = claim_test_lease(&pool, &workspace).await;
    let summary = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim },
        Some(window),
    )
    .await
    .unwrap();
    let checks_a: Vec<_> = summary
        .checks
        .iter()
        .filter(|c| c.project_id == 101)
        .collect();
    let checks_b: Vec<_> = summary
        .checks
        .iter()
        .filter(|c| c.project_id == 202)
        .collect();
    assert_eq!(checks_a.len(), 4);
    assert!(checks_a.iter().all(|c| c.outcome == "passed"));
    assert_eq!(checks_b.len(), 4);
    assert!(
        checks_b
            .iter()
            .all(|c| c.outcome == "insufficient_evidence")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_free_tier_bare_403_keeps_run_complete_and_healthy_while_premium_flag_refines_to_scope_denied()
 {
    let (pool, workspace, member) = db_pool_and_workspace("free-tier-db").await;
    let token_str = "glpat-db-free-tier";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        None,
        Some(24),
        false,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    // 1. Free-tier project: MR /approvals reports merge_request_approvers_available = false,
    //    /approvals and /approval_rules return bare Grape 403 {"message":"403 Forbidden"}.
    fake.set(
        "/api/v4/projects/101/merge_requests/17/approvals",
        FakePage::ok(json!({
            "approvals_required": 0,
            "approvals_left": 0,
            "approved_by": [{
                "user": user_basic(20, "bob", "Bob"),
                "approved_at": "2026-12-01T11:00:00Z"
            }],
            "merge_request_approvers_available": false,
            "multiple_approval_rules_available": false
        })),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/approval_state",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );
    fake.set(
        "/api/v4/projects/101/approval_rules",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );

    let window = ExplicitWindow {
        from: ts("2026-12-01T00:00:00Z"),
        until: ts("2026-12-02T00:00:00Z"),
    };
    let claim1 = claim_test_lease(&pool, &workspace).await;
    let free_run = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim1 },
        Some(window),
    )
    .await
    .unwrap();
    assert!(
        free_run.complete,
        "Free-tier PlanUnavailable must not mark run incomplete"
    );
    assert_eq!(free_run.failure, None);
    let mut conn = pool.acquire().await.unwrap();
    let free_health = health::latest(&mut conn, &workspace, Provider::Gitlab)
        .await
        .unwrap();
    assert_eq!(free_health.state, HealthState::Verified);
    for rule_id in [
        APPROVAL_RULE_ON_PRODUCTION_BRANCH.id,
        AUTHOR_AND_COMMITTERS_CANNOT_APPROVE.id,
        APPROVALS_RESET_ON_PUSH.id,
    ] {
        let chk = free_run
            .checks
            .iter()
            .find(|c| c.rule_id == rule_id)
            .unwrap();
        assert_eq!(chk.outcome, "insufficient_evidence");
    }

    // 2. Premium project: MR /approvals reports merge_request_approvers_available = true while
    //    /approval_rules returns bare 403 -> refined to ScopeDenied (not PlanUnavailable),
    //    marking run incomplete and health Degraded(MissingPermission).
    fake.set(
        "/api/v4/projects/101/merge_requests/17/approvals",
        FakePage::ok(json!({
            "approvals_required": 1,
            "approvals_left": 0,
            "approved_by": [{
                "user": user_basic(20, "bob", "Bob"),
                "approved_at": "2026-12-01T11:00:00Z"
            }],
            "merge_request_approvers_available": true,
            "multiple_approval_rules_available": true
        })),
    );
    let window2 = ExplicitWindow {
        from: ts("2026-11-30T00:00:00Z"),
        until: ts("2026-12-01T13:00:00Z"),
    };
    let claim2 = claim_test_lease(&pool, &workspace).await;
    let perm_run = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim2 },
        Some(window2),
    )
    .await
    .unwrap();
    assert!(!perm_run.complete);
    let perm_health = health::latest(&mut conn, &workspace, Provider::Gitlab)
        .await
        .unwrap();
    assert_eq!(perm_health.state, HealthState::Degraded);
    assert_eq!(perm_health.reason, Some(CoverageReason::MissingPermission));
}

// ---- 325-50 (P1): Exact GitLab system-note matching, post-merge notes, selective resets ----

#[test]
fn correlate_mr_evidence_rejects_spoofed_system_notes_keeps_post_merge_and_handles_selective_resets()
 {
    let versions = vec![
        GitLabMrVersion {
            id: 1,
            head_commit_sha: Some("v1sha".to_owned()),
            created_at: ts("2026-12-01T08:00:00Z"),
        },
        GitLabMrVersion {
            id: 2,
            head_commit_sha: Some("v2sha".to_owned()),
            created_at: ts("2026-12-01T10:00:00Z"),
        },
    ];

    // 1. Spoofing via user-controlled text in `system: true` title-change and commit-push notes:
    //    Bob approved v1 at 09:00; Alice pushed v2 at 10:00; Bob edited MR title at 10:05 to
    //    include "approved this merge request" and pushed a commit mentioning "unapproved this
    //    merge request". Neither spoofed system note may forge a post-v2 approval or wipe Bob.
    let approvals_bob = GitLabMrApprovals {
        approvals_required: Some(1),
        approvals_left: Some(0),
        approved_by: vec![GitLabMrApprovalEntry {
            user: actor(20, "bob", "Bob"),
            approved_at: None,
        }],
        merge_request_approvers_available: Some(false),
        multiple_approval_rules_available: Some(false),
    };
    let spoofed_notes = vec![
        GitLabMrNote {
            id: 1,
            body: "approved this merge request".to_owned(),
            author: Some(actor(20, "bob", "Bob")),
            created_at: ts("2026-12-01T09:00:00Z"),
            system: true,
        },
        GitLabMrNote {
            id: 2,
            body: "changed title from **Fix** to **approved this merge request**".to_owned(),
            author: Some(actor(20, "bob", "Bob")),
            created_at: ts("2026-12-01T10:05:00Z"),
            system: true,
        },
        GitLabMrNote {
            id: 3,
            body: "added 1 commit\n\n- deadbeef - unapproved this merge request\n- cafebabe - approved this merge request"
                .to_owned(),
            author: Some(actor(20, "bob", "Bob")),
            created_at: ts("2026-12-01T10:10:00Z"),
            system: true,
        },
    ];
    let correlated = rules::correlate_mr_evidence(Some(&approvals_bob), &versions, &spoofed_notes);
    assert_eq!(
        correlated.approvers[0].approved_at,
        Some(ts("2026-12-01T09:00:00Z")),
        "spoofed title/commit system notes must never update approval timestamp"
    );
    assert_eq!(
        correlated.approvers[0].approved_commit_sha.as_deref(),
        Some("v1sha"),
        "stale v1 approval must remain correlated to v1sha, never forged onto v2sha"
    );
    assert!(!correlated.saw_dismissed_or_reset_note);

    // Feed into rule evaluator -> MUST fail as stale approval (not pass!).
    let mut stale_mr = base_mr();
    stale_mr.head_sha = Some("v2sha".to_owned());
    stale_mr.latest_version_head_sha = correlated.latest_version_head_sha.clone();
    stale_mr.latest_version_created_at = correlated.latest_version_created_at;
    stale_mr.approvers = correlated.approvers;
    stale_mr.saw_dismissed_or_reset_note = correlated.saw_dismissed_or_reset_note;
    let stale_res = rules::evaluate_merged_mr_approved(
        &base_window(vec![stale_mr]),
        Settings::defaults(&MERGED_MR_PARAMETERS),
    );
    assert_replays(&stale_res, Outcome::Failed);

    // 2. Post-merge approval system note on CE/Free (merged at 12:00, approved at 12:30):
    //    MUST NOT be dropped; evaluator MUST fail as post-merge approval (NOT InsufficientEvidence).
    let post_merge_notes = vec![GitLabMrNote {
        id: 4,
        body: "approved this merge request".to_owned(),
        author: Some(actor(20, "bob", "Bob")),
        created_at: ts("2026-12-01T12:30:00Z"),
        system: true,
    }];
    let post_corr =
        rules::correlate_mr_evidence(Some(&approvals_bob), &versions, &post_merge_notes);
    assert_eq!(
        post_corr.approvers[0].approved_at,
        Some(ts("2026-12-01T12:30:00Z")),
        "post-merge approval system note must be preserved for post-merge failure check"
    );
    let mut post_mr = base_mr();
    post_mr.head_sha = Some("v2sha".to_owned());
    post_mr.latest_version_head_sha = Some("v2sha".to_owned());
    post_mr.latest_version_created_at = Some(ts("2026-12-01T10:00:00Z"));
    post_mr.merged_at = ts("2026-12-01T12:00:00Z");
    post_mr.approvers = post_corr.approvers;
    let post_res = rules::evaluate_merged_mr_approved(
        &base_window(vec![post_mr]),
        Settings::defaults(&MERGED_MR_PARAMETERS),
    );
    assert_replays(&post_res, Outcome::Failed);
    assert!(
        post_res
            .observations()
            .iter()
            .any(|o| o.detail.contains("after merge")),
        "expected post-merge failure detail: {:?}",
        post_res.observations()
    );

    // 3. Selective Code Owner reset clears ONLY named `@carol`, preserving `@bob`'s approval.
    let approvals_both = GitLabMrApprovals {
        approvals_required: Some(1),
        approvals_left: Some(0),
        approved_by: vec![
            GitLabMrApprovalEntry {
                user: actor(20, "bob", "Bob"),
                approved_at: None,
            },
            GitLabMrApprovalEntry {
                user: actor(30, "carol", "Carol"),
                approved_at: None,
            },
        ],
        merge_request_approvers_available: Some(true),
        multiple_approval_rules_available: Some(true),
    };
    let selective_notes = vec![
        GitLabMrNote {
            id: 10,
            body: "approved this merge request".to_owned(),
            author: Some(actor(20, "bob", "Bob")),
            created_at: ts("2026-12-01T10:30:00Z"),
            system: true,
        },
        GitLabMrNote {
            id: 11,
            body: "approved this merge request".to_owned(),
            author: Some(actor(30, "carol", "Carol")),
            created_at: ts("2026-12-01T10:40:00Z"),
            system: true,
        },
        GitLabMrNote {
            id: 12,
            body: "reset approvals from @carol by pushing to the branch".to_owned(),
            author: Some(actor(10, "alice", "Alice")),
            created_at: ts("2026-12-01T10:50:00Z"),
            system: true,
        },
    ];
    let selective =
        rules::correlate_mr_evidence(Some(&approvals_both), &versions, &selective_notes);
    assert!(selective.saw_dismissed_or_reset_note);
    let bob_receipt = selective
        .approvers
        .iter()
        .find(|a| a.user.username == "bob")
        .unwrap();
    let carol_receipt = selective
        .approvers
        .iter()
        .find(|a| a.user.username == "carol")
        .unwrap();
    assert_eq!(
        bob_receipt.approved_at,
        Some(ts("2026-12-01T10:30:00Z")),
        "unaffected reviewer @bob must keep approval timestamp across selective reset of @carol"
    );
    assert_eq!(
        carol_receipt.approved_at, None,
        "targeted reviewer @carol must have approval timestamp cleared by selective reset"
    );
}

// ---- 325-61 (P2): SSRF 0.0.0.0/8, NAT64, SIIT, non-secure IMDS & DNS failure ----

#[tokio::test]
async fn ssrf_blocks_zero_net_nat64_siit_and_non_secure_imds() {
    for ip_str in [
        "0.0.0.0",
        "0.0.0.1",
        "0.255.255.255",
        "64:ff9b::169.254.169.254",
        "64:ff9b::127.0.0.1",
        "::ffff:0:169.254.169.254",
        "::ffff:169.254.169.254",
        "::ffff:0:127.0.0.1",
    ] {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(
            is_forbidden_production_ip(ip),
            "expected forbidden production IP for {ip_str}"
        );
        assert!(
            is_forbidden_non_loopback_ip(ip),
            "expected forbidden non-secure IP for {ip_str}"
        );
    }

    // Even when `secure == false`, IMDS, 0.0.0.0/8, link-local, NAT64, and SIIT stay blocked;
    // ONLY loopback fixtures are exempted.
    for blocked in [
        "https://169.254.169.254",
        "http://169.254.169.254",
        "https://0.0.0.0",
        "https://0.0.0.1",
        "https://[fe80::1]",
        "https://[64:ff9b::169.254.169.254]",
        "https://[::ffff:0:169.254.169.254]",
    ] {
        assert_eq!(
            normalize_base_url(blocked, false),
            Err(ConfigError::ForbiddenAddress),
            "secure=false must still block {blocked}"
        );
        assert_eq!(
            GitLabClient::connect_validated(blocked, None, false)
                .await
                .unwrap_err(),
            ConfigError::ForbiddenAddress,
            "connect_validated(secure=false) must block {blocked}"
        );
    }

    assert_eq!(
        normalize_base_url("http://127.0.0.1:8080/", false).as_deref(),
        Ok("http://127.0.0.1:8080")
    );
    assert_eq!(
        normalize_base_url("https://[::1]:8443/", false).as_deref(),
        Ok("https://[::1]:8443")
    );

    // Unresolvable hostname maps to ConfigError::DnsResolutionFailed (HTTP 502 on /connect).
    assert_eq!(
        GitLabClient::connect_validated("https://nonexistent.invalid", None, true)
            .await
            .unwrap_err(),
        ConfigError::DnsResolutionFailed
    );
}

// ---- 325-62 (P3): Empty author.username wire rejection & replay-safe fallback ----

#[tokio::test]
async fn empty_author_username_rejected_on_wire_and_safe_for_replay() {
    let fake = FakeGitLab::start("glpat-empty-author").await;
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([{
            "iid": 19,
            "target_branch": "main",
            "sha": "abc123",
            "merge_commit_sha": "def456",
            "merged_at": "2026-12-01T12:00:00Z",
            "author": user_basic(10, "   ", "Blank Username"),
            "merge_user": null,
            "labels": []
        }])),
    );
    let client = GitLabClient::connect_validated(&fake.origin, None, false)
        .await
        .unwrap();
    let token = AccessToken::parse("glpat-empty-author").unwrap();
    let listing = client
        .list_merged_merge_requests(&token, 101, "main", ts("2026-12-01T00:00:00Z"), None)
        .await;
    assert_eq!(listing.error, Some(SourceError::InvalidResponse));

    // Even if a stored receipt ever contains a blank `author.username`, evaluation returns
    // InsufficientEvidence and portable replay stays consistent (never breaks `consistent()`).
    let mut blank_mr = base_mr();
    blank_mr.author = actor(10, "   ", "Blank Username");
    let res = rules::evaluate_merged_mr_approved(
        &base_window(vec![blank_mr]),
        Settings::defaults(&MERGED_MR_PARAMETERS),
    );
    assert_replays(&res, Outcome::InsufficientEvidence);
}

// ---- 325-47 / 325-64: Multi-run open emergency MR carry-forward with checkpoint advancement ----

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_open_emergency_mr_carries_forward_advances_checkpoint_and_fails_past_deadline() {
    let (pool, workspace, member) = db_pool_and_workspace("emg-carry").await;
    let token_str = "glpat-db-emg-carry";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        None,
        Some(24),
        false,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    // Configure `retrospective_approval_days = 2` while leaving `emergency_label` UNSET:
    // an unapproved MR hits `InsufficientEmergencySettingUnset` (`insufficient_evidence`), MUST
    // hold checkpoint advancement, and MUST NOT bloat `gitlab_open_emergency_mrs` (0 rows).
    let mut tx = pool.begin().await.unwrap();
    test_settings::change(
        &mut tx,
        &workspace,
        MERGED_MR_APPROVED.id,
        &RETROSPECTIVE_APPROVAL_DAYS,
        SettingChange::Operator {
            value: SettingValue::Days { days: 2 },
        },
        "op-1",
    )
    .await
    .unwrap()
    .unwrap();
    tx.commit().await.unwrap();

    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([{
            "iid": 28,
            "target_branch": "main",
            "sha": "unset28head",
            "merge_commit_sha": "unset28merge",
            "merged_at": "2026-11-30T12:00:00Z",
            "author": user_basic(10, "alice", "Alice"),
            "merge_user": user_basic(10, "alice", "Alice"),
            "labels": []
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/28/approvals",
        FakePage::ok(json!({
            "approvals_required": 1,
            "approvals_left": 1,
            "approved_by": [],
            "merge_request_approvers_available": true,
            "multiple_approval_rules_available": true
        })),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/28/versions",
        FakePage::ok(json!([{
            "id": 1,
            "head_commit_sha": "unset28head",
            "created_at": "2026-11-30T11:50:00Z"
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/28/notes",
        FakePage::ok(json!([])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/28/approval_state",
        FakePage::ok(json!({"approval_rules_overwritten": false})),
    );
    let unset_run_time = ts("2026-11-30T18:00:00Z");
    let claim_unset = claim_test_lease(&pool, &workspace).await;
    let run_unset = store::collect_workspace_at(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim_unset },
        None,
        unset_run_time,
    )
    .await
    .unwrap();
    assert_eq!(
        run_unset
            .checks
            .iter()
            .find(|c| c.rule_id == MERGED_MR_APPROVED.id)
            .unwrap()
            .outcome,
        "insufficient_evidence"
    );
    let open_when_unset: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM gitlab_open_emergency_mrs WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        open_when_unset, 0,
        "unset emergency settings must NOT persist unapproved MRs into gitlab_open_emergency_mrs"
    );
    let cp_when_unset: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT checkpoint FROM gitlab_collection_checkpoints WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_optional(&pool)
    .await
    .unwrap()
    .flatten();
    assert!(
        cp_when_unset.is_none(),
        "unset emergency settings must hold checkpoint advancement"
    );

    // Now configure `emergency_label = "emergency"` as well.
    let mut tx = pool.begin().await.unwrap();
    test_settings::change(
        &mut tx,
        &workspace,
        MERGED_MR_APPROVED.id,
        &EMERGENCY_LABEL,
        SettingChange::Operator {
            value: SettingValue::Label {
                label: "emergency".to_owned(),
            },
        },
        "op-1",
    )
    .await
    .unwrap()
    .unwrap();
    tx.commit().await.unwrap();

    // Run 0 (Day 0 2026-12-01T00:00:00Z): clean quiet run establishes a pre-existing checkpoint
    // at `day0`, so Day 4's catch-up splits `[day0, day4]` into 4 daily chunks (325-47).
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([])),
    );
    let day0 = ts("2026-12-01T00:00:00Z");
    let claim0 = claim_test_lease(&pool, &workspace).await;
    let run0 = store::collect_workspace_at(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim0 },
        None,
        day0,
    )
    .await
    .unwrap();
    assert!(run0.complete);
    let cp0: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT checkpoint FROM gitlab_collection_checkpoints WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cp0, Some(day0));

    // Day 1 (2026-12-01T18:00:00Z): emergency MR !29 merged at 12:00 with no approval.
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([{
            "iid": 29,
            "target_branch": "main",
            "sha": "emg29head",
            "merge_commit_sha": "emg29merge",
            "merged_at": "2026-12-01T12:00:00Z",
            "author": user_basic(10, "alice", "Alice"),
            "merge_user": user_basic(10, "alice", "Alice"),
            "labels": ["emergency"]
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/29/approvals",
        FakePage::ok(json!({
            "approvals_required": 1,
            "approvals_left": 1,
            "approved_by": [],
            "merge_request_approvers_available": true,
            "multiple_approval_rules_available": true
        })),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/29/versions",
        FakePage::ok(json!([{
            "id": 1,
            "head_commit_sha": "emg29head",
            "created_at": "2026-12-01T11:50:00Z"
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/29/notes",
        FakePage::ok(json!([])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/29/approval_state",
        FakePage::ok(json!({"approval_rules_overwritten": false})),
    );

    let day1 = ts("2026-12-01T18:00:00Z");
    let claim1 = claim_test_lease(&pool, &workspace).await;
    let run1 = store::collect_workspace_at(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim1 },
        None,
        day1,
    )
    .await
    .unwrap();
    assert!(run1.complete);
    let chk1 = run1
        .checks
        .iter()
        .rfind(|c| c.rule_id == MERGED_MR_APPROVED.id)
        .unwrap();
    assert_eq!(chk1.outcome, "insufficient_evidence");
    let cp1: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT checkpoint FROM gitlab_collection_checkpoints WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        cp1,
        Some(day1),
        "325-64: Day 1 checkpoint must advance past persisted open emergency MR !29"
    );

    // Day 2 (2026-12-02T18:00:00Z, 30h after merge <= 48h deadline): API returns [] for newer
    // window, yet MR !29 is carried forward from `gitlab_open_emergency_mrs` without re-scanning
    // `[day0, day1)` -> latest check is STILL InsufficientEvidence, checkpoint advances to day2,
    // MR !29 detail endpoints are NOT re-fetched, and portable replay passes with
    // `merged_at < window_from`!
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([])),
    );
    fake.reset_hits();
    let day2 = ts("2026-12-02T18:00:00Z");
    let claim2 = claim_test_lease(&pool, &workspace).await;
    let run2 = store::collect_workspace_at(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim2 },
        None,
        day2,
    )
    .await
    .unwrap();
    let mr_checks2: Vec<_> = run2
        .checks
        .iter()
        .filter(|c| c.rule_id == MERGED_MR_APPROVED.id)
        .collect();
    assert_eq!(
        mr_checks2.len(),
        1,
        "Day 2 must scan only the single new chunk [day1, day2) without re-scanning [day0, day1)"
    );
    assert_eq!(
        fake.hits("/api/v4/projects/101/merge_requests"),
        1,
        "Day 2 must issue exactly one MR listing request for [day1, day2)"
    );
    assert_eq!(
        fake.hits("/api/v4/projects/101/merge_requests/29/approvals"),
        0,
        "Day 2 must carry MR !29 from gitlab_open_emergency_mrs without re-fetching its approvals"
    );
    assert!(
        fake.requests().iter().any(|(_, pq)| {
            pq.starts_with("/api/v4/projects/101/merge_requests?")
                && pq.contains("updated_after=2026-12-01T18%3A00%3A00")
        }),
        "Day 2 MR query must start at advanced checkpoint day1, got: {:?}",
        fake.requests()
    );
    let chk2 = mr_checks2[0];
    assert_eq!(
        chk2.outcome, "insufficient_evidence",
        "Day 2 latest check must carry forward open emergency MR !29 instead of reporting Passed"
    );
    let record2: sqlx::types::Json<serde_json::Value> = sqlx::query_scalar(
        "SELECT record FROM connector_check_records WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(&chk2.check_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let bundle2 = portable::Bundle {
        format: portable::FORMAT.to_owned(),
        workspace_id: workspace.clone(),
        check_id: chk2.check_id.clone(),
        record: record2.0,
    };
    let verified2 = bundle2.replay_judged(RULES, &JUDGES).unwrap();
    assert_eq!(verified2.outcome, Outcome::InsufficientEvidence);
    let cp2: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT checkpoint FROM gitlab_collection_checkpoints WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        cp2,
        Some(day2),
        "325-64: Day 2 checkpoint must advance to day2 while MR !29 remains in gitlab_open_emergency_mrs"
    );

    // Day 4 (2026-12-04T18:00:00Z, 78h after merge > 48h deadline): catch-up splits ONLY the
    // uncollected `[day2, day4]` span into 2 daily chunks (never re-scanning `[day0, day2)`!);
    // API still returns [], and the LAST `gitlab-merged-mr-approved` check in `run3` MUST be
    // `Outcome::Failed` (never masked by later chunks reporting Passed!), evict MR !29 from
    // `gitlab_open_emergency_mrs`, and advance checkpoint to Day 4!
    fake.reset_hits();
    let day4 = ts("2026-12-04T18:00:00Z");
    let claim3 = claim_test_lease(&pool, &workspace).await;
    let run3 = store::collect_workspace_at(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim3 },
        None,
        day4,
    )
    .await
    .unwrap();
    let mr_checks3: Vec<_> = run3
        .checks
        .iter()
        .filter(|c| c.rule_id == MERGED_MR_APPROVED.id)
        .collect();
    assert_eq!(
        mr_checks3.len(),
        2,
        "expected exactly 2 daily catch-up chunks over [day2, day4] without re-scanning [day0, day2), got {} checks",
        mr_checks3.len()
    );
    assert_eq!(
        fake.hits("/api/v4/projects/101/merge_requests/29/approvals"),
        0,
        "Day 4 must not re-fetch carried MR !29 approvals"
    );
    let chk3 = mr_checks3.last().unwrap();
    assert_eq!(
        chk3.outcome, "failed",
        "Day 4 LAST gitlab-merged-mr-approved check MUST be failed on expired MR !29 (never masked by later chunks)"
    );
    let record3: sqlx::types::Json<serde_json::Value> = sqlx::query_scalar(
        "SELECT record FROM connector_check_records WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(&chk3.check_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let bundle3 = portable::Bundle {
        format: portable::FORMAT.to_owned(),
        workspace_id: workspace.clone(),
        check_id: chk3.check_id.clone(),
        record: record3.0,
    };
    let verified3 = bundle3.replay_judged(RULES, &JUDGES).unwrap();
    assert_eq!(verified3.outcome, Outcome::Failed);

    let remaining_open: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM gitlab_open_emergency_mrs WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining_open, 0);
    let cp3: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT checkpoint FROM gitlab_collection_checkpoints WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_optional(&pool)
    .await
    .unwrap()
    .flatten();
    assert_eq!(cp3, Some(day4));

    // Also prove resolution via valid independent retrospective approval: emergency MR !30 merges
    // Day 5 -> held open -> carol records retro approval -> Day 6 resolves to Passed & advances.
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([{
            "iid": 30,
            "target_branch": "main",
            "sha": "emg30head",
            "merge_commit_sha": "emg30merge",
            "merged_at": "2026-12-05T12:00:00Z",
            "author": user_basic(10, "alice", "Alice"),
            "merge_user": user_basic(10, "alice", "Alice"),
            "labels": ["emergency"]
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/30/approvals",
        FakePage::ok(json!({
            "approvals_required": 1,
            "approvals_left": 1,
            "approved_by": [],
            "merge_request_approvers_available": true,
            "multiple_approval_rules_available": true
        })),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/30/versions",
        FakePage::ok(json!([{
            "id": 2,
            "head_commit_sha": "emg30head",
            "created_at": "2026-12-05T11:50:00Z"
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/30/notes",
        FakePage::ok(json!([])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/30/approval_state",
        FakePage::ok(json!({"approval_rules_overwritten": false})),
    );
    let day5 = ts("2026-12-05T18:00:00Z");
    let claim4 = claim_test_lease(&pool, &workspace).await;
    let run4 = store::collect_workspace_at(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim4 },
        None,
        day5,
    )
    .await
    .unwrap();
    assert_eq!(
        run4.checks
            .iter()
            .find(|c| c.rule_id == MERGED_MR_APPROVED.id)
            .unwrap()
            .outcome,
        "insufficient_evidence"
    );
    let cp4: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT checkpoint FROM gitlab_collection_checkpoints WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        cp4,
        Some(day5),
        "325-64: checkpoint must advance to day5 while open emergency MR !30 is persisted"
    );

    // Record independent retrospective approval stamped between merged_at and deadline.
    sqlx::query(
        "INSERT INTO gitlab_retrospective_approvals
             (workspace_id, project_id, merge_request_iid, approver_member_id,
              approver_gitlab_username, approved_at, reason)
         VALUES ($1, 101, 30, 'op-1', 'carol', $2, 'Verified incident hotfix')",
    )
    .bind(&workspace)
    .bind(ts("2026-12-06T09:00:00Z"))
    .execute(&pool)
    .await
    .unwrap();
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([])),
    );
    let day6 = ts("2026-12-06T18:00:00Z");
    let claim5 = claim_test_lease(&pool, &workspace).await;
    let run5 = store::collect_workspace_at(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim5 },
        None,
        day6,
    )
    .await
    .unwrap();
    assert!(
        run5.checks
            .iter()
            .filter(|c| c.rule_id == MERGED_MR_APPROVED.id)
            .all(|c| c.outcome == "passed")
    );
    let open_after_retro: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM gitlab_open_emergency_mrs WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(open_after_retro, 0);
    let cp5: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT checkpoint FROM gitlab_collection_checkpoints WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cp5, Some(day6));
}

// ---- 325-57 (P2): Quiet Premium window 403, /approval_state 403, single-rule tier ----

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_tier_detection_handles_quiet_premium_window_approval_state_403_and_single_rule_tier() {
    let (pool, workspace, member) = db_pool_and_workspace("tier-325-57").await;
    let token_str = "glpat-db-tier-57";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        None,
        Some(24),
        false,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    // 1. Run 1 on Premium succeeds and persists `approval_features_available = true`.
    let w1 = ExplicitWindow {
        from: ts("2026-12-01T00:00:00Z"),
        until: ts("2026-12-02T00:00:00Z"),
    };
    let claim1 = claim_test_lease(&pool, &workspace).await;
    let r1 = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim1 },
        Some(w1),
    )
    .await
    .unwrap();
    assert!(r1.complete);
    let persisted: Option<bool> = sqlx::query_scalar(
        "SELECT approval_features_available FROM gitlab_projects
         WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(persisted, Some(true));

    // 2. Quiet Premium window (0 merged MRs) with bare 403 on `/approvals` and `/approval_rules`:
    //    MUST use persisted `approval_features_available = true` to classify as `ScopeDenied`
    //    (`complete = false`, `HealthState::Degraded(MissingPermission)`), NOT `OutOfLicence`.
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([])),
    );
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );
    fake.set(
        "/api/v4/projects/101/approval_rules",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );
    let w2 = ExplicitWindow {
        from: ts("2026-12-02T00:00:00Z"),
        until: ts("2026-12-03T00:00:00Z"),
    };
    let claim2 = claim_test_lease(&pool, &workspace).await;
    let r2 = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim2 },
        Some(w2),
    )
    .await
    .unwrap();
    assert!(
        !r2.complete,
        "quiet Premium window bare 403 must mark run incomplete"
    );
    let mut conn = pool.acquire().await.unwrap();
    let h2 = health::latest(&mut conn, &workspace, Provider::Gitlab)
        .await
        .unwrap();
    assert_eq!(h2.state, HealthState::Degraded);
    assert_eq!(h2.reason, Some(CoverageReason::MissingPermission));

    // 3. First-ever quiet window with NULL persisted availability: latest-MR probe discovers
    //    `merge_request_approvers_available = true` and still refines bare 403 to ScopeDenied!
    sqlx::query(
        "UPDATE gitlab_projects SET approval_features_available = NULL
         WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    fake.set(
        "/api/v4/projects/101/merge_requests?per_page=1&page=1&order_by=updated_at&sort=desc",
        FakePage::ok(json!([{
            "iid": 17,
            "target_branch": "main",
            "merged_at": "2026-11-01T12:00:00Z",
            "author": user_basic(10, "alice", "Alice")
        }])),
    );
    let w3 = ExplicitWindow {
        from: ts("2026-12-03T00:00:00Z"),
        until: ts("2026-12-04T00:00:00Z"),
    };
    let claim3 = claim_test_lease(&pool, &workspace).await;
    let r3 = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim3 },
        Some(w3),
    )
    .await
    .unwrap();
    assert!(!r3.complete);
    let h3 = health::latest(&mut conn, &workspace, Provider::Gitlab)
        .await
        .unwrap();
    assert_eq!(h3.state, HealthState::Degraded);
    assert_eq!(h3.reason, Some(CoverageReason::MissingPermission));

    // 4. `/approval_state` bare 403 when `merge_request_approvers_available == true`:
    //    MUST propagate as ScopeDenied -> MR check InsufficientEvidence, run incomplete, Degraded.
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::ok(json!({
            "reset_approvals_on_push": true,
            "selective_code_owner_removals": false,
            "merge_requests_author_approval": false,
            "merge_requests_disable_committers_approval": true,
            "disable_overriding_approvers_per_merge_request": true
        })),
    );
    fake.set(
        "/api/v4/projects/101/approval_rules",
        FakePage::ok(json!([{
            "id": 9,
            "name": "Production",
            "rule_type": "regular",
            "approvals_required": 1,
            "applies_to_all_protected_branches": true,
            "protected_branches": [{"id": 1, "name": "main"}],
            "eligible_approvers": [user_basic(20, "bob", "Bob")]
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([{
            "iid": 17,
            "target_branch": "main",
            "sha": "abc123head",
            "merge_commit_sha": "merge999sha",
            "merged_at": "2026-12-04T12:00:00Z",
            "author": user_basic(10, "alice", "Alice"),
            "merge_user": user_basic(20, "bob", "Bob"),
            "labels": []
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/approval_state",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );
    let w4 = ExplicitWindow {
        from: ts("2026-12-04T00:00:00Z"),
        until: ts("2026-12-05T00:00:00Z"),
    };
    let claim4 = claim_test_lease(&pool, &workspace).await;
    let r4 = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim4 },
        Some(w4),
    )
    .await
    .unwrap();
    assert!(!r4.complete);
    let mr_chk4 = r4
        .checks
        .iter()
        .find(|c| c.rule_id == MERGED_MR_APPROVED.id)
        .unwrap();
    assert_eq!(
        mr_chk4.outcome, "insufficient_evidence",
        "Premium /approval_state 403 must never silently pass MR check"
    );

    // 5. Tier with `merge_request_approvers_available: true, multiple_approval_rules_available: false`
    //    and empty `200 []` on `/approval_rules` MUST report `Outcome::Failed` (NOT OutOfLicence).
    fake.set(
        "/api/v4/projects/101/merge_requests/17/approval_state",
        FakePage::ok(json!({"approval_rules_overwritten": false})),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/approvals",
        FakePage::ok(json!({
            "approvals_required": 1,
            "approvals_left": 0,
            "approved_by": [{
                "user": user_basic(20, "bob", "Bob"),
                "approved_at": "2026-12-04T11:00:00Z"
            }],
            "merge_request_approvers_available": true,
            "multiple_approval_rules_available": false
        })),
    );
    fake.set(
        "/api/v4/projects/101/approval_rules",
        FakePage::ok(json!([])),
    );
    let w5 = ExplicitWindow {
        from: ts("2026-12-04T06:00:00Z"),
        until: ts("2026-12-05T00:00:00Z"),
    };
    let claim5 = claim_test_lease(&pool, &workspace).await;
    let r5 = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim5 },
        Some(w5),
    )
    .await
    .unwrap();
    let rule_chk5 = r5
        .checks
        .iter()
        .find(|c| c.rule_id == APPROVAL_RULE_ON_PRODUCTION_BRANCH.id)
        .unwrap();
    assert_eq!(
        rule_chk5.outcome, "failed",
        "merge_request_approvers_available=true with empty /approval_rules must fail, not OutOfLicence"
    );
}

// ---- 325-58 (P2): Catch-up RUN_BUDGET_REACHED incomplete + production_branch switch purge ----

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_catch_up_run_budget_reached_marks_run_incomplete() {
    let (pool, workspace, member) = db_pool_and_workspace("budget-58").await;
    let token_str = "glpat-db-budget-58";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([])),
    );
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        None,
        Some(24),
        true,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    // Place checkpoint 72h behind now -> catch_up splits with `TooLarge`, then with a 5s run
    // budget (< 10s `REQUEST_TIMEOUT` attempt bound) stops on `RUN_BUDGET_REACHED` (`!progress.complete`)
    // while every HTTP request completes cleanly well inside the 5s deadline (`top_error == None`).
    let start_cp = Utc::now() - Duration::hours(72);
    sqlx::query(
        "INSERT INTO gitlab_collection_checkpoints (workspace_id, project_id, production_branch, checkpoint)
         VALUES ($1, 101, 'main', $2)",
    )
    .bind(&workspace)
    .bind(start_cp)
    .execute(&pool)
    .await
    .unwrap();

    let claim = claim_test_lease(&pool, &workspace).await;
    let run = store::collect_workspace_with_budget(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim },
        None,
        StdDuration::from_secs(5),
    )
    .await
    .unwrap();
    assert!(
        !run.complete,
        "catch_up stopping on RUN_BUDGET_REACHED must mark run incomplete"
    );
    assert_eq!(run.failure.as_deref(), Some("run_budget_reached"));
    let db_complete: bool =
        sqlx::query_scalar("SELECT complete FROM gitlab_runs WHERE workspace_id = $1 AND id = $2")
            .bind(&workspace)
            .bind(run.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!db_complete);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_decide_project_production_branch_switch_purges_windows_checkpoints_and_open_emergencies()
 {
    let (pool, workspace, member) = db_pool_and_workspace("branch-sw-58").await;
    let token_str = "glpat-db-branch-58";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        None,
        Some(24),
        false,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    // Populate windows + checkpoints for "main", plus an open emergency MR row for "main".
    let w = ExplicitWindow {
        from: ts("2026-12-01T00:00:00Z"),
        until: ts("2026-12-02T00:00:00Z"),
    };
    let claim1 = claim_test_lease(&pool, &workspace).await;
    store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim1 },
        Some(w),
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_open_emergency_mrs
             (workspace_id, project_id, merge_request_iid, production_branch, observed_mr, updated_at)
         VALUES ($1, 101, 88, 'main', $2, statement_timestamp())",
    )
    .bind(&workspace)
    .bind(sqlx::types::Json(base_mr()))
    .execute(&pool)
    .await
    .unwrap();

    // Switch project 101 `production_branch` from "main" to "release".
    let token = AccessToken::parse(token_str).unwrap();
    let client = GitLabClient::connect_validated(&fake.origin, None, false)
        .await
        .unwrap();
    let live_proj = client.get_project(&token, 101, None).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    store::decide_project(
        &mut tx,
        &member,
        101,
        "selected",
        Some("release"),
        None,
        Ok(&live_proj),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    for table in [
        "gitlab_collection_checkpoints",
        "gitlab_collection_windows",
        "gitlab_open_emergency_mrs",
    ] {
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM {table} WHERE workspace_id = $1 AND project_id = 101"
        )))
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 0, "production_branch switch must purge {table}");
    }

    // Re-running the exact same explicit window now queries target_branch=release (not cached main!).
    fake.reset_hits();
    let claim2 = claim_test_lease(&pool, &workspace).await;
    let run_rel = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim2 },
        Some(w),
    )
    .await
    .unwrap();
    let mr_chk = run_rel
        .checks
        .iter()
        .find(|c| c.rule_id == MERGED_MR_APPROVED.id)
        .unwrap();
    assert!(!mr_chk.reused_window);
    assert!(
        fake.requests()
            .iter()
            .any(|(_, pq)| pq.contains("target_branch=release")),
        "expected fresh query for target_branch=release"
    );
}

// ---- 325-62 (P3): Checkpoint >= started_at skip & Free + Developer /protected_branches 403 ----

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_checkpoint_at_or_after_started_at_skips_full_interval_rescan() {
    let (pool, workspace, member) = db_pool_and_workspace("cp-ahead-62").await;
    let token_str = "glpat-db-cp-ahead";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        None,
        Some(24),
        false,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    let started_at = ts("2026-12-05T12:00:00Z");
    sqlx::query(
        "INSERT INTO gitlab_collection_checkpoints (workspace_id, project_id, production_branch, checkpoint)
         VALUES ($1, 101, 'main', $2)",
    )
    .bind(&workspace)
    .bind(started_at + Duration::minutes(10))
    .execute(&pool)
    .await
    .unwrap();

    fake.reset_hits();
    let claim = claim_test_lease(&pool, &workspace).await;
    let run = store::collect_workspace_at(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim },
        None,
        started_at,
    )
    .await
    .unwrap();
    assert!(run.complete);
    assert_eq!(
        fake.hits("/api/v4/projects/101/merge_requests"),
        0,
        "checkpoint >= started_at must NOT re-scan full interval_hours"
    );
    assert_eq!(
        run.checks.len(),
        3,
        "as-of project config checks still execute when checkpoint >= started_at"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_free_developer_protected_branches_403_keeps_health_verified() {
    let (pool, workspace, member) = db_pool_and_workspace("free-dev-62").await;
    let token_str = "glpat-db-free-dev";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        None,
        Some(24),
        false,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    fake.set(
        "/api/v4/projects/101/merge_requests/17/approvals",
        FakePage::ok(json!({
            "approvals_required": 0,
            "approvals_left": 0,
            "approved_by": [{
                "user": user_basic(20, "bob", "Bob"),
                "approved_at": "2026-12-01T11:00:00Z"
            }],
            "merge_request_approvers_available": false,
            "multiple_approval_rules_available": false
        })),
    );
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );
    fake.set(
        "/api/v4/projects/101/approval_rules",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );
    fake.set(
        "/api/v4/projects/101/protected_branches",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );
    fake.reset_hits();

    let claim = claim_test_lease(&pool, &workspace).await;
    let run = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim },
        Some(ExplicitWindow {
            from: ts("2026-12-01T00:00:00Z"),
            until: ts("2026-12-02T00:00:00Z"),
        }),
    )
    .await
    .unwrap();
    assert!(run.complete);
    assert_eq!(fake.hits("/api/v4/projects/101/protected_branches"), 0);
    let mut conn = pool.acquire().await.unwrap();
    let h = health::latest(&mut conn, &workspace, Provider::Gitlab)
        .await
        .unwrap();
    assert_eq!(h.state, HealthState::Verified);
    assert_eq!(h.reason, None);
}

// ---- 325-64 (P2): No prior-checkpoint gap & no O(N^2) rescan while emergency MR is open ----

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_open_emergency_mr_avoids_rescan_livelock_and_no_prior_checkpoint_gap() {
    let (pool, workspace, member) = db_pool_and_workspace("emg-gap-64").await;
    let token_str = "glpat-db-emg-gap-64";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        None,
        Some(1),
        false,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    let mut tx = pool.begin().await.unwrap();
    test_settings::change(
        &mut tx,
        &workspace,
        MERGED_MR_APPROVED.id,
        &EMERGENCY_LABEL,
        SettingChange::Operator {
            value: SettingValue::Label {
                label: "emergency".to_owned(),
            },
        },
        "op-1",
    )
    .await
    .unwrap()
    .unwrap();
    test_settings::change(
        &mut tx,
        &workspace,
        MERGED_MR_APPROVED.id,
        &RETROSPECTIVE_APPROVAL_DAYS,
        SettingChange::Operator {
            value: SettingValue::Days { days: 7 },
        },
        "op-1",
    )
    .await
    .unwrap()
    .unwrap();
    tx.commit().await.unwrap();

    // Run 1 (no prior checkpoint, interval_hours = 1) at T0+1h: emergency MR !41 merged at T0+10m.
    // Must persist MR !41 in `gitlab_open_emergency_mrs` AND advance checkpoint to T0+1h.
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([{
            "iid": 41,
            "target_branch": "main",
            "sha": "emg41head",
            "merge_commit_sha": "emg41merge",
            "merged_at": "2026-12-01T00:10:00Z",
            "author": user_basic(10, "alice", "Alice"),
            "merge_user": user_basic(10, "alice", "Alice"),
            "labels": ["emergency"]
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/41/approvals",
        FakePage::ok(json!({
            "approvals_required": 1,
            "approvals_left": 1,
            "approved_by": [],
            "merge_request_approvers_available": true,
            "multiple_approval_rules_available": true
        })),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/41/versions",
        FakePage::ok(json!([{
            "id": 1,
            "head_commit_sha": "emg41head",
            "created_at": "2026-12-01T00:05:00Z"
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/41/notes",
        FakePage::ok(json!([])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/41/approval_state",
        FakePage::ok(json!({"approval_rules_overwritten": false})),
    );

    let t1 = ts("2026-12-01T01:00:00Z");
    let claim1 = claim_test_lease(&pool, &workspace).await;
    let run1 = store::collect_workspace_at(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim1 },
        None,
        t1,
    )
    .await
    .unwrap();
    assert!(run1.complete);
    let cp1: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT checkpoint FROM gitlab_collection_checkpoints WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_optional(&pool)
    .await
    .unwrap()
    .flatten();
    assert_eq!(
        cp1,
        Some(t1),
        "Run 1 with no prior checkpoint must advance checkpoint past open emergency MR !41"
    );

    // Skip Run 2 at T0+2h; a non-emergency unapproved MR !42 merges at T0+1h30m.
    // Run 3 at T0+3h MUST catch up [T0+1h, T0+2h) and [T0+2h, T0+3h) so MR !42 is caught as Failed
    // instead of permanently skipped via `started_at - 1h`.
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([{
            "iid": 42,
            "target_branch": "main",
            "sha": "bypass42head",
            "merge_commit_sha": "bypass42merge",
            "merged_at": "2026-12-01T01:30:00Z",
            "author": user_basic(10, "alice", "Alice"),
            "merge_user": user_basic(10, "alice", "Alice"),
            "labels": []
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/42/approvals",
        FakePage::ok(json!({
            "approvals_required": 1,
            "approvals_left": 1,
            "approved_by": [],
            "merge_request_approvers_available": true,
            "multiple_approval_rules_available": true
        })),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/42/versions",
        FakePage::ok(json!([{
            "id": 2,
            "head_commit_sha": "bypass42head",
            "created_at": "2026-12-01T01:20:00Z"
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/42/notes",
        FakePage::ok(json!([])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/42/approval_state",
        FakePage::ok(json!({"approval_rules_overwritten": false})),
    );
    fake.reset_hits();

    let t3 = ts("2026-12-01T03:00:00Z");
    let claim3 = claim_test_lease(&pool, &workspace).await;
    let run3 = store::collect_workspace_at(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim3 },
        None,
        t3,
    )
    .await
    .unwrap();
    assert!(run3.complete);
    let mr_checks3: Vec<_> = run3
        .checks
        .iter()
        .filter(|c| c.rule_id == MERGED_MR_APPROVED.id)
        .collect();
    assert_eq!(
        mr_checks3.len(),
        2,
        "Run 3 must scan [T0+1h, T0+2h) and [T0+2h, T0+3h) without skipping the missed hour or re-scanning [T0, T0+1h)"
    );
    assert_eq!(
        mr_checks3[0].outcome, "failed",
        "non-emergency unapproved MR !42 from missed hour [T0+1h, T0+2h) must be caught as failed"
    );
    assert_eq!(
        mr_checks3[1].outcome, "insufficient_evidence",
        "open emergency MR !41 must stay carried forward as insufficient_evidence"
    );
    assert_eq!(
        fake.hits("/api/v4/projects/101/merge_requests/41/approvals"),
        0,
        "Run 3 must not re-fetch carried open emergency MR !41"
    );
    let cp3: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT checkpoint FROM gitlab_collection_checkpoints WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cp3, Some(t3));

    // Run 4 at T0+4h with empty MR list: O(1) single hourly chunk [T0+3h, T0+4h), no re-scan.
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([])),
    );
    fake.reset_hits();
    let t4 = ts("2026-12-01T04:00:00Z");
    let claim4 = claim_test_lease(&pool, &workspace).await;
    let run4 = store::collect_workspace_at(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim4 },
        None,
        t4,
    )
    .await
    .unwrap();
    assert!(run4.complete);
    assert_eq!(
        fake.hits("/api/v4/projects/101/merge_requests"),
        1,
        "Run 4 must issue exactly 1 MR listing call for [T0+3h, T0+4h) (O(1) per run)"
    );
    assert_eq!(
        fake.hits("/api/v4/projects/101/merge_requests/41/approvals"),
        0
    );
    let cp4: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT checkpoint FROM gitlab_collection_checkpoints WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cp4, Some(t4));
}

// ---- 325-66 (P3): Run-1 0-MR approval_rules promotes /approvals bare 403 to ScopeDenied ----

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_run1_zero_mr_approval_rules_promotes_project_approvals_403_to_scope_denied() {
    let (pool, workspace, member) = db_pool_and_workspace("tier-run1-66").await;
    let token_str = "glpat-db-tier-run1-66";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        None,
        Some(24),
        false,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    // Fresh 0-MR GitLab Premium project (`approval_features_available` is NULL, 0 MRs ever):
    // `/projects/101/approvals` returns bare 403 (`PlanUnavailable`), while
    // `/projects/101/approval_rules` returns 200 with a qualifying production rule.
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([])),
    );
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );
    fake.reset_hits();

    let w1 = ExplicitWindow {
        from: ts("2026-12-01T00:00:00Z"),
        until: ts("2026-12-02T00:00:00Z"),
    };
    let claim1 = claim_test_lease(&pool, &workspace).await;
    let r1 = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim1 },
        Some(w1),
    )
    .await
    .unwrap();

    // Run 1 MUST promote `/approvals` 403 to `ScopeDenied` immediately instead of treating it as
    // `OutOfLicence` and skipping `/protected_branches`.
    assert!(
        !r1.complete,
        "325-66: Run 1 must be incomplete once /approval_rules proves approval features exist"
    );
    assert_eq!(
        fake.hits("/api/v4/projects/101/protected_branches"),
        1,
        "325-66: Run 1 must NOT skip /protected_branches after /approval_rules proves Premium tier"
    );
    assert_eq!(
        fake.hits("/api/v4/projects/101/merge_requests"),
        2,
        "expected 1 window MR query + 1 single latest-MR tier probe"
    );

    let rule_chk1 = r1
        .checks
        .iter()
        .find(|c| c.rule_id == APPROVAL_RULE_ON_PRODUCTION_BRANCH.id)
        .unwrap();
    assert_eq!(
        rule_chk1.outcome, "insufficient_evidence",
        "Run 1 approval rule @2 requires /projects/:id/approvals for MR override check and must not pass when /approvals returned ScopeDenied"
    );
    assert_eq!(rule_chk1.coverage, CoverageState::Partial);

    for rule_id in [
        APPROVAL_RULE_ON_PRODUCTION_BRANCH.id,
        AUTHOR_AND_COMMITTERS_CANNOT_APPROVE.id,
        APPROVALS_RESET_ON_PUSH.id,
    ] {
        let chk = r1.checks.iter().find(|c| c.rule_id == rule_id).unwrap();
        assert_eq!(chk.outcome, "insufficient_evidence");
        let reasons: Vec<String> = sqlx::query_scalar(
            "SELECT coverage_reasons FROM connector_check_records
             WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(&workspace)
        .bind(&chk.check_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            reasons
                .iter()
                .any(|r| r == CoverageReason::MissingPermission.as_str()),
            "325-66: {rule_id} on Run 1 must record missing_permission (not out_of_licence), got: {reasons:?}"
        );
        assert!(
            !reasons
                .iter()
                .any(|r| r == CoverageReason::OutOfLicence.as_str()),
            "325-66: {rule_id} on Run 1 must NOT record out_of_licence, got: {reasons:?}"
        );
    }

    let mut conn = pool.acquire().await.unwrap();
    let h1 = health::latest(&mut conn, &workspace, Provider::Gitlab)
        .await
        .unwrap();
    assert_eq!(h1.state, HealthState::Degraded);
    assert_eq!(h1.reason, Some(CoverageReason::MissingPermission));

    let persisted: Option<bool> = sqlx::query_scalar(
        "SELECT approval_features_available FROM gitlab_projects
         WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(persisted, Some(true));

    // Run 2 matches Run 1 consistently (no Run-1 -> Run-2 flip).
    let w2 = ExplicitWindow {
        from: ts("2026-12-02T00:00:00Z"),
        until: ts("2026-12-03T00:00:00Z"),
    };
    let claim2 = claim_test_lease(&pool, &workspace).await;
    let r2 = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim2 },
        Some(w2),
    )
    .await
    .unwrap();
    assert!(!r2.complete);
    let rule_chk2 = r2
        .checks
        .iter()
        .find(|c| c.rule_id == APPROVAL_RULE_ON_PRODUCTION_BRANCH.id)
        .unwrap();
    assert_eq!(rule_chk2.outcome, "insufficient_evidence");
    assert_eq!(rule_chk2.coverage, CoverageState::Partial);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_approval_rules_tier_probe_and_probe_abort_never_report_out_of_licence() {
    let (pool, workspace, member) = db_pool_and_workspace("tier-probe-66").await;
    let token_str = "glpat-db-tier-probe-66";
    let token_file = write_token_file(token_str);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let fake = setup_full_fake_gitlab(token_str).await;
    connect_and_select_project(
        &pool,
        &config,
        &member,
        &fake,
        token_str,
        None,
        Some(24),
        false,
    )
    .await;
    set_required_approvals(&pool, &workspace, 1, 10).await;

    // Quiet MR window with an existing historical MR !17 for the tier probe.
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests?per_page=1&page=1&order_by=updated_at&sort=desc",
        FakePage::ok(json!([{
            "iid": 17,
            "target_branch": "main",
            "merged_at": "2026-11-01T12:00:00Z",
            "author": user_basic(10, "alice", "Alice")
        }])),
    );

    // 1. Second call site of `probe_project_approval_tier`: `/approvals` returns 500
    //    (`Unavailable`), `/approval_rules` returns bare 403 (`PlanUnavailable`), and the
    //    latest-MR probe returns `merge_request_approvers_available = true`. MUST promote
    //    `/approval_rules` to `ScopeDenied` (`missing_permission`), preserve `/approvals` as
    //    `SourceUnavailable` (not clobbered), query `/protected_branches`, and persist `true`.
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::status(StatusCode::INTERNAL_SERVER_ERROR, json!({"message": "500"})),
    );
    fake.set(
        "/api/v4/projects/101/approval_rules",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );
    fake.reset_hits();

    let w1 = ExplicitWindow {
        from: ts("2026-12-01T00:00:00Z"),
        until: ts("2026-12-02T00:00:00Z"),
    };
    let claim1 = claim_test_lease(&pool, &workspace).await;
    let r1 = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim1 },
        Some(w1),
    )
    .await
    .unwrap();
    assert!(!r1.complete);
    assert_eq!(
        fake.hits("/api/v4/projects/101/merge_requests"),
        2,
        "expected 1 window MR query + 1 latest-MR tier probe from the /approval_rules branch"
    );
    assert_eq!(
        fake.hits("/api/v4/projects/101/protected_branches"),
        1,
        "/protected_branches must still be queried once /approval_rules probe proves Premium"
    );
    let rule_chk1 = r1
        .checks
        .iter()
        .find(|c| c.rule_id == APPROVAL_RULE_ON_PRODUCTION_BRANCH.id)
        .unwrap();
    assert_eq!(rule_chk1.outcome, "insufficient_evidence");
    let rule_reasons1: Vec<String> = sqlx::query_scalar(
        "SELECT coverage_reasons FROM connector_check_records
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(&rule_chk1.check_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        rule_reasons1
            .iter()
            .any(|r| r == CoverageReason::MissingPermission.as_str()),
        "second probe site must promote /approval_rules to missing_permission, got: {rule_reasons1:?}"
    );
    assert!(
        !rule_reasons1
            .iter()
            .any(|r| r == CoverageReason::OutOfLicence.as_str()),
        "second probe site must NOT record out_of_licence, got: {rule_reasons1:?}"
    );
    for rule_id in [
        AUTHOR_AND_COMMITTERS_CANNOT_APPROVE.id,
        APPROVALS_RESET_ON_PUSH.id,
    ] {
        let chk = r1.checks.iter().find(|c| c.rule_id == rule_id).unwrap();
        let reasons: Vec<String> = sqlx::query_scalar(
            "SELECT coverage_reasons FROM connector_check_records
             WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(&workspace)
        .bind(&chk.check_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            reasons
                .iter()
                .any(|r| r == CoverageReason::SourceUnavailable.as_str()),
            "{rule_id} must preserve source_unavailable from /approvals 500, got: {reasons:?}"
        );
        assert!(
            !reasons
                .iter()
                .any(|r| r == CoverageReason::OutOfLicence.as_str()),
            "{rule_id} must NOT record out_of_licence, got: {reasons:?}"
        );
    }
    let persisted: Option<bool> = sqlx::query_scalar(
        "SELECT approval_features_available FROM gitlab_projects
         WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(persisted, Some(true));

    // 2. Tier-probe abort (429 RateLimited) on site 1 (`/approvals` bare 403): MUST abort
    //    immediately and record `rate_limit` — NEVER `out_of_licence` — across all 3 config checks.
    sqlx::query(
        "UPDATE gitlab_projects SET approval_features_available = NULL
         WHERE workspace_id = $1 AND project_id = 101",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::status(StatusCode::FORBIDDEN, json!({"message": "403 Forbidden"})),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/approvals",
        FakePage::status(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"message": "Retry later"}),
        ),
    );
    fake.reset_hits();

    let w2 = ExplicitWindow {
        from: ts("2026-12-02T00:00:00Z"),
        until: ts("2026-12-03T00:00:00Z"),
    };
    let claim2 = claim_test_lease(&pool, &workspace).await;
    let r2 = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim2 },
        Some(w2),
    )
    .await
    .unwrap();
    assert!(!r2.complete);
    assert_eq!(
        fake.hits("/api/v4/projects/101/approval_rules"),
        0,
        "429 from tier probe on /approvals must abort before /approval_rules"
    );
    assert_eq!(
        fake.hits("/api/v4/projects/101/protected_branches"),
        0,
        "429 from tier probe on /approvals must abort before /protected_branches"
    );
    for rule_id in [
        APPROVAL_RULE_ON_PRODUCTION_BRANCH.id,
        AUTHOR_AND_COMMITTERS_CANNOT_APPROVE.id,
        APPROVALS_RESET_ON_PUSH.id,
    ] {
        let chk = r2.checks.iter().find(|c| c.rule_id == rule_id).unwrap();
        assert_eq!(chk.outcome, "insufficient_evidence");
        let reasons: Vec<String> = sqlx::query_scalar(
            "SELECT coverage_reasons FROM connector_check_records
             WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(&workspace)
        .bind(&chk.check_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            reasons
                .iter()
                .any(|r| r == CoverageReason::RateLimit.as_str()),
            "{rule_id} must record rate_limit when tier probe aborts on 429, got: {reasons:?}"
        );
        assert!(
            !reasons
                .iter()
                .any(|r| r == CoverageReason::OutOfLicence.as_str()),
            "{rule_id} must NOT record out_of_licence when tier probe aborts on 429, got: {reasons:?}"
        );
    }

    // 3. Tier-probe abort (429 RateLimited) on site 2 (`/approvals` 500, `/approval_rules` 403):
    //    `/approval_rules` check MUST record `rate_limit` (not `out_of_licence`) and abort before
    //    `/protected_branches`.
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::status(StatusCode::INTERNAL_SERVER_ERROR, json!({"message": "500"})),
    );
    fake.reset_hits();

    let w3 = ExplicitWindow {
        from: ts("2026-12-03T00:00:00Z"),
        until: ts("2026-12-04T00:00:00Z"),
    };
    let claim3 = claim_test_lease(&pool, &workspace).await;
    let r3 = store::collect_workspace(
        &pool,
        &config,
        &workspace,
        Trigger::Scheduled { claim: claim3 },
        Some(w3),
    )
    .await
    .unwrap();
    assert!(!r3.complete);
    assert_eq!(
        fake.hits("/api/v4/projects/101/protected_branches"),
        0,
        "429 from tier probe on /approval_rules must abort before /protected_branches"
    );
    let rule_chk3 = r3
        .checks
        .iter()
        .find(|c| c.rule_id == APPROVAL_RULE_ON_PRODUCTION_BRANCH.id)
        .unwrap();
    let rule_reasons3: Vec<String> = sqlx::query_scalar(
        "SELECT coverage_reasons FROM connector_check_records
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(&rule_chk3.check_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        rule_reasons3
            .iter()
            .any(|r| r == CoverageReason::RateLimit.as_str()),
        "site 2 probe 429 must record rate_limit on approval rule check, got: {rule_reasons3:?}"
    );
    assert!(
        !rule_reasons3
            .iter()
            .any(|r| r == CoverageReason::OutOfLicence.as_str()),
        "site 2 probe 429 must NOT record out_of_licence, got: {rule_reasons3:?}"
    );
}

fn readdress_gitlab_bundle(bundle: &mut portable::Bundle, check_prefix: &str) {
    let mut canonical = bundle.record.clone();
    canonical.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&canonical).unwrap());
    bundle.check_id = format!("{check_prefix}-{}", hex_lower(digest));
}

#[test]
fn author_committer_remediation_uses_current_gitlab_checkbox_label() {
    let entry = rules::CATALOG
        .iter()
        .find(|entry| entry.rule.id == AUTHOR_AND_COMMITTERS_CANNOT_APPROVE.id)
        .expect("gitlab-author-and-committers-cannot-approve catalog entry");
    assert!(
        entry
            .how_to_fix
            .contains("Prevent approval by merge request creator")
    );
    assert!(
        entry
            .how_to_fix
            .contains("merge_requests_author_approval = false")
    );
    assert!(
        entry
            .how_to_fix
            .contains("Prevent approvals by users who add commits")
    );
    assert!(
        entry
            .how_to_fix
            .contains("merge_requests_disable_committers_approval = true")
    );
    assert!(!entry.how_to_fix.contains("Allow authors to approve"));
}

#[test]
fn approval_rule_on_production_branch_fails_when_mr_override_is_allowed() {
    let base_reading = |disable_override: Option<bool>,
                        approvals_error: Option<SourceError>,
                        pb_error: Option<SourceError>| ApprovalRuleReading {
        project_id: 101,
        project_path: "northwind/prod-app".to_owned(),
        production_branch: Some("main".to_owned()),
        started_at: ts("2026-12-01T12:00:00Z"),
        finished_at: ts("2026-12-01T12:01:00Z"),
        project_error: None,
        protected_branches: Listing {
            items: if pb_error.is_some() {
                Vec::new()
            } else {
                vec![GitLabProtectedBranch {
                    name: "main".to_owned(),
                }]
            },
            error: pb_error,
        },
        approval_rules: Listing {
            items: vec![GitLabApprovalRule {
                id: 5,
                name: "Production reviewers".to_owned(),
                rule_type: "regular".to_owned(),
                approvals_required: 2,
                applies_to_all_protected_branches: true,
                protected_branches: vec![GitLabProtectedBranchRef {
                    name: "main".to_owned(),
                }],
                eligible_approver_ids: vec![20, 30],
                eligible_approvers: Vec::new(),
            }],
            error: None,
        },
        project_approvals_error: approvals_error,
        disable_overriding_approvers_per_merge_request: disable_override,
    };
    let settings = required_approvals_settings(1, 5);

    // (a) Qualifying rule exists, but per-MR overrides are allowed (Some(false)) -> Failed,
    //     retaining BOTH mr-override-setting and approval-rule-5 observations.
    let fail_res = rules::evaluate_approval_rule_on_production_branch(
        &base_reading(Some(false), None, None),
        settings.clone(),
    );
    assert_replays(&fail_res, Outcome::Failed);
    assert!(fail_res.observations().iter().any(|o| {
        o.key == "mr-override-setting"
            && o.detail
                .contains("disable_overriding_approvers_per_merge_request=false")
    }));
    assert!(
        fail_res
            .observations()
            .iter()
            .any(|o| o.key == "approval-rule-5")
    );

    // (b) Qualifying rule exists, but field omitted on wire (None) -> InsufficientEvidence.
    let missing_res = rules::evaluate_approval_rule_on_production_branch(
        &base_reading(None, None, None),
        settings.clone(),
    );
    assert_replays(&missing_res, Outcome::InsufficientEvidence);
    assert!(
        missing_res
            .observations()
            .iter()
            .any(|o| o.key == "mr-override-setting")
    );
    assert!(
        missing_res
            .observations()
            .iter()
            .any(|o| o.key == "approval-rule-5")
    );

    // (c) GET /projects/:id/approvals returned ScopeDenied -> InsufficientEvidence with
    //     Partial coverage, MissingPermission reason, and source-error observation.
    let scope_err_res = rules::evaluate_approval_rule_on_production_branch(
        &base_reading(None, Some(SourceError::ScopeDenied), None),
        settings.clone(),
    );
    assert_replays(&scope_err_res, Outcome::InsufficientEvidence);
    assert_eq!(
        scope_err_res.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        scope_err_res.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(
        scope_err_res
            .observations()
            .iter()
            .any(|o| o.key == "source-error" && o.source.contains("project approvals"))
    );

    // (d) Partial failure: /protected_branches 403 while /approvals returned Some(true) ->
    //     disableOverridingApproversPerMergeRequest masked to null so replay succeeds.
    let partial_pb_res = rules::evaluate_approval_rule_on_production_branch(
        &base_reading(Some(true), None, Some(SourceError::ScopeDenied)),
        settings.clone(),
    );
    let partial_bundle = assert_replays(&partial_pb_res, Outcome::InsufficientEvidence);
    assert!(partial_bundle.record["judged"]["disableOverridingApproversPerMergeRequest"].is_null());

    // (e) Qualifying rule exists AND per-MR overrides disabled (Some(true)) -> Passed,
    //     retaining BOTH mr-override-setting and approval-rule-5 observations.
    let pass_res = rules::evaluate_approval_rule_on_production_branch(
        &base_reading(Some(true), None, None),
        settings,
    );
    assert_replays(&pass_res, Outcome::Passed);
    assert!(pass_res.observations().iter().any(|o| {
        o.key == "mr-override-setting"
            && o.detail
                .contains("disable_overriding_approvers_per_merge_request=true")
    }));
    assert!(
        pass_res
            .observations()
            .iter()
            .any(|o| o.key == "approval-rule-5")
    );

    // (f) @2 replay rejects tampering disableOverridingApproversPerMergeRequest and rejects
    //     inconsistent partial-failure payload carrying a non-null override boolean.
    let mut tampered = portable::export("northwind", &pass_res).unwrap();
    tampered.record["judged"]["disableOverridingApproversPerMergeRequest"] = json!(false);
    readdress_gitlab_bundle(
        &mut tampered,
        APPROVAL_RULE_ON_PRODUCTION_BRANCH.check_prefix,
    );
    assert!(tampered.replay_judged(RULES, &JUDGES).is_err());

    let mut inconsistent = portable::export("northwind", &pass_res).unwrap();
    inconsistent.record["judged"]["sourceIncomplete"] = json!(true);
    inconsistent.record["outcome"] = json!("insufficient_evidence");
    readdress_gitlab_bundle(
        &mut inconsistent,
        APPROVAL_RULE_ON_PRODUCTION_BRANCH.check_prefix,
    );
    assert!(inconsistent.replay_judged(RULES, &JUDGES).is_err());

    // (g) Historical @1 bundle (without disableOverridingApproversPerMergeRequest) fails against
    //     current RULES alone and replays cleanly via RULES.into_iter().chain(V1_RULES).
    let mut legacy_v1 = portable::export("northwind", &pass_res).unwrap();
    legacy_v1.record["rule"]["version"] = json!(APPROVAL_RULE_ON_PRODUCTION_BRANCH_V1.version);
    legacy_v1.record["judged"]
        .as_object_mut()
        .unwrap()
        .remove("disableOverridingApproversPerMergeRequest");
    readdress_gitlab_bundle(
        &mut legacy_v1,
        APPROVAL_RULE_ON_PRODUCTION_BRANCH_V1.check_prefix,
    );
    assert!(legacy_v1.replay_judged(RULES, &JUDGES).is_err());
    let verified_v1 = legacy_v1
        .replay_judged(RULES.into_iter().chain(V1_RULES), &JUDGES)
        .expect("historical @1 approval-rule bundle must replay offline");
    assert_eq!(verified_v1.outcome, Outcome::Passed);

    // Catalog remediation names the GitLab UI checkbox and API field.
    let entry = rules::CATALOG
        .iter()
        .find(|entry| entry.rule.id == APPROVAL_RULE_ON_PRODUCTION_BRANCH.id)
        .expect("gitlab-approval-rule-on-production-branch catalog entry");
    assert!(
        entry
            .how_to_fix
            .contains("Prevent editing approval rules in merge requests")
    );
    assert!(
        entry
            .how_to_fix
            .contains("disable_overriding_approvers_per_merge_request")
    );
}
