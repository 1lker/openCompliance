//! Comprehensive unit, synthetic-fixture, streaming-transport, private-CA TLS, 64 KiB portable
//! replay, and DB-backed tests for the GitLab connector (IAN-68).

use std::{
    io::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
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
        SourceError, is_forbidden_production_ip, link_next_page, next_page_number,
        normalize_base_url, parse_ca_cert_pem, validate_resolved_ips,
    },
    fixture_seal,
    routes::{self, ConnectRequest, RetrospectiveApprovalRequest, ScheduleRequest},
    rules::{
        self, APPROVAL_RULE_ON_PRODUCTION_BRANCH, APPROVAL_RULE_PARAMETERS,
        APPROVALS_RESET_ON_PUSH, AUTHOR_AND_COMMITTERS_CANNOT_APPROVE, ApprovalRuleReading,
        EMERGENCY_LABEL, JUDGES, MERGED_MR_APPROVED, MERGED_MR_PARAMETERS, MergedMrWindowReading,
        MrApprovalReceipt, MrReceipt, PLAN_UNAVAILABLE_DETAIL, ProjectApprovalsReading,
        REQUIRED_APPROVALS_RANGE, RETROSPECTIVE_APPROVAL_DAYS, RULES, RetrospectiveApprovalReceipt,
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
    assert_eq!(validate_resolved_ips(&[]), Err(ConfigError::InvalidBaseUrl));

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
    let merged_at = ts("2026-12-01T12:00:00Z");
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
    let correlated = rules::correlate_mr_evidence(Some(&approvals), &versions, &notes, merged_at);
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
    let stale = rules::correlate_mr_evidence(Some(&approvals), &versions, &stale_notes, merged_at);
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
    let reset = rules::correlate_mr_evidence(Some(&approvals), &versions, &reset_notes, merged_at);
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

    // 4. 325-3: Missing approver_gitlab_username -> fail closed to InsufficientEvidence naming why.
    let mut unverified_retro = emergency_mr.clone();
    unverified_retro.retrospective_approval = Some(RetrospectiveApprovalReceipt {
        approver_member_id: "member-carol".to_owned(),
        approver_gitlab_username: None,
        approver_email: Some("carol@northwind.example".to_owned()),
        approved_at: ts("2026-12-02T10:00:00Z"),
        reason: "Reviewed without GitLab username".to_owned(),
    });
    let mut reading_unverified = base_window(vec![unverified_retro]);
    reading_unverified.finished_at = ts("2026-12-04T00:00:00Z");
    let res_unverified =
        rules::evaluate_merged_mr_approved(&reading_unverified, emergency_settings.clone());
    assert_replays(&res_unverified, Outcome::InsufficientEvidence);
    assert!(
        res_unverified
            .observations()
            .iter()
            .any(|o| o.detail.contains("cannot be verified") && o.detail.contains("alice"))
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
    assert_replays(
        &rules::evaluate_merged_mr_approved(&base_window(vec![emergency_mr.clone()]), missing_days),
        Outcome::InsufficientEvidence,
    );

    // 8. Unset emergency_label while retrospective_approval_days is set -> InsufficientEvidence.
    let missing_label = Settings::defaults(&MERGED_MR_PARAMETERS).with(
        RETROSPECTIVE_APPROVAL_DAYS.key,
        SettingValue::Days { days: 2 },
    );
    assert_replays(
        &rules::evaluate_merged_mr_approved(&base_window(vec![emergency_mr]), missing_label),
        Outcome::InsufficientEvidence,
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

    // 1. Chunked response exceeding 8 MiB (no Content-Length) -> InvalidResponse.
    let oversized = FakeRawHttpServer::start(RawStreamMode::ChunkedOversized {
        total_bytes: 9 * 1024 * 1024,
    })
    .await;
    let client_over = GitLabClient::connect_validated(&oversized.origin, None, false)
        .await
        .unwrap();
    assert_eq!(
        client_over.inspect_token(&token, None).await.unwrap_err(),
        SourceError::InvalidResponse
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
            }],
            error: None,
        },
        project_approvals_error: None,
    };

    // 325-22: Unset required_approvals MUST return InsufficientEvidence naming required_approvals.
    let unset_res = rules::evaluate_approval_rule_on_production_branch(
        &premium_reading,
        Settings::defaults(&APPROVAL_RULE_PARAMETERS),
    );
    assert_replays(&unset_res, Outcome::InsufficientEvidence);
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

    // Protected branches 403 -> CoverageReason::MissingPermission.
    let mut reading_pb_403 = free_reading;
    reading_pb_403.protected_branches = protected_403;
    reading_pb_403.approval_rules = Listing {
        items: Vec::new(),
        error: None,
    };
    reading_pb_403.project_approvals_error = None;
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
        let (status, body) = routes::map_source_error(error);
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body.0.error, code);
    }
}

#[test]
fn approval_rule_catalog_covers_all_four_shipped_rules() {
    assert_eq!(RULES.len(), 4);
    assert_eq!(rules::CATALOG.len(), 4);
    assert_eq!(JUDGES.len(), 4);
    for (rule, entry) in RULES.iter().zip(rules::CATALOG.iter()) {
        assert_eq!(rule.id, entry.rule.id);
        assert!(entry.knows_version(rule.version));
    }
    assert!(REQUIRED_APPROVALS_RANGE.default.is_none());
}

// ---- DB-backed integration tests ----

async fn db_pool_and_workspace(suffix: &str) -> (sqlx::PgPool, String, access::Member) {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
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
            "merge_requests_disable_committers_approval": true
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
            "merge_requests_disable_committers_approval": true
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
    store::record_retrospective_approval(&mut tx, &member, 101, 17, Some("carol"), "Emergency fix")
        .await
        .unwrap()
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
        "gitlab_retrospective_approvals",
    ] {
        let count: i64 = sqlx::query_scalar(&format!(
            "SELECT COUNT(*) FROM {table} WHERE workspace_id = $1"
        ))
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
async fn db_retrospective_approval_stamps_server_time_preserves_email_and_refuses_overwrite() {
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
        Some("carol"),
        "Verified production emergency hotfix",
    )
    .await
    .unwrap()
    .expect("first retrospective approval should be recorded");
    assert_eq!(first.approver_gitlab_username.as_deref(), Some("carol"));
    assert_eq!(
        first.approver_email.as_deref(),
        Some("carol@northwind.example")
    );
    assert!(first.approved_at >= before);

    // Second recording for the same MR must NOT silently overwrite; returns None.
    let duplicate = store::record_retrospective_approval(
        &mut tx,
        &member,
        101,
        17,
        Some("dave"),
        "Attempted overwrite",
    )
    .await
    .unwrap();
    assert!(duplicate.is_none());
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

    // 325-13: Completely read window with open emergency MR returns InsufficientEvidence on the MR
    // check, YET run.complete == true and checkpoint STILL advances to window_until!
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
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        checkpoint.is_some(),
        "open emergency MR in completely read window must not stall checkpointing"
    );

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
        "INSERT INTO gitlab_collection_checkpoints (workspace_id, project_id, checkpoint)
         VALUES ($1, 101, $2)
         ON CONFLICT (workspace_id, project_id) DO UPDATE SET checkpoint = EXCLUDED.checkpoint",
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
