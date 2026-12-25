//! Comprehensive unit, synthetic-fixture, streaming-transport, private-CA TLS, 64 KiB portable
//! replay, and DB-backed tests for the GitLab connector (IAN-68).

use std::{
    io::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use tempfile::NamedTempFile;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;

use open_compliance_core::net_guard::is_forbidden_server_ip;

use super::{
    Config,
    client::{
        AccessToken, ConfigError, GitLabActor, GitLabClient, SourceError,
        is_forbidden_non_loopback_ip, link_next_page, next_page_number, normalize_base_url,
        parse_ca_cert_pem, validate_resolved_ips,
    },
    fixture_seal,
    routes::{self, ConnectRequest},
    rules::{
        self, APPROVAL_RULE_ON_PRODUCTION_BRANCH, APPROVALS_RESET_ON_PUSH,
        AUTHOR_AND_COMMITTERS_CANNOT_APPROVE, MERGED_MR_APPROVED, MERGED_MR_PARAMETERS,
        MergedMrWindowReading, MrApprovalReceipt, MrReceipt, REQUIRED_APPROVALS_RANGE,
    },
    store::{self, ClaimedLease, ConnectInput, ExplicitWindow, RunError, TargetConflict, Trigger},
    test_support::{FakeGitLab, FakePage, FakeTlsGitLab, MISSING_BRANCH, user_basic},
};
use crate::{
    access::{self},
    connector_contract::{
        CoverageReason, CoverageState, FailingResource, Provider,
        health::{self, HealthState},
        portable,
        schedule::LEASE_SECONDS,
    },
    connector_inventory, secret_file,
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

// ---- 325-1: Startup secret-file config, no raw token in request body, zeroization ----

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
            "HTTPS://GitLab.Corp.Example:443/",
            "https://gitlab.corp.example",
        ),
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
    assert!(is_forbidden_server_ip(IpAddr::V4(Ipv4Addr::new(
        169, 254, 169, 254
    ))));
    assert!(is_forbidden_server_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(is_forbidden_server_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(!is_forbidden_server_ip(IpAddr::V4(Ipv4Addr::new(
        10, 20, 30, 40
    ))));
    assert!(!is_forbidden_server_ip(IpAddr::V6(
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

// ---- 325-12 & 325-37: MR head/push timing, server /versions + /notes, overwritten rules, counts ----

// ---- 325-14: Portable 64 KiB MAX_BYTES guaranteed across large populations ----

// ---- 325-29: Streaming body cap, mid-body deadline, sequential pagination, Link header ----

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

    // One of three is deleted between the pages. The number of pages stays the same, and the
    // third, never read, moves onto the first page.
    let merged = "/api/v4/projects/101/merge_requests?state=merged&target_branch=main&\
                  updated_after=2026-01-01T00%3A00%3A00%2B00%3A00&order_by=created_at&sort=asc";
    let members = "/api/v4/projects/101/members/all?";
    for (path, first, second) in [
        (
            format!("{merged}&"),
            json!([1, 2].map(|iid| json!({
                "iid": iid, "target_branch": "main", "author": { "id": 1, "username": "ada" }
            }))),
            json!([]),
        ),
        (
            members.to_owned(),
            json!([{ "id": 1, "username": "ada" }, { "id": 2, "username": "grace" }]),
            json!([]),
        ),
    ] {
        fake.set(
            &format!("{path}per_page=100&page=1"),
            FakePage::ok(first)
                .header("x-next-page", "2")
                .header("x-total-pages", "2")
                .header("x-total", "3"),
        );
        fake.set(
            &format!("{path}per_page=100&page=2"),
            FakePage::ok(second)
                .header("x-next-page", "")
                .header("x-total-pages", "2")
                .header("x-total", "2"),
        );
    }
    let from = "2026-01-01T00:00:00Z".parse().unwrap();
    let merged = client
        .list_merged_merge_requests(&token, 101, "main", from, None)
        .await;
    assert_eq!(merged.items.len(), 2);
    assert_eq!(merged.error, Some(SourceError::PaginationGap));
    // Nothing merged is only an answer for a branch that exists.
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([])),
    );
    for (branch, error) in [
        ("release", None),
        (MISSING_BRANCH, Some(SourceError::BranchNotFound)),
    ] {
        let merged = client
            .list_merged_merge_requests(&token, 101, branch, from, None)
            .await;
        assert_eq!((merged.items.len(), merged.error), (0, error));
    }
    let members = client.list_project_members(&token, 101, None).await;
    assert_eq!(members.items.len(), 2);
    assert_eq!(members.error, Some(SourceError::PaginationGap));

    // GitLab's total of the notes also counts those the token may not read.
    fake.set(
        "/api/v4/projects/101/merge_requests/1/notes?activity_filter=only_activity&\
         order_by=created_at&sort=asc&per_page=100&page=1",
        FakePage::ok(
            json!([{ "id": 1, "body": "approved this merge request", "system": true,
            "created_at": "2026-01-02T00:00:00Z" }]),
        )
        .header("x-total", "2"),
    );
    let notes = client
        .merge_request_system_notes(&token, 101, 1, None)
        .await;
    assert_eq!((notes.items.len(), notes.error), (1, None));
}

// ---- 325-22, 325-35, 325-36, 325-44: required_approvals, Free tier, protected_branches 403, PEM ----

// ---- 325-34 & 325-18: Token expiry warnings & health_change semantics ----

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

    let mut failed = base_mr();
    failed.approvers.clear();
    let mut second = failed.clone();
    second.mr_iid = 18;
    let settings = Settings::defaults(&MERGED_MR_PARAMETERS);
    let mut window = base_window(vec![
        failed,
        second,
        MrReceipt {
            mr_iid: 19,
            ..base_mr()
        },
    ]);
    let result = rules::evaluate_merged_mr_approved(&window, settings.clone());
    assert_eq!(
        result.failing_resources(),
        &[
            FailingResource::new("merge-request/101/17", "!17"),
            FailingResource::new("merge-request/101/18", "!18"),
        ]
    );
    window.merge_requests[1].head_sha = None;
    let mixed = rules::evaluate_merged_mr_approved(&window, settings.clone());
    assert_eq!(mixed.outcome(), crate::connector_contract::Outcome::Failed);
    assert!(mixed.failing_resources().is_empty());

    let result = rules::evaluate_merged_mr_approved(&base_window(vec![base_mr()]), settings);
    let exported = serde_json::to_string(&portable::export("northwind", &result).unwrap()).unwrap();
    assert!(!exported.contains(secret));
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
        routes::finish_disconnect(&mut tx, &workspace, "op-1", true, &None)
            .await
            .unwrap()
    );
    // 325-38: Second disconnect when both connection and inventory are already disconnected
    // returns false and emits no duplicate event.
    assert!(
        !routes::finish_disconnect(&mut tx, &workspace, "op-1", false, &None)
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
        routes::finish_disconnect(&mut tx2, &workspace, "op-1", true, &None)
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
    store::record_retrospective_approval(
        &mut tx,
        &member,
        101,
        17,
        "carol",
        "Emergency fix",
        Some("https://tracker.example/CHG-17#note_4"),
    )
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
        store::disconnect_by_ids(&mut tx, &workspace, "op-1", None)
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

// ---- 325-61 (P2): SSRF 0.0.0.0/8, NAT64, SIIT, non-secure IMDS & DNS failure ----

#[tokio::test]
async fn ssrf_blocks_zero_net_nat64_siit_and_non_secure_imds() {
    for ip_str in [
        "0.0.0.0",
        "0.0.0.1",
        "0.255.255.255",
        "100.100.100.200",
        "fd00:ec2::254",
        "64:ff9b::169.254.169.254",
        "64:ff9b::127.0.0.1",
        "::ffff:0:169.254.169.254",
        "::ffff:169.254.169.254",
        "::ffff:0:127.0.0.1",
    ] {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(
            is_forbidden_server_ip(ip),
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

// ---- 325-47 / 325-64: Multi-run open emergency MR carry-forward with checkpoint advancement ----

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
            "eligible_approvers": []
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
    let rule_chk4 = r4
        .checks
        .iter()
        .find(|c| c.rule_id == APPROVAL_RULE_ON_PRODUCTION_BRANCH.id)
        .unwrap();
    assert_eq!(
        rule_chk4.outcome, "failed",
        "GitLab approves a rule nobody can approve by itself, so it must not count"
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
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::ok(json!({
            "reset_approvals_on_push": false,
            "selective_code_owner_removals": false,
            "merge_requests_author_approval": true,
            "merge_requests_disable_committers_approval": false,
            "disable_overriding_approvers_per_merge_request": true
        })),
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
    for rule in [
        APPROVAL_RULE_ON_PRODUCTION_BRANCH,
        AUTHOR_AND_COMMITTERS_CANNOT_APPROVE,
        APPROVALS_RESET_ON_PUSH,
    ] {
        let check = r5.checks.iter().find(|c| c.rule_id == rule.id).unwrap();
        let resources: serde_json::Value = sqlx::query_scalar(
            "SELECT record->'failingResources' FROM connector_check_records WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(&workspace)
        .bind(&check.check_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            resources,
            json!([{"id": "project/101", "name": "northwind/platform-api"}])
        );
    }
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
