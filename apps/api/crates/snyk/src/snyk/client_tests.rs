use std::{
    collections::HashMap,
    io::{Read, Write},
    net::TcpListener as StdTcpListener,
    path::PathBuf,
    time::Duration,
};

use axum::http::StatusCode;
use open_compliance_core::access::AccessPolicy;
use serde_json::json;
use tokio::time::Instant;
use url::Url;

use super::{
    API_TOKEN_FILE, Config, Failure, PERM_VIEW_ORG, PERM_VIEW_PROJECT_HISTORY, PERM_VIEW_PROJECTS,
    REGION, Region, SnykParameters, SourceError, WORKSPACE,
    client::{API_VERSION, ApiToken, SnykClient},
    is_official_origin, observe,
    test_support::{
        API_TOKEN, FakeSnyk, GROUP_NORTHWIND_ID, ISSUE_CRIT_OVERDUE_ID, ISSUE_LOW_CLEAN_ID,
        ORG_NORTHWIND_ID, ORG_PLATFORM_ID, OrgSpec, Page, UNKNOWN_SECRET_SENTINEL, json_api_list,
        org_json, token_file, token_file_with,
    },
};
use crate::connector_contract::{CoverageReason, health::HealthState};

fn prod_policy() -> AccessPolicy {
    AccessPolicy::new("https://compliance.example", false, false).unwrap()
}

fn map_lookup(entries: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = entries
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |key| map.get(key).cloned()
}

fn long_deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

#[test]
fn config_debug_redacts_token_file_and_official_origin_enforces_four_hosts() {
    let config = Config::from_settings(
        &prod_policy(),
        true,
        map_lookup(&[
            (WORKSPACE, "northwind"),
            (REGION, "SNYK-US-02"),
            (API_TOKEN_FILE, "/run/secrets/super-private-snyk-path"),
        ]),
    )
    .unwrap()
    .unwrap();
    let debug = format!("{config:?}");
    assert!(!debug.contains("super-private-snyk-path"));
    assert!(debug.contains("northwind"));
    assert!(debug.contains("Us02"));

    for region in Region::ALL {
        let origin = region.api_origin();
        assert!(
            is_official_origin(&origin),
            "official origin {origin} must pass"
        );
        assert!(SnykClient::new(origin).is_ok());
    }

    for rejected in [
        "http://api.snyk.io/rest",
        "https://api.snyk.io/v1",
        "https://api.snyk.io/",
        "https://api.snyk.io/rest/orgs",
        "https://api.snyk.io:8443/rest",
        "https://user:pass@api.snyk.io/rest",
        "https://api.snyk.io/rest?version=2024-10-15",
        "https://api.snyk.io/rest#frag",
        "https://evil.api.snyk.io/rest",
        "https://api.snyk.io.evil.example/rest",
        "https://127.0.0.1/rest",
    ] {
        let parsed = Url::parse(rejected).unwrap();
        assert!(
            !is_official_origin(&parsed),
            "origin {rejected} must be rejected"
        );
        assert_eq!(
            SnykClient::new(parsed).unwrap_err(),
            SourceError::InvalidResponse
        );
    }
}

#[test]
fn api_token_redacts_debug_and_rejects_invalid_bytes() {
    let token = ApiToken::new(&format!("  {API_TOKEN}\n")).unwrap();
    let debug = format!("{token:?}");
    assert_eq!(debug, "ApiToken(..)");
    assert!(!debug.contains(API_TOKEN));

    assert!(ApiToken::new("").is_none());
    assert!(ApiToken::new("   \r\n").is_none());
    assert!(ApiToken::new("token with spaces").is_none());
    assert!(ApiToken::new("bad\x00token").is_none());
    assert!(ApiToken::new("non-ascii-\u{00e9}").is_none());
}

#[tokio::test]
async fn scanned_and_clean_sends_exact_get_requests_and_never_leaks_secrets() {
    let fake = FakeSnyk::start().await;
    fake.scanned_and_clean();
    let (_dir, path) = token_file();
    let config =
        Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin.clone(), path);

    let observed = observe(
        &config,
        Vec::new(),
        SnykParameters::uniform(Some(7), Some(14), Some(30), Vec::new()),
        long_deadline(),
    )
    .await;

    assert_eq!(observed.failure, None);
    assert_eq!(observed.health.state, HealthState::Verified);
    assert_eq!(observed.health.reason, None);
    assert!(observed.inputs.all_listings_complete());
    assert_eq!(observed.inputs.orgs.len(), 1);
    assert_eq!(observed.inputs.orgs[0].id, ORG_NORTHWIND_ID);
    assert_eq!(observed.inputs.targets.len(), 2);
    assert_eq!(observed.inputs.projects.len(), 2);
    assert_eq!(observed.inputs.issues.len(), 1);
    assert_eq!(observed.inputs.issues[0].id, ISSUE_LOW_CLEAN_ID);

    let requests = fake.requests();
    assert_eq!(requests.len(), 4);
    assert!(requests.iter().all(|(method, _)| method == "GET"));
    assert!(requests[0].1.starts_with("/rest/orgs?"));
    assert!(requests[0].1.contains(&format!("version={API_VERSION}")));
    assert!(requests[0].1.contains("limit=100"));

    assert!(
        requests[1]
            .1
            .starts_with(&format!("/rest/orgs/{ORG_NORTHWIND_ID}/targets?"))
    );
    assert!(requests[1].1.contains("exclude_empty=false"));
    assert!(requests[1].1.contains("limit=100"));

    assert!(
        requests[2]
            .1
            .starts_with(&format!("/rest/orgs/{ORG_NORTHWIND_ID}/projects?"))
    );
    assert!(requests[2].1.contains("meta.latest_issue_counts=true"));
    assert!(requests[2].1.contains("meta.latest_dependency_total=true"));

    assert!(
        requests[3]
            .1
            .starts_with(&format!("/rest/orgs/{ORG_NORTHWIND_ID}/issues?"))
    );
    assert!(requests[3].1.contains("status=open"));
    assert!(
        !requests[3].1.contains("scan_item.type="),
        "issues query must omit scan_item.type and filter client-side to project security issues"
    );
    assert!(
        !requests[3].1.contains("ignored="),
        "issues query must omit ignored filter so both unignored and ignored open issues are returned"
    );

    let serialized = serde_json::to_string(&observed.inputs).unwrap();
    let debug = format!("{observed:?} {config:?}");
    assert!(!serialized.contains(API_TOKEN));
    assert!(!debug.contains(API_TOKEN));
    assert!(!serialized.contains(UNKNOWN_SECRET_SENTINEL));
    assert!(!debug.contains(UNKNOWN_SECRET_SENTINEL));
}

#[tokio::test]
async fn cursor_pagination_rejects_cross_origin_scheme_downgrade_and_traversal_links() {
    let prod_client = SnykClient::new(Region::Us01.api_origin()).unwrap();
    let current = Url::parse("https://api.snyk.io/rest/orgs?version=2024-10-15&limit=100").unwrap();
    for bad_link in [
        "https://evil.example/rest/orgs?version=2024-10-15&starting_after=p2",
        "http://api.snyk.io/rest/orgs?version=2024-10-15&starting_after=p2",
        "//evil.example/rest/orgs?version=2024-10-15&starting_after=p2",
        "https://api.snyk.io:8443/rest/orgs?version=2024-10-15&starting_after=p2",
        "https://user:pass@api.snyk.io/rest/orgs?version=2024-10-15&starting_after=p2",
        "/../v1/org/secrets?version=2024-10-15",
        "/rest/../v1/org/secrets?version=2024-10-15",
        "https://api.snyk.io/v1/orgs?version=2024-10-15",
    ] {
        assert_eq!(
            prod_client.resolve_next_link(&current, bad_link),
            Err(SourceError::InvalidResponse),
            "untrusted next link `{bad_link}` must be rejected"
        );
    }

    // End-to-end check: server returning a cross-origin `links.next` stops immediately without
    // making a second request.
    let fake = FakeSnyk::start().await;
    fake.clear_routes();
    fake.set_orgs(vec![Page::ok(json_api_list(
        vec![org_json(&OrgSpec {
            id: ORG_NORTHWIND_ID,
            name: "Northwind",
            slug: "northwind",
            group_id: Some(GROUP_NORTHWIND_ID),
            is_personal: false,
        })],
        Some(json!(
            "https://attacker.example/rest/orgs?starting_after=exfil"
        )),
    ))]);

    let client = SnykClient::new_for_test(fake.origin.clone()).unwrap();
    let token = ApiToken::new(API_TOKEN).unwrap();
    let listing = client.list_orgs(&token, long_deadline()).await;
    assert_eq!(listing.error, Some(SourceError::InvalidResponse));
    assert_eq!(fake.requests().len(), 1);
}

#[tokio::test]
async fn resolve_next_link_rejects_encoded_traversal_endpoint_jump_and_version_tampering() {
    let prod_client = SnykClient::new(Region::Us01.api_origin()).unwrap();
    let current = Url::parse(&format!(
        "https://api.snyk.io/rest/orgs/{ORG_NORTHWIND_ID}/issues?version={API_VERSION}&limit=100&status=open"
    ))
    .unwrap();

    for bad_link in [
        // Percent-encoded traversal & path separators.
        format!("/rest/%2e%2e/v1/user?version={API_VERSION}"),
        format!("/rest/%2E%2E/v1/user?version={API_VERSION}"),
        format!("/rest/.%2e/v1/user?version={API_VERSION}"),
        format!("/rest/orgs/{ORG_NORTHWIND_ID}/issues/%2e?version={API_VERSION}"),
        format!("/rest/orgs/{ORG_NORTHWIND_ID}/issues%2f..%2ftargets?version={API_VERSION}"),
        format!("/rest/orgs/{ORG_NORTHWIND_ID}/issues%5cother?version={API_VERSION}"),
        format!("/rest/../rest/orgs/{ORG_NORTHWIND_ID}/issues?version={API_VERSION}"),
        // Cross-endpoint and cross-org path jumps.
        format!("/rest/orgs/{ORG_PLATFORM_ID}/targets?version={API_VERSION}"),
        format!("/rest/orgs/{ORG_PLATFORM_ID}/issues?version={API_VERSION}"),
        format!("/rest/orgs/{ORG_NORTHWIND_ID}/targets?version={API_VERSION}"),
        format!("/rest/?version={API_VERSION}"),
        format!("/orgs/{ORG_NORTHWIND_ID}/projects?starting_after=c2"),
        // Downgraded, blank, case-variant, or duplicated version query params.
        format!("/rest/orgs/{ORG_NORTHWIND_ID}/issues?version=2023-01-01&starting_after=c2"),
        format!(
            "/rest/orgs/{ORG_NORTHWIND_ID}/issues?version={API_VERSION}~beta&starting_after=c2"
        ),
        format!("/rest/orgs/{ORG_NORTHWIND_ID}/issues?version=&starting_after=c2"),
        format!(
            "/rest/orgs/{ORG_NORTHWIND_ID}/issues?version=&version={API_VERSION}&starting_after=c2"
        ),
        format!(
            "/rest/orgs/{ORG_NORTHWIND_ID}/issues?version={API_VERSION}&version={API_VERSION}&starting_after=c2"
        ),
        format!("/rest/orgs/{ORG_NORTHWIND_ID}/issues?VERSION={API_VERSION}&starting_after=c2"),
        "?version=2023-01-01&starting_after=c2".to_owned(),
    ] {
        assert_eq!(
            prod_client.resolve_next_link(&current, &bad_link),
            Err(SourceError::InvalidResponse),
            "hardened next-link validation must reject `{bad_link}`"
        );
    }

    // Valid same-endpoint query-only and relative links still resolve and preserve API_VERSION.
    let query_only = prod_client
        .resolve_next_link(&current, "?starting_after=cursor-2")
        .unwrap();
    assert_eq!(query_only.path(), current.path());
    let query_only_versions: Vec<_> = query_only
        .query_pairs()
        .filter(|(k, _)| k == "version")
        .collect();
    assert_eq!(query_only_versions.len(), 1);
    assert_eq!(query_only_versions[0].1, API_VERSION);
    assert!(
        query_only
            .query_pairs()
            .any(|(k, v)| k == "starting_after" && v == "cursor-2")
    );

    let missing_rest_and_version = prod_client
        .resolve_next_link(
            &current,
            &format!("/orgs/{ORG_NORTHWIND_ID}/issues?starting_after=cursor-3"),
        )
        .unwrap();
    assert_eq!(missing_rest_and_version.path(), current.path());
    assert!(
        missing_rest_and_version
            .query_pairs()
            .any(|(k, v)| k == "version" && v == API_VERSION)
    );

    let exact_same = prod_client
        .resolve_next_link(
            &current,
            &format!(
                "/rest/orgs/{ORG_NORTHWIND_ID}/issues?version={API_VERSION}&starting_after=cursor-4"
            ),
        )
        .unwrap();
    assert_eq!(exact_same.path(), current.path());

    // End-to-end check: server attempting an endpoint jump on `/issues` is refused immediately.
    let fake = FakeSnyk::start().await;
    fake.clear_routes();
    fake.clear_requests();
    fake.set_issues(
        ORG_NORTHWIND_ID,
        vec![Page::ok(json_api_list(
            Vec::new(),
            Some(json!(format!(
                "/rest/orgs/{ORG_PLATFORM_ID}/targets?version={API_VERSION}"
            ))),
        ))],
    );
    let client = SnykClient::new_for_test(fake.origin.clone()).unwrap();
    let token = ApiToken::new(API_TOKEN).unwrap();
    let listing = client
        .list_issues(ORG_NORTHWIND_ID, &token, long_deadline())
        .await;
    assert_eq!(listing.error, Some(SourceError::InvalidResponse));
    assert_eq!(fake.requests().len(), 1);
}

#[tokio::test]
async fn transient_500_recovers_redirect_is_refused_and_oversized_body_is_rejected() {
    let fake = FakeSnyk::start().await;
    let client = SnykClient::new_for_test(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = ApiToken::new(API_TOKEN).unwrap();

    // 1. Transient 500 recovers on retry.
    fake.clear_routes();
    fake.set_orgs(vec![
        Page::status(StatusCode::INTERNAL_SERVER_ERROR),
        Page::ok(json_api_list(vec![], None)),
    ]);
    let recovered = client.list_orgs(&token, long_deadline()).await;
    assert_eq!(recovered.error, None);

    // 2. HTTP 302 redirect is never followed (Policy::none()) and fails Unavailable.
    fake.clear_routes();
    fake.clear_requests();
    fake.set_orgs(vec![Page::redirect("https://attacker.example/steal-token")]);
    let redirected = client.list_orgs(&token, long_deadline()).await;
    assert_eq!(redirected.error, Some(SourceError::Unavailable));
    assert_eq!(fake.requests().len(), 1);

    // 3. Oversized Content-Length body rejected with ResponseTooLarge.
    fake.clear_routes();
    let big_body = format!(r#"{{"data":[],"padding":"{}"}}"#, "x".repeat(512));
    fake.set_orgs(vec![Page::raw(StatusCode::OK, big_body.into_bytes())]);
    let capped_client = SnykClient::new_for_test(fake.origin.clone())
        .unwrap()
        .with_max_response_body_bytes(256);
    let oversized_cl = capped_client.list_orgs(&token, long_deadline()).await;
    assert_eq!(oversized_cl.error, Some(SourceError::ResponseTooLarge));

    // 4. Oversized chunked streaming body (no Content-Length) also rejected with ResponseTooLarge.
    let raw_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let raw_addr = raw_listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = raw_listener.accept() {
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 512];
            while req_buf.len() < 4096 && !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req_buf.extend_from_slice(&tmp[..n]),
                }
            }
            let chunk = "a".repeat(300);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.api+json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                chunk.len(),
                chunk
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    let chunked_origin = Url::parse(&format!("http://{raw_addr}/rest")).unwrap();
    let chunked_client = SnykClient::new_for_test(chunked_origin)
        .unwrap()
        .with_max_response_body_bytes(128);
    let oversized_chunked = chunked_client.list_orgs(&token, long_deadline()).await;
    assert_eq!(oversized_chunked.error, Some(SourceError::ResponseTooLarge));
    handle.join().unwrap();
}

#[tokio::test]
async fn unreadable_401_403_secret_missing_empty_orgs_and_multi_org_partial_failure() {
    let fake = FakeSnyk::start().await;

    // 1. Secret unreadable (missing file).
    let missing_config = Config::with_origin_for_test(
        "northwind",
        Region::Us01,
        None,
        fake.origin.clone(),
        PathBuf::from("/nonexistent/snyk-token-file"),
    );
    let unreadable = observe(
        &missing_config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(unreadable.failure, Some(Failure::SecretUnreadable));
    assert_eq!(unreadable.health.state, HealthState::Degraded);
    assert_eq!(
        unreadable.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );

    // 2. Empty/invalid token file.
    let (_empty_dir, empty_path) = token_file_with("   \n");
    let empty_token_config = Config::with_origin_for_test(
        "northwind",
        Region::Us01,
        None,
        fake.origin.clone(),
        empty_path,
    );
    let empty_token = observe(
        &empty_token_config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(empty_token.failure, Some(Failure::SecretUnreadable));

    // 3. HTTP 401 revoked / wrong region.
    let (_dir, path) = token_file();
    let config =
        Config::with_origin_for_test("northwind", Region::Eu01, None, fake.origin.clone(), path);
    fake.unreadable_revoked_401();
    let revoked = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(revoked.failure, Some(Failure::TokenRefused));
    assert_eq!(revoked.health.state, HealthState::Revoked);
    assert_eq!(revoked.health.reason, None);
    let auth_msg = SourceError::Authentication.to_string();
    assert!(auth_msg.contains("Enterprise"));
    assert!(auth_msg.contains("region"));
    assert!(!auth_msg.contains(API_TOKEN));

    // 4. HTTP 403 on `/issues` only preserves targets & projects and records snapshot permission.
    fake.unreadable_missing_permission_403_issues();
    let denied_issues = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(denied_issues.failure, None);
    assert_eq!(denied_issues.health.state, HealthState::Degraded);
    assert_eq!(
        denied_issues.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert!(denied_issues.inputs.targets_complete());
    assert!(denied_issues.inputs.projects_complete());
    assert!(!denied_issues.inputs.issues_complete());
    assert_eq!(
        denied_issues.inputs.missing_permissions,
        vec![PERM_VIEW_PROJECT_HISTORY.to_owned()]
    );

    // 5. HTTP 403 on `/orgs` records `org.read`.
    fake.clear_routes();
    fake.set_orgs(vec![Page::status(StatusCode::FORBIDDEN)]);
    let denied_orgs = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(denied_orgs.failure, None);
    assert_eq!(
        denied_orgs.inputs.missing_permissions,
        vec![PERM_VIEW_ORG.to_owned()]
    );

    // 6. HTTP 403 on `/targets` and `/projects` deduplicates `org.project.read`.
    fake.scanned_and_clean();
    fake.set_targets(ORG_NORTHWIND_ID, vec![Page::status(StatusCode::FORBIDDEN)]);
    fake.set_projects(ORG_NORTHWIND_ID, vec![Page::status(StatusCode::FORBIDDEN)]);
    let denied_projects = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(
        denied_projects.inputs.missing_permissions,
        vec![PERM_VIEW_PROJECTS.to_owned()]
    );

    // 7. Persistent HTTP 500 on `/orgs` sets Failure::Unavailable.
    fake.unreadable_server_error_500();
    let unavailable = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(unavailable.failure, Some(Failure::Unavailable));
    assert_eq!(unavailable.health.state, HealthState::Degraded);
    assert_eq!(
        unavailable.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );

    // 8. Empty orgs list succeeds cleanly with 0 orgs.
    fake.empty_orgs();
    let empty = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(empty.failure, None);
    assert_eq!(empty.health.state, HealthState::Verified);
    assert!(empty.inputs.orgs.is_empty());
    assert!(empty.inputs.all_listings_complete());

    // 9. Multi-org partial failure retains Org 1's overdue finding and records Org 2's 403.
    fake.multi_org_partial_failure();
    let partial = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(partial.failure, None);
    assert_eq!(partial.health.state, HealthState::Degraded);
    assert_eq!(
        partial.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(partial.inputs.orgs.len(), 2);
    assert_eq!(partial.inputs.targets.len(), 2);
    assert_eq!(partial.inputs.projects.len(), 2);
    assert_eq!(partial.inputs.issues.len(), 1);
    assert_eq!(partial.inputs.issues[0].org_id, ORG_NORTHWIND_ID);
    assert_eq!(partial.inputs.issues[0].id, ISSUE_CRIT_OVERDUE_ID);
    assert_eq!(partial.inputs.org_errors.len(), 1);
    assert_eq!(partial.inputs.org_errors[0].org_id, ORG_PLATFORM_ID);
    assert_eq!(
        partial.inputs.org_errors[0].issues_error,
        Some(SourceError::PermissionDenied)
    );
    assert!(!partial.inputs.all_listings_complete());
    assert!(partial.inputs.targets_complete());
    assert!(partial.inputs.projects_complete());
    assert!(partial.inputs.projects_complete_for_org(ORG_NORTHWIND_ID));
    assert!(!partial.inputs.issues_complete());

    // 10. Mid-run HTTP 401 revocation stops querying remaining endpoints/orgs and marks all
    // skipped endpoints incomplete with SourceError::Authentication.
    fake.multi_org_partial_failure();
    fake.set_targets(
        ORG_NORTHWIND_ID,
        vec![Page::status(StatusCode::UNAUTHORIZED)],
    );
    fake.clear_requests();
    let mid_revoked = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(mid_revoked.failure, Some(Failure::TokenRefused));
    assert_eq!(mid_revoked.health.state, HealthState::Revoked);
    assert_eq!(mid_revoked.inputs.org_errors.len(), 2);
    assert!(!mid_revoked.inputs.targets_complete());
    assert!(!mid_revoked.inputs.projects_complete());
    assert!(
        !mid_revoked
            .inputs
            .projects_complete_for_org(ORG_NORTHWIND_ID)
    );
    assert!(
        !mid_revoked
            .inputs
            .projects_complete_for_org(ORG_PLATFORM_ID)
    );
    assert!(!mid_revoked.inputs.issues_complete());
    // Only GET /orgs and GET /orgs/{org1}/targets ran before stopping.
    assert_eq!(fake.requests().len(), 2);
}
