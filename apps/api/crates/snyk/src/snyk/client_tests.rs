use std::{
    collections::HashMap,
    io::{Read, Write},
    net::TcpListener as StdTcpListener,
    path::PathBuf,
    time::Duration,
};

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use open_compliance_core::access::AccessPolicy;
use reqwest::header::{self, HeaderMap, HeaderValue};
use serde_json::json;
use tokio::time::Instant;
use url::Url;

use super::{
    API_TOKEN_FILE, Config, Failure, ORG_ID, PERM_VIEW_ORG, PERM_VIEW_PROJECT_HISTORY,
    PERM_VIEW_PROJECTS, REGION, Region, SnykParameters, SourceError, WORKSPACE,
    client::{API_VERSION, ApiToken, SnykClient, ratelimit_reset, retry_after},
    is_official_origin, observe, parse_org_id,
    test_support::{
        API_TOKEN, FakeSnyk, GROUP_NORTHWIND_ID, IGNORE_TRAIL_ID, ISSUE_CLOUD_ENV_ID,
        ISSUE_CRIT_IGNORED_ID, ISSUE_CRIT_OVERDUE_ID, ISSUE_CRIT_RECENT_ID, ISSUE_HIGH_OVERDUE_ID,
        ISSUE_INACTIVE_PROJECT_ID, ISSUE_INFO_ID, ISSUE_LOW_CLEAN_ID, ISSUE_RESOLVED_ID, IssueSpec,
        ORG_NORTHWIND_ID, ORG_PLATFORM_ID, OrgSpec, PROJECT_INACTIVE_ID, PROJECT_NULL_SCAN_ID,
        PROJECT_PAYMENTS_NPM_ID, PROJECT_STALE_ID, PROJECT_WEB_NPM_ID, Page, ProjectSpec,
        TARGET_EMPTY_ID, TARGET_INACTIVE_ID, TARGET_PAYMENTS_ID, TARGET_WEB_ID, TargetSpec,
        UNKNOWN_SECRET_SENTINEL, issue_json, json_api_list, org_json, project_json, target_json,
        token_file, token_file_with,
    },
};
use crate::{
    connector_contract::{CoverageReason, health::HealthState},
    http_support::rate_limit_wait,
    limits::TEXT_MAX,
};

fn prod_policy() -> AccessPolicy {
    AccessPolicy::new("https://compliance.example", false, false).unwrap()
}

fn demo_policy() -> AccessPolicy {
    AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap()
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
fn config_returns_none_when_all_settings_unset() {
    let loaded = Config::from_settings(&prod_policy(), true, |_| None).unwrap();
    assert!(loaded.is_none());
}

#[test]
fn config_rejects_public_demo_and_missing_shared_oidc() {
    let settings = map_lookup(&[
        (WORKSPACE, "northwind"),
        (REGION, "SNYK-US-01"),
        (API_TOKEN_FILE, "/run/secrets/snyk_api_token"),
    ]);

    let demo_err = Config::from_settings(&demo_policy(), true, &settings).unwrap_err();
    assert!(demo_err.to_string().contains("public demo"));

    let oidc_err = Config::from_settings(&prod_policy(), false, &settings).unwrap_err();
    assert!(oidc_err.to_string().contains("shared OIDC"));
}

#[test]
fn config_validates_workspace_region_token_file_and_optional_org_id() {
    // Valid multi-org discovery with mixed-case region and surrounding whitespace.
    let valid_eu = Config::from_settings(
        &prod_policy(),
        true,
        map_lookup(&[
            (WORKSPACE, "northwind"),
            (REGION, "  snyk-eu-01  "),
            (API_TOKEN_FILE, " /run/secrets/snyk_token "),
        ]),
    )
    .unwrap()
    .unwrap();
    assert_eq!(valid_eu.workspace(), "northwind");
    assert_eq!(valid_eu.region(), Region::Eu01);
    assert_eq!(valid_eu.org_id(), None);
    assert_eq!(valid_eu.scope_id(), "SNYK-EU-01");
    assert_eq!(valid_eu.token_file(), "/run/secrets/snyk_token");

    // Valid pinned org UUID normalized to canonical lowercase.
    let upper_uuid = "11111111-2222-4333-8444-ABCDEFABCDEF";
    let valid_pinned = Config::from_settings(
        &prod_policy(),
        true,
        map_lookup(&[
            (WORKSPACE, "northwind"),
            (REGION, "SNYK-AU-01"),
            (API_TOKEN_FILE, "/run/secrets/snyk_token"),
            (ORG_ID, upper_uuid),
        ]),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        valid_pinned.org_id(),
        Some("11111111-2222-4333-8444-abcdefabcdef")
    );
    assert_eq!(
        valid_pinned.scope_id(),
        "SNYK-AU-01:11111111-2222-4333-8444-abcdefabcdef"
    );

    // Rejects demo workspace, invalid workspace, invalid region, blank token file, bad org UUID.
    for (label, entries, expected_prefix) in [
        (
            "demo workspace",
            vec![
                (WORKSPACE, "demo"),
                (REGION, "SNYK-US-01"),
                (API_TOKEN_FILE, "/run/secrets/snyk_token"),
            ],
            WORKSPACE,
        ),
        (
            "missing workspace",
            vec![
                (REGION, "SNYK-US-01"),
                (API_TOKEN_FILE, "/run/secrets/snyk_token"),
            ],
            WORKSPACE,
        ),
        (
            "unknown region",
            vec![
                (WORKSPACE, "northwind"),
                (REGION, "SNYK-JP-01"),
                (API_TOKEN_FILE, "/run/secrets/snyk_token"),
            ],
            REGION,
        ),
        (
            "blank token file",
            vec![
                (WORKSPACE, "northwind"),
                (REGION, "SNYK-US-02"),
                (API_TOKEN_FILE, "   "),
            ],
            API_TOKEN_FILE,
        ),
        (
            "malformed org uuid",
            vec![
                (WORKSPACE, "northwind"),
                (REGION, "SNYK-US-01"),
                (API_TOKEN_FILE, "/run/secrets/snyk_token"),
                (ORG_ID, "not-a-uuid"),
            ],
            ORG_ID,
        ),
    ] {
        let err = Config::from_settings(&prod_policy(), true, map_lookup(&entries)).unwrap_err();
        assert!(
            err.to_string().starts_with(expected_prefix),
            "{label}: expected error starting with {expected_prefix}, got {err}"
        );
    }

    assert_eq!(
        parse_org_id("11111111-2222-4333-8444-555555555501").as_deref(),
        Some(ORG_NORTHWIND_ID)
    );
    assert_eq!(parse_org_id("11111111222243338444555555555501"), None);
    assert_eq!(parse_org_id("11111111-2222-4333-8444-55555555550g"), None);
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

#[test]
fn retry_after_and_ratelimit_reset_parse_seconds_http_date_and_epoch() {
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
    assert_eq!(retry_after("45", now), Some(Duration::from_secs(45)));
    assert_eq!(
        retry_after("Wed, 09 Dec 2026 12:01:30 GMT", now),
        Some(Duration::from_secs(90))
    );
    assert_eq!(
        retry_after("Wed, 09 Dec 2026 11:59:00 GMT", now),
        Some(Duration::ZERO)
    );
    assert_eq!(retry_after("not-a-date", now), None);

    assert_eq!(
        ratelimit_reset("15", now.timestamp()),
        Some(Duration::from_secs(15))
    );
    let epoch = (now.timestamp() + 30).to_string();
    assert_eq!(
        ratelimit_reset(&epoch, now.timestamp()),
        Some(Duration::from_secs(30))
    );
    assert_eq!(ratelimit_reset("bad", now.timestamp()), None);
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
async fn project_last_scanned_at_uses_max_of_three_timestamps_or_none() {
    let fake = FakeSnyk::start().await;
    fake.clear_routes();
    let t1 = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
    let t2 = Utc.with_ymd_and_hms(2026, 12, 5, 15, 30, 0).unwrap();
    let t3 = Utc.with_ymd_and_hms(2026, 12, 8, 9, 45, 0).unwrap();
    let projects = vec![
        project_json(&ProjectSpec {
            id: PROJECT_PAYMENTS_NPM_ID,
            target_id: TARGET_PAYMENTS_ID,
            name: "payments:cli-newest",
            status: "active",
            project_type: "npm",
            issue_counts_updated_at: Some(t1),
            dependency_total_updated_at: Some(t2),
            cli_monitored_at: Some(t3),
        }),
        project_json(&ProjectSpec {
            id: PROJECT_WEB_NPM_ID,
            target_id: TARGET_WEB_ID,
            name: "web:deps-newest",
            status: "active",
            project_type: "npm",
            issue_counts_updated_at: Some(t1),
            dependency_total_updated_at: Some(t2),
            cli_monitored_at: None,
        }),
        project_json(&ProjectSpec {
            id: PROJECT_NULL_SCAN_ID,
            target_id: TARGET_EMPTY_ID,
            name: "worker:no-timestamps",
            status: "active",
            project_type: "cargo",
            issue_counts_updated_at: None,
            dependency_total_updated_at: None,
            cli_monitored_at: None,
        }),
    ];
    fake.set_projects(
        ORG_NORTHWIND_ID,
        vec![Page::ok(json_api_list(projects, None))],
    );

    let client = SnykClient::new_for_test(fake.origin.clone()).unwrap();
    let token = ApiToken::new(API_TOKEN).unwrap();
    let listing = client
        .list_projects(ORG_NORTHWIND_ID, &token, long_deadline())
        .await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.items.len(), 3);
    assert_eq!(listing.items[0].last_scanned_at, Some(t3));
    assert_eq!(listing.items[1].last_scanned_at, Some(t2));
    assert_eq!(listing.items[2].last_scanned_at, None);
}

#[tokio::test]
async fn issues_fixture_preserves_ignored_info_cvss_tenths_and_drops_resolved_and_environment() {
    let fake = FakeSnyk::start().await;
    fake.critical_and_high_past_deadline();
    let (_dir, path) = token_file();
    let config =
        Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin.clone(), path);

    let observed = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(observed.failure, None);
    assert!(observed.inputs.all_listings_complete());

    let ids: Vec<&str> = observed
        .inputs
        .issues
        .iter()
        .map(|issue| issue.id.as_str())
        .collect();
    assert!(ids.contains(&ISSUE_CRIT_OVERDUE_ID));
    assert!(ids.contains(&ISSUE_HIGH_OVERDUE_ID));
    assert!(ids.contains(&ISSUE_CRIT_RECENT_ID));
    assert!(ids.contains(&ISSUE_CRIT_IGNORED_ID));
    assert!(ids.contains(&ISSUE_INFO_ID));
    assert!(ids.contains(&ISSUE_INACTIVE_PROJECT_ID));
    assert!(
        !ids.contains(&ISSUE_CLOUD_ENV_ID),
        "non-project environment issue must be defensively filtered out"
    );
    assert!(
        !ids.contains(&ISSUE_RESOLVED_ID),
        "resolved issue must be defensively filtered out"
    );

    let overdue_crit = observed
        .inputs
        .issues
        .iter()
        .find(|issue| issue.id == ISSUE_CRIT_OVERDUE_ID)
        .unwrap();
    assert_eq!(overdue_crit.effective_severity_level, "critical");
    assert_eq!(overdue_crit.severities[0].score_tenths, Some(98));
    assert_eq!(overdue_crit.problems[0].id, "CVE-2026-0001");
    assert!(overdue_crit.fix_available);

    let ignored = observed
        .inputs
        .issues
        .iter()
        .find(|issue| issue.id == ISSUE_CRIT_IGNORED_ID)
        .unwrap();
    assert!(ignored.ignored);
    assert_eq!(ignored.ignore_id.as_deref(), Some(IGNORE_TRAIL_ID));

    let info = observed
        .inputs
        .issues
        .iter()
        .find(|issue| issue.id == ISSUE_INFO_ID)
        .unwrap();
    assert_eq!(info.effective_severity_level, "info");
    assert!(info.severities.is_empty());
}

#[tokio::test]
async fn pinned_org_uses_single_org_endpoint_and_classifies_404_as_org_not_found() {
    let fake = FakeSnyk::start().await;
    fake.scanned_and_clean();
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test(
        "northwind",
        Region::Us01,
        Some(ORG_NORTHWIND_ID),
        fake.origin.clone(),
        path.clone(),
    );

    let ok = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(ok.failure, None);
    assert_eq!(ok.inputs.orgs.len(), 1);
    assert_eq!(
        fake.requests()[0].1,
        format!("/rest/orgs/{ORG_NORTHWIND_ID}?version={API_VERSION}")
    );

    let missing_org = "99999999-2222-4333-8444-555555555599";
    let missing_config = Config::with_origin_for_test(
        "northwind",
        Region::Us01,
        Some(missing_org),
        fake.origin.clone(),
        path,
    );
    let missing = observe(
        &missing_config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(missing.failure, Some(Failure::OrgNotFound));
    assert_eq!(missing.inputs.orgs_error, Some(SourceError::OrgNotFound));
    assert_eq!(missing.health.state, HealthState::Degraded);
    assert_eq!(
        missing.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );
}

#[tokio::test]
async fn cursor_pagination_supports_string_and_object_links_missing_rest_prefix_and_missing_version()
 {
    let fake = FakeSnyk::start().await;
    fake.clear_routes();
    let now = Utc::now();

    let p1 = project_json(&ProjectSpec {
        id: PROJECT_PAYMENTS_NPM_ID,
        target_id: TARGET_PAYMENTS_ID,
        name: "page-1-project",
        status: "active",
        project_type: "npm",
        issue_counts_updated_at: Some(now),
        dependency_total_updated_at: None,
        cli_monitored_at: None,
    });
    let p2 = project_json(&ProjectSpec {
        id: PROJECT_WEB_NPM_ID,
        target_id: TARGET_WEB_ID,
        name: "page-2-project",
        status: "active",
        project_type: "npm",
        issue_counts_updated_at: Some(now),
        dependency_total_updated_at: None,
        cli_monitored_at: None,
    });
    let p3 = project_json(&ProjectSpec {
        id: PROJECT_STALE_ID,
        target_id: TARGET_EMPTY_ID,
        name: "page-3-project",
        status: "active",
        project_type: "npm",
        issue_counts_updated_at: Some(now - ChronoDuration::days(10)),
        dependency_total_updated_at: None,
        cli_monitored_at: None,
    });

    // Page 1 returns a string link omitting BOTH `/rest` and `version=2024-10-15`.
    fake.set_route(
        &format!("/rest/orgs/{ORG_NORTHWIND_ID}/projects"),
        None,
        vec![Page::ok(json_api_list(
            vec![p1.clone()],
            Some(json!(format!(
                "/orgs/{ORG_NORTHWIND_ID}/projects?starting_after=cursor-2"
            ))),
        ))],
    );
    // Page 2 repeats p1 (must dedup by ID) and returns JSON:API object `{ "href": ... }` absolute URL.
    fake.set_route(
        &format!("/rest/orgs/{ORG_NORTHWIND_ID}/projects"),
        Some("cursor-2"),
        vec![Page::ok(json_api_list(
            vec![p1, p2],
            Some(json!({
                "href": format!(
                    "{}/orgs/{ORG_NORTHWIND_ID}/projects?starting_after=cursor-3&version={API_VERSION}",
                    fake.origin.as_str()
                )
            })),
        ))],
    );
    // Page 3 terminates cleanly with `links.next = null`.
    fake.set_route(
        &format!("/rest/orgs/{ORG_NORTHWIND_ID}/projects"),
        Some("cursor-3"),
        vec![Page::ok(json_api_list(vec![p3], Some(json!(null))))],
    );

    let client = SnykClient::new_for_test(fake.origin.clone()).unwrap();
    let token = ApiToken::new(API_TOKEN).unwrap();
    let listing = client
        .list_projects(ORG_NORTHWIND_ID, &token, long_deadline())
        .await;
    assert_eq!(listing.error, None);
    let ids: Vec<&str> = listing.items.iter().map(|item| item.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            PROJECT_PAYMENTS_NPM_ID,
            PROJECT_WEB_NPM_ID,
            PROJECT_STALE_ID
        ]
    );
    assert_eq!(fake.requests().len(), 3);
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
async fn cursor_pagination_detects_cycles_empty_next_links_and_later_page_errors() {
    let fake = FakeSnyk::start().await;
    let client = SnykClient::new_for_test(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = ApiToken::new(API_TOKEN).unwrap();
    let org = org_json(&OrgSpec {
        id: ORG_NORTHWIND_ID,
        name: "Northwind",
        slug: "northwind",
        group_id: None,
        is_personal: false,
    });

    // 1. Repeated cursor cycle (page 1 points back to page 1 with reordered query params).
    fake.clear_routes();
    fake.clear_requests();
    fake.set_orgs(vec![Page::ok(json_api_list(
        vec![org.clone()],
        Some(json!(format!("/rest/orgs?limit=100&version={API_VERSION}"))),
    ))]);
    let cycle = client.list_orgs(&token, long_deadline()).await;
    assert_eq!(cycle.error, Some(SourceError::PaginationGap));
    assert_eq!(fake.requests().len(), 1);

    // 2. Empty string next link.
    fake.clear_routes();
    fake.set_orgs(vec![Page::ok(json_api_list(
        vec![org.clone()],
        Some(json!("")),
    ))]);
    let empty_str = client.list_orgs(&token, long_deadline()).await;
    assert_eq!(empty_str.error, Some(SourceError::PaginationGap));

    // 3. Empty object href next link.
    fake.clear_routes();
    fake.set_orgs(vec![Page::ok(json_api_list(
        vec![org.clone()],
        Some(json!({ "href": "   " })),
    ))]);
    let empty_obj = client.list_orgs(&token, long_deadline()).await;
    assert_eq!(empty_obj.error, Some(SourceError::PaginationGap));

    // 4. Page 2 returns persistent 500 -> retains page 1 org and classifies as PaginationGap.
    fake.clear_routes();
    fake.set_orgs(vec![Page::ok(json_api_list(
        vec![org],
        Some(json!(format!(
            "/rest/orgs?version={API_VERSION}&starting_after=p2"
        ))),
    ))]);
    fake.set_route(
        "/rest/orgs",
        Some("p2"),
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)],
    );
    let page2_err = client.list_orgs(&token, long_deadline()).await;
    assert_eq!(page2_err.items.len(), 1);
    assert_eq!(page2_err.error, Some(SourceError::PaginationGap));
}

#[tokio::test]
async fn rate_limit_429_retries_recovers_exhausts_and_classifies_post_429_timeout() {
    let fake = FakeSnyk::start().await;
    let client = SnykClient::new_for_test(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = ApiToken::new(API_TOKEN).unwrap();
    let org = org_json(&OrgSpec {
        id: ORG_NORTHWIND_ID,
        name: "Northwind",
        slug: "northwind",
        group_id: None,
        is_personal: false,
    });

    // 1. 429 once (with Retry-After: 0 falling back to 1ms backoff unit), then 200 OK.
    fake.clear_routes();
    fake.clear_requests();
    fake.set_orgs(vec![
        Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
        Page::ok(json_api_list(vec![org], None)),
    ]);
    let recovered = client.list_orgs(&token, long_deadline()).await;
    assert_eq!(recovered.error, None);
    assert_eq!(recovered.items.len(), 1);
    assert_eq!(fake.requests().len(), 2);

    // 2. 429 with Retry-After exceeding remaining deadline fails fast as RateLimited.
    fake.unreadable_rate_limited_429();
    fake.clear_requests();
    let fast_fail = client
        .list_orgs(&token, Instant::now() + Duration::from_secs(2))
        .await;
    assert_eq!(fast_fail.error, Some(SourceError::RateLimited));
    assert_eq!(fake.requests().len(), 1);

    // 3. Timeout on the retry after a 429 classifies as RateLimited (not Unavailable).
    fake.clear_routes();
    fake.set_orgs(vec![
        Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
        Page::ok(json_api_list(vec![], None)).delay(Duration::from_secs(5)),
    ]);
    let timeout_after_429 = client
        .list_orgs(&token, Instant::now() + Duration::from_millis(150))
        .await;
    assert_eq!(timeout_after_429.error, Some(SourceError::RateLimited));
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
    assert_eq!(
        oversized_chunked.error,
        Some(SourceError::ResponseTooLarge)
    );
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

#[tokio::test]
async fn never_scanned_stale_and_ignored_fixtures_parse_with_expected_shapes() {
    let fake = FakeSnyk::start().await;
    let (_dir, path) = token_file();
    let config =
        Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin.clone(), path);

    // Never scanned: includes empty target (0 projects) and inactive-only target.
    fake.never_scanned();
    let never = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert!(never.inputs.all_listings_complete());
    assert_eq!(never.inputs.targets.len(), 3);
    assert!(
        never
            .inputs
            .targets
            .iter()
            .any(|target| target.id == TARGET_EMPTY_ID)
    );
    assert!(
        !never
            .inputs
            .projects
            .iter()
            .any(|project| project.target_id.as_deref() == Some(TARGET_EMPTY_ID))
    );
    let inactive_proj = never
        .inputs
        .projects
        .iter()
        .find(|project| project.id == PROJECT_INACTIVE_ID)
        .unwrap();
    assert_eq!(inactive_proj.target_id.as_deref(), Some(TARGET_INACTIVE_ID));
    assert_eq!(inactive_proj.status, "inactive");

    // Stale scan: one 30-day-old active project and one null-timestamp active project.
    fake.stale_scan();
    let stale = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert!(stale.inputs.all_listings_complete());
    let old_project = stale
        .inputs
        .projects
        .iter()
        .find(|project| project.id == PROJECT_STALE_ID)
        .unwrap();
    assert!(old_project.last_scanned_at.is_some());
    let null_project = stale
        .inputs
        .projects
        .iter()
        .find(|project| project.id == PROJECT_NULL_SCAN_ID)
        .unwrap();
    assert_eq!(null_project.last_scanned_at, None);

    // Scanned with ignored critical issue.
    fake.scanned_with_ignored_critical();
    let ignored = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert!(ignored.inputs.all_listings_complete());
    assert_eq!(ignored.inputs.issues.len(), 1);
    assert!(ignored.inputs.issues[0].ignored);
    assert_eq!(
        ignored.inputs.issues[0].ignore_id.as_deref(),
        Some(IGNORE_TRAIL_ID)
    );

    // Malformed JSON on page 1 classifies as InvalidResponse.
    fake.clear_routes();
    fake.set_orgs(vec![Page::raw(StatusCode::OK, b"{not valid json".to_vec())]);
    let malformed = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(malformed.failure, None);
    assert_eq!(
        malformed.inputs.orgs_error,
        Some(SourceError::InvalidResponse)
    );

    // Malformed target item (missing display_name) classifies as InvalidResponse.
    fake.scanned_and_clean();
    fake.set_targets(
        ORG_NORTHWIND_ID,
        vec![Page::ok(json_api_list(
            vec![target_json(&TargetSpec {
                id: TARGET_PAYMENTS_ID,
                display_name: "   ",
                url: None,
                is_private: true,
                integration_type: "github-cloud-app",
            })],
            None,
        ))],
    );
    let bad_target = observe(
        &config,
        Vec::new(),
        SnykParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(bad_target.inputs.org_errors.len(), 1);
    assert_eq!(
        bad_target.inputs.org_errors[0].targets_error,
        Some(SourceError::InvalidResponse)
    );
}

#[tokio::test]
async fn pagination_preserves_initial_query_parameters_on_minimal_next_links() {
    let fake = FakeSnyk::start().await;
    let client = SnykClient::new_for_test(fake.origin.clone()).unwrap();
    let token = ApiToken::new(API_TOKEN).unwrap();
    let now = Utc::now();

    // 1. `/targets`: minimal next link omits `/rest`, `version`, `limit`, and `exclude_empty`.
    fake.clear_routes();
    fake.clear_requests();
    let t1 = target_json(&TargetSpec {
        id: TARGET_PAYMENTS_ID,
        display_name: "northwind/payments-api",
        url: Some("https://github.com/northwind/payments-api"),
        is_private: true,
        integration_type: "github-cloud-app",
    });
    let t2 = target_json(&TargetSpec {
        id: TARGET_WEB_ID,
        display_name: "northwind/web-app",
        url: Some("https://github.com/northwind/web-app"),
        is_private: true,
        integration_type: "github-cloud-app",
    });
    fake.set_route(
        &format!("/rest/orgs/{ORG_NORTHWIND_ID}/targets"),
        None,
        vec![Page::ok(json_api_list(
            vec![t1],
            Some(json!(format!(
                "/orgs/{ORG_NORTHWIND_ID}/targets?starting_after=t-page-2"
            ))),
        ))],
    );
    fake.set_route(
        &format!("/rest/orgs/{ORG_NORTHWIND_ID}/targets"),
        Some("t-page-2"),
        vec![Page::ok(json_api_list(vec![t2], None))],
    );
    let targets = client
        .list_targets(ORG_NORTHWIND_ID, &token, long_deadline())
        .await;
    assert_eq!(targets.error, None);
    assert_eq!(targets.items.len(), 2);
    let target_reqs = fake.requests();
    assert_eq!(target_reqs.len(), 2);
    assert!(target_reqs[1].1.contains(&format!("version={API_VERSION}")));
    assert!(target_reqs[1].1.contains("starting_after=t-page-2"));
    assert!(target_reqs[1].1.contains("exclude_empty=false"));
    assert!(target_reqs[1].1.contains("limit=100"));

    // 2. `/projects`: query-only next link preserves `meta.latest_issue_counts`,
    //    `meta.latest_dependency_total`, and `limit`.
    fake.clear_routes();
    fake.clear_requests();
    let p1 = project_json(&ProjectSpec {
        id: PROJECT_PAYMENTS_NPM_ID,
        target_id: TARGET_PAYMENTS_ID,
        name: "payments:package.json",
        status: "active",
        project_type: "npm",
        issue_counts_updated_at: Some(now),
        dependency_total_updated_at: None,
        cli_monitored_at: None,
    });
    let p2 = project_json(&ProjectSpec {
        id: PROJECT_WEB_NPM_ID,
        target_id: TARGET_WEB_ID,
        name: "web:package.json",
        status: "active",
        project_type: "npm",
        issue_counts_updated_at: Some(now),
        dependency_total_updated_at: None,
        cli_monitored_at: None,
    });
    fake.set_route(
        &format!("/rest/orgs/{ORG_NORTHWIND_ID}/projects"),
        None,
        vec![Page::ok(json_api_list(
            vec![p1],
            Some(json!("?starting_after=p-page-2")),
        ))],
    );
    fake.set_route(
        &format!("/rest/orgs/{ORG_NORTHWIND_ID}/projects"),
        Some("p-page-2"),
        vec![Page::ok(json_api_list(vec![p2], None))],
    );
    let projects = client
        .list_projects(ORG_NORTHWIND_ID, &token, long_deadline())
        .await;
    assert_eq!(projects.error, None);
    assert_eq!(projects.items.len(), 2);
    let project_reqs = fake.requests();
    assert_eq!(project_reqs.len(), 2);
    assert!(
        project_reqs[1]
            .1
            .contains(&format!("version={API_VERSION}"))
    );
    assert!(project_reqs[1].1.contains("starting_after=p-page-2"));
    assert!(project_reqs[1].1.contains("meta.latest_issue_counts=true"));
    assert!(
        project_reqs[1]
            .1
            .contains("meta.latest_dependency_total=true")
    );
    assert!(project_reqs[1].1.contains("limit=100"));

    // 3. `/issues`: 3-page minimal cursor links preserve `status=open` and `limit=100` across
    //    every page without re-attaching stale `starting_after` cursors.
    fake.clear_routes();
    fake.clear_requests();
    let i1 = issue_json(&IssueSpec {
        id: ISSUE_CRIT_OVERDUE_ID,
        key: "SNYK-JS-PAGE-1",
        title: "Page 1 issue",
        severity: "critical",
        status: "open",
        ignored: false,
        ignore_id: None,
        created_at: now - ChronoDuration::days(5),
        scan_item_id: PROJECT_PAYMENTS_NPM_ID,
        scan_item_type: "project",
        project_status: Some("active"),
        cvss_score: Some(9.0),
    });
    let i2 = issue_json(&IssueSpec {
        id: ISSUE_HIGH_OVERDUE_ID,
        key: "SNYK-JS-PAGE-2",
        title: "Page 2 issue",
        severity: "high",
        status: "open",
        ignored: false,
        ignore_id: None,
        created_at: now - ChronoDuration::days(4),
        scan_item_id: PROJECT_PAYMENTS_NPM_ID,
        scan_item_type: "project",
        project_status: Some("active"),
        cvss_score: Some(7.5),
    });
    let i3 = issue_json(&IssueSpec {
        id: ISSUE_LOW_CLEAN_ID,
        key: "SNYK-JS-PAGE-3",
        title: "Page 3 issue",
        severity: "low",
        status: "open",
        ignored: false,
        ignore_id: None,
        created_at: now - ChronoDuration::days(1),
        scan_item_id: PROJECT_PAYMENTS_NPM_ID,
        scan_item_type: "project",
        project_status: Some("active"),
        cvss_score: Some(3.1),
    });
    fake.set_route(
        &format!("/rest/orgs/{ORG_NORTHWIND_ID}/issues"),
        None,
        vec![Page::ok(json_api_list(
            vec![i1],
            Some(json!(format!(
                "/rest/orgs/{ORG_NORTHWIND_ID}/issues?version={API_VERSION}&starting_after=i-page-2"
            ))),
        ))],
    );
    fake.set_route(
        &format!("/rest/orgs/{ORG_NORTHWIND_ID}/issues"),
        Some("i-page-2"),
        vec![Page::ok(json_api_list(
            vec![i2],
            Some(json!("?starting_after=i-page-3")),
        ))],
    );
    fake.set_route(
        &format!("/rest/orgs/{ORG_NORTHWIND_ID}/issues"),
        Some("i-page-3"),
        vec![Page::ok(json_api_list(vec![i3], None))],
    );
    let issues = client
        .list_issues(ORG_NORTHWIND_ID, &token, long_deadline())
        .await;
    assert_eq!(issues.error, None);
    assert_eq!(issues.items.len(), 3);
    let issue_reqs = fake.requests();
    assert_eq!(issue_reqs.len(), 3);
    for (idx, cursor) in [(1, "i-page-2"), (2, "i-page-3")] {
        assert!(
            issue_reqs[idx]
                .1
                .contains(&format!("version={API_VERSION}"))
        );
        assert!(issue_reqs[idx].1.contains("status=open"));
        assert!(issue_reqs[idx].1.contains("limit=100"));
        assert!(
            issue_reqs[idx]
                .1
                .contains(&format!("starting_after={cursor}"))
        );
    }
    assert!(
        !issue_reqs[2].1.contains("i-page-2"),
        "previous page cursor must not leak onto subsequent page URLs: {}",
        issue_reqs[2].1
    );
}

#[tokio::test]
async fn pagination_enforces_max_pages_cap_with_pagination_gap() {
    let fake = FakeSnyk::start().await;
    let client = SnykClient::new_for_test(fake.origin.clone())
        .unwrap()
        .with_max_pages(2);
    let token = ApiToken::new(API_TOKEN).unwrap();

    let org1 = org_json(&OrgSpec {
        id: ORG_NORTHWIND_ID,
        name: "Northwind 1",
        slug: "northwind-1",
        group_id: None,
        is_personal: false,
    });
    let org2 = org_json(&OrgSpec {
        id: ORG_PLATFORM_ID,
        name: "Northwind 2",
        slug: "northwind-2",
        group_id: None,
        is_personal: false,
    });
    let org3 = org_json(&OrgSpec {
        id: "11111111-2222-4333-8444-555555555503",
        name: "Northwind 3",
        slug: "northwind-3",
        group_id: None,
        is_personal: false,
    });

    // 3 pages when max_pages = 2 -> stops after page 2 with PaginationGap.
    fake.clear_routes();
    fake.clear_requests();
    fake.set_route(
        "/rest/orgs",
        None,
        vec![Page::ok(json_api_list(
            vec![org1.clone()],
            Some(json!("?starting_after=p2")),
        ))],
    );
    fake.set_route(
        "/rest/orgs",
        Some("p2"),
        vec![Page::ok(json_api_list(
            vec![org2.clone()],
            Some(json!("?starting_after=p3")),
        ))],
    );
    fake.set_route(
        "/rest/orgs",
        Some("p3"),
        vec![Page::ok(json_api_list(vec![org3], None))],
    );
    let capped = client.list_orgs(&token, long_deadline()).await;
    assert_eq!(capped.error, Some(SourceError::PaginationGap));
    assert_eq!(capped.items.len(), 2);
    assert_eq!(fake.requests().len(), 2);

    // Exactly 2 pages when max_pages = 2 -> completes cleanly without PaginationGap.
    fake.clear_routes();
    fake.clear_requests();
    fake.set_route(
        "/rest/orgs",
        None,
        vec![Page::ok(json_api_list(
            vec![org1],
            Some(json!("?starting_after=p2")),
        ))],
    );
    fake.set_route(
        "/rest/orgs",
        Some("p2"),
        vec![Page::ok(json_api_list(vec![org2], None))],
    );
    let exact = client.list_orgs(&token, long_deadline()).await;
    assert_eq!(exact.error, None);
    assert_eq!(exact.items.len(), 2);
    assert_eq!(fake.requests().len(), 2);
}

#[tokio::test]
async fn issues_request_omits_scan_item_type_maps_400_to_invalid_response_and_excludes_license_issues()
 {
    let fake = FakeSnyk::start().await;
    let client = SnykClient::new_for_test(fake.origin.clone()).unwrap();
    let token = ApiToken::new(API_TOKEN).unwrap();
    let now = Utc::now();

    fake.clear_routes();
    fake.clear_requests();

    let mut security_issue = issue_json(&IssueSpec {
        id: ISSUE_CRIT_OVERDUE_ID,
        key: "SNYK-JS-SEC-1",
        title: "Security vulnerability with long markdown description",
        severity: "critical",
        status: "open",
        ignored: false,
        ignore_id: None,
        created_at: now - ChronoDuration::days(10),
        scan_item_id: PROJECT_PAYMENTS_NPM_ID,
        scan_item_type: "project",
        project_status: Some("active"),
        cvss_score: Some(9.8),
    });
    let oversized_desc = "é".repeat(TEXT_MAX + 500);
    security_issue["attributes"]["description"] = json!(oversized_desc);

    let mut license_issue = issue_json(&IssueSpec {
        id: "44444444-2222-4333-8444-555555555591",
        key: "snyk:lic:npm:gpl-3.0",
        title: "GPL-3.0 license issue",
        severity: "high",
        status: "open",
        ignored: false,
        ignore_id: None,
        created_at: now - ChronoDuration::days(100),
        scan_item_id: PROJECT_PAYMENTS_NPM_ID,
        scan_item_type: "project",
        project_status: Some("active"),
        cvss_score: None,
    });
    license_issue["attributes"]["type"] = json!("LICENSE");

    let env_issue = issue_json(&IssueSpec {
        id: ISSUE_CLOUD_ENV_ID,
        key: "SNYK-CLOUD-ENV-1",
        title: "Non-project environment issue",
        severity: "critical",
        status: "open",
        ignored: false,
        ignore_id: None,
        created_at: now - ChronoDuration::days(30),
        scan_item_id: "66666666-2222-4333-8444-555555555501",
        scan_item_type: "environment",
        project_status: None,
        cvss_score: Some(9.5),
    });

    fake.set_issues(
        ORG_NORTHWIND_ID,
        vec![Page::ok(json_api_list(
            vec![security_issue, license_issue, env_issue],
            None,
        ))],
    );

    let listing = client
        .list_issues(ORG_NORTHWIND_ID, &token, long_deadline())
        .await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.items.len(), 1);
    assert_eq!(listing.items[0].id, ISSUE_CRIT_OVERDUE_ID);
    assert_eq!(
        listing.items[0]
            .description
            .as_deref()
            .unwrap()
            .chars()
            .count(),
        TEXT_MAX
    );

    let reqs = fake.requests();
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].1.contains("status=open"));
    assert!(
        !reqs[0].1.contains("scan_item.type"),
        "GET /issues must not send scan_item.type query parameter: {}",
        reqs[0].1
    );

    // HTTP 400 Bad Request maps strictly to InvalidResponse (NOT Unavailable).
    fake.clear_routes();
    fake.set_issues(
        ORG_NORTHWIND_ID,
        vec![Page::status(StatusCode::BAD_REQUEST)],
    );
    fake.set_org(
        ORG_NORTHWIND_ID,
        vec![Page::status(StatusCode::BAD_REQUEST)],
    );
    let bad_issues = client
        .list_issues(ORG_NORTHWIND_ID, &token, long_deadline())
        .await;
    assert_eq!(bad_issues.error, Some(SourceError::InvalidResponse));

    let bad_org = client
        .get_org(ORG_NORTHWIND_ID, &token, long_deadline())
        .await;
    assert_eq!(bad_org, Err(SourceError::InvalidResponse));
}

#[tokio::test]
async fn retry_after_zero_falls_back_to_ratelimit_reset_headers() {
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();

    let mut zero_retry_headers = HeaderMap::new();
    zero_retry_headers.insert(header::RETRY_AFTER, HeaderValue::from_static("0"));
    zero_retry_headers.insert("ratelimit-reset", HeaderValue::from_static("30"));
    assert_eq!(
        rate_limit_wait(&zero_retry_headers, now),
        Some(Duration::from_secs(30))
    );

    let mut past_date_headers = HeaderMap::new();
    past_date_headers.insert(
        header::RETRY_AFTER,
        HeaderValue::from_static("Wed, 09 Dec 2026 11:00:00 GMT"),
    );
    past_date_headers.insert("x-ratelimit-reset", HeaderValue::from_static("25"));
    assert_eq!(
        rate_limit_wait(&past_date_headers, now),
        Some(Duration::from_secs(25))
    );

    // End-to-end client check: `Retry-After: 0` paired with `Ratelimit-Reset: 60` must honor the
    // 60s reset window and fail fast against a 2s deadline instead of retrying after 1ms backoff.
    let fake = FakeSnyk::start().await;
    fake.clear_routes();
    fake.clear_requests();
    fake.set_orgs(vec![
        Page::status(StatusCode::TOO_MANY_REQUESTS)
            .header("retry-after", "0")
            .header("ratelimit-reset", "60"),
        Page::ok(json_api_list(vec![], None)),
    ]);
    let client = SnykClient::new_for_test(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = ApiToken::new(API_TOKEN).unwrap();
    let result = client
        .list_orgs(&token, Instant::now() + Duration::from_secs(2))
        .await;
    assert_eq!(result.error, Some(SourceError::RateLimited));
    assert_eq!(
        fake.requests().len(),
        1,
        "client must fail fast using Ratelimit-Reset: 60 instead of falling through to 1ms backoff"
    );
}
