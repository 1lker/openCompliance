use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use open_compliance_google_workspace::portable::digest as sha256_hex;
use serde_json::{Value, json};

use super::{
    AuthMode, Config, Failure,
    client::{
        ApiToken, build_jql, parse_atlassian_timestamp, parse_cloud_id, parse_site_url,
        sanitize_pr_url, valid_email,
    },
    observe,
    rules::{
        self, ApprovalDecision, ApprovalFetch, ApprovalRecord, ApproverEntry, ChangelogFetch,
        ISSUE_TYPES, Inputs, JUDGE, JudgedInputs, ObservedTicket, Outcome, Parameters, RULE,
        Receipt, RemoteLinksFetch, ReplayError, SCHEMA_VERSION, SourceError, StatusTransition,
        TicketStanding, valid_jira_name, valid_project_key,
    },
    test_support::{
        ACCOUNT_EMAIL, API_TOKEN, APPROVER_ID, CLOUD_ID, FakeJira, Page, REQUESTER_ID, SITE_URL,
        approval_entry, approval_page, approver_entry, changelog_page, default_settings,
        issue_json, remotelink_entry, search_page, settings_with, status_change_entry, token_file,
        token_file_with, unset_settings, user_json,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CoverageReason, CoverageState, Outcome as ContractOutcome, health::HealthState, portable,
    },
    test_settings::Value as SettingValue,
};

fn private_policy() -> AccessPolicy {
    AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap()
}

fn config_from(
    policy: &AccessPolicy,
    shared_oidc: bool,
    values: &[(&str, &str)],
) -> std::io::Result<Option<Arc<Config>>> {
    let map: HashMap<&str, &str> = values.iter().copied().collect();
    Config::from_settings(policy, shared_oidc, |key| {
        map.get(key).map(|value| (*value).to_owned())
    })
}

fn verify_portable(workspace: &str, result: &crate::connector_contract::CheckResult) -> Outcome {
    assert!(
        portable::fits(workspace, result),
        "exported bundle must fit within portable::MAX_BYTES"
    );
    let bundle = portable::export(workspace, result).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let digest = sha256_hex(&bytes);
    let verified = portable::verify_judged(&bytes[..], &digest, [RULE], &[JUDGE]).unwrap();
    Outcome::from_contract(verified.outcome)
}

#[test]
fn config_validation_enforces_modes_uuid_email_and_site_url() {
    let policy = private_policy();
    assert!(config_from(&policy, true, &[]).unwrap().is_none());

    let valid_base = [
        ("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_JIRA_CLOUD_ID", CLOUD_ID),
        ("OPEN_COMPLIANCE_JIRA_TOKEN_FILE", "/run/secrets/jira-token"),
    ];

    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    assert!(config_from(&demo, true, &valid_base).is_err());

    let mut approval = private_policy();
    approval.approval_example = true;
    assert!(config_from(&approval, true, &valid_base).is_err());

    assert!(config_from(&policy, false, &valid_base).is_err());

    // Invalid workspace ("demo"), invalid cloud ID, invalid email, invalid site URL.
    assert!(
        config_from(
            &policy,
            true,
            &[
                ("OPEN_COMPLIANCE_JIRA_WORKSPACE", "demo"),
                ("OPEN_COMPLIANCE_JIRA_CLOUD_ID", CLOUD_ID),
                ("OPEN_COMPLIANCE_JIRA_TOKEN_FILE", "/run/secrets/jira-token"),
            ]
        )
        .is_err()
    );
    assert!(
        config_from(
            &policy,
            true,
            &[
                ("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_JIRA_CLOUD_ID", "not-a-uuid"),
                ("OPEN_COMPLIANCE_JIRA_TOKEN_FILE", "/run/secrets/jira-token"),
            ]
        )
        .is_err()
    );
    assert!(
        config_from(
            &policy,
            true,
            &[
                ("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_JIRA_CLOUD_ID", CLOUD_ID),
                ("OPEN_COMPLIANCE_JIRA_TOKEN_FILE", "/run/secrets/jira-token"),
                (
                    "OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL",
                    "bad:email@northwind.example"
                ),
            ]
        )
        .is_err()
    );
    assert!(
        config_from(
            &policy,
            true,
            &[
                ("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_JIRA_CLOUD_ID", CLOUD_ID),
                ("OPEN_COMPLIANCE_JIRA_TOKEN_FILE", "/run/secrets/jira-token"),
                ("OPEN_COMPLIANCE_JIRA_SITE_URL", "https://evil.example"),
            ]
        )
        .is_err()
    );

    // Valid OAuth bearer config (no email, no site URL).
    let oauth = config_from(&policy, true, &valid_base).unwrap().unwrap();
    assert_eq!(oauth.auth_mode(), AuthMode::OauthBearer);
    assert_eq!(oauth.target_name(), format!("Jira Cloud ({CLOUD_ID})"));
    assert_eq!(oauth.site_url(), None);

    // Valid Scoped API Token config with uppercase UUID and site URL.
    let scoped = config_from(
        &policy,
        true,
        &[
            ("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_JIRA_CLOUD_ID",
                "11111111-2222-3333-4444-55555555555A",
            ),
            ("OPEN_COMPLIANCE_JIRA_TOKEN_FILE", "/run/secrets/jira-token"),
            ("OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL", ACCOUNT_EMAIL),
            (
                "OPEN_COMPLIANCE_JIRA_SITE_URL",
                "https://Northwind.Atlassian.Net/",
            ),
        ],
    )
    .unwrap()
    .unwrap();
    assert_eq!(scoped.auth_mode(), AuthMode::ScopedApiToken);
    assert_eq!(scoped.cloud_id(), "11111111-2222-3333-4444-55555555555a");
    assert_eq!(scoped.site_url(), Some("https://northwind.atlassian.net"));
    assert_eq!(scoped.target_name(), "Jira Cloud (northwind.atlassian.net)");

    let debug = format!("{scoped:?}");
    assert!(!debug.contains(ACCOUNT_EMAIL));
    assert!(!debug.contains("/run/secrets/jira-token"));
}

#[test]
fn parsers_handle_atlassian_timestamps_pr_urls_emails_and_project_keys() {
    assert_eq!(
        parse_cloud_id("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"),
        Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_owned())
    );
    assert_eq!(parse_cloud_id("not-a-uuid"), None);

    assert!(valid_email("bot@northwind.example"));
    assert!(!valid_email("bot:secret@northwind.example"));
    assert!(!valid_email("bot@localhost"));
    assert!(!valid_email("bot with space@northwind.example"));

    assert_eq!(
        parse_site_url("https://acme-corp.atlassian.net/"),
        Some((
            "https://acme-corp.atlassian.net".to_owned(),
            "acme-corp.atlassian.net".to_owned()
        ))
    );
    assert_eq!(parse_site_url("http://acme.atlassian.net"), None);
    assert_eq!(parse_site_url("https://acme.atlassian.net/jira"), None);
    assert_eq!(parse_site_url("https://user@acme.atlassian.net"), None);
    assert_eq!(parse_site_url("https://a.b.atlassian.net"), None);

    assert!(valid_project_key("CHG"));
    assert!(valid_project_key("IT_OPS_2"));
    assert!(!valid_project_key("123"));
    assert!(!valid_project_key("CHG-1"));
    assert!(!valid_project_key(&"A".repeat(65)));

    // RFC 3339 and Atlassian +0000 / +0530 formats.
    let expected = Utc.with_ymd_and_hms(2026, 12, 1, 10, 15, 30).unwrap();
    assert_eq!(
        parse_atlassian_timestamp("2026-12-01T10:15:30Z"),
        Some(expected)
    );
    assert_eq!(
        parse_atlassian_timestamp("2026-12-01T10:15:30.000+0000"),
        Some(expected)
    );
    assert_eq!(
        parse_atlassian_timestamp("2026-12-01T10:15:30+0000"),
        Some(expected)
    );
    assert_eq!(
        parse_atlassian_timestamp("2026-12-01T15:45:30.000+0530"),
        Some(expected)
    );
    assert_eq!(parse_atlassian_timestamp("not-a-date"), None);

    // PR URL sanitization.
    assert_eq!(
        sanitize_pr_url("https://github.com/org/repo/pull/42?token=secret#files"),
        Some("https://github.com/org/repo/pull/42".to_owned())
    );
    assert_eq!(
        sanitize_pr_url("https://gitlab.com/org/repo/-/merge_requests/9?private=1"),
        Some("https://gitlab.com/org/repo/-/merge_requests/9".to_owned())
    );
    assert_eq!(
        sanitize_pr_url("https://bitbucket.org/org/repo/pull-requests/7#comment"),
        Some("https://bitbucket.org/org/repo/pull-requests/7".to_owned())
    );
    assert_eq!(
        sanitize_pr_url("https://dev.azure.com/org/proj/_git/repo/pullrequest/5"),
        Some("https://dev.azure.com/org/proj/_git/repo/pullrequest/5".to_owned())
    );
    assert_eq!(
        sanitize_pr_url("http://github.com/org/repo/pull/42"),
        None,
        "http scheme must be refused"
    );
    assert_eq!(
        sanitize_pr_url("https://user:pass@github.com/org/repo/pull/42"),
        None,
        "userinfo must be refused"
    );
    assert_eq!(
        sanitize_pr_url("https://confluence.atlassian.net/wiki/spaces/OPS/pages/1"),
        None,
        "non-PR remote links must be ignored"
    );

    let jql = build_jql(
        &["chg".to_owned(), "it".to_owned()],
        &["change".to_owned(), "access \"special\"".to_owned()],
        30,
    );
    assert_eq!(
        jql,
        r#"project IN ("CHG", "IT") AND issuetype IN ("change", "access \"special\"") AND updated >= -31d ORDER BY key ASC"#
    );
}

#[tokio::test]
async fn approved_fixture_passes_replays_offline_and_uses_get_metadata_only() {
    let fake = FakeJira::start().await;
    fake.expect_basic_auth(ACCOUNT_EMAIL, API_TOKEN);
    let now = Utc::now();
    fake.serve_approved(now);

    let (_dir, path) = token_file();
    let config = Config::fixture(
        "northwind",
        fake.origin.clone(),
        CLOUD_ID,
        path,
        Some(ACCOUNT_EMAIL),
        Some(SITE_URL),
    );
    let settings = default_settings();
    let collected = observe(&config, &settings, super::deadline()).await;

    assert!(fake.only_get_requests());
    let queries = fake.search_queries();
    assert_eq!(queries.len(), 1);
    let fields = queries[0].get("fields").unwrap();
    assert!(!fields.contains("description"));
    assert!(!fields.contains("comment"));
    assert!(queries[0].get("jql").unwrap().contains("updated >= -31d"));

    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.assessment.sampled_tickets, 1);
    assert_eq!(collected.receipt.assessment.approved, 1);
    let ticket = &collected.receipt.assessment.tickets[0];
    assert_eq!(ticket.key, "CHG-101");
    assert_eq!(ticket.standing, TicketStanding::Approved);
    assert_eq!(
        ticket.approver.as_ref().map(|a| a.account_id.as_str()),
        Some(APPROVER_ID)
    );
    assert_eq!(ticket.linked_pull_requests.len(), 1);
    assert_eq!(
        ticket.linked_pull_requests[0].url,
        "https://github.com/northwind/infra/pull/412"
    );

    // Offline replay via Receipt::replay() and portable::verify_judged().
    let replayed = collected.receipt.replay().unwrap();
    assert_eq!(replayed, collected.receipt.assessment);
    let result = rules::result(
        "northwind",
        config.cloud_id(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(verify_portable("northwind", &result), Outcome::Passed);
}

#[tokio::test]
async fn self_approved_fixture_fails_even_before_implementation_and_replays_offline() {
    let fake = FakeJira::start().await;
    fake.serve_self_approved(Utc::now());

    let (_dir, path) = token_file();
    let config = Config::fixture(
        "northwind",
        fake.origin.clone(),
        CLOUD_ID,
        path,
        None,
        Some(SITE_URL),
    );
    let settings = default_settings();
    let collected = observe(&config, &settings, super::deadline()).await;

    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(collected.receipt.assessment.self_approved, 1);
    assert_eq!(
        collected.receipt.assessment.tickets[0].standing,
        TicketStanding::SelfApproved
    );
    assert_eq!(
        collected.receipt.assessment.tickets_without_approval,
        vec!["CHG-102".to_owned()]
    );

    assert_eq!(collected.receipt.replay().unwrap().outcome, Outcome::Failed);
    let result = rules::result(
        "northwind",
        config.cloud_id(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(verify_portable("northwind", &result), Outcome::Failed);
}

#[tokio::test]
async fn unapproved_pending_declined_and_post_implementation_tickets_all_fail() {
    let fake = FakeJira::start().await;
    let now = Utc::now();
    let created = now - ChronoDuration::hours(10);
    let impl_at = now - ChronoDuration::hours(4);
    let after_impl = now - ChronoDuration::hours(2);

    fake.set_search(
        "",
        vec![Page::ok(search_page(
            vec![
                issue_json(
                    "201",
                    "CHG-201",
                    "CHG",
                    "Change",
                    "Empty approvals",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice")),
                    None,
                    created,
                    impl_at,
                ),
                issue_json(
                    "202",
                    "CHG-202",
                    "CHG",
                    "Change",
                    "Declined approval",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice")),
                    None,
                    created,
                    impl_at,
                ),
                issue_json(
                    "203",
                    "CHG-203",
                    "CHG",
                    "Change",
                    "Pending approval",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice")),
                    None,
                    created,
                    impl_at,
                ),
                issue_json(
                    "204",
                    "CHG-204",
                    "CHG",
                    "Change",
                    "Approved after implementation by peer",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice")),
                    None,
                    created,
                    after_impl,
                ),
                issue_json(
                    "205",
                    "CHG-205",
                    "CHG",
                    "Change",
                    "Self-approved after implementation",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice")),
                    None,
                    created,
                    after_impl,
                ),
            ],
            Some(true),
            None,
        ))],
    );
    for key in ["CHG-201", "CHG-202", "CHG-203", "CHG-204", "CHG-205"] {
        fake.set_changelog(
            key,
            0,
            vec![Page::ok(changelog_page(
                vec![status_change_entry(impl_at, "Open", "Done", None)],
                0,
                1,
                Some(true),
            ))],
        );
        fake.set_remote_links(key, vec![Page::status(StatusCode::NOT_FOUND)]);
    }
    fake.set_approvals(
        "CHG-201",
        0,
        vec![Page::ok(approval_page(Vec::new(), 0, 0, Some(true)))],
    );
    fake.set_approvals(
        "CHG-202",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "d1",
                "CAB",
                "declined",
                Some(created),
                Some(impl_at - ChronoDuration::hours(1)),
                vec![approver_entry(APPROVER_ID, "Priya", "declined")],
            )],
            0,
            1,
            Some(true),
        ))],
    );
    fake.set_approvals(
        "CHG-203",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "p1",
                "CAB",
                "pending",
                Some(created),
                None,
                vec![approver_entry(APPROVER_ID, "Priya", "pending")],
            )],
            0,
            1,
            Some(true),
        ))],
    );
    fake.set_approvals(
        "CHG-204",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "a1",
                "CAB",
                "approved",
                Some(created),
                Some(after_impl),
                vec![approver_entry(APPROVER_ID, "Priya", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );
    fake.set_approvals(
        "CHG-205",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "a2",
                "CAB",
                "approved",
                Some(created),
                Some(after_impl),
                vec![approver_entry(REQUESTER_ID, "Alice", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );

    let (_dir, path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), CLOUD_ID, path, None, None);
    let collected = observe(&config, &default_settings(), super::deadline()).await;

    let a = &collected.receipt.assessment;
    assert_eq!(a.outcome, Outcome::Failed);
    assert_eq!(a.sampled_tickets, 5);
    assert_eq!(a.unapproved, 3);
    assert_eq!(a.approved_after_implementation, 1);
    assert_eq!(a.self_approved, 1);
    assert_eq!(a.tickets[0].standing, TicketStanding::Unapproved);
    assert_eq!(a.tickets[1].standing, TicketStanding::Unapproved);
    assert_eq!(a.tickets[2].standing, TicketStanding::Unapproved);
    assert_eq!(
        a.tickets[3].standing,
        TicketStanding::ApprovedAfterImplementation
    );
    assert_eq!(a.tickets[4].standing, TicketStanding::SelfApproved);
    assert_eq!(collected.receipt.replay().unwrap(), *a);
}

#[tokio::test]
async fn unreadable_listing_401_403_404_429_and_empty_listing_classify_accurately() {
    let (_dir, path) = token_file();
    let settings = default_settings();

    // 1. 503 Unreadable listing -> InsufficientEvidence, SourceUnavailable, Degraded.
    let fake_503 = FakeJira::start().await;
    fake_503.serve_unreadable_listing();
    let cfg_503 = Config::fixture(
        "northwind",
        fake_503.origin.clone(),
        CLOUD_ID,
        path.clone(),
        None,
        None,
    );
    let col_503 = observe(&cfg_503, &settings, super::deadline()).await;
    assert_eq!(
        col_503.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(col_503.failure, Some(Failure::Unavailable));
    assert_eq!(col_503.health.state, HealthState::Degraded);
    assert_eq!(
        col_503.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );

    // 2. 401 Unauthorized -> Revoked (NEVER MissingPermission!), SourceUnavailable.
    let fake_401 = FakeJira::start().await;
    fake_401.refuse_auth();
    let cfg_401 = Config::fixture(
        "northwind",
        fake_401.origin.clone(),
        CLOUD_ID,
        path.clone(),
        None,
        None,
    );
    let col_401 = observe(&cfg_401, &settings, super::deadline()).await;
    assert_eq!(
        col_401.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(col_401.failure, Some(Failure::TokenRefused));
    assert_eq!(col_401.health.state, HealthState::Revoked);
    assert_eq!(col_401.health.reason, None);
    assert_eq!(
        col_401.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert!(
        !col_401
            .receipt
            .assessment
            .coverage_reasons
            .contains(&CoverageReason::MissingPermission)
    );

    // 3. 403 on JSM /approval -> ScopeDenied (read:servicedesk-request), MissingPermission.
    let fake_403 = FakeJira::start().await;
    let now = Utc::now();
    fake_403.serve_approved(now);
    fake_403.set_approvals("CHG-101", 0, vec![Page::status(StatusCode::FORBIDDEN)]);
    let cfg_403 = Config::fixture(
        "northwind",
        fake_403.origin.clone(),
        CLOUD_ID,
        path.clone(),
        None,
        None,
    );
    let col_403 = observe(&cfg_403, &settings, super::deadline()).await;
    assert_eq!(
        col_403.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(col_403.health.state, HealthState::Degraded);
    assert_eq!(
        col_403.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(
        col_403.receipt.inputs.missing_scopes,
        vec!["read:servicedesk-request".to_owned()]
    );
    assert_eq!(
        col_403.receipt.assessment.tickets[0].standing,
        TicketStanding::UnreadableApproval
    );

    // 4. 404 on JSM /approval -> ApprovalRecordUnavailable, SourceUnavailable.
    let fake_404 = FakeJira::start().await;
    fake_404.serve_approved(now);
    fake_404.set_approvals("CHG-101", 0, vec![Page::status(StatusCode::NOT_FOUND)]);
    let cfg_404 = Config::fixture(
        "northwind",
        fake_404.origin.clone(),
        CLOUD_ID,
        path.clone(),
        None,
        None,
    );
    let col_404 = observe(&cfg_404, &settings, super::deadline()).await;
    assert_eq!(
        col_404.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col_404.receipt.assessment.tickets[0].standing,
        TicketStanding::ApprovalRecordUnavailable
    );
    assert_eq!(
        col_404.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );

    // 5. 429 retry recovers, and persistent 429 classifies as RateLimit.
    let fake_429 = FakeJira::start().await;
    fake_429.serve_approved(now);
    fake_429.set_approvals(
        "CHG-101",
        0,
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS),
            Page::ok(approval_page(
                vec![approval_entry(
                    "apr-retry",
                    "CAB",
                    "approved",
                    Some(now - ChronoDuration::hours(6)),
                    Some(now - ChronoDuration::hours(4)),
                    vec![approver_entry(APPROVER_ID, "Priya", "approved")],
                )],
                0,
                1,
                Some(true),
            )),
        ],
    );
    let cfg_429 = Config::fixture_with_backoff(
        "northwind",
        fake_429.origin.clone(),
        CLOUD_ID,
        path.clone(),
        None,
        None,
        Duration::from_millis(5),
    );
    let col_429_ok = observe(&cfg_429, &settings, super::deadline()).await;
    assert_eq!(col_429_ok.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(fake_429.hits("approval:CHG-101:0"), 2);

    fake_429.set_search("", vec![Page::status(StatusCode::TOO_MANY_REQUESTS)]);
    let col_429_fail = observe(&cfg_429, &settings, super::deadline()).await;
    assert_eq!(col_429_fail.failure, Some(Failure::RateLimited));
    assert_eq!(col_429_fail.health.state, HealthState::Degraded);
    assert_eq!(col_429_fail.health.reason, Some(CoverageReason::RateLimit));
    assert_eq!(
        col_429_fail.receipt.assessment.coverage_reasons,
        vec![CoverageReason::RateLimit]
    );

    // 6. Empty 200 listing (0 sampled tickets) -> InsufficientEvidence (never Pass!).
    let fake_empty = FakeJira::start().await;
    fake_empty.set_search(
        "",
        vec![Page::ok(search_page(Vec::new(), Some(true), None))],
    );
    let cfg_empty = Config::fixture(
        "northwind",
        fake_empty.origin.clone(),
        CLOUD_ID,
        path,
        None,
        None,
    );
    let col_empty = observe(&cfg_empty, &settings, super::deadline()).await;
    assert_eq!(col_empty.health.state, HealthState::Verified);
    assert_eq!(col_empty.receipt.assessment.sampled_tickets, 0);
    assert_eq!(
        col_empty.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    let empty_result = rules::result(
        "northwind",
        cfg_empty.cloud_id(),
        &cfg_empty.target_name(),
        &col_empty.receipt.inputs,
        &col_empty.receipt.assessment,
        &col_empty.settings,
        col_empty.started_at,
    );
    assert_eq!(
        verify_portable("northwind", &empty_result),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn pagination_edge_cases_and_unknown_final_decision_fail_closed() {
    let (_dir, path) = token_file();
    let settings = default_settings();
    let now = Utc::now();
    let created = now - ChronoDuration::hours(6);
    let approved_at = now - ChronoDuration::hours(4);
    let impl_at = now - ChronoDuration::hours(2);

    // 1. Omitted `isLast` on /search/jql follows `nextPageToken` across 2 pages cleanly, and
    //    `epochMillis` fallback works on JSM `completedDate`.
    let fake_ok = FakeJira::start().await;
    fake_ok.set_search(
        "",
        vec![Page::ok(search_page(
            vec![issue_json(
                "301",
                "CHG-301",
                "CHG",
                "Change",
                "Page 1 ticket",
                "Done",
                Some(user_json(REQUESTER_ID, "Alice")),
                None,
                created,
                impl_at,
            )],
            None,
            Some("tok-page-2"),
        ))],
    );
    fake_ok.set_search(
        "tok-page-2",
        vec![Page::ok(search_page(
            vec![issue_json(
                "302",
                "CHG-302",
                "CHG",
                "Change",
                "Page 2 ticket",
                "Done",
                Some(user_json(REQUESTER_ID, "Alice")),
                None,
                created,
                impl_at,
            )],
            None,
            None,
        ))],
    );
    for key in ["CHG-301", "CHG-302"] {
        fake_ok.set_changelog(
            key,
            0,
            vec![Page::ok(changelog_page(
                vec![status_change_entry(impl_at, "Open", "Done", None)],
                0,
                1,
                Some(true),
            ))],
        );
        fake_ok.set_remote_links(key, vec![Page::ok(json!([]))]);
    }
    fake_ok.set_approvals(
        "CHG-301",
        0,
        vec![Page::ok(approval_page(
            vec![json!({
                "id": "apr-epoch",
                "name": "CAB",
                "finalDecision": "approved",
                "completedDate": { "epochMillis": approved_at.timestamp_millis() },
                "approvers": [approver_entry(APPROVER_ID, "Priya", "approved")]
            })],
            0,
            1,
            Some(true),
        ))],
    );
    fake_ok.set_approvals(
        "CHG-302",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "apr-302",
                "CAB",
                "approved",
                Some(created),
                Some(approved_at),
                vec![approver_entry(APPROVER_ID, "Priya", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );
    let cfg_ok = Config::fixture(
        "northwind",
        fake_ok.origin.clone(),
        CLOUD_ID,
        path.clone(),
        None,
        None,
    );
    let col_ok = observe(&cfg_ok, &settings, super::deadline()).await;
    assert_eq!(col_ok.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(col_ok.receipt.assessment.sampled_tickets, 2);

    // 2. Repeated `nextPageToken` cycle -> PaginationGap.
    let fake_cycle = FakeJira::start().await;
    fake_cycle.set_search(
        "",
        vec![Page::ok(search_page(
            Vec::new(),
            Some(false),
            Some("loop-tok"),
        ))],
    );
    fake_cycle.set_search(
        "loop-tok",
        vec![Page::ok(search_page(
            Vec::new(),
            Some(false),
            Some("loop-tok"),
        ))],
    );
    let cfg_cycle = Config::fixture(
        "northwind",
        fake_cycle.origin.clone(),
        CLOUD_ID,
        path.clone(),
        None,
        None,
    );
    let col_cycle = observe(&cfg_cycle, &settings, super::deadline()).await;
    assert_eq!(
        col_cycle.receipt.assessment.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );
    assert_eq!(
        col_cycle.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    // 3. Contradictory `isLast: true` with `nextPageToken` and `isLast: false` without token.
    let fake_contra = FakeJira::start().await;
    fake_contra.set_search(
        "",
        vec![Page::ok(search_page(
            Vec::new(),
            Some(true),
            Some("should-not-exist"),
        ))],
    );
    let cfg_contra = Config::fixture(
        "northwind",
        fake_contra.origin.clone(),
        CLOUD_ID,
        path.clone(),
        None,
        None,
    );
    let col_contra = observe(&cfg_contra, &settings, super::deadline()).await;
    assert_eq!(
        col_contra.receipt.assessment.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );

    fake_contra.set_search(
        "",
        vec![Page::ok(search_page(Vec::new(), Some(false), None))],
    );
    let col_missing_tok = observe(&cfg_contra, &settings, super::deadline()).await;
    assert_eq!(
        col_missing_tok.receipt.assessment.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );

    // 3b. Partial listing with a failing ticket on page 1 and 500 on page 2 keeps outcome Failed
    //     while recording PaginationGap, and multi-page changelog strips non-status fields.
    let fake_partial = FakeJira::start().await;
    fake_partial.set_search(
        "",
        vec![Page::ok(search_page(
            vec![issue_json(
                "310",
                "CHG-310",
                "CHG",
                "Change",
                "Partial page 1 unapproved",
                "Done",
                Some(user_json(REQUESTER_ID, "Alice")),
                None,
                created,
                impl_at,
            )],
            Some(false),
            Some("p2-fail"),
        ))],
    );
    fake_partial.set_search(
        "p2-fail",
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)],
    );
    fake_partial.set_changelog(
        "CHG-310",
        0,
        vec![Page::ok(changelog_page(
            vec![json!({
                "created": "2026-12-01T00:00:00.000+0000",
                "items": [{ "field": "description", "fromString": "old", "toString": "secret body" }]
            })],
            0,
            2,
            Some(false),
        ))],
    );
    fake_partial.set_changelog(
        "CHG-310",
        1,
        vec![Page::ok(changelog_page(
            vec![status_change_entry(impl_at, "Open", "Done", None)],
            1,
            2,
            Some(true),
        ))],
    );
    fake_partial.set_approvals(
        "CHG-310",
        0,
        vec![Page::ok(approval_page(Vec::new(), 0, 0, Some(true)))],
    );
    fake_partial.set_remote_links(
        "CHG-310",
        vec![Page::ok(json!([remotelink_entry(
            "https://github.com/northwind/app/pull/7?access_token=strip-me",
            "PR #7"
        )]))],
    );
    let cfg_partial = Config::fixture(
        "northwind",
        fake_partial.origin.clone(),
        CLOUD_ID,
        path.clone(),
        None,
        None,
    );
    let col_partial = observe(&cfg_partial, &settings, super::deadline()).await;
    assert_eq!(col_partial.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(
        col_partial.receipt.assessment.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );
    assert_eq!(
        col_partial.receipt.assessment.tickets[0].transitions.len(),
        1
    );
    assert!(
        !serde_json::to_string(&col_partial.receipt)
            .unwrap()
            .contains("secret body")
    );
    assert_eq!(
        col_partial.receipt.assessment.tickets[0].linked_pull_requests[0].url,
        "https://github.com/northwind/app/pull/7"
    );

    // 4. JSM approval `size != values.len()`, missing `isLastPage`, and unknown `finalDecision`.
    for (label, page_json, expected_reason) in [
        (
            "size-mismatch",
            approval_page(Vec::new(), 0, 2, Some(true)),
            CoverageReason::PaginationGap,
        ),
        (
            "missing-isLastPage",
            approval_page(Vec::new(), 0, 0, None),
            CoverageReason::PaginationGap,
        ),
        (
            "unknown-finalDecision",
            approval_page(
                vec![approval_entry(
                    "bad",
                    "CAB",
                    "waived",
                    Some(created),
                    Some(approved_at),
                    vec![approver_entry(APPROVER_ID, "Priya", "approved")],
                )],
                0,
                1,
                Some(true),
            ),
            CoverageReason::SourceUnavailable,
        ),
    ] {
        let fake_bad = FakeJira::start().await;
        fake_bad.serve_approved(now);
        fake_bad.set_approvals("CHG-101", 0, vec![Page::ok(page_json)]);
        let cfg_bad = Config::fixture(
            "northwind",
            fake_bad.origin.clone(),
            CLOUD_ID,
            path.clone(),
            None,
            None,
        );
        let col_bad = observe(&cfg_bad, &settings, super::deadline()).await;
        assert_eq!(
            col_bad.receipt.assessment.outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
        assert_eq!(
            col_bad.receipt.assessment.tickets[0].standing,
            TicketStanding::UnreadableApproval,
            "{label}"
        );
        assert_eq!(
            col_bad.receipt.assessment.coverage_reasons,
            vec![expected_reason],
            "{label}"
        );
    }
}

#[tokio::test]
async fn unset_settings_block_deciding_and_empty_confirmed_issue_types_includes_all_types() {
    let fake = FakeJira::start().await;
    fake.serve_approved(Utc::now());
    let (_dir, path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), CLOUD_ID, path, None, None);

    // Unset settings -> InsufficientEvidence with SettingNotSet, Configured health, zero HTTP calls.
    let unset = unset_settings();
    let collected_unset = observe(&config, &unset, super::deadline()).await;
    assert_eq!(
        collected_unset.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected_unset.health.state, HealthState::Configured);
    assert_eq!(
        collected_unset.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    assert_eq!(
        collected_unset.receipt.assessment.missing_parameters.len(),
        4
    );
    assert_eq!(fake.search_queries().len(), 0);
    let unset_result = rules::result(
        "northwind",
        config.cloud_id(),
        &config.target_name(),
        &collected_unset.receipt.inputs,
        &collected_unset.receipt.assessment,
        &collected_unset.settings,
        collected_unset.started_at,
    );
    assert_eq!(
        verify_portable("northwind", &unset_result),
        Outcome::InsufficientEvidence
    );

    // Confirmed empty `issue_types` (`State::None`) is allowed and includes all issue types.
    let all_types = settings_with(
        Some(vec!["CHG"]),
        Some(Vec::new()),
        Some(vec!["Implemented"]),
        Some(30),
    );
    let collected_all = observe(&config, &all_types, super::deadline()).await;
    assert_eq!(collected_all.receipt.assessment.outcome, Outcome::Passed);
    assert!(
        !fake.search_queries()[0]
            .get("jql")
            .unwrap()
            .contains("issuetype")
    );
}

#[test]
fn offline_replay_rejects_tampered_receipt_and_tampered_judged_counts_and_fits_large_runs() {
    let now = Utc::now();
    let approved_at = now - ChronoDuration::hours(4);
    let impl_at = now - ChronoDuration::hours(2);
    let settings = default_settings();

    // 400 tickets to exercise portable::fits binary search (must stay <= 64 KiB).
    let mut tickets = Vec::with_capacity(400);
    for i in 0..400 {
        tickets.push(ObservedTicket {
            issue_id: format!("id-{i:04}"),
            key: format!("CHG-{i:04}"),
            project_key: "CHG".to_owned(),
            issue_type: "Change".to_owned(),
            title: format!("Production change request number {i} with detailed metadata title"),
            current_status: "Implemented".to_owned(),
            created_at: Some(now - ChronoDuration::hours(6)),
            updated_at: Some(impl_at),
            requester: Some(rules::Actor {
                account_id: REQUESTER_ID.to_owned(),
                display_name: Some("Alice Chen".to_owned()),
            }),
            changelog: ChangelogFetch::Ok {
                transitions: vec![StatusTransition {
                    created_at: impl_at,
                    from_status: Some("Approved".to_owned()),
                    to_status: Some("Implemented".to_owned()),
                    author: None,
                }],
            },
            approvals: ApprovalFetch::Ok {
                records: vec![ApprovalRecord {
                    id: Some(format!("apr-{i}")),
                    name: Some("CAB".to_owned()),
                    final_decision: ApprovalDecision::Approved,
                    created_at: Some(now - ChronoDuration::hours(5)),
                    completed_at: Some(approved_at),
                    approvers: vec![ApproverEntry {
                        actor: Some(rules::Actor {
                            account_id: APPROVER_ID.to_owned(),
                            display_name: Some("Priya Shah".to_owned()),
                        }),
                        decision: Some(ApprovalDecision::Approved),
                    }],
                }],
            },
            remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
        });
    }
    let inputs = Inputs {
        observed_at: now,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets,
    };
    let receipt = Receipt::new(inputs, &settings);
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(receipt.assessment.sampled_tickets, 400);
    assert!(receipt.replay().is_ok());

    let result = rules::result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud (northwind.atlassian.net)",
        &receipt.inputs,
        &receipt.assessment,
        &settings,
        now - ChronoDuration::seconds(5),
    );
    assert!(portable::fits("northwind", &result));
    assert_eq!(verify_portable("northwind", &result), Outcome::Passed);

    // Tampered receipt outcome -> ReplayError::Diverged.
    let mut tampered = receipt.clone();
    tampered.assessment.outcome = Outcome::Failed;
    assert_eq!(tampered.replay(), Err(ReplayError::Diverged));

    // Unsupported schema version -> ReplayError::UnsupportedVersion.
    let mut wrong_ver = receipt.clone();
    wrong_ver.schema_version = SCHEMA_VERSION + 1;
    assert_eq!(wrong_ver.replay(), Err(ReplayError::UnsupportedVersion));

    // Tampered JudgedInputs counts rejected by consistent() and JUDGE.
    let inconsistent = JudgedInputs {
        judged: true,
        sampled_tickets: 10,
        approved: 9,
        self_approved: 0,
        unapproved: 0,
        approved_after_implementation: 0,
        undecided: 0,
    };
    assert!(!inconsistent.consistent());
    assert_eq!(
        (JUDGE.judge)(&portable::Judged {
            settings: settings.clone(),
            judged: &serde_json::to_value(&inconsistent).unwrap(),
            finished_at: now,
        }),
        None
    );

    // Unset settings cannot judge Passed even with all-approved counts.
    let passing_counts = JudgedInputs {
        judged: true,
        sampled_tickets: 2,
        approved: 2,
        self_approved: 0,
        unapproved: 0,
        approved_after_implementation: 0,
        undecided: 0,
    };
    assert_eq!(
        passing_counts.outcome(&Parameters::default()),
        Some(ContractOutcome::InsufficientEvidence)
    );
}

#[tokio::test]
async fn secrets_never_appear_in_debug_receipts_check_records_or_logs() {
    #[derive(Clone, Default)]
    struct LogSink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let sink = LogSink::default();
    let sink_writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || sink_writer.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let secret_token = "atlassian-ultra-secret-token-9f8e7d6c";
    let basic_encoded = STANDARD.encode(format!("{ACCOUNT_EMAIL}:{secret_token}").as_bytes());
    let fake = FakeJira::start().await;
    fake.expect_basic_auth(ACCOUNT_EMAIL, secret_token);
    fake.serve_approved(Utc::now());

    let (_dir, path) = token_file_with(&format!("{secret_token}\n"));
    let config = Config::fixture(
        "northwind",
        fake.origin.clone(),
        CLOUD_ID,
        path,
        Some(ACCOUNT_EMAIL),
        Some(SITE_URL),
    );
    let collected = observe(&config, &default_settings(), super::deadline()).await;
    let result = rules::result(
        "northwind",
        config.cloud_id(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    let bundle = portable::export("northwind", &result).unwrap();

    let token = ApiToken::parse(secret_token).unwrap();
    let haystacks = [
        format!("{config:?}"),
        format!("{token:?}"),
        serde_json::to_string(&collected.receipt).unwrap(),
        serde_json::to_string(&bundle).unwrap(),
        String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned(),
    ];
    for forbidden in [secret_token, basic_encoded.as_str(), "Authorization"] {
        for haystack in &haystacks {
            assert!(
                !haystack.contains(forbidden),
                "secret or header leaked into output: {forbidden}"
            );
        }
    }
    assert!(
        fake.observed_auth_headers()
            .iter()
            .any(|h| h == &format!("Basic {basic_encoded}"))
    );
}

#[tokio::test]
async fn unreadable_or_non_regular_token_file_marks_revoked_without_network_calls() {
    let fake = FakeJira::start().await;
    let dir = tempfile::tempdir().unwrap();
    // Point token file to a directory (non-regular) -> secret_file rejects immediately.
    let config = Config::fixture(
        "northwind",
        fake.origin.clone(),
        CLOUD_ID,
        dir.path().to_path_buf(),
        None,
        None,
    );
    let collected = observe(&config, &default_settings(), super::deadline()).await;
    assert_eq!(collected.failure, Some(Failure::TokenUnreadable));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(fake.search_queries().len(), 0);
}

#[test]
fn missing_requester_and_missing_approver_identity_stay_insufficient_evidence() {
    let now = Utc::now();
    let impl_at = now - ChronoDuration::hours(2);
    let settings = default_settings();

    let inputs = Inputs {
        observed_at: now,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: vec![
            ObservedTicket {
                issue_id: "501".to_owned(),
                key: "CHG-501".to_owned(),
                project_key: "CHG".to_owned(),
                issue_type: "Change".to_owned(),
                title: "No requester".to_owned(),
                current_status: "Done".to_owned(),
                created_at: Some(now - ChronoDuration::hours(5)),
                updated_at: Some(impl_at),
                requester: None,
                changelog: ChangelogFetch::Ok {
                    transitions: vec![StatusTransition {
                        created_at: impl_at,
                        from_status: Some("Open".to_owned()),
                        to_status: Some("Done".to_owned()),
                        author: None,
                    }],
                },
                approvals: ApprovalFetch::Ok {
                    records: Vec::new(),
                },
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            },
            ObservedTicket {
                issue_id: "502".to_owned(),
                key: "CHG-502".to_owned(),
                project_key: "CHG".to_owned(),
                issue_type: "Change".to_owned(),
                title: "Approved without approver accountId".to_owned(),
                current_status: "Done".to_owned(),
                created_at: Some(now - ChronoDuration::hours(5)),
                updated_at: Some(impl_at),
                requester: Some(rules::Actor {
                    account_id: REQUESTER_ID.to_owned(),
                    display_name: Some("Alice".to_owned()),
                }),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![StatusTransition {
                        created_at: impl_at,
                        from_status: Some("Open".to_owned()),
                        to_status: Some("Done".to_owned()),
                        author: None,
                    }],
                },
                approvals: ApprovalFetch::Ok {
                    records: vec![ApprovalRecord {
                        id: Some("apr-missing".to_owned()),
                        name: Some("CAB".to_owned()),
                        final_decision: ApprovalDecision::Approved,
                        created_at: Some(now - ChronoDuration::hours(4)),
                        completed_at: Some(now - ChronoDuration::hours(3)),
                        approvers: vec![ApproverEntry {
                            actor: None,
                            decision: Some(ApprovalDecision::Approved),
                        }],
                    }],
                },
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            },
        ],
    };

    let receipt = Receipt::new(inputs, &settings);
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(receipt.assessment.undecided, 2);
    assert_eq!(
        receipt.assessment.tickets[0].standing,
        TicketStanding::MissingRequester
    );
    assert_eq!(
        receipt.assessment.tickets[1].standing,
        TicketStanding::ApproverIdentityMissing
    );
    assert!(receipt.replay().is_ok());

    // Ensure JSON deserialization rejects tampered unknown fields on Receipt.
    let mut raw: Value = serde_json::to_value(&receipt).unwrap();
    raw["extraField"] = json!("unexpected");
    assert!(serde_json::from_value::<Receipt>(raw).is_err());
}

#[tokio::test]
async fn created_in_implemented_status_reopen_bypass_and_evasion_fail_closed() {
    let fake = FakeJira::start().await;
    let now = Utc::now();
    let t0 = now - ChronoDuration::hours(6);
    let t1 = now - ChronoDuration::hours(5);
    let t2 = now - ChronoDuration::hours(4);
    let t3 = now - ChronoDuration::hours(3);
    let t4 = now - ChronoDuration::hours(2);

    // CHG-901 (P1-1 bypass): created directly in Done (t0), moved Done -> Open (t1),
    // peer approves (t2), moved Open -> Done (t3). Must fail as ApprovedAfterImplementation.
    // CHG-902 (P1-1 evasion): created directly in Done (t0), moved Done -> Open (t1), left Open
    // with empty approvals. Must be sampled and fail as Unapproved.
    // CHG-904 (implemented -> reopened -> approved -> re-implemented): Open -> Done (t1),
    // Done -> Open (t2), peer approves (t3), Open -> Done (t4). Must fail ApprovedAfterImpl.
    fake.set_search(
        "",
        vec![Page::ok(search_page(
            vec![
                issue_json(
                    "901",
                    "CHG-901",
                    "CHG",
                    "Change",
                    "Created directly in Done then reopened for retroactive approval",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice")),
                    None,
                    t0,
                    t3,
                ),
                issue_json(
                    "902",
                    "CHG-902",
                    "CHG",
                    "Change",
                    "Created directly in Done then moved back to Open to evade sampling",
                    "Open",
                    Some(user_json(REQUESTER_ID, "Alice")),
                    None,
                    t0,
                    t1,
                ),
                issue_json(
                    "904",
                    "CHG-904",
                    "CHG",
                    "Change",
                    "Implemented then reopened then approved then re-implemented",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice")),
                    None,
                    t0,
                    t4,
                ),
            ],
            Some(true),
            None,
        ))],
    );
    fake.set_changelog(
        "CHG-901",
        0,
        vec![Page::ok(changelog_page(
            vec![
                status_change_entry(t1, "Done", "Open", None),
                status_change_entry(t3, "Open", "Done", None),
            ],
            0,
            2,
            Some(true),
        ))],
    );
    fake.set_approvals(
        "CHG-901",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "apr-901",
                "CAB",
                "approved",
                Some(t1),
                Some(t2),
                vec![approver_entry(APPROVER_ID, "Priya", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );
    fake.set_changelog(
        "CHG-902",
        0,
        vec![Page::ok(changelog_page(
            vec![status_change_entry(t1, "Done", "Open", None)],
            0,
            1,
            Some(true),
        ))],
    );
    fake.set_approvals(
        "CHG-902",
        0,
        vec![Page::ok(approval_page(Vec::new(), 0, 0, Some(true)))],
    );
    fake.set_changelog(
        "CHG-904",
        0,
        vec![Page::ok(changelog_page(
            vec![
                status_change_entry(t1, "Open", "Done", None),
                status_change_entry(t2, "Done", "Open", None),
                status_change_entry(t4, "Open", "Done", None),
            ],
            0,
            3,
            Some(true),
        ))],
    );
    fake.set_approvals(
        "CHG-904",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "apr-904",
                "CAB",
                "approved",
                Some(t2),
                Some(t3),
                vec![approver_entry(APPROVER_ID, "Priya", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );
    for key in ["CHG-901", "CHG-902", "CHG-904"] {
        fake.set_remote_links(key, vec![Page::ok(json!([]))]);
    }

    let (_dir, path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), CLOUD_ID, path, None, None);
    let collected = observe(&config, &default_settings(), super::deadline()).await;
    let a = &collected.receipt.assessment;

    assert_eq!(a.outcome, Outcome::Failed);
    assert_eq!(a.sampled_tickets, 3);
    assert_eq!(a.approved, 0);
    assert_eq!(a.approved_after_implementation, 2);
    assert_eq!(a.unapproved, 1);
    assert_eq!(
        a.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );
    assert_eq!(a.tickets[1].standing, TicketStanding::Unapproved);
    assert_eq!(
        a.tickets[2].standing,
        TicketStanding::ApprovedAfterImplementation
    );
    assert_eq!(collected.receipt.replay().unwrap(), *a);

    // Created in Done + reopened with missing created_at -> fail closed as UnreadableHistory.
    let missing_created = Inputs {
        observed_at: now,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: vec![ObservedTicket {
            issue_id: "903".to_owned(),
            key: "CHG-903".to_owned(),
            project_key: "CHG".to_owned(),
            issue_type: "Change".to_owned(),
            title: "Created in Done without created_at".to_owned(),
            current_status: "Open".to_owned(),
            created_at: None,
            updated_at: Some(t1),
            requester: Some(rules::Actor {
                account_id: REQUESTER_ID.to_owned(),
                display_name: Some("Alice".to_owned()),
            }),
            changelog: ChangelogFetch::Ok {
                transitions: vec![StatusTransition {
                    created_at: t1,
                    from_status: Some("Done".to_owned()),
                    to_status: Some("Open".to_owned()),
                    author: None,
                }],
            },
            approvals: ApprovalFetch::NotRequested,
            remote_links: RemoteLinksFetch::NotRequested,
        }],
    };
    let receipt_missing = Receipt::new(missing_created, &default_settings());
    assert_eq!(
        receipt_missing.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        receipt_missing.assessment.tickets[0].standing,
        TicketStanding::UnreadableHistory
    );
    assert!(receipt_missing.replay().is_ok());
}

#[test]
fn out_of_scope_and_out_of_window_remote_links_errors_do_not_poison_coverage() {
    let now = Utc::now();
    let approved_at = now - ChronoDuration::hours(4);
    let impl_at = now - ChronoDuration::hours(2);
    let old_impl = now - ChronoDuration::days(45);
    let settings = default_settings();

    let inputs = Inputs {
        observed_at: now,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: vec![
            ObservedTicket {
                issue_id: "701".to_owned(),
                key: "CHG-701".to_owned(),
                project_key: "CHG".to_owned(),
                issue_type: "Change".to_owned(),
                title: "In-window approved ticket".to_owned(),
                current_status: "Done".to_owned(),
                created_at: Some(now - ChronoDuration::hours(6)),
                updated_at: Some(impl_at),
                requester: Some(rules::Actor {
                    account_id: REQUESTER_ID.to_owned(),
                    display_name: Some("Alice".to_owned()),
                }),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![StatusTransition {
                        created_at: impl_at,
                        from_status: Some("Open".to_owned()),
                        to_status: Some("Done".to_owned()),
                        author: None,
                    }],
                },
                approvals: ApprovalFetch::Ok {
                    records: vec![ApprovalRecord {
                        id: Some("apr-701".to_owned()),
                        name: Some("CAB".to_owned()),
                        final_decision: ApprovalDecision::Approved,
                        created_at: Some(now - ChronoDuration::hours(5)),
                        completed_at: Some(approved_at),
                        approvers: vec![ApproverEntry {
                            actor: Some(rules::Actor {
                                account_id: APPROVER_ID.to_owned(),
                                display_name: Some("Priya".to_owned()),
                            }),
                            decision: Some(ApprovalDecision::Approved),
                        }],
                    }],
                },
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            },
            ObservedTicket {
                issue_id: "702".to_owned(),
                key: "CHG-702".to_owned(),
                project_key: "CHG".to_owned(),
                issue_type: "Change".to_owned(),
                title: "Unimplemented ticket with remotelink error".to_owned(),
                current_status: "In Progress".to_owned(),
                created_at: Some(now - ChronoDuration::hours(6)),
                updated_at: Some(impl_at),
                requester: Some(rules::Actor {
                    account_id: REQUESTER_ID.to_owned(),
                    display_name: Some("Alice".to_owned()),
                }),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![StatusTransition {
                        created_at: impl_at,
                        from_status: Some("Open".to_owned()),
                        to_status: Some("In Progress".to_owned()),
                        author: None,
                    }],
                },
                approvals: ApprovalFetch::NotRequested,
                remote_links: RemoteLinksFetch::Error {
                    error: SourceError::Unavailable,
                },
            },
            ObservedTicket {
                issue_id: "703".to_owned(),
                key: "CHG-703".to_owned(),
                project_key: "CHG".to_owned(),
                issue_type: "Change".to_owned(),
                title: "Out-of-window ticket with remotelink error".to_owned(),
                current_status: "Done".to_owned(),
                created_at: Some(old_impl - ChronoDuration::hours(2)),
                updated_at: Some(old_impl),
                requester: Some(rules::Actor {
                    account_id: REQUESTER_ID.to_owned(),
                    display_name: Some("Alice".to_owned()),
                }),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![StatusTransition {
                        created_at: old_impl,
                        from_status: Some("Open".to_owned()),
                        to_status: Some("Done".to_owned()),
                        author: None,
                    }],
                },
                approvals: ApprovalFetch::NotRequested,
                remote_links: RemoteLinksFetch::Error {
                    error: SourceError::PaginationGap,
                },
            },
        ],
    };

    let receipt = Receipt::new(inputs, &settings);
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(receipt.assessment.coverage, CoverageState::Complete);
    assert!(receipt.assessment.coverage_reasons.is_empty());
    assert_eq!(receipt.assessment.sampled_tickets, 1);
    assert_eq!(receipt.assessment.approved, 1);
    assert_eq!(receipt.replay().unwrap(), receipt.assessment);

    let result = rules::result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud (northwind.atlassian.net)",
        &receipt.inputs,
        &receipt.assessment,
        &settings,
        now - ChronoDuration::seconds(5),
    );
    assert_eq!(verify_portable("northwind", &result), Outcome::Passed);
}

#[tokio::test]
async fn null_or_missing_issue_fields_in_search_jql_fail_closed() {
    let (_dir, path) = token_file();
    let settings = default_settings();
    let now = Utc::now();
    let created = now - ChronoDuration::hours(6);
    let approved_at = now - ChronoDuration::hours(4);
    let impl_at = now - ChronoDuration::hours(2);

    // 1. Page 1 issue with `fields: null` -> InvalidResponse / SourceUnavailable.
    let fake_p1 = FakeJira::start().await;
    fake_p1.set_search(
        "",
        vec![Page::ok(search_page(
            vec![json!({ "id": "801", "key": "CHG-801", "fields": null })],
            Some(true),
            None,
        ))],
    );
    let cfg_p1 = Config::fixture(
        "northwind",
        fake_p1.origin.clone(),
        CLOUD_ID,
        path.clone(),
        None,
        None,
    );
    let col_p1 = observe(&cfg_p1, &settings, super::deadline()).await;
    assert_eq!(
        col_p1.receipt.inputs.listing_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        col_p1.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col_p1.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );

    // 2. Page 2 issue with omitted `fields` -> PaginationGap, never passes on partial page 1.
    let fake_p2 = FakeJira::start().await;
    fake_p2.set_search(
        "",
        vec![Page::ok(search_page(
            vec![issue_json(
                "802",
                "CHG-802",
                "CHG",
                "Change",
                "Valid page 1 ticket",
                "Done",
                Some(user_json(REQUESTER_ID, "Alice")),
                None,
                created,
                impl_at,
            )],
            Some(false),
            Some("tok-p2"),
        ))],
    );
    fake_p2.set_search(
        "tok-p2",
        vec![Page::ok(search_page(
            vec![json!({ "id": "803", "key": "CHG-803" })],
            Some(true),
            None,
        ))],
    );
    fake_p2.set_changelog(
        "CHG-802",
        0,
        vec![Page::ok(changelog_page(
            vec![status_change_entry(impl_at, "Open", "Done", None)],
            0,
            1,
            Some(true),
        ))],
    );
    fake_p2.set_approvals(
        "CHG-802",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "apr-802",
                "CAB",
                "approved",
                Some(created),
                Some(approved_at),
                vec![approver_entry(APPROVER_ID, "Priya", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );
    fake_p2.set_remote_links("CHG-802", vec![Page::ok(json!([]))]);
    let cfg_p2 = Config::fixture(
        "northwind",
        fake_p2.origin.clone(),
        CLOUD_ID,
        path,
        None,
        None,
    );
    let col_p2 = observe(&cfg_p2, &settings, super::deadline()).await;
    assert_eq!(
        col_p2.receipt.inputs.listing_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        col_p2.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col_p2.receipt.assessment.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );
}

#[tokio::test]
async fn decided_under_rejects_widened_scope_settings_and_accepts_narrowed_scope() {
    let fake = FakeJira::start().await;
    fake.serve_approved(Utc::now());
    let (_dir, path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), CLOUD_ID, path, None, None);

    let collected_settings = settings_with(
        Some(vec!["CHG"]),
        Some(vec!["Change"]),
        Some(vec!["Implemented"]),
        Some(30),
    );
    let collected = observe(&config, &collected_settings, super::deadline()).await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert!(collected.receipt.decided_under(&collected_settings));

    // Narrowing lookback_days while keeping sampled ticket inside window stays decided.
    let narrower_window = settings_with(
        Some(vec!["CHG"]),
        Some(vec!["Change"]),
        Some(vec!["Implemented"]),
        Some(7),
    );
    assert!(collected.receipt.decided_under(&narrower_window));

    // Widening any upstream collection scope MUST invalidate coverage until a fresh run.
    let widened_projects = settings_with(
        Some(vec!["CHG", "PROD"]),
        Some(vec!["Change"]),
        Some(vec!["Implemented"]),
        Some(30),
    );
    assert!(!collected.receipt.decided_under(&widened_projects));

    let widened_types_extra = settings_with(
        Some(vec!["CHG"]),
        Some(vec!["Change", "Access Request"]),
        Some(vec!["Implemented"]),
        Some(30),
    );
    assert!(!collected.receipt.decided_under(&widened_types_extra));

    let widened_types_all = settings_with(
        Some(vec!["CHG"]),
        Some(Vec::new()),
        Some(vec!["Implemented"]),
        Some(30),
    );
    assert!(!collected.receipt.decided_under(&widened_types_all));

    let widened_statuses = settings_with(
        Some(vec!["CHG"]),
        Some(vec!["Change"]),
        Some(vec!["Implemented", "Done"]),
        Some(30),
    );
    assert!(!collected.receipt.decided_under(&widened_statuses));

    let widened_window = settings_with(
        Some(vec!["CHG"]),
        Some(vec!["Change"]),
        Some(vec!["Implemented"]),
        Some(90),
    );
    assert!(!collected.receipt.decided_under(&widened_window));

    assert!(!collected.receipt.decided_under(&unset_settings()));

    // A run that queried all issue types (`[]`) covers narrowing to a specific issue type.
    let collected_all_types = observe(&config, &widened_types_all, super::deadline()).await;
    assert_eq!(
        collected_all_types.receipt.assessment.outcome,
        Outcome::Passed
    );
    assert!(
        collected_all_types
            .receipt
            .decided_under(&collected_settings)
    );
}

#[tokio::test]
async fn receipt_replay_rejects_tampered_collector_version_and_unnormalized_parameters() {
    let fake = FakeJira::start().await;
    fake.serve_approved(Utc::now());
    let (_dir, path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), CLOUD_ID, path, None, None);
    let settings = default_settings();
    let collected = observe(&config, &settings, super::deadline()).await;
    let receipt = collected.receipt;
    assert!(receipt.replay().is_ok());

    let mut bad_collector = receipt.clone();
    bad_collector.collector_version = "tampered@99".to_owned();
    assert_eq!(bad_collector.replay(), Err(ReplayError::UnsupportedVersion));
    assert_eq!(
        bad_collector.replay_with_settings(&settings),
        Err(ReplayError::UnsupportedVersion)
    );

    let mut unnormalized_keys = receipt.clone();
    unnormalized_keys.parameters.project_keys = Some(vec!["  CHG  ".to_owned(), "chg".to_owned()]);
    assert_eq!(unnormalized_keys.replay(), Err(ReplayError::Diverged));

    let mut tampered_reasons = receipt.clone();
    tampered_reasons
        .assessment
        .coverage_reasons
        .push(CoverageReason::RateLimit);
    assert_eq!(tampered_reasons.replay(), Err(ReplayError::Diverged));

    let mut tampered_list = receipt.clone();
    tampered_list
        .assessment
        .tickets_without_approval
        .push("CHG-101".to_owned());
    assert_eq!(tampered_list.replay(), Err(ReplayError::Diverged));

    // Unset receipt with out-of-range lookback_days (> MAX_DAYS) must fail replay.
    let unset_receipt = Receipt::new(receipt.inputs, &unset_settings());
    assert!(unset_receipt.replay().is_ok());
    let mut overflow_days = unset_receipt;
    overflow_days.parameters.lookback_days = Some(99_999);
    assert_eq!(overflow_days.replay(), Err(ReplayError::Diverged));
}

#[test]
fn jql_escaping_and_parameter_validation_reject_control_and_unicode_line_separators() {
    assert!(valid_jira_name("Change"));
    assert!(valid_jira_name("Access Request"));
    assert!(!valid_jira_name(""));
    assert!(!valid_jira_name("   "));
    assert!(!valid_jira_name("Change\nOR project=SEC"));
    assert!(!valid_jira_name("Change\r\nDone"));
    assert!(!valid_jira_name("Change\tType"));
    assert!(!valid_jira_name("Change\0Null"));
    assert!(!valid_jira_name("Change\u{2028}LineSep"));
    assert!(!valid_jira_name("Change\u{2029}ParaSep"));

    assert!(!ISSUE_TYPES.accepts(&SettingValue::Names {
        names: vec!["Change\u{2028}bad".to_owned()],
    }));
    assert!(!ISSUE_TYPES.accepts(&SettingValue::Names {
        names: vec!["Change\u{2029}bad".to_owned()],
    }));

    let bad_params = Parameters {
        project_keys: Some(vec!["chg".to_owned()]),
        issue_types: Some(vec!["change\u{2028}inject".to_owned()]),
        implemented_statuses: Some(vec!["done\nnext".to_owned()]),
        lookback_days: Some(30),
    };
    let blocking = bad_params.blocking_keys();
    assert!(blocking.contains(&"issue_types"));
    assert!(blocking.contains(&"implemented_statuses"));

    let jql = build_jql(
        &["chg".to_owned()],
        &["line1\nline2\r\t\0\u{2028}\u{2029}".to_owned()],
        30,
    );
    assert!(
        !jql.chars()
            .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
    );
    assert!(jql.contains(r#"line1\nline2\r\t\u0000\u2028\u2029"#));
}

#[tokio::test]
async fn multi_approver_boundary_timestamps_whitespace_ids_and_mixed_partial_failure() {
    let now = Utc::now();
    let impl_at = now - ChronoDuration::hours(2);
    let future_impl = now + ChronoDuration::hours(1);
    let settings = default_settings();

    fn make_ticket(
        id: &str,
        key: &str,
        requester_id: &str,
        now: chrono::DateTime<Utc>,
        impl_at: chrono::DateTime<Utc>,
        implemented: chrono::DateTime<Utc>,
        approvals: ApprovalFetch,
    ) -> ObservedTicket {
        ObservedTicket {
            issue_id: id.to_owned(),
            key: key.to_owned(),
            project_key: "CHG".to_owned(),
            issue_type: "Change".to_owned(),
            title: format!("Ticket {key}"),
            current_status: "Done".to_owned(),
            created_at: Some(now - ChronoDuration::hours(6)),
            updated_at: Some(impl_at),
            requester: Some(rules::Actor {
                account_id: requester_id.to_owned(),
                display_name: Some("Alice".to_owned()),
            }),
            changelog: ChangelogFetch::Ok {
                transitions: vec![StatusTransition {
                    created_at: implemented,
                    from_status: Some("Open".to_owned()),
                    to_status: Some("Done".to_owned()),
                    author: None,
                }],
            },
            approvals,
            remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
        }
    }

    // Boundary: completed_at == implemented_at with [requester approved, peer approved] -> Approved.
    let exact_boundary = make_ticket(
        "601",
        "CHG-601",
        REQUESTER_ID,
        now,
        impl_at,
        impl_at,
        ApprovalFetch::Ok {
            records: vec![ApprovalRecord {
                id: Some("a1".to_owned()),
                name: Some("CAB".to_owned()),
                final_decision: ApprovalDecision::Approved,
                created_at: Some(now - ChronoDuration::hours(5)),
                completed_at: Some(impl_at),
                approvers: vec![
                    ApproverEntry {
                        actor: Some(rules::Actor {
                            account_id: REQUESTER_ID.to_owned(),
                            display_name: Some("Alice".to_owned()),
                        }),
                        decision: Some(ApprovalDecision::Approved),
                    },
                    ApproverEntry {
                        actor: Some(rules::Actor {
                            account_id: APPROVER_ID.to_owned(),
                            display_name: Some("Priya".to_owned()),
                        }),
                        decision: Some(ApprovalDecision::Approved),
                    },
                ],
            }],
        },
    );
    let pass_receipt = Receipt::new(
        Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            tickets: vec![exact_boundary],
        },
        &settings,
    );
    assert_eq!(pass_receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(
        pass_receipt.assessment.tickets[0].standing,
        TicketStanding::Approved
    );

    // Mixed batch: whitespace requester ID self-approved + [requester approved, peer declined]
    // + future implemented_at + 403 approval error -> Outcome::Failed with CoverageState::Partial.
    let self_ws = make_ticket(
        "602",
        "CHG-602",
        &format!("  {REQUESTER_ID}  "),
        now,
        impl_at,
        impl_at,
        ApprovalFetch::Ok {
            records: vec![ApprovalRecord {
                id: Some("a2".to_owned()),
                name: Some("CAB".to_owned()),
                final_decision: ApprovalDecision::Approved,
                created_at: Some(now - ChronoDuration::hours(5)),
                completed_at: Some(now - ChronoDuration::hours(3)),
                approvers: vec![
                    ApproverEntry {
                        actor: Some(rules::Actor {
                            account_id: REQUESTER_ID.to_owned(),
                            display_name: Some("Alice".to_owned()),
                        }),
                        decision: Some(ApprovalDecision::Approved),
                    },
                    ApproverEntry {
                        actor: Some(rules::Actor {
                            account_id: APPROVER_ID.to_owned(),
                            display_name: Some("Priya".to_owned()),
                        }),
                        decision: Some(ApprovalDecision::Declined),
                    },
                ],
            }],
        },
    );
    let future_ticket = make_ticket(
        "603",
        "CHG-603",
        REQUESTER_ID,
        now,
        impl_at,
        future_impl,
        ApprovalFetch::Ok {
            records: Vec::new(),
        },
    );
    let denied_ticket = make_ticket(
        "604",
        "CHG-604",
        REQUESTER_ID,
        now,
        impl_at,
        impl_at,
        ApprovalFetch::Error {
            error: SourceError::ScopeDenied,
        },
    );
    let mixed = Receipt::new(
        Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: vec![rules::SERVICEDESK_SCOPE.to_owned()],
            tickets: vec![self_ws, future_ticket, denied_ticket],
        },
        &settings,
    );
    assert_eq!(mixed.assessment.outcome, Outcome::Failed);
    assert_eq!(mixed.assessment.coverage, CoverageState::Partial);
    assert!(
        mixed
            .assessment
            .coverage_reasons
            .contains(&CoverageReason::MissingPermission)
    );
    assert_eq!(
        mixed.assessment.tickets[0].standing,
        TicketStanding::SelfApproved
    );
    assert_eq!(
        mixed.assessment.tickets[1].standing,
        TicketStanding::UnreadableHistory
    );
    assert_eq!(
        mixed.assessment.tickets[2].standing,
        TicketStanding::UnreadableApproval
    );
    let mixed_result = rules::result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud (northwind.atlassian.net)",
        &mixed.inputs,
        &mixed.assessment,
        &settings,
        now - ChronoDuration::seconds(5),
    );
    assert_eq!(verify_portable("northwind", &mixed_result), Outcome::Failed);

    // Upstream 500 response echoing the secret token must never leak into receipt or check record.
    let secret = "atlassian-echoed-secret-token-77c3b2a1";
    let fake = FakeJira::start().await;
    fake.expect_bearer_auth(secret);
    fake.set_search(
        "",
        vec![Page::raw(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("upstream error echoing Authorization: Bearer {secret}"),
        )],
    );
    let (_dir, path) = token_file_with(&format!("{secret}\n"));
    let cfg = Config::fixture("northwind", fake.origin.clone(), CLOUD_ID, path, None, None);
    let col = observe(&cfg, &settings, super::deadline()).await;
    let res = rules::result(
        "northwind",
        cfg.cloud_id(),
        &cfg.target_name(),
        &col.receipt.inputs,
        &col.receipt.assessment,
        &col.settings,
        col.started_at,
    );
    assert!(
        !serde_json::to_string(&col.receipt)
            .unwrap()
            .contains(secret)
    );
    assert!(
        !serde_json::to_string(&portable::export("northwind", &res).unwrap())
            .unwrap()
            .contains(secret)
    );
}
