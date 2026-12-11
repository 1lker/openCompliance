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
        ApiToken, JiraClient, RemoteLinksFetchError, build_jql, parse_atlassian_timestamp,
        parse_cloud_id, parse_site_url, sanitize_pr_url, valid_email,
    },
    observe, observe_all,
    rules::{
        self, ACCESS_APPROVED_STATUSES, ACCESS_JUDGE, ACCESS_PARAMETERS, ACCESS_RULE,
        APPROVED_STATUSES, AccessJudgedInputs, AccessParameters, AccessRequestReceipt,
        ApprovalDecision, ApprovalFetch, ApprovalRecord, ApprovalRule, ApproverEntry, CATALOG,
        ChangelogFetch, EMERGENCY_LABEL, GRANTED_STATUSES, ISSUE_TYPES, Inputs, JUDGE, JUDGE_V1,
        JudgedInputs, ObservedTicket, Outcome, PARAMETERS, PARAMETERS_V1, Parameters,
        RETROSPECTIVE_APPROVAL_DAYS, RULE, RULE_V1, RULE_VERSION_V1, Receipt, RemoteLinksFetch,
        ReplayError, RuleSettings, SCHEMA_VERSION, SourceError, StatusTransition, TicketStanding,
        valid_jira_name, valid_project_key,
    },
    test_support::{
        ACCOUNT_EMAIL, API_TOKEN, APPROVER_ID, CLOUD_ID, FakeJira, Page, REQUESTER_ID, SITE_URL,
        access_settings_with, access_settings_with_approved, approval_entry, approval_page,
        approver_entry, changelog_page, default_access_settings, default_settings, issue_json,
        issue_json_with_project_type, remotelink_entry, search_page, settings_with,
        settings_with_approved, status_change_entry, token_file, token_file_with,
        unset_access_settings, unset_settings, user_json, with_emergency_settings,
        with_issue_labels,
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
    let verified = portable::verify_judged(
        &bytes[..],
        &digest,
        [RULE, ACCESS_RULE],
        &[JUDGE, ACCESS_JUDGE],
    )
    .unwrap();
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
        fake.set_remote_links(key, vec![Page::ok(json!([]))]);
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
            project_type_key: Some("service_desk".to_owned()),
            issue_type: "Change".to_owned(),
            labels: Vec::new(),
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
        retrospectively_approved: 0,
        self_approved: 0,
        unapproved: 0,
        approved_after_implementation: 0,
        emergency_pending: 0,
        undecided: 0,
        jsm_approval_tickets: 10,
        workflow_transition_tickets: 0,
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

    let inconsistent_rule_counts = JudgedInputs {
        judged: true,
        sampled_tickets: 2,
        approved: 2,
        retrospectively_approved: 0,
        self_approved: 0,
        unapproved: 0,
        approved_after_implementation: 0,
        emergency_pending: 0,
        undecided: 0,
        jsm_approval_tickets: 2,
        workflow_transition_tickets: 1,
    };
    assert!(!inconsistent_rule_counts.consistent());

    // Tampered JudgedInputs with approved tickets lacking any approval-rule classification must
    // be rejected by consistent(), outcome(), and JUDGE.
    let unclassified_approved = JudgedInputs {
        judged: true,
        sampled_tickets: 2,
        approved: 2,
        retrospectively_approved: 0,
        self_approved: 0,
        unapproved: 0,
        approved_after_implementation: 0,
        emergency_pending: 0,
        undecided: 0,
        jsm_approval_tickets: 0,
        workflow_transition_tickets: 0,
    };
    assert!(!unclassified_approved.consistent());
    assert_eq!(
        unclassified_approved.outcome(&Parameters::from_settings(&settings)),
        None
    );
    assert_eq!(
        (JUDGE.judge)(&portable::Judged {
            settings: settings.clone(),
            judged: &serde_json::to_value(&unclassified_approved).unwrap(),
            finished_at: now,
        }),
        None
    );

    // Valid unclassified ticket (missing projectTypeKey) counted in undecided stays consistent.
    let valid_unclassified = JudgedInputs {
        judged: true,
        sampled_tickets: 2,
        approved: 1,
        retrospectively_approved: 0,
        self_approved: 0,
        unapproved: 0,
        approved_after_implementation: 0,
        emergency_pending: 0,
        undecided: 1,
        jsm_approval_tickets: 1,
        workflow_transition_tickets: 0,
    };
    assert!(valid_unclassified.consistent());

    // Unset settings cannot judge Passed even with all-approved counts.
    let passing_counts = JudgedInputs {
        judged: true,
        sampled_tickets: 2,
        approved: 2,
        retrospectively_approved: 0,
        self_approved: 0,
        unapproved: 0,
        approved_after_implementation: 0,
        emergency_pending: 0,
        undecided: 0,
        jsm_approval_tickets: 2,
        workflow_transition_tickets: 0,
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
                project_type_key: Some("service_desk".to_owned()),
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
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
                project_type_key: Some("service_desk".to_owned()),
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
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
            project_type_key: Some("service_desk".to_owned()),
            issue_type: "Change".to_owned(),
            labels: Vec::new(),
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
                project_type_key: Some("service_desk".to_owned()),
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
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
                project_type_key: Some("service_desk".to_owned()),
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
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
                project_type_key: Some("service_desk".to_owned()),
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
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
        approved_statuses: Some(vec!["approved\u{2029}bad".to_owned()]),
        implemented_statuses: Some(vec!["done\nnext".to_owned()]),
        lookback_days: Some(30),
        emergency_label: None,
        retrospective_approval_days: None,
    };
    let blocking = bad_params.blocking_keys();
    assert!(blocking.contains(&"issue_types"));
    assert!(blocking.contains(&APPROVED_STATUSES.key));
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
            project_type_key: Some("service_desk".to_owned()),
            issue_type: "Change".to_owned(),
            labels: Vec::new(),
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

fn jsm_ticket_with_records(
    now: chrono::DateTime<Utc>,
    impl_at: chrono::DateTime<Utc>,
    records: Vec<ApprovalRecord>,
) -> Receipt {
    let inputs = Inputs {
        observed_at: now,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: vec![ObservedTicket {
            issue_id: "500".to_owned(),
            key: "CHG-500".to_owned(),
            project_key: "CHG".to_owned(),
            project_type_key: Some("service_desk".to_owned()),
            issue_type: "Change".to_owned(),
            labels: Vec::new(),
            title: "Multi-record JSM ticket".to_owned(),
            current_status: "Done".to_owned(),
            created_at: Some(impl_at - ChronoDuration::hours(6)),
            updated_at: Some(impl_at),
            requester: Some(rules::Actor {
                account_id: REQUESTER_ID.to_owned(),
                display_name: Some("Alice Chen".to_owned()),
            }),
            changelog: ChangelogFetch::Ok {
                transitions: vec![StatusTransition {
                    created_at: impl_at,
                    from_status: Some("Open".to_owned()),
                    to_status: Some("Done".to_owned()),
                    author: None,
                }],
            },
            approvals: ApprovalFetch::Ok { records },
            remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
        }],
    };
    let receipt = Receipt::new(inputs, &default_settings());
    assert_eq!(receipt.replay().unwrap(), receipt.assessment);
    receipt
}

fn approval_rec(
    id: &str,
    name: Option<&str>,
    final_decision: ApprovalDecision,
    created_at: Option<chrono::DateTime<Utc>>,
    completed_at: Option<chrono::DateTime<Utc>>,
    approvers: Vec<ApproverEntry>,
) -> ApprovalRecord {
    ApprovalRecord {
        id: Some(id.to_owned()),
        name: name.map(str::to_owned),
        final_decision,
        created_at,
        completed_at,
        approvers,
    }
}

fn approver(account_id: &str, display_name: &str, decision: ApprovalDecision) -> ApproverEntry {
    ApproverEntry {
        actor: Some(rules::Actor {
            account_id: account_id.to_owned(),
            display_name: Some(display_name.to_owned()),
        }),
        decision: Some(decision),
    }
}

#[test]
fn jsm_multi_record_gate_evaluation_requires_every_gate_and_rejects_unsuperseded_records() {
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 16, 0, 0).unwrap();
    let t08 = Utc.with_ymd_and_hms(2026, 12, 9, 8, 0, 0).unwrap();
    let t09 = Utc.with_ymd_and_hms(2026, 12, 9, 9, 0, 0).unwrap();
    let t10 = Utc.with_ymd_and_hms(2026, 12, 9, 10, 0, 0).unwrap();
    let t11 = Utc.with_ymd_and_hms(2026, 12, 9, 11, 0, 0).unwrap();
    let impl_at = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
    let t14 = Utc.with_ymd_and_hms(2026, 12, 9, 14, 0, 0).unwrap();

    let peer_a = approver(APPROVER_ID, "Priya Shah", ApprovalDecision::Approved);
    let peer_b = approver("557058:app-bob-0003", "Bob Lee", ApprovalDecision::Approved);
    let self_a = approver(REQUESTER_ID, "Alice Chen", ApprovalDecision::Approved);
    let declined_a = approver(APPROVER_ID, "Priya Shah", ApprovalDecision::Declined);

    // 1. Two gates both independently approved at/before implemented_at -> Passed (latest reported).
    let r = jsm_ticket_with_records(
        now,
        impl_at,
        vec![
            approval_rec(
                "g1",
                Some("Manager"),
                ApprovalDecision::Approved,
                Some(t08),
                Some(t09),
                vec![peer_a.clone()],
            ),
            approval_rec(
                "g2",
                Some("CAB"),
                ApprovalDecision::Approved,
                Some(t09),
                Some(t11),
                vec![peer_b.clone()],
            ),
        ],
    );
    assert_eq!(r.assessment.outcome, Outcome::Passed);
    assert_eq!(r.assessment.tickets[0].approval_at, Some(t11));
    assert_eq!(
        r.assessment.tickets[0]
            .approver
            .as_ref()
            .map(|a| a.account_id.as_str()),
        Some("557058:app-bob-0003")
    );

    // 2. Same-gate Declined (with completed_at) superseded by strictly later independent Approved.
    let r = jsm_ticket_with_records(
        now,
        impl_at,
        vec![
            approval_rec(
                "d1",
                Some("CAB"),
                ApprovalDecision::Declined,
                Some(t08),
                Some(t09),
                vec![declined_a.clone()],
            ),
            approval_rec(
                "a1",
                Some("cab"),
                ApprovalDecision::Approved,
                Some(t09),
                Some(t10),
                vec![peer_a.clone()],
            ),
        ],
    );
    assert_eq!(r.assessment.outcome, Outcome::Passed);

    // 3-6. Gate 1 Approved + Gate 2 Declined / Pending / SelfApproved / Approved after impl -> Fail.
    for (label, gate2, expected) in [
        (
            "gate2-declined",
            approval_rec(
                "g2",
                Some("CAB"),
                ApprovalDecision::Declined,
                Some(t09),
                Some(t11),
                vec![declined_a.clone()],
            ),
            TicketStanding::Unapproved,
        ),
        (
            "gate2-pending",
            approval_rec(
                "g2",
                Some("CAB"),
                ApprovalDecision::Pending,
                Some(t09),
                None,
                Vec::new(),
            ),
            TicketStanding::Unapproved,
        ),
        (
            "gate2-self",
            approval_rec(
                "g2",
                Some("CAB"),
                ApprovalDecision::Approved,
                Some(t09),
                Some(t11),
                vec![self_a.clone()],
            ),
            TicketStanding::SelfApproved,
        ),
        (
            "gate2-late",
            approval_rec(
                "g2",
                Some("CAB"),
                ApprovalDecision::Approved,
                Some(t09),
                Some(t14),
                vec![peer_b.clone()],
            ),
            TicketStanding::ApprovedAfterImplementation,
        ),
    ] {
        let r = jsm_ticket_with_records(
            now,
            impl_at,
            vec![
                approval_rec(
                    "g1",
                    Some("Manager"),
                    ApprovalDecision::Approved,
                    Some(t08),
                    Some(t10),
                    vec![peer_a.clone()],
                ),
                gate2,
            ],
        );
        assert_eq!(r.assessment.outcome, Outcome::Failed, "{label}");
        assert_eq!(r.assessment.tickets[0].standing, expected, "{label}");
    }

    // 7-8. Gate 1 Approved + Gate 2 Approved missing completed_at or approver accountId -> Undecided.
    for (label, gate2) in [
        (
            "missing-completed-at",
            approval_rec(
                "g2",
                Some("CAB"),
                ApprovalDecision::Approved,
                Some(t09),
                None,
                vec![peer_b.clone()],
            ),
        ),
        (
            "missing-account-id",
            approval_rec(
                "g2",
                Some("CAB"),
                ApprovalDecision::Approved,
                Some(t09),
                Some(t11),
                vec![ApproverEntry {
                    actor: None,
                    decision: Some(ApprovalDecision::Approved),
                }],
            ),
        ),
    ] {
        let r = jsm_ticket_with_records(
            now,
            impl_at,
            vec![
                approval_rec(
                    "g1",
                    Some("Manager"),
                    ApprovalDecision::Approved,
                    Some(t08),
                    Some(t10),
                    vec![peer_a.clone()],
                ),
                gate2,
            ],
        );
        assert_eq!(
            r.assessment.outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
        assert_eq!(
            r.assessment.tickets[0].standing,
            TicketStanding::ApproverIdentityMissing,
            "{label}"
        );
    }

    // 9. Same-gate Approved followed by later Declined / Pending / SelfApproved -> Failed.
    for (label, second, expected) in [
        (
            "later-declined",
            approval_rec(
                "d2",
                Some("CAB"),
                ApprovalDecision::Declined,
                Some(t10),
                Some(t11),
                vec![declined_a.clone()],
            ),
            TicketStanding::Unapproved,
        ),
        (
            "later-pending",
            approval_rec(
                "p2",
                Some("CAB"),
                ApprovalDecision::Pending,
                Some(t10),
                None,
                Vec::new(),
            ),
            TicketStanding::Unapproved,
        ),
        (
            "later-self",
            approval_rec(
                "s2",
                Some("CAB"),
                ApprovalDecision::Approved,
                Some(t10),
                Some(t11),
                vec![self_a.clone()],
            ),
            TicketStanding::SelfApproved,
        ),
    ] {
        let r = jsm_ticket_with_records(
            now,
            impl_at,
            vec![
                approval_rec(
                    "a1",
                    Some("CAB"),
                    ApprovalDecision::Approved,
                    Some(t08),
                    Some(t09),
                    vec![peer_a.clone()],
                ),
                second,
            ],
        );
        assert_eq!(r.assessment.outcome, Outcome::Failed, "{label}");
        assert_eq!(r.assessment.tickets[0].standing, expected, "{label}");
    }

    // 10. Same-gate Declined created earlier (08:00) but completed later (11:00) than Approved (09/10).
    let r = jsm_ticket_with_records(
        now,
        impl_at,
        vec![
            approval_rec(
                "d-late",
                Some("CAB"),
                ApprovalDecision::Declined,
                Some(t08),
                Some(t11),
                vec![declined_a.clone()],
            ),
            approval_rec(
                "a-mid",
                Some("CAB"),
                ApprovalDecision::Approved,
                Some(t09),
                Some(t10),
                vec![peer_a.clone()],
            ),
        ],
    );
    assert_eq!(r.assessment.outcome, Outcome::Failed);
    assert_eq!(r.assessment.tickets[0].standing, TicketStanding::Unapproved);

    // 11. Same-gate undated Declined (completed_at: None, with created_at None or Some(08:00)).
    for created in [None, Some(t08)] {
        let r = jsm_ticket_with_records(
            now,
            impl_at,
            vec![
                approval_rec(
                    "d-undated",
                    Some("CAB"),
                    ApprovalDecision::Declined,
                    created,
                    None,
                    vec![declined_a.clone()],
                ),
                approval_rec(
                    "a-10",
                    Some("CAB"),
                    ApprovalDecision::Approved,
                    Some(t09),
                    Some(t10),
                    vec![peer_a.clone()],
                ),
            ],
        );
        assert_eq!(r.assessment.outcome, Outcome::Failed);
        assert_eq!(r.assessment.tickets[0].standing, TicketStanding::Unapproved);
    }

    // 12. Same-timestamp Declined@10:00 + Approved@10:00 in BOTH API array orders -> Failed.
    let declined_10 = approval_rec(
        "d10",
        Some("CAB"),
        ApprovalDecision::Declined,
        Some(t08),
        Some(t10),
        vec![declined_a.clone()],
    );
    let approved_10 = approval_rec(
        "a10",
        Some("CAB"),
        ApprovalDecision::Approved,
        Some(t09),
        Some(t10),
        vec![peer_a.clone()],
    );
    let r_da =
        jsm_ticket_with_records(now, impl_at, vec![declined_10.clone(), approved_10.clone()]);
    let r_ad = jsm_ticket_with_records(now, impl_at, vec![approved_10, declined_10]);
    assert_eq!(r_da.assessment.outcome, Outcome::Failed);
    assert_eq!(
        r_da.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(r_da.assessment, r_ad.assessment);

    // 13. Two unnamed (name: None) records: SelfApproved or PostImpl + IndependentPreImpl -> Failed.
    for (label, bad_rec, expected) in [
        (
            "unnamed-self",
            approval_rec(
                "u1",
                None,
                ApprovalDecision::Approved,
                Some(t08),
                Some(t09),
                vec![self_a.clone()],
            ),
            TicketStanding::SelfApproved,
        ),
        (
            "unnamed-post",
            approval_rec(
                "u2",
                None,
                ApprovalDecision::Approved,
                Some(t08),
                Some(t14),
                vec![peer_b.clone()],
            ),
            TicketStanding::ApprovedAfterImplementation,
        ),
    ] {
        let r = jsm_ticket_with_records(
            now,
            impl_at,
            vec![
                approval_rec(
                    "u0",
                    None,
                    ApprovalDecision::Approved,
                    Some(t09),
                    Some(t10),
                    vec![peer_a.clone()],
                ),
                bad_rec,
            ],
        );
        assert_eq!(r.assessment.outcome, Outcome::Failed, "{label}");
        assert_eq!(r.assessment.tickets[0].standing, expected, "{label}");
    }

    // 14. Gate 1 ApproverIdentityMissing + Gate 2 SelfApproved -> Failed (Failed beats Undecided).
    let r = jsm_ticket_with_records(
        now,
        impl_at,
        vec![
            approval_rec(
                "g1",
                Some("Manager"),
                ApprovalDecision::Approved,
                Some(t08),
                None,
                vec![peer_a.clone()],
            ),
            approval_rec(
                "g2",
                Some("CAB"),
                ApprovalDecision::Approved,
                Some(t09),
                Some(t10),
                vec![self_a],
            ),
        ],
    );
    assert_eq!(r.assessment.outcome, Outcome::Failed);
    assert_eq!(
        r.assessment.tickets[0].standing,
        TicketStanding::SelfApproved
    );

    // 15. Same display name ("Alice Chen") with different accountId -> Passed (immutable ID SoD).
    let same_name_peer = approver(
        "557058:other-alice-9999",
        "Alice Chen",
        ApprovalDecision::Approved,
    );
    let r = jsm_ticket_with_records(
        now,
        impl_at,
        vec![approval_rec(
            "sn",
            Some("CAB"),
            ApprovalDecision::Approved,
            Some(t08),
            Some(t10),
            vec![same_name_peer],
        )],
    );
    assert_eq!(r.assessment.outcome, Outcome::Passed);
    assert_eq!(r.assessment.tickets[0].standing, TicketStanding::Approved);
}

#[tokio::test]
async fn reopened_and_reimplemented_tickets_require_fresh_approval_and_future_entries_never_mask() {
    let now = chrono::SubsecRound::trunc_subsecs(Utc::now(), 0);
    let window_start = now - ChronoDuration::days(30);
    let stale_approved = window_start - ChronoDuration::days(42);
    let prior_impl = window_start - ChronoDuration::days(39);
    let reopened_at = now - ChronoDuration::days(8);
    let fresh_approved = now - ChronoDuration::days(5);
    let reimpl_at = now - ChronoDuration::days(4);
    let pre_window_approved = window_start - ChronoDuration::days(1);
    let first_in_window_impl = window_start + ChronoDuration::days(1);

    // 1. Live observe() against FakeJira: reopened & re-implemented ticket with ONLY stale
    //    pre-window approval MUST fetch /approval and /remotelink and fail as Unapproved!
    let fake = FakeJira::start().await;
    fake.set_search(
        "",
        vec![Page::ok(search_page(
            vec![issue_json(
                "42",
                "CHG-42",
                "CHG",
                "Change",
                "Reopened after pre-window implementation without fresh approval",
                "Done",
                Some(user_json(REQUESTER_ID, "Alice Chen")),
                None,
                stale_approved - ChronoDuration::hours(2),
                reimpl_at,
            )],
            Some(true),
            None,
        ))],
    );
    fake.set_changelog(
        "CHG-42",
        0,
        vec![Page::ok(changelog_page(
            vec![
                status_change_entry(prior_impl, "Open", "Done", None),
                status_change_entry(reopened_at, "Done", "In Progress", None),
                status_change_entry(reimpl_at, "In Progress", "Done", None),
            ],
            0,
            3,
            Some(true),
        ))],
    );
    fake.set_approvals(
        "CHG-42",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "apr-stale",
                "CAB",
                "approved",
                Some(stale_approved - ChronoDuration::hours(1)),
                Some(stale_approved),
                vec![approver_entry(APPROVER_ID, "Priya Shah", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );
    fake.set_remote_links("CHG-42", vec![Page::ok(json!([]))]);

    let (_dir, path) = token_file();
    let cfg = Config::fixture("northwind", fake.origin.clone(), CLOUD_ID, path, None, None);
    let col = observe(&cfg, &default_settings(), super::deadline()).await;
    assert_eq!(fake.hits("approval:CHG-42:0"), 1);
    assert_eq!(fake.hits("remotelink:CHG-42"), 1);
    assert_eq!(col.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(col.receipt.assessment.sampled_tickets, 1);
    assert_eq!(
        col.receipt.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(
        col.receipt.assessment.tickets[0].implemented_at,
        Some(reimpl_at)
    );
    assert_eq!(col.receipt.replay().unwrap(), col.receipt.assessment);

    // 2. Unit checks on remaining reopened / window edge cases.
    let make_reopened = |id: &str, key: &str, records: Vec<ApprovalRecord>| ObservedTicket {
        issue_id: id.to_owned(),
        key: key.to_owned(),
        project_key: "CHG".to_owned(),
        project_type_key: Some("service_desk".to_owned()),
        issue_type: "Change".to_owned(),
        labels: Vec::new(),
        title: format!("Reopened {key}"),
        current_status: "Done".to_owned(),
        created_at: Some(stale_approved - ChronoDuration::hours(2)),
        updated_at: Some(reimpl_at),
        requester: Some(rules::Actor {
            account_id: REQUESTER_ID.to_owned(),
            display_name: Some("Alice Chen".to_owned()),
        }),
        changelog: ChangelogFetch::Ok {
            transitions: vec![
                StatusTransition {
                    created_at: prior_impl,
                    from_status: Some("Open".to_owned()),
                    to_status: Some("Done".to_owned()),
                    author: None,
                },
                StatusTransition {
                    created_at: reopened_at,
                    from_status: Some("Done".to_owned()),
                    to_status: Some("In Progress".to_owned()),
                    author: None,
                },
                StatusTransition {
                    created_at: reimpl_at,
                    from_status: Some("In Progress".to_owned()),
                    to_status: Some("Done".to_owned()),
                    author: None,
                },
            ],
        },
        approvals: ApprovalFetch::Ok { records },
        remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
    };

    // Zero approvals at all -> Failed (Unapproved).
    let zero_r = Receipt::new(
        Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            tickets: vec![make_reopened("43", "CHG-43", Vec::new())],
        },
        &default_settings(),
    );
    assert_eq!(zero_r.assessment.outcome, Outcome::Failed);
    assert_eq!(
        zero_r.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );

    // Post-reopen self-approval -> Failed (SelfApproved).
    let self_r = Receipt::new(
        Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            tickets: vec![make_reopened(
                "44",
                "CHG-44",
                vec![approval_rec(
                    "self-re",
                    Some("CAB"),
                    ApprovalDecision::Approved,
                    Some(reopened_at),
                    Some(fresh_approved),
                    vec![approver(
                        REQUESTER_ID,
                        "Alice Chen",
                        ApprovalDecision::Approved,
                    )],
                )],
            )],
        },
        &default_settings(),
    );
    assert_eq!(self_r.assessment.outcome, Outcome::Failed);
    assert_eq!(
        self_r.assessment.tickets[0].standing,
        TicketStanding::SelfApproved
    );

    // Fresh post-reopen independent approval (prior_impl < fresh_approved <= reimpl_at) -> Passed.
    let fresh_r = Receipt::new(
        Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            tickets: vec![make_reopened(
                "45",
                "CHG-45",
                vec![
                    approval_rec(
                        "stale",
                        Some("CAB"),
                        ApprovalDecision::Approved,
                        Some(stale_approved - ChronoDuration::hours(1)),
                        Some(stale_approved),
                        vec![approver(
                            APPROVER_ID,
                            "Priya Shah",
                            ApprovalDecision::Approved,
                        )],
                    ),
                    approval_rec(
                        "fresh",
                        Some("CAB"),
                        ApprovalDecision::Approved,
                        Some(reopened_at),
                        Some(fresh_approved),
                        vec![approver(
                            APPROVER_ID,
                            "Priya Shah",
                            ApprovalDecision::Approved,
                        )],
                    ),
                ],
            )],
        },
        &default_settings(),
    );
    assert_eq!(fresh_r.assessment.outcome, Outcome::Passed);
    assert_eq!(
        fresh_r.assessment.tickets[0].approval_at,
        Some(fresh_approved)
    );

    // Pre-window approval on first implementation inside window (prior_impl_at == None) -> Passed.
    let first_r = Receipt::new(
        Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            tickets: vec![ObservedTicket {
                issue_id: "46".to_owned(),
                key: "CHG-46".to_owned(),
                project_key: "CHG".to_owned(),
                project_type_key: Some("service_desk".to_owned()),
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
                title: "Pre-window approval before first implementation".to_owned(),
                current_status: "Done".to_owned(),
                created_at: Some(pre_window_approved - ChronoDuration::hours(2)),
                updated_at: Some(first_in_window_impl),
                requester: Some(rules::Actor {
                    account_id: REQUESTER_ID.to_owned(),
                    display_name: Some("Alice Chen".to_owned()),
                }),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![StatusTransition {
                        created_at: first_in_window_impl,
                        from_status: Some("Approved".to_owned()),
                        to_status: Some("Done".to_owned()),
                        author: None,
                    }],
                },
                approvals: ApprovalFetch::Ok {
                    records: vec![approval_rec(
                        "pre-win",
                        Some("CAB"),
                        ApprovalDecision::Approved,
                        Some(pre_window_approved - ChronoDuration::hours(1)),
                        Some(pre_window_approved),
                        vec![approver(
                            APPROVER_ID,
                            "Priya Shah",
                            ApprovalDecision::Approved,
                        )],
                    )],
                },
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            }],
        },
        &default_settings(),
    );
    assert_eq!(first_r.assessment.outcome, Outcome::Passed);

    // Future entry t2 > observed_at MUST NEVER be masked by an earlier valid in-window entry t1.
    let future_ts = now + ChronoDuration::hours(2);
    let future_r = Receipt::new(
        Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            tickets: vec![ObservedTicket {
                issue_id: "47".to_owned(),
                key: "CHG-47".to_owned(),
                project_key: "CHG".to_owned(),
                project_type_key: Some("service_desk".to_owned()),
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
                title: "Valid in-window entry plus future clock anomaly".to_owned(),
                current_status: "Done".to_owned(),
                created_at: Some(reopened_at - ChronoDuration::hours(2)),
                updated_at: Some(future_ts),
                requester: Some(rules::Actor {
                    account_id: REQUESTER_ID.to_owned(),
                    display_name: Some("Alice Chen".to_owned()),
                }),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![
                        StatusTransition {
                            created_at: reimpl_at,
                            from_status: Some("Open".to_owned()),
                            to_status: Some("Done".to_owned()),
                            author: None,
                        },
                        StatusTransition {
                            created_at: reimpl_at + ChronoDuration::hours(1),
                            from_status: Some("Done".to_owned()),
                            to_status: Some("Open".to_owned()),
                            author: None,
                        },
                        StatusTransition {
                            created_at: future_ts,
                            from_status: Some("Open".to_owned()),
                            to_status: Some("Done".to_owned()),
                            author: None,
                        },
                    ],
                },
                approvals: ApprovalFetch::Ok {
                    records: Vec::new(),
                },
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            }],
        },
        &default_settings(),
    );
    assert_eq!(future_r.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        future_r.assessment.tickets[0].standing,
        TicketStanding::UnreadableHistory
    );
    assert_eq!(
        future_r.assessment.tickets[0].implemented_at,
        Some(future_ts)
    );

    // Implemented before window and only updated (never re-entered implemented status) -> excluded.
    let old_only_r = Receipt::new(
        Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            tickets: vec![ObservedTicket {
                issue_id: "48".to_owned(),
                key: "CHG-48".to_owned(),
                project_key: "CHG".to_owned(),
                project_type_key: Some("service_desk".to_owned()),
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
                title: "Implemented before window, never reopened".to_owned(),
                current_status: "Done".to_owned(),
                created_at: Some(prior_impl - ChronoDuration::hours(2)),
                updated_at: Some(now - ChronoDuration::hours(1)),
                requester: Some(rules::Actor {
                    account_id: REQUESTER_ID.to_owned(),
                    display_name: Some("Alice Chen".to_owned()),
                }),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![StatusTransition {
                        created_at: prior_impl,
                        from_status: Some("Open".to_owned()),
                        to_status: Some("Done".to_owned()),
                        author: None,
                    }],
                },
                approvals: ApprovalFetch::NotRequested,
                remote_links: RemoteLinksFetch::NotRequested,
            }],
        },
        &default_settings(),
    );
    assert_eq!(old_only_r.assessment.sampled_tickets, 0);

    // Reopened Jira Software ticket: stale pre-window workflow approval rejected; fresh passes.
    let sw_settings = settings_with_approved(
        Some(vec!["ENG"]),
        Some(vec!["Change"]),
        Some(vec!["Approved"]),
        Some(vec!["Done"]),
        Some(30),
    );
    let sw_stale = Receipt::new(
        Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            tickets: vec![ObservedTicket {
                issue_id: "49".to_owned(),
                key: "ENG-49".to_owned(),
                project_key: "ENG".to_owned(),
                project_type_key: Some("software".to_owned()),
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
                title: "Reopened Software ticket with stale workflow approval".to_owned(),
                current_status: "Done".to_owned(),
                created_at: Some(stale_approved - ChronoDuration::hours(2)),
                updated_at: Some(reimpl_at),
                requester: Some(rules::Actor {
                    account_id: REQUESTER_ID.to_owned(),
                    display_name: Some("Alice Chen".to_owned()),
                }),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![
                        StatusTransition {
                            created_at: stale_approved,
                            from_status: Some("In Review".to_owned()),
                            to_status: Some("Approved".to_owned()),
                            author: Some(rules::Actor {
                                account_id: APPROVER_ID.to_owned(),
                                display_name: Some("Priya Shah".to_owned()),
                            }),
                        },
                        StatusTransition {
                            created_at: prior_impl,
                            from_status: Some("Approved".to_owned()),
                            to_status: Some("Done".to_owned()),
                            author: None,
                        },
                        StatusTransition {
                            created_at: reopened_at,
                            from_status: Some("Done".to_owned()),
                            to_status: Some("In Progress".to_owned()),
                            author: None,
                        },
                        StatusTransition {
                            created_at: reimpl_at,
                            from_status: Some("In Progress".to_owned()),
                            to_status: Some("Done".to_owned()),
                            author: None,
                        },
                    ],
                },
                approvals: ApprovalFetch::NotRequested,
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            }],
        },
        &sw_settings,
    );
    assert_eq!(sw_stale.assessment.outcome, Outcome::Failed);
    assert_eq!(
        sw_stale.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
}

#[tokio::test]
async fn jira_software_workflow_transitions_mixed_sites_and_project_type_rules() {
    let now = Utc::now();
    let created = now - ChronoDuration::hours(8);
    let t1 = now - ChronoDuration::hours(6);
    let t2 = now - ChronoDuration::hours(5);
    let t3 = now - ChronoDuration::hours(4);
    let impl_at = now - ChronoDuration::hours(2);
    let after_impl = now - ChronoDuration::hours(1);

    // 1. Pure Jira Software (projectTypeKey: "software") with approved_statuses passes, NEVER
    //    calls /approval, omits jsm_approvals from requested_scope, and replays offline.
    let fake_sw = FakeJira::start().await;
    fake_sw.serve_software_approved(now);
    let (_dir, path) = token_file();
    let cfg_sw = Config::fixture(
        "northwind",
        fake_sw.origin.clone(),
        CLOUD_ID,
        path.clone(),
        None,
        None,
    );
    let sw_settings = settings_with_approved(
        Some(vec!["ENG"]),
        Some(vec!["Change"]),
        Some(vec!["Approved"]),
        Some(vec!["Done"]),
        Some(30),
    );
    let col_sw = observe(&cfg_sw, &sw_settings, super::deadline()).await;
    assert_eq!(fake_sw.hits("approval:ENG-101:0"), 0);
    assert_eq!(col_sw.health.state, HealthState::Verified);
    assert_eq!(col_sw.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(
        col_sw.receipt.assessment.tickets[0].approval_rule,
        Some(ApprovalRule::WorkflowStatusTransition)
    );
    assert!(
        col_sw.receipt.assessment.tickets[0]
            .reason
            .contains("workflow status transition")
    );
    assert_eq!(col_sw.receipt.replay().unwrap(), col_sw.receipt.assessment);
    let res_sw = rules::result(
        "northwind",
        cfg_sw.cloud_id(),
        &cfg_sw.target_name(),
        &col_sw.receipt.inputs,
        &col_sw.receipt.assessment,
        &col_sw.settings,
        col_sw.started_at,
    );
    assert!(
        !res_sw
            .collection()
            .run
            .requested_scope
            .iter()
            .any(|s| s == "jsm_approvals")
    );
    assert_eq!(verify_portable("northwind", &res_sw), Outcome::Passed);

    // Unsetting approved_statuses invalidates decided_under on a Software run.
    let sw_unset_approved = settings_with_approved(
        Some(vec!["ENG"]),
        Some(vec!["Change"]),
        None,
        Some(vec!["Done"]),
        Some(30),
    );
    assert!(!col_sw.receipt.decided_under(&sw_unset_approved));

    // 2. Pure Jira Software with approved_statuses = None or Some([]) -> SettingNotSet, Verified.
    for approved in [None, Some(Vec::new())] {
        let s = settings_with_approved(
            Some(vec!["ENG"]),
            Some(vec!["Change"]),
            approved,
            Some(vec!["Done"]),
            Some(30),
        );
        let col = observe(&cfg_sw, &s, super::deadline()).await;
        assert_eq!(fake_sw.hits("approval:ENG-101:0"), 0);
        assert_eq!(col.health.state, HealthState::Verified);
        assert_eq!(
            col.receipt.assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            col.receipt.assessment.coverage_reasons,
            vec![CoverageReason::SettingNotSet]
        );
        assert_eq!(
            col.receipt.assessment.missing_parameters,
            vec![APPROVED_STATUSES.key.to_owned()]
        );
        assert_eq!(
            col.receipt.assessment.tickets[0].standing,
            TicketStanding::SettingNotSet
        );
        let res = rules::result(
            "northwind",
            cfg_sw.cloud_id(),
            &cfg_sw.target_name(),
            &col.receipt.inputs,
            &col.receipt.assessment,
            &col.settings,
            col.started_at,
        );
        assert!(res.collection().coverage.complete_for_connection());
        assert_eq!(res.blocking_settings(), &[APPROVED_STATUSES.key.to_owned()]);
        assert_eq!(
            verify_portable("northwind", &res),
            Outcome::InsufficientEvidence
        );
    }

    // 3. Software workflow cases: rework->self-approved fails, self->rework->independent passes,
    //    rework->missing-author undecided, unapproved/post-impl fail, same display name passes.
    let eval_sw = |transitions: Vec<StatusTransition>| {
        Receipt::new(
            Inputs {
                observed_at: now,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![ObservedTicket {
                    issue_id: "200".to_owned(),
                    key: "ENG-200".to_owned(),
                    project_key: "ENG".to_owned(),
                    project_type_key: Some("software".to_owned()),
                    issue_type: "Change".to_owned(),
                    labels: Vec::new(),
                    title: "Workflow ticket".to_owned(),
                    current_status: "Done".to_owned(),
                    created_at: Some(created),
                    updated_at: Some(impl_at),
                    requester: Some(rules::Actor {
                        account_id: REQUESTER_ID.to_owned(),
                        display_name: Some("Alice Chen".to_owned()),
                    }),
                    changelog: ChangelogFetch::Ok { transitions },
                    approvals: ApprovalFetch::NotRequested,
                    remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
                }],
            },
            &sw_settings,
        )
    };
    let alice = rules::Actor {
        account_id: REQUESTER_ID.to_owned(),
        display_name: Some("Alice Chen".to_owned()),
    };
    let priya = rules::Actor {
        account_id: APPROVER_ID.to_owned(),
        display_name: Some("Priya Shah".to_owned()),
    };
    let other_alice = rules::Actor {
        account_id: "557058:other-alice-8888".to_owned(),
        display_name: Some("Alice Chen".to_owned()),
    };

    // Rework then self-approved -> Failed (SelfApproved).
    let r = eval_sw(vec![
        StatusTransition {
            created_at: t1,
            from_status: Some("In Review".to_owned()),
            to_status: Some("Approved".to_owned()),
            author: Some(priya.clone()),
        },
        StatusTransition {
            created_at: t2,
            from_status: Some("Approved".to_owned()),
            to_status: Some("In Progress".to_owned()),
            author: Some(alice.clone()),
        },
        StatusTransition {
            created_at: t3,
            from_status: Some("In Progress".to_owned()),
            to_status: Some("Approved".to_owned()),
            author: Some(alice.clone()),
        },
        StatusTransition {
            created_at: impl_at,
            from_status: Some("Approved".to_owned()),
            to_status: Some("Done".to_owned()),
            author: Some(alice.clone()),
        },
    ]);
    assert_eq!(r.assessment.outcome, Outcome::Failed);
    assert_eq!(
        r.assessment.tickets[0].standing,
        TicketStanding::SelfApproved
    );

    // Self-approved then rework then independent approval -> Passed.
    let r = eval_sw(vec![
        StatusTransition {
            created_at: t1,
            from_status: Some("In Review".to_owned()),
            to_status: Some("Approved".to_owned()),
            author: Some(alice.clone()),
        },
        StatusTransition {
            created_at: t2,
            from_status: Some("Approved".to_owned()),
            to_status: Some("In Progress".to_owned()),
            author: Some(alice.clone()),
        },
        StatusTransition {
            created_at: t3,
            from_status: Some("In Progress".to_owned()),
            to_status: Some("Approved".to_owned()),
            author: Some(priya.clone()),
        },
        StatusTransition {
            created_at: impl_at,
            from_status: Some("Approved".to_owned()),
            to_status: Some("Done".to_owned()),
            author: Some(alice.clone()),
        },
    ]);
    assert_eq!(r.assessment.outcome, Outcome::Passed);

    // Rework then missing-author approval -> InsufficientEvidence (ApproverIdentityMissing).
    let r = eval_sw(vec![
        StatusTransition {
            created_at: t1,
            from_status: Some("In Review".to_owned()),
            to_status: Some("Approved".to_owned()),
            author: Some(priya.clone()),
        },
        StatusTransition {
            created_at: t3,
            from_status: Some("In Progress".to_owned()),
            to_status: Some("Approved".to_owned()),
            author: None,
        },
        StatusTransition {
            created_at: impl_at,
            from_status: Some("Approved".to_owned()),
            to_status: Some("Done".to_owned()),
            author: Some(alice.clone()),
        },
    ]);
    assert_eq!(r.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        r.assessment.tickets[0].standing,
        TicketStanding::ApproverIdentityMissing
    );

    // Unapproved -> Failed (Unapproved).
    let r = eval_sw(vec![StatusTransition {
        created_at: impl_at,
        from_status: Some("Open".to_owned()),
        to_status: Some("Done".to_owned()),
        author: Some(alice.clone()),
    }]);
    assert_eq!(r.assessment.outcome, Outcome::Failed);
    assert_eq!(r.assessment.tickets[0].standing, TicketStanding::Unapproved);

    // Post-implementation approval -> Failed (ApprovedAfterImplementation).
    let r = eval_sw(vec![
        StatusTransition {
            created_at: impl_at,
            from_status: Some("Open".to_owned()),
            to_status: Some("Done".to_owned()),
            author: Some(alice.clone()),
        },
        StatusTransition {
            created_at: after_impl,
            from_status: Some("Done".to_owned()),
            to_status: Some("Approved".to_owned()),
            author: Some(priya.clone()),
        },
    ]);
    assert_eq!(r.assessment.outcome, Outcome::Failed);
    assert_eq!(
        r.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );

    // Same display name, different accountId -> Passed.
    let r = eval_sw(vec![
        StatusTransition {
            created_at: t1,
            from_status: Some("In Review".to_owned()),
            to_status: Some("Approved".to_owned()),
            author: Some(other_alice),
        },
        StatusTransition {
            created_at: impl_at,
            from_status: Some("Approved".to_owned()),
            to_status: Some("Done".to_owned()),
            author: Some(alice.clone()),
        },
    ]);
    assert_eq!(r.assessment.outcome, Outcome::Passed);

    // 4. service_desk (including uppercase "SERVICE_DESK") NEVER falls back to workflow
    //    transitions even when approved_statuses is configured and changelog has Approved!
    let jsm_with_approved = settings_with_approved(
        Some(vec!["CHG"]),
        Some(vec!["Change"]),
        Some(vec!["Approved"]),
        Some(vec!["Done"]),
        Some(30),
    );
    for (label, project_type, approvals, expected_outcome, expected_standing) in [
        (
            "uppercase-service-desk-pass",
            " SERVICE_DESK ",
            ApprovalFetch::Ok {
                records: vec![approval_rec(
                    "ok",
                    Some("CAB"),
                    ApprovalDecision::Approved,
                    Some(created),
                    Some(t2),
                    vec![approver(APPROVER_ID, "Priya", ApprovalDecision::Approved)],
                )],
            },
            Outcome::Passed,
            TicketStanding::Approved,
        ),
        (
            "jsm-404-no-fallback",
            "service_desk",
            ApprovalFetch::NotServiceDeskRequest,
            Outcome::InsufficientEvidence,
            TicketStanding::ApprovalRecordUnavailable,
        ),
        (
            "jsm-403-no-fallback",
            "service_desk",
            ApprovalFetch::Error {
                error: SourceError::ScopeDenied,
            },
            Outcome::InsufficientEvidence,
            TicketStanding::UnreadableApproval,
        ),
        (
            "jsm-empty-no-fallback",
            "service_desk",
            ApprovalFetch::Ok {
                records: Vec::new(),
            },
            Outcome::Failed,
            TicketStanding::Unapproved,
        ),
        (
            "jsm-declined-no-fallback",
            "service_desk",
            ApprovalFetch::Ok {
                records: vec![approval_rec(
                    "d",
                    Some("CAB"),
                    ApprovalDecision::Declined,
                    Some(created),
                    Some(t2),
                    Vec::new(),
                )],
            },
            Outcome::Failed,
            TicketStanding::Unapproved,
        ),
        (
            "jsm-self-no-fallback",
            "service_desk",
            ApprovalFetch::Ok {
                records: vec![approval_rec(
                    "s",
                    Some("CAB"),
                    ApprovalDecision::Approved,
                    Some(created),
                    Some(t2),
                    vec![approver(REQUESTER_ID, "Alice", ApprovalDecision::Approved)],
                )],
            },
            Outcome::Failed,
            TicketStanding::SelfApproved,
        ),
    ] {
        let r = Receipt::new(
            Inputs {
                observed_at: now,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![ObservedTicket {
                    issue_id: "300".to_owned(),
                    key: "CHG-300".to_owned(),
                    project_key: "CHG".to_owned(),
                    project_type_key: Some(project_type.to_owned()),
                    issue_type: "Change".to_owned(),
                    labels: Vec::new(),
                    title: "JSM strict ticket".to_owned(),
                    current_status: "Done".to_owned(),
                    created_at: Some(created),
                    updated_at: Some(impl_at),
                    requester: Some(alice.clone()),
                    changelog: ChangelogFetch::Ok {
                        transitions: vec![
                            StatusTransition {
                                created_at: t1,
                                from_status: Some("Open".to_owned()),
                                to_status: Some("Approved".to_owned()),
                                author: Some(priya.clone()),
                            },
                            StatusTransition {
                                created_at: impl_at,
                                from_status: Some("Approved".to_owned()),
                                to_status: Some("Done".to_owned()),
                                author: Some(alice.clone()),
                            },
                        ],
                    },
                    approvals,
                    remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
                }],
            },
            &jsm_with_approved,
        );
        assert_eq!(r.assessment.outcome, expected_outcome, "{label}");
        assert_eq!(
            r.assessment.tickets[0].standing, expected_standing,
            "{label}"
        );
        assert_eq!(
            r.assessment.tickets[0].approval_rule,
            Some(ApprovalRule::JsmApprovalRecord),
            "{label}"
        );
    }

    // 5. Missing/blank projectTypeKey fails closed + Degraded health.
    for missing_type in [None, Some("   ".to_owned())] {
        let inputs = Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            tickets: vec![ObservedTicket {
                issue_id: "301".to_owned(),
                key: "CHG-301".to_owned(),
                project_key: "CHG".to_owned(),
                project_type_key: missing_type,
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
                title: "Missing projectTypeKey".to_owned(),
                current_status: "Done".to_owned(),
                created_at: Some(created),
                updated_at: Some(impl_at),
                requester: Some(alice.clone()),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![StatusTransition {
                        created_at: impl_at,
                        from_status: Some("Open".to_owned()),
                        to_status: Some("Done".to_owned()),
                        author: Some(alice.clone()),
                    }],
                },
                approvals: ApprovalFetch::NotRequested,
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            }],
        };
        let health = rules::run_health(&inputs, None);
        assert_eq!(health.state, HealthState::Degraded);
        assert_eq!(health.reason, Some(CoverageReason::SourceUnavailable));
        let r = Receipt::new(inputs, &jsm_with_approved);
        assert_eq!(r.assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            r.assessment.tickets[0].standing,
            TicketStanding::UnreadableApproval
        );
        assert_eq!(r.assessment.tickets[0].approval_rule, None);
        assert_eq!(
            r.assessment.coverage_reasons,
            vec![CoverageReason::SourceUnavailable]
        );
        assert_eq!(r.replay().unwrap(), r.assessment);
    }

    // 6. Mixed site (CHG service_desk + ENG software): failing JSM + undecided Software
    //    (approved_statuses = None) -> Failed, preserving sampled counts & rule breakdown!
    let mixed_settings = settings_with_approved(
        Some(vec!["CHG", "ENG"]),
        Some(vec!["Change"]),
        None,
        Some(vec!["Done"]),
        Some(30),
    );
    let mixed_inputs = Inputs {
        observed_at: now,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: vec![
            ObservedTicket {
                issue_id: "401".to_owned(),
                key: "CHG-401".to_owned(),
                project_key: "CHG".to_owned(),
                project_type_key: Some("service_desk".to_owned()),
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
                title: "Self-approved JSM ticket".to_owned(),
                current_status: "Done".to_owned(),
                created_at: Some(created),
                updated_at: Some(impl_at),
                requester: Some(alice.clone()),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![StatusTransition {
                        created_at: impl_at,
                        from_status: Some("Open".to_owned()),
                        to_status: Some("Done".to_owned()),
                        author: Some(alice.clone()),
                    }],
                },
                approvals: ApprovalFetch::Ok {
                    records: vec![approval_rec(
                        "s-mix",
                        Some("CAB"),
                        ApprovalDecision::Approved,
                        Some(created),
                        Some(t2),
                        vec![approver(REQUESTER_ID, "Alice", ApprovalDecision::Approved)],
                    )],
                },
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            },
            ObservedTicket {
                issue_id: "402".to_owned(),
                key: "ENG-402".to_owned(),
                project_key: "ENG".to_owned(),
                project_type_key: Some("software".to_owned()),
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
                title: "Software ticket without approved_statuses".to_owned(),
                current_status: "Done".to_owned(),
                created_at: Some(created),
                updated_at: Some(impl_at),
                requester: Some(alice.clone()),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![StatusTransition {
                        created_at: impl_at,
                        from_status: Some("Open".to_owned()),
                        to_status: Some("Done".to_owned()),
                        author: Some(alice.clone()),
                    }],
                },
                approvals: ApprovalFetch::NotRequested,
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            },
        ],
    };
    let mixed_r = Receipt::new(mixed_inputs, &mixed_settings);
    assert_eq!(mixed_r.assessment.outcome, Outcome::Failed);
    assert_eq!(mixed_r.assessment.sampled_tickets, 2);
    assert_eq!(mixed_r.assessment.self_approved, 1);
    assert_eq!(mixed_r.assessment.undecided, 1);
    assert_eq!(
        mixed_r.assessment.missing_parameters,
        vec![APPROVED_STATUSES.key.to_owned()]
    );
    assert_eq!(mixed_r.replay().unwrap(), mixed_r.assessment);

    let mixed_res = rules::result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud (northwind.atlassian.net)",
        &mixed_r.inputs,
        &mixed_r.assessment,
        &mixed_settings,
        now - ChronoDuration::seconds(5),
    );
    assert!(
        mixed_res
            .collection()
            .run
            .requested_scope
            .iter()
            .any(|s| s == "jsm_approvals")
    );
    let summary_obs = mixed_res
        .observations()
        .iter()
        .find(|o| o.key == "tickets")
        .unwrap();
    assert!(summary_obs.detail.contains("1 JSM approval record"));
    assert!(summary_obs.detail.contains("1 workflow status transition"));
    assert!(
        mixed_res
            .observations()
            .iter()
            .any(|o| o.key == "parameter-approved_statuses")
    );
    // Portable contract records `blocking_settings` only when the settled outcome is
    // `InsufficientEvidence`; when a failing JSM ticket settles the run to `Failed`, the
    // `parameter-approved_statuses` observation still reports the unset setting.
    assert!(mixed_res.blocking_settings().is_empty());
    assert_eq!(verify_portable("northwind", &mixed_res), Outcome::Failed);

    // 7. Overlapping approved_statuses and implemented_statuses fails closed with zero HTTP calls.
    let fake_overlap = FakeJira::start().await;
    fake_overlap.serve_approved(now);
    let cfg_overlap = Config::fixture(
        "northwind",
        fake_overlap.origin.clone(),
        CLOUD_ID,
        path,
        None,
        None,
    );
    let overlap_settings = settings_with_approved(
        Some(vec!["CHG"]),
        Some(vec!["Change"]),
        Some(vec!["Done"]),
        Some(vec!["done", "Implemented"]),
        Some(30),
    );
    let col_overlap = observe(&cfg_overlap, &overlap_settings, super::deadline()).await;
    assert_eq!(fake_overlap.search_queries().len(), 0);
    assert_eq!(col_overlap.health.state, HealthState::Configured);
    assert_eq!(
        col_overlap.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col_overlap.receipt.assessment.coverage_reasons,
        vec![CoverageReason::OverlappingSettings]
    );
    assert!(col_overlap.receipt.assessment.missing_parameters.is_empty());
    let overlap_res = rules::result(
        "northwind",
        cfg_overlap.cloud_id(),
        &cfg_overlap.target_name(),
        &col_overlap.receipt.inputs,
        &col_overlap.receipt.assessment,
        &col_overlap.settings,
        col_overlap.started_at,
    );
    assert!(
        overlap_res
            .observations()
            .iter()
            .any(|o| o.key == "parameter-status-overlap")
    );
    assert!(overlap_res.blocking_settings().is_empty());
    assert_eq!(
        overlap_res.overlapping_settings(),
        &[
            APPROVED_STATUSES.key.to_owned(),
            rules::IMPLEMENTED_STATUSES.key.to_owned()
        ]
    );
    assert!(overlap_res.collection().coverage.complete_for_connection());
    assert_eq!(
        verify_portable("northwind", &overlap_res),
        Outcome::InsufficientEvidence
    );
    assert!(
        !Parameters::from_settings(&overlap_settings)
            .covers(&Parameters::from_settings(&sw_settings))
    );

    // 8. Simultaneous unset project_keys + overlapping approved/implemented statuses keeps
    //    `setting_not_set` / `blocking_settings` strictly separate from `overlapping_settings`.
    let both_settings = settings_with_approved(
        None,
        Some(vec!["Change"]),
        Some(vec!["Approved", "Done"]),
        Some(vec!["done"]),
        Some(30),
    );
    let col_both = observe(&cfg_overlap, &both_settings, super::deadline()).await;
    assert_eq!(fake_overlap.search_queries().len(), 0);
    assert_eq!(
        col_both.receipt.assessment.coverage_reasons,
        vec![
            CoverageReason::SettingNotSet,
            CoverageReason::OverlappingSettings
        ]
    );
    assert_eq!(
        col_both.receipt.assessment.missing_parameters,
        vec![rules::PROJECT_KEYS.key.to_owned()]
    );
    let both_res = rules::result(
        "northwind",
        cfg_overlap.cloud_id(),
        &cfg_overlap.target_name(),
        &col_both.receipt.inputs,
        &col_both.receipt.assessment,
        &col_both.settings,
        col_both.started_at,
    );
    assert_eq!(
        both_res.blocking_settings(),
        &[rules::PROJECT_KEYS.key.to_owned()]
    );
    assert_eq!(
        both_res.overlapping_settings(),
        &[
            APPROVED_STATUSES.key.to_owned(),
            rules::IMPLEMENTED_STATUSES.key.to_owned()
        ]
    );
    assert_eq!(
        verify_portable("northwind", &both_res),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn custom_status_changelog_items_are_ignored_for_implementation_and_workflow_approval() {
    let now = Utc::now();
    let created = now - ChronoDuration::hours(8);
    let t_custom_done = now - ChronoDuration::hours(6);
    let t_approved = now - ChronoDuration::hours(4);
    let t_real_done = now - ChronoDuration::hours(2);

    let fake = FakeJira::start().await;
    fake.set_search(
        "",
        vec![Page::ok(search_page(
            vec![
                issue_json(
                    "61",
                    "CHG-61",
                    "CHG",
                    "Change",
                    "Custom Status field edited to Done before real JSM approval",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    None,
                    created,
                    t_real_done,
                ),
                issue_json_with_project_type(
                    "62",
                    "ENG-62",
                    "ENG",
                    Some("software"),
                    "Change",
                    "Custom Status field edited to Approved cannot spoof workflow approval",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    None,
                    created,
                    t_real_done,
                ),
            ],
            Some(true),
            None,
        ))],
    );
    // CHG-61: customfield_10042 ("Status") set to "Done" at t_custom_done < t_approved, real
    // native status set to "Done" at t_real_done > t_approved. Must PASS!
    fake.set_changelog(
        "CHG-61",
        0,
        vec![Page::ok(changelog_page(
            vec![
                json!({
                    "created": super::test_support::atlassian_ts(t_custom_done),
                    "author": user_json(REQUESTER_ID, "Alice Chen"),
                    "items": [{
                        "field": "Status",
                        "fieldId": "customfield_10042",
                        "fieldtype": "custom",
                        "fromString": "Draft",
                        "toString": "Done",
                    }]
                }),
                status_change_entry(
                    t_real_done,
                    "In Progress",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                ),
            ],
            0,
            2,
            Some(true),
        ))],
    );
    fake.set_approvals(
        "CHG-61",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "apr-61",
                "CAB",
                "approved",
                Some(created),
                Some(t_approved),
                vec![approver_entry(APPROVER_ID, "Priya Shah", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );
    // ENG-62: peer edits customfield_10042 ("Status") to "Approved" before native "Done".
    // Must NOT count as workflow approval -> FAIL (Unapproved)!
    fake.set_changelog(
        "ENG-62",
        0,
        vec![Page::ok(changelog_page(
            vec![
                json!({
                    "created": super::test_support::atlassian_ts(t_approved),
                    "author": user_json(APPROVER_ID, "Priya Shah"),
                    "items": [{
                        "field": "Status",
                        "fieldId": "customfield_10042",
                        "fieldtype": "custom",
                        "fromString": "Open",
                        "toString": "Approved",
                    }]
                }),
                status_change_entry(
                    t_real_done,
                    "Open",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                ),
            ],
            0,
            2,
            Some(true),
        ))],
    );
    fake.set_remote_links("CHG-61", vec![Page::ok(json!([]))]);
    fake.set_remote_links("ENG-62", vec![Page::ok(json!([]))]);

    let (_dir, path) = token_file();
    let cfg = Config::fixture("northwind", fake.origin.clone(), CLOUD_ID, path, None, None);
    let settings = settings_with_approved(
        Some(vec!["CHG", "ENG"]),
        Some(vec!["Change"]),
        Some(vec!["Approved"]),
        Some(vec!["Done"]),
        Some(30),
    );
    let col = observe(&cfg, &settings, super::deadline()).await;
    assert_eq!(col.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(col.receipt.assessment.sampled_tickets, 2);
    assert_eq!(col.receipt.assessment.tickets[0].key, "CHG-61");
    assert_eq!(
        col.receipt.assessment.tickets[0].standing,
        TicketStanding::Approved
    );
    assert_eq!(col.receipt.assessment.tickets[0].transitions.len(), 1);
    assert_eq!(col.receipt.assessment.tickets[1].key, "ENG-62");
    assert_eq!(
        col.receipt.assessment.tickets[1].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(col.receipt.assessment.tickets[1].transitions.len(), 1);
}

#[tokio::test]
async fn remotelink_404_fails_closed_and_degrades_health() {
    let fake = FakeJira::start().await;
    fake.serve_approved(Utc::now());
    fake.set_remote_links("CHG-101", vec![Page::status(StatusCode::NOT_FOUND)]);

    let (_dir, path) = token_file();
    let cfg = Config::fixture("northwind", fake.origin.clone(), CLOUD_ID, path, None, None);
    let col = observe(&cfg, &default_settings(), super::deadline()).await;

    assert_eq!(col.health.state, HealthState::Degraded);
    assert_eq!(col.health.reason, Some(CoverageReason::SourceUnavailable));
    assert_eq!(
        col.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(col.receipt.assessment.coverage, CoverageState::Partial);
    assert_eq!(
        col.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(col.receipt.replay().unwrap(), col.receipt.assessment);
}

#[tokio::test]
async fn remotelink_disabled_issue_linking_and_proven_scope_invariant() {
    let now = Utc::now();
    let created = now - ChronoDuration::hours(6);
    let approved_at = now - ChronoDuration::hours(4);
    let impl_at = now - ChronoDuration::hours(2);
    let (_dir, path) = token_file();
    let settings = default_settings();

    // 1. Disabled Issue Linking 403 on /remotelink -> Passed, Verified, short-circuits 2nd ticket,
    //    records assessment.issue_linking_disabled and "issue-linking-disabled" observation.
    let fake_dis = FakeJira::start().await;
    fake_dis.set_search(
        "",
        vec![Page::ok(search_page(
            vec![
                issue_json(
                    "71",
                    "CHG-71",
                    "CHG",
                    "Change",
                    "First ticket with disabled issue linking",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice")),
                    None,
                    created,
                    impl_at,
                ),
                issue_json(
                    "72",
                    "CHG-72",
                    "CHG",
                    "Change",
                    "Second ticket short-circuits remotelink",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice")),
                    None,
                    created,
                    impl_at,
                ),
            ],
            Some(true),
            None,
        ))],
    );
    for key in ["CHG-71", "CHG-72"] {
        fake_dis.set_changelog(
            key,
            0,
            vec![Page::ok(changelog_page(
                vec![status_change_entry(impl_at, "Open", "Done", None)],
                0,
                1,
                Some(true),
            ))],
        );
        fake_dis.set_approvals(
            key,
            0,
            vec![Page::ok(approval_page(
                vec![approval_entry(
                    "apr",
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
    }
    fake_dis.set_remote_links(
        "CHG-71",
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({
                "errorMessages": ["Issue linking is currently disabled."],
                "errors": {}
            }),
        )],
    );
    fake_dis.set_remote_links(
        "CHG-72",
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)],
    );
    let cfg_dis = Config::fixture(
        "northwind",
        fake_dis.origin.clone(),
        CLOUD_ID,
        path.clone(),
        None,
        None,
    );
    let col_dis = observe(&cfg_dis, &settings, super::deadline()).await;
    assert_eq!(fake_dis.hits("remotelink:CHG-71"), 1);
    assert_eq!(fake_dis.hits("remotelink:CHG-72"), 0);
    assert_eq!(col_dis.health.state, HealthState::Verified);
    assert_eq!(col_dis.receipt.assessment.outcome, Outcome::Passed);
    assert!(col_dis.receipt.inputs.missing_scopes.is_empty());
    assert!(col_dis.receipt.assessment.issue_linking_disabled);
    assert_eq!(
        col_dis.receipt.replay().unwrap(),
        col_dis.receipt.assessment
    );
    let res_dis = rules::result(
        "northwind",
        cfg_dis.cloud_id(),
        &cfg_dis.target_name(),
        &col_dis.receipt.inputs,
        &col_dis.receipt.assessment,
        &col_dis.settings,
        col_dis.started_at,
    );
    assert!(
        res_dis
            .observations()
            .iter()
            .any(|o| o.key == "issue-linking-disabled")
    );
    assert_eq!(verify_portable("northwind", &res_dis), Outcome::Passed);

    // 2. Generic 403 on /remotelink after /search/jql & /changelog succeeded -> fails closed as
    //    SourceUnavailable, NEVER reports read:jira-work in missing_scopes!
    let fake_rl403 = FakeJira::start().await;
    fake_rl403.serve_approved(now);
    fake_rl403.set_remote_links("CHG-101", vec![Page::status(StatusCode::FORBIDDEN)]);
    let cfg_rl403 = Config::fixture(
        "northwind",
        fake_rl403.origin.clone(),
        CLOUD_ID,
        path.clone(),
        None,
        None,
    );
    let col_rl403 = observe(&cfg_rl403, &settings, super::deadline()).await;
    assert_eq!(
        col_rl403.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col_rl403.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(col_rl403.health.state, HealthState::Degraded);
    assert_eq!(
        col_rl403.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );
    assert!(
        !col_rl403
            .receipt
            .inputs
            .missing_scopes
            .iter()
            .any(|s| s == rules::WORK_SCOPE)
    );

    // 3. Per-issue 403 on /changelog after /search/jql succeeded -> UnreadableHistory +
    //    SourceUnavailable, NEVER reports read:jira-work missing!
    let fake_cl403 = FakeJira::start().await;
    fake_cl403.serve_approved(now);
    fake_cl403.set_changelog("CHG-101", 0, vec![Page::status(StatusCode::FORBIDDEN)]);
    let cfg_cl403 = Config::fixture(
        "northwind",
        fake_cl403.origin.clone(),
        CLOUD_ID,
        path.clone(),
        None,
        None,
    );
    let col_cl403 = observe(&cfg_cl403, &settings, super::deadline()).await;
    assert_eq!(
        col_cl403.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col_cl403.receipt.assessment.tickets[0].standing,
        TicketStanding::UnreadableHistory
    );
    assert_eq!(
        col_cl403.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert!(
        !col_cl403
            .receipt
            .inputs
            .missing_scopes
            .iter()
            .any(|s| s == rules::WORK_SCOPE)
    );
    assert!(
        !col_cl403.receipt.assessment.tickets[0]
            .reason
            .contains("read:jira-work")
    );

    // 4. Order-independent proven-scope invariant for /approval: Ticket 1 returns 403, Ticket 2
    //    returns 200 OK -> read:servicedesk-request is proven and NEVER reported missing!
    let fake_sd = FakeJira::start().await;
    fake_sd.set_search(
        "",
        vec![Page::ok(search_page(
            vec![
                issue_json(
                    "73",
                    "CHG-73",
                    "CHG",
                    "Change",
                    "First JSM ticket gets per-issue 403",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice")),
                    None,
                    created,
                    impl_at,
                ),
                issue_json(
                    "74",
                    "CHG-74",
                    "CHG",
                    "Change",
                    "Second JSM ticket proves read:servicedesk-request",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice")),
                    None,
                    created,
                    impl_at,
                ),
            ],
            Some(true),
            None,
        ))],
    );
    for key in ["CHG-73", "CHG-74"] {
        fake_sd.set_changelog(
            key,
            0,
            vec![Page::ok(changelog_page(
                vec![status_change_entry(impl_at, "Open", "Done", None)],
                0,
                1,
                Some(true),
            ))],
        );
        fake_sd.set_remote_links(key, vec![Page::ok(json!([]))]);
    }
    fake_sd.set_approvals("CHG-73", 0, vec![Page::status(StatusCode::FORBIDDEN)]);
    fake_sd.set_approvals(
        "CHG-74",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "apr-74",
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
    let cfg_sd = Config::fixture(
        "northwind",
        fake_sd.origin.clone(),
        CLOUD_ID,
        path,
        None,
        None,
    );
    let col_sd = observe(&cfg_sd, &settings, super::deadline()).await;
    assert_eq!(
        col_sd.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col_sd.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert!(
        !col_sd
            .receipt
            .inputs
            .missing_scopes
            .iter()
            .any(|s| s == rules::SERVICEDESK_SCOPE)
    );

    // 5. Oversized and truncated/unreadable 403 bodies on /remotelink fall back cleanly to
    //    SourceError::ScopeDenied (never misclassified as IssueLinkingDisabled).
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for raw_response in [
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhi",
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(raw_response.as_bytes()).await;
            }
        });
        let origin = url::Url::parse(&format!("http://{addr}")).unwrap();
        let client = JiraClient::new(origin, CLOUD_ID.to_owned()).unwrap();
        let auth = ApiToken::parse(API_TOKEN)
            .unwrap()
            .authorization_header(None)
            .unwrap();
        let err = client
            .issue_remote_links(&auth, "CHG-1", super::deadline())
            .await
            .unwrap_err();
        assert_eq!(err, RemoteLinksFetchError::Source(SourceError::ScopeDenied));
    }
}

#[test]
fn catalog_checks_first_sentence_is_plain_english_without_endpoint_paths() {
    let checks = CATALOG.versions[0].checks;
    let first_end = checks.find(". ").expect("at least two sentences");
    let first = &checks[..=first_end];
    let rest = &checks[first_end + 2..];
    assert!(!first.contains("/rest/"));
    assert!(first.len() <= 160);
    assert!(rest.contains("GET /rest/api/3/search/jql"));
    assert!(rest.contains("approved_statuses"));
}

#[test]
fn multi_reopen_inside_window_evaluates_every_cycle_for_jsm_and_software() {
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 16, 0, 0).unwrap();
    let t1_pre = Utc.with_ymd_and_hms(2026, 10, 1, 12, 0, 0).unwrap();
    let reopen1 = Utc.with_ymd_and_hms(2026, 11, 15, 10, 0, 0).unwrap();
    let t2 = Utc.with_ymd_and_hms(2026, 11, 16, 10, 0, 0).unwrap();
    let t3 = Utc.with_ymd_and_hms(2026, 11, 17, 10, 0, 0).unwrap();
    let reopen2 = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
    let t3_5 = Utc.with_ymd_and_hms(2026, 12, 4, 10, 0, 0).unwrap();
    let t4 = Utc.with_ymd_and_hms(2026, 12, 5, 10, 0, 0).unwrap();

    let alice = rules::Actor {
        account_id: REQUESTER_ID.to_owned(),
        display_name: Some("Alice Chen".to_owned()),
    };
    let priya = rules::Actor {
        account_id: APPROVER_ID.to_owned(),
        display_name: Some("Priya Shah".to_owned()),
    };
    let bob = rules::Actor {
        account_id: "557058:app-bob-0003".to_owned(),
        display_name: Some("Bob Lee".to_owned()),
    };
    let priya_apr = approver(APPROVER_ID, "Priya Shah", ApprovalDecision::Approved);
    let alice_apr = approver(REQUESTER_ID, "Alice Chen", ApprovalDecision::Approved);
    let bob_apr = approver("557058:app-bob-0003", "Bob Lee", ApprovalDecision::Approved);
    let sw_settings = settings_with_approved(
        Some(vec!["ENG"]),
        Some(vec!["Change"]),
        Some(vec!["Approved"]),
        Some(vec!["Done"]),
        Some(30),
    );
    let jsm_settings = default_settings();

    let eval_jsm = |include_t1: bool, records: Vec<ApprovalRecord>| {
        let mut transitions = Vec::new();
        if include_t1 {
            transitions.push(StatusTransition {
                created_at: t1_pre,
                from_status: Some("Open".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            });
            transitions.push(StatusTransition {
                created_at: reopen1,
                from_status: Some("Done".to_owned()),
                to_status: Some("In Progress".to_owned()),
                author: Some(alice.clone()),
            });
        }
        transitions.extend([
            StatusTransition {
                created_at: t3,
                from_status: Some("In Progress".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            },
            StatusTransition {
                created_at: reopen2,
                from_status: Some("Done".to_owned()),
                to_status: Some("In Progress".to_owned()),
                author: Some(alice.clone()),
            },
            StatusTransition {
                created_at: t4,
                from_status: Some("In Progress".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            },
        ]);
        let receipt = Receipt::new(
            Inputs {
                observed_at: now,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![ObservedTicket {
                    issue_id: "550".to_owned(),
                    key: "CHG-550".to_owned(),
                    project_key: "CHG".to_owned(),
                    project_type_key: Some("service_desk".to_owned()),
                    issue_type: "Change".to_owned(),
                    labels: Vec::new(),
                    title: "Multi-reopen JSM ticket".to_owned(),
                    current_status: "Done".to_owned(),
                    created_at: Some(t1_pre - ChronoDuration::hours(2)),
                    updated_at: Some(t4),
                    requester: Some(alice.clone()),
                    changelog: ChangelogFetch::Ok { transitions },
                    approvals: ApprovalFetch::Ok { records },
                    remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
                }],
            },
            &jsm_settings,
        );
        assert_eq!(receipt.replay().unwrap(), receipt.assessment);
        receipt
    };

    let eval_sw = |include_t1: bool, first: Option<rules::Actor>, second: Option<rules::Actor>| {
        let mut transitions = Vec::new();
        if include_t1 {
            transitions.push(StatusTransition {
                created_at: t1_pre,
                from_status: Some("Open".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            });
            transitions.push(StatusTransition {
                created_at: reopen1,
                from_status: Some("Done".to_owned()),
                to_status: Some("In Progress".to_owned()),
                author: Some(alice.clone()),
            });
        }
        if let Some(actor) = first {
            transitions.push(StatusTransition {
                created_at: t2,
                from_status: Some("In Progress".to_owned()),
                to_status: Some("Approved".to_owned()),
                author: Some(actor),
            });
            transitions.push(StatusTransition {
                created_at: t3,
                from_status: Some("Approved".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            });
        } else {
            transitions.push(StatusTransition {
                created_at: t3,
                from_status: Some("In Progress".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            });
        }
        transitions.push(StatusTransition {
            created_at: reopen2,
            from_status: Some("Done".to_owned()),
            to_status: Some("In Progress".to_owned()),
            author: Some(alice.clone()),
        });
        if let Some(actor) = second {
            transitions.push(StatusTransition {
                created_at: t3_5,
                from_status: Some("In Progress".to_owned()),
                to_status: Some("Approved".to_owned()),
                author: Some(actor),
            });
            transitions.push(StatusTransition {
                created_at: t4,
                from_status: Some("Approved".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            });
        } else {
            transitions.push(StatusTransition {
                created_at: t4,
                from_status: Some("In Progress".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            });
        }
        let receipt = Receipt::new(
            Inputs {
                observed_at: now,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![ObservedTicket {
                    issue_id: "551".to_owned(),
                    key: "ENG-551".to_owned(),
                    project_key: "ENG".to_owned(),
                    project_type_key: Some("software".to_owned()),
                    issue_type: "Change".to_owned(),
                    labels: Vec::new(),
                    title: "Multi-reopen Software ticket".to_owned(),
                    current_status: "Done".to_owned(),
                    created_at: Some(t1_pre - ChronoDuration::hours(2)),
                    updated_at: Some(t4),
                    requester: Some(alice.clone()),
                    changelog: ChangelogFetch::Ok { transitions },
                    approvals: ApprovalFetch::NotRequested,
                    remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
                }],
            },
            &sw_settings,
        );
        assert_eq!(receipt.replay().unwrap(), receipt.assessment);
        receipt
    };

    for include_t1 in [false, true] {
        // 1A (self-approved second cycle): MUST FAIL (SelfApproved) on both JSM and Software.
        let jsm_self = eval_jsm(
            include_t1,
            vec![
                approval_rec(
                    "c1",
                    Some("CAB"),
                    ApprovalDecision::Approved,
                    Some(t2 - ChronoDuration::hours(1)),
                    Some(t2),
                    vec![priya_apr.clone()],
                ),
                approval_rec(
                    "c2-self",
                    Some("CAB"),
                    ApprovalDecision::Approved,
                    Some(reopen2),
                    Some(t3_5),
                    vec![alice_apr.clone()],
                ),
            ],
        );
        assert_eq!(jsm_self.assessment.outcome, Outcome::Failed);
        assert_eq!(
            jsm_self.assessment.tickets[0].standing,
            TicketStanding::SelfApproved
        );
        assert_eq!(jsm_self.assessment.tickets[0].implemented_at, Some(t4));
        assert_eq!(jsm_self.assessment.tickets[0].approval_at, Some(t3_5));

        let sw_self = eval_sw(include_t1, Some(priya.clone()), Some(alice.clone()));
        assert_eq!(sw_self.assessment.outcome, Outcome::Failed);
        assert_eq!(
            sw_self.assessment.tickets[0].standing,
            TicketStanding::SelfApproved
        );
        assert_eq!(sw_self.assessment.tickets[0].implemented_at, Some(t4));
        assert_eq!(sw_self.assessment.tickets[0].approval_at, Some(t3_5));

        // 1A (unapproved second cycle): MUST FAIL (Unapproved) on both JSM and Software.
        let jsm_unapp = eval_jsm(
            include_t1,
            vec![approval_rec(
                "c1",
                Some("CAB"),
                ApprovalDecision::Approved,
                Some(t2 - ChronoDuration::hours(1)),
                Some(t2),
                vec![priya_apr.clone()],
            )],
        );
        assert_eq!(jsm_unapp.assessment.outcome, Outcome::Failed);
        assert_eq!(
            jsm_unapp.assessment.tickets[0].standing,
            TicketStanding::Unapproved
        );
        assert_eq!(jsm_unapp.assessment.tickets[0].implemented_at, Some(t4));

        let sw_unapp = eval_sw(include_t1, Some(priya.clone()), None);
        assert_eq!(sw_unapp.assessment.outcome, Outcome::Failed);
        assert_eq!(
            sw_unapp.assessment.tickets[0].standing,
            TicketStanding::Unapproved
        );
        assert_eq!(sw_unapp.assessment.tickets[0].implemented_at, Some(t4));

        // 1B (legitimate independent re-approval): MUST PASS on both JSM and Software, reporting
        // latest cycle's implemented_at (T4) and approval_at (T3.5).
        let jsm_pass = eval_jsm(
            include_t1,
            vec![
                approval_rec(
                    "c1",
                    Some("CAB"),
                    ApprovalDecision::Approved,
                    Some(t2 - ChronoDuration::hours(1)),
                    Some(t2),
                    vec![priya_apr.clone()],
                ),
                approval_rec(
                    "c2-ok",
                    Some("CAB"),
                    ApprovalDecision::Approved,
                    Some(reopen2),
                    Some(t3_5),
                    vec![bob_apr.clone()],
                ),
            ],
        );
        assert_eq!(jsm_pass.assessment.outcome, Outcome::Passed);
        assert_eq!(
            jsm_pass.assessment.tickets[0].standing,
            TicketStanding::Approved
        );
        assert_eq!(jsm_pass.assessment.tickets[0].implemented_at, Some(t4));
        assert_eq!(jsm_pass.assessment.tickets[0].approval_at, Some(t3_5));
        assert_eq!(
            jsm_pass.assessment.tickets[0]
                .approver
                .as_ref()
                .map(|a| a.account_id.as_str()),
            Some("557058:app-bob-0003")
        );

        let sw_pass = eval_sw(include_t1, Some(priya.clone()), Some(bob.clone()));
        assert_eq!(sw_pass.assessment.outcome, Outcome::Passed);
        assert_eq!(
            sw_pass.assessment.tickets[0].standing,
            TicketStanding::Approved
        );
        assert_eq!(sw_pass.assessment.tickets[0].implemented_at, Some(t4));
        assert_eq!(sw_pass.assessment.tickets[0].approval_at, Some(t3_5));
        assert_eq!(
            sw_pass.assessment.tickets[0]
                .approver
                .as_ref()
                .map(|a| a.account_id.as_str()),
            Some("557058:app-bob-0003")
        );
    }

    // First-implementation anti-bypass with reopen: unapproved T3 -> retroactive independent
    // approval at T3.5 -> re-impl at T4 MUST STILL FAIL (ApprovedAfterImplementation) on both!
    let jsm_bypass = eval_jsm(
        false,
        vec![approval_rec(
            "retro",
            Some("CAB"),
            ApprovalDecision::Approved,
            Some(reopen2),
            Some(t3_5),
            vec![priya_apr],
        )],
    );
    assert_eq!(jsm_bypass.assessment.outcome, Outcome::Failed);
    assert_eq!(
        jsm_bypass.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );
    assert_eq!(jsm_bypass.assessment.tickets[0].implemented_at, Some(t3));
    assert_eq!(jsm_bypass.assessment.tickets[0].approval_at, Some(t3_5));

    let sw_bypass = eval_sw(false, None, Some(priya));
    assert_eq!(sw_bypass.assessment.outcome, Outcome::Failed);
    assert_eq!(
        sw_bypass.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );
    assert_eq!(sw_bypass.assessment.tickets[0].implemented_at, Some(t3));
    assert_eq!(sw_bypass.assessment.tickets[0].approval_at, Some(t3_5));

    // Unapproved first cycle + missing-identity record in second cycle MUST STILL FAIL (Unapproved,
    // never downgraded to InsufficientEvidence).
    let jsm_unapp_then_missing = eval_jsm(
        false,
        vec![approval_rec(
            "missing-id",
            Some("CAB"),
            ApprovalDecision::Approved,
            Some(reopen2),
            Some(t3_5),
            vec![ApproverEntry {
                actor: None,
                decision: Some(ApprovalDecision::Approved),
            }],
        )],
    );
    assert_eq!(jsm_unapp_then_missing.assessment.outcome, Outcome::Failed);
    assert_eq!(
        jsm_unapp_then_missing.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(
        jsm_unapp_then_missing.assessment.tickets[0].implemented_at,
        Some(t3)
    );

    // Jira Software counterpart: unapproved first cycle + missing-author transition before
    // re-implementation MUST report Unapproved (approver/approval_at None), matching JSM & Linear.
    let sw_unapp_then_missing = Receipt::new(
        Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            tickets: vec![ObservedTicket {
                issue_id: "552".to_owned(),
                key: "ENG-552".to_owned(),
                project_key: "ENG".to_owned(),
                project_type_key: Some("software".to_owned()),
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
                title: "Unapproved first cycle then missing-author approval".to_owned(),
                current_status: "Done".to_owned(),
                created_at: Some(t1_pre - ChronoDuration::hours(2)),
                updated_at: Some(t4),
                requester: Some(alice.clone()),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![
                        StatusTransition {
                            created_at: t3,
                            from_status: Some("In Progress".to_owned()),
                            to_status: Some("Done".to_owned()),
                            author: Some(alice.clone()),
                        },
                        StatusTransition {
                            created_at: reopen2,
                            from_status: Some("Done".to_owned()),
                            to_status: Some("In Progress".to_owned()),
                            author: Some(alice.clone()),
                        },
                        StatusTransition {
                            created_at: t3_5,
                            from_status: Some("In Progress".to_owned()),
                            to_status: Some("Approved".to_owned()),
                            author: None,
                        },
                        StatusTransition {
                            created_at: t4,
                            from_status: Some("Approved".to_owned()),
                            to_status: Some("Done".to_owned()),
                            author: Some(alice),
                        },
                    ],
                },
                approvals: ApprovalFetch::NotRequested,
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            }],
        },
        &sw_settings,
    );
    assert_eq!(sw_unapp_then_missing.assessment.outcome, Outcome::Failed);
    assert_eq!(
        sw_unapp_then_missing.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(
        sw_unapp_then_missing.assessment.tickets[0].implemented_at,
        Some(t3)
    );
    assert_eq!(sw_unapp_then_missing.assessment.tickets[0].approver, None);
    assert_eq!(
        sw_unapp_then_missing.assessment.tickets[0].approval_at,
        None
    );
    assert_eq!(
        sw_unapp_then_missing.replay().unwrap(),
        sw_unapp_then_missing.assessment
    );
}

#[test]
fn jsm_non_final_cycle_retains_late_declined_pending_and_undated_gates() {
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 16, 0, 0).unwrap();
    let created = Utc.with_ymd_and_hms(2026, 12, 8, 8, 30, 0).unwrap();
    let mgr_at = Utc.with_ymd_and_hms(2026, 12, 8, 9, 0, 0).unwrap();
    let impl1 = Utc.with_ymd_and_hms(2026, 12, 8, 10, 0, 0).unwrap();
    let cab_late = Utc.with_ymd_and_hms(2026, 12, 8, 10, 30, 0).unwrap();
    let reopen = Utc.with_ymd_and_hms(2026, 12, 8, 11, 0, 0).unwrap();
    let fresh_cr = Utc.with_ymd_and_hms(2026, 12, 8, 11, 0, 10).unwrap();
    let undated_dec_at = Utc.with_ymd_and_hms(2026, 12, 8, 11, 0, 15).unwrap();
    let fresh_co = Utc.with_ymd_and_hms(2026, 12, 8, 11, 0, 30).unwrap();
    let impl2 = Utc.with_ymd_and_hms(2026, 12, 8, 11, 1, 0).unwrap();

    let alice = rules::Actor {
        account_id: REQUESTER_ID.to_owned(),
        display_name: Some("Alice Chen".to_owned()),
    };
    let bob_id = "557058:app-bob-0003";
    let priya_apr = approver(APPROVER_ID, "Priya Shah", ApprovalDecision::Approved);
    let bob_apr = approver(bob_id, "Bob Lee", ApprovalDecision::Approved);
    let bob_dec = approver(bob_id, "Bob Lee", ApprovalDecision::Declined);
    let carol_apr = approver(
        "557058:app-carol-0004",
        "Carol Wu",
        ApprovalDecision::Approved,
    );
    let settings = default_settings();

    let eval_chg700 = |records: Vec<ApprovalRecord>| {
        let receipt = Receipt::new(
            Inputs {
                observed_at: now,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![ObservedTicket {
                    issue_id: "700".to_owned(),
                    key: "CHG-700".to_owned(),
                    project_key: "CHG".to_owned(),
                    project_type_key: Some("service_desk".to_owned()),
                    issue_type: "Change".to_owned(),
                    labels: Vec::new(),
                    title: "Two-gate late-CAB reopen check".to_owned(),
                    current_status: "Done".to_owned(),
                    created_at: Some(created),
                    updated_at: Some(impl2),
                    requester: Some(alice.clone()),
                    changelog: ChangelogFetch::Ok {
                        transitions: vec![
                            StatusTransition {
                                created_at: impl1,
                                from_status: Some("Open".to_owned()),
                                to_status: Some("Done".to_owned()),
                                author: Some(alice.clone()),
                            },
                            StatusTransition {
                                created_at: reopen,
                                from_status: Some("Done".to_owned()),
                                to_status: Some("In Progress".to_owned()),
                                author: Some(alice.clone()),
                            },
                            StatusTransition {
                                created_at: impl2,
                                from_status: Some("In Progress".to_owned()),
                                to_status: Some("Done".to_owned()),
                                author: Some(alice.clone()),
                            },
                        ],
                    },
                    approvals: ApprovalFetch::Ok { records },
                    remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
                }],
            },
            &settings,
        );
        assert_eq!(receipt.replay().unwrap(), receipt.assessment);
        receipt
    };

    let mgr_gate = approval_rec(
        "g1-mgr",
        Some("Manager"),
        ApprovalDecision::Approved,
        Some(created),
        Some(mgr_at),
        vec![priya_apr],
    );
    let cab_late_gate = approval_rec(
        "g2-cab",
        Some("CAB"),
        ApprovalDecision::Approved,
        Some(created),
        Some(cab_late),
        vec![bob_apr],
    );
    let fresh_cab = approval_rec(
        "g3-cab-fresh",
        Some("CAB"),
        ApprovalDecision::Approved,
        Some(fresh_cr),
        Some(fresh_co),
        vec![carol_apr],
    );

    // 1. CHG-700 two-gate late-CAB bypass without fresh Cycle 1 approval -> Failed (Unapproved).
    let no_fresh = eval_chg700(vec![mgr_gate.clone(), cab_late_gate.clone()]);
    assert_eq!(no_fresh.assessment.outcome, Outcome::Failed);
    assert_eq!(
        no_fresh.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(no_fresh.assessment.tickets[0].implemented_at, Some(impl2));

    // 2. CHG-700 with fresh Cycle 1 approval -> Cycle 0 STILL fails (ApprovedAfterImplementation).
    let with_fresh = eval_chg700(vec![mgr_gate.clone(), cab_late_gate, fresh_cab.clone()]);
    assert_eq!(with_fresh.assessment.outcome, Outcome::Failed);
    assert_eq!(
        with_fresh.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );
    assert_eq!(with_fresh.assessment.tickets[0].implemented_at, Some(impl1));
    assert_eq!(with_fresh.assessment.tickets[0].approval_at, Some(cab_late));
    assert_eq!(
        with_fresh.assessment.tickets[0]
            .approver
            .as_ref()
            .map(|a| a.account_id.as_str()),
        Some(bob_id)
    );

    // 3. Non-final Cycle 0 declined or pending gate is never superseded by fresh Cycle 1 approval.
    for (label, gate0) in [
        (
            "non-final-declined",
            approval_rec(
                "d0",
                Some("CAB"),
                ApprovalDecision::Declined,
                Some(created),
                Some(mgr_at),
                vec![bob_dec.clone()],
            ),
        ),
        (
            "non-final-pending",
            approval_rec(
                "p0",
                Some("CAB"),
                ApprovalDecision::Pending,
                Some(created),
                None,
                Vec::new(),
            ),
        ),
    ] {
        let r = eval_chg700(vec![gate0, fresh_cab.clone()]);
        assert_eq!(r.assessment.outcome, Outcome::Failed, "{label}");
        assert_eq!(
            r.assessment.tickets[0].standing,
            TicketStanding::Unapproved,
            "{label}"
        );
        assert_eq!(
            r.assessment.tickets[0].implemented_at,
            Some(impl1),
            "{label}"
        );
    }

    // 4. Undated Declined on reopened Cycle 1: never silently superseded to Passed, and stays
    //    Failed (Unapproved) when unsuperseded.
    let undated_declined = approval_rec(
        "d-undated",
        Some("CAB"),
        ApprovalDecision::Declined,
        None,
        Some(undated_dec_at),
        vec![bob_dec],
    );
    let superseded = eval_chg700(vec![mgr_gate.clone(), undated_declined.clone(), fresh_cab]);
    assert_eq!(superseded.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        superseded.assessment.tickets[0].standing,
        TicketStanding::ApproverIdentityMissing
    );
    assert_eq!(superseded.assessment.tickets[0].implemented_at, Some(impl2));

    let unsuperseded = eval_chg700(vec![mgr_gate, undated_declined]);
    assert_eq!(unsuperseded.assessment.outcome, Outcome::Failed);
    assert_eq!(
        unsuperseded.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(
        unsuperseded.assessment.tickets[0].implemented_at,
        Some(impl2)
    );
}

#[test]
fn jsm_pre_window_retroactive_approval_reopen_exit_and_created_at_bounds() {
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 16, 0, 0).unwrap();
    let pre_created = Utc.with_ymd_and_hms(2026, 11, 1, 8, 30, 0).unwrap();
    let prior_impl = Utc.with_ymd_and_hms(2026, 11, 1, 10, 0, 0).unwrap();
    let post_prior_cr = Utc.with_ymd_and_hms(2026, 11, 1, 10, 15, 0).unwrap();
    let retro_done = Utc.with_ymd_and_hms(2026, 11, 1, 10, 30, 0).unwrap();
    let deployed_at = Utc.with_ymd_and_hms(2026, 11, 2, 10, 0, 0).unwrap();
    let deployed_retro_cr = Utc.with_ymd_and_hms(2026, 11, 2, 10, 30, 0).unwrap();
    let deployed_retro_co = Utc.with_ymd_and_hms(2026, 11, 2, 11, 0, 0).unwrap();
    let reopen_at = Utc.with_ymd_and_hms(2026, 12, 5, 10, 0, 0).unwrap();
    let reopen_app = Utc.with_ymd_and_hms(2026, 12, 5, 10, 30, 0).unwrap();
    let reimpl_at = Utc.with_ymd_and_hms(2026, 12, 5, 11, 0, 0).unwrap();

    let alice = rules::Actor {
        account_id: REQUESTER_ID.to_owned(),
        display_name: Some("Alice Chen".to_owned()),
    };
    let bob_apr = approver("557058:app-bob-0003", "Bob Lee", ApprovalDecision::Approved);
    let settings = default_settings();

    let eval_chg711 = |transitions: Vec<StatusTransition>,
                       records: Vec<ApprovalRecord>,
                       active_settings: &crate::test_settings::Settings| {
        let receipt = Receipt::new(
            Inputs {
                observed_at: now,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![ObservedTicket {
                    issue_id: "711".to_owned(),
                    key: "CHG-711".to_owned(),
                    project_key: "CHG".to_owned(),
                    project_type_key: Some("service_desk".to_owned()),
                    issue_type: "Change".to_owned(),
                    labels: Vec::new(),
                    title: "Pre-window retroactive approval reopen check".to_owned(),
                    current_status: "Done".to_owned(),
                    created_at: Some(pre_created),
                    updated_at: Some(reimpl_at),
                    requester: Some(alice.clone()),
                    changelog: ChangelogFetch::Ok { transitions },
                    approvals: ApprovalFetch::Ok { records },
                    remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
                }],
            },
            active_settings,
        );
        assert_eq!(receipt.replay().unwrap(), receipt.assessment);
        receipt
    };

    let standard_transitions = vec![
        StatusTransition {
            created_at: prior_impl,
            from_status: Some("Open".to_owned()),
            to_status: Some("Done".to_owned()),
            author: Some(alice.clone()),
        },
        StatusTransition {
            created_at: reopen_at,
            from_status: Some("Done".to_owned()),
            to_status: Some("In Progress".to_owned()),
            author: Some(alice.clone()),
        },
        StatusTransition {
            created_at: reimpl_at,
            from_status: Some("In Progress".to_owned()),
            to_status: Some("Done".to_owned()),
            author: Some(alice.clone()),
        },
    ];

    // (i)-(iii) Pre-window retroactive approval and stale created_at / completed_at bounds fail.
    for (label, created_at, completed_at) in [
        (
            "chg-711-retro-pre-prior",
            Some(pre_created),
            Some(retro_done),
        ),
        (
            "chg-711-retro-post-prior-pre-reopen",
            Some(post_prior_cr),
            Some(retro_done),
        ),
        (
            "chg-711-created-pre-prior-completed-post-reopen",
            Some(pre_created),
            Some(reopen_app),
        ),
    ] {
        let r = eval_chg711(
            standard_transitions.clone(),
            vec![approval_rec(
                label,
                Some("CAB"),
                ApprovalDecision::Approved,
                created_at,
                completed_at,
                vec![bob_apr.clone()],
            )],
            &settings,
        );
        assert_eq!(r.assessment.outcome, Outcome::Failed, "{label}");
        assert_eq!(
            r.assessment.tickets[0].standing,
            TicketStanding::Unapproved,
            "{label}"
        );
        assert_eq!(
            r.assessment.tickets[0].implemented_at,
            Some(reimpl_at),
            "{label}"
        );
    }

    // (iv) Consecutive implemented status transition (Done -> Deployed) is skipped when finding
    //      reopen_at; approval before Deployed -> In Progress still fails as Unapproved.
    let multi_impl_settings = settings_with(
        Some(vec!["CHG"]),
        Some(vec!["Change"]),
        Some(vec!["Done", "Deployed"]),
        Some(30),
    );
    let r_deployed = eval_chg711(
        vec![
            StatusTransition {
                created_at: prior_impl,
                from_status: Some("Open".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            },
            StatusTransition {
                created_at: deployed_at,
                from_status: Some("Done".to_owned()),
                to_status: Some("Deployed".to_owned()),
                author: Some(alice.clone()),
            },
            StatusTransition {
                created_at: reopen_at,
                from_status: Some("Deployed".to_owned()),
                to_status: Some("In Progress".to_owned()),
                author: Some(alice.clone()),
            },
            StatusTransition {
                created_at: reimpl_at,
                from_status: Some("In Progress".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            },
        ],
        vec![approval_rec(
            "retro-deployed",
            Some("CAB"),
            ApprovalDecision::Approved,
            Some(deployed_retro_cr),
            Some(deployed_retro_co),
            vec![bob_apr.clone()],
        )],
        &multi_impl_settings,
    );
    assert_eq!(r_deployed.assessment.outcome, Outcome::Failed);
    assert_eq!(
        r_deployed.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(
        r_deployed.assessment.tickets[0].implemented_at,
        Some(reimpl_at)
    );

    // (v) Reopened cycle Approved record missing created_at fails closed (never Passed).
    let r_no_cr = eval_chg711(
        standard_transitions,
        vec![approval_rec(
            "missing-cr",
            Some("CAB"),
            ApprovalDecision::Approved,
            None,
            Some(reopen_app),
            vec![bob_apr.clone()],
        )],
        &settings,
    );
    assert_eq!(r_no_cr.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        r_no_cr.assessment.tickets[0].standing,
        TicketStanding::ApproverIdentityMissing
    );
    assert_eq!(
        r_no_cr.assessment.tickets[0].implemented_at,
        Some(reimpl_at)
    );

    // (vi) Missing intermediate reopen exit transition fails closed as UnreadableHistory +
    //      SourceUnavailable (never Passed).
    let r_no_exit = eval_chg711(
        vec![
            StatusTransition {
                created_at: prior_impl,
                from_status: Some("Open".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            },
            StatusTransition {
                created_at: reimpl_at,
                from_status: Some("In Progress".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            },
        ],
        vec![approval_rec(
            "retro-no-exit",
            Some("CAB"),
            ApprovalDecision::Approved,
            Some(post_prior_cr),
            Some(retro_done),
            vec![bob_apr],
        )],
        &settings,
    );
    assert_eq!(r_no_exit.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(r_no_exit.assessment.coverage, CoverageState::Partial);
    assert_eq!(
        r_no_exit.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(
        r_no_exit.assessment.tickets[0].standing,
        TicketStanding::UnreadableHistory
    );
    assert_eq!(
        r_no_exit.assessment.tickets[0].implemented_at,
        Some(reimpl_at)
    );
    let res_no_exit = rules::result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud (northwind.atlassian.net)",
        &r_no_exit.inputs,
        &r_no_exit.assessment,
        &settings,
        now - ChronoDuration::seconds(5),
    );
    assert_eq!(
        verify_portable("northwind", &res_no_exit),
        Outcome::InsufficientEvidence
    );
}

#[test]
fn judged_inputs_rejects_decided_workflow_counts_without_approved_statuses() {
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 16, 0, 0).unwrap();

    for (mode, approved_statuses) in [("unset", None), ("empty", Some(Vec::new()))] {
        let settings = settings_with_approved(
            Some(vec!["CHG", "ENG"]),
            Some(vec!["Change"]),
            approved_statuses,
            Some(vec!["Done"]),
            Some(30),
        );
        let params = Parameters::from_settings(&settings);

        for (label, forged) in [
            (
                "forged-wf-unapproved",
                JudgedInputs {
                    judged: true,
                    sampled_tickets: 1,
                    approved: 0,
                    retrospectively_approved: 0,
                    self_approved: 0,
                    unapproved: 1,
                    approved_after_implementation: 0,
                    emergency_pending: 0,
                    undecided: 0,
                    jsm_approval_tickets: 0,
                    workflow_transition_tickets: 1,
                },
            ),
            (
                "forged-wf-approved",
                JudgedInputs {
                    judged: true,
                    sampled_tickets: 1,
                    approved: 1,
                    retrospectively_approved: 0,
                    self_approved: 0,
                    unapproved: 0,
                    approved_after_implementation: 0,
                    emergency_pending: 0,
                    undecided: 0,
                    jsm_approval_tickets: 0,
                    workflow_transition_tickets: 1,
                },
            ),
            (
                "forged-mixed-over-decided",
                JudgedInputs {
                    judged: true,
                    sampled_tickets: 2,
                    approved: 0,
                    retrospectively_approved: 0,
                    self_approved: 0,
                    unapproved: 2,
                    approved_after_implementation: 0,
                    emergency_pending: 0,
                    undecided: 0,
                    jsm_approval_tickets: 1,
                    workflow_transition_tickets: 1,
                },
            ),
            (
                "forged-unclassified-and-wf",
                JudgedInputs {
                    judged: true,
                    sampled_tickets: 3,
                    approved: 0,
                    retrospectively_approved: 0,
                    self_approved: 0,
                    unapproved: 2,
                    approved_after_implementation: 0,
                    emergency_pending: 0,
                    undecided: 1,
                    jsm_approval_tickets: 1,
                    workflow_transition_tickets: 1,
                },
            ),
        ] {
            assert!(forged.consistent(), "{mode}:{label}");
            assert_eq!(forged.outcome(&params), None, "{mode}:{label}");
            assert_eq!(
                (JUDGE.judge)(&portable::Judged {
                    settings: settings.clone(),
                    judged: &serde_json::to_value(&forged).unwrap(),
                    finished_at: now,
                }),
                None,
                "{mode}:{label}"
            );
        }

        // Valid mixed runs (JSM decided alongside undecided Software) remain accepted.
        let valid_mixed_fail = JudgedInputs {
            judged: true,
            sampled_tickets: 2,
            approved: 0,
            retrospectively_approved: 0,
            self_approved: 0,
            unapproved: 1,
            approved_after_implementation: 0,
            emergency_pending: 0,
            undecided: 1,
            jsm_approval_tickets: 1,
            workflow_transition_tickets: 1,
        };
        assert_eq!(
            valid_mixed_fail.outcome(&params),
            Some(ContractOutcome::Failed),
            "{mode}:valid-mixed-fail"
        );
        assert_eq!(
            (JUDGE.judge)(&portable::Judged {
                settings: settings.clone(),
                judged: &serde_json::to_value(&valid_mixed_fail).unwrap(),
                finished_at: now,
            }),
            Some(ContractOutcome::Failed),
            "{mode}:valid-mixed-fail"
        );

        let valid_mixed_pass = JudgedInputs {
            judged: true,
            sampled_tickets: 2,
            approved: 1,
            retrospectively_approved: 0,
            self_approved: 0,
            unapproved: 0,
            approved_after_implementation: 0,
            emergency_pending: 0,
            undecided: 1,
            jsm_approval_tickets: 1,
            workflow_transition_tickets: 1,
        };
        assert_eq!(
            valid_mixed_pass.outcome(&params),
            Some(ContractOutcome::InsufficientEvidence),
            "{mode}:valid-mixed-pass"
        );
        assert_eq!(
            (JUDGE.judge)(&portable::Judged {
                settings,
                judged: &serde_json::to_value(&valid_mixed_pass).unwrap(),
                finished_at: now,
            }),
            Some(ContractOutcome::InsufficientEvidence),
            "{mode}:valid-mixed-pass"
        );
    }
}

#[test]
fn jsm_unnamed_and_blank_records_use_distinct_gate_identities() {
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 16, 0, 0).unwrap();
    let t08 = Utc.with_ymd_and_hms(2026, 12, 9, 8, 0, 0).unwrap();
    let t09 = Utc.with_ymd_and_hms(2026, 12, 9, 9, 0, 0).unwrap();
    let t10 = Utc.with_ymd_and_hms(2026, 12, 9, 10, 0, 0).unwrap();
    let impl_at = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();

    let priya_apr = approver(APPROVER_ID, "Priya Shah", ApprovalDecision::Approved);
    let priya_dec = approver(APPROVER_ID, "Priya Shah", ApprovalDecision::Declined);

    let unnamed_declined = approval_rec(
        "u-dec",
        None,
        ApprovalDecision::Declined,
        Some(t08),
        Some(t09),
        vec![priya_dec.clone()],
    );
    let unnamed_approved = approval_rec(
        "u-apr",
        None,
        ApprovalDecision::Approved,
        Some(t09),
        Some(t10),
        vec![priya_apr],
    );

    // Two unnamed (name: None) records never supersede each other in either API order.
    let r_da = jsm_ticket_with_records(
        now,
        impl_at,
        vec![unnamed_declined.clone(), unnamed_approved.clone()],
    );
    let r_ad = jsm_ticket_with_records(
        now,
        impl_at,
        vec![unnamed_approved.clone(), unnamed_declined.clone()],
    );
    assert_eq!(r_da.assessment.outcome, Outcome::Failed);
    assert_eq!(
        r_da.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(r_da.assessment, r_ad.assessment);

    // Blank name ("   ") declined record is also never superseded by an unnamed approved record.
    let blank_declined = approval_rec(
        "b-dec",
        Some("   "),
        ApprovalDecision::Declined,
        Some(t08),
        Some(t09),
        vec![priya_dec],
    );
    let r_blank = jsm_ticket_with_records(now, impl_at, vec![blank_declined, unnamed_approved]);
    assert_eq!(r_blank.assessment.outcome, Outcome::Failed);
    assert_eq!(
        r_blank.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );

    // Mixed unnamed Pending + unnamed Declined yields identical Assessment in either API order.
    let unnamed_pending = approval_rec(
        "u-pen",
        None,
        ApprovalDecision::Pending,
        Some(t08),
        None,
        Vec::new(),
    );
    let r_pd = jsm_ticket_with_records(
        now,
        impl_at,
        vec![unnamed_pending.clone(), unnamed_declined.clone()],
    );
    let r_dp = jsm_ticket_with_records(now, impl_at, vec![unnamed_declined, unnamed_pending]);
    assert_eq!(r_pd.assessment.outcome, Outcome::Failed);
    assert_eq!(r_pd.assessment, r_dp.assessment);
}

#[test]
fn narrowed_implemented_statuses_replay_fails_closed_when_remote_links_not_requested() {
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 16, 0, 0).unwrap();
    let oct_cr = Utc.with_ymd_and_hms(2026, 10, 1, 8, 0, 0).unwrap();
    let oct_app = Utc.with_ymd_and_hms(2026, 10, 1, 9, 0, 0).unwrap();
    let oct_done = Utc.with_ymd_and_hms(2026, 10, 1, 10, 0, 0).unwrap();
    let dec1_dep = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
    let dec2_cr = Utc.with_ymd_and_hms(2026, 12, 2, 8, 0, 0).unwrap();
    let dec2_app = Utc.with_ymd_and_hms(2026, 12, 2, 9, 0, 0).unwrap();
    let dec2_dep = Utc.with_ymd_and_hms(2026, 12, 2, 10, 0, 0).unwrap();

    let alice = rules::Actor {
        account_id: REQUESTER_ID.to_owned(),
        display_name: Some("Alice Chen".to_owned()),
    };
    let priya = rules::Actor {
        account_id: APPROVER_ID.to_owned(),
        display_name: Some("Priya Shah".to_owned()),
    };

    let wide_settings = settings_with_approved(
        Some(vec!["ENG"]),
        Some(vec!["Change"]),
        Some(vec!["Approved"]),
        Some(vec!["Done", "Deployed"]),
        Some(30),
    );
    let narrow_settings = settings_with_approved(
        Some(vec!["ENG"]),
        Some(vec!["Change"]),
        Some(vec!["Approved"]),
        Some(vec!["Deployed"]),
        Some(30),
    );

    let inputs = Inputs {
        observed_at: now,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: vec![
            ObservedTicket {
                issue_id: "801".to_owned(),
                key: "ENG-1".to_owned(),
                project_key: "ENG".to_owned(),
                project_type_key: Some("software".to_owned()),
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
                title: "Done pre-window, Deployed in-window without remotelink fetch".to_owned(),
                current_status: "Deployed".to_owned(),
                created_at: Some(oct_cr),
                updated_at: Some(dec1_dep),
                requester: Some(alice.clone()),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![
                        StatusTransition {
                            created_at: oct_app,
                            from_status: Some("Open".to_owned()),
                            to_status: Some("Approved".to_owned()),
                            author: Some(priya.clone()),
                        },
                        StatusTransition {
                            created_at: oct_done,
                            from_status: Some("Approved".to_owned()),
                            to_status: Some("Done".to_owned()),
                            author: Some(alice.clone()),
                        },
                        StatusTransition {
                            created_at: dec1_dep,
                            from_status: Some("Done".to_owned()),
                            to_status: Some("Deployed".to_owned()),
                            author: Some(alice.clone()),
                        },
                    ],
                },
                approvals: ApprovalFetch::NotRequested,
                remote_links: RemoteLinksFetch::NotRequested,
            },
            ObservedTicket {
                issue_id: "802".to_owned(),
                key: "ENG-2".to_owned(),
                project_key: "ENG".to_owned(),
                project_type_key: Some("software".to_owned()),
                issue_type: "Change".to_owned(),
                labels: Vec::new(),
                title: "Deployed in-window with remotelink fetched".to_owned(),
                current_status: "Deployed".to_owned(),
                created_at: Some(dec2_cr),
                updated_at: Some(dec2_dep),
                requester: Some(alice.clone()),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![
                        StatusTransition {
                            created_at: dec2_app,
                            from_status: Some("Open".to_owned()),
                            to_status: Some("Approved".to_owned()),
                            author: Some(priya),
                        },
                        StatusTransition {
                            created_at: dec2_dep,
                            from_status: Some("Approved".to_owned()),
                            to_status: Some("Deployed".to_owned()),
                            author: Some(alice),
                        },
                    ],
                },
                approvals: ApprovalFetch::NotRequested,
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            },
        ],
    };

    let receipt = Receipt::new(inputs, &wide_settings);
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(receipt.assessment.coverage, CoverageState::Complete);
    assert_eq!(receipt.assessment.sampled_tickets, 1);
    assert!(receipt.decided_under(&wide_settings));
    assert_eq!(receipt.replay().unwrap(), receipt.assessment);

    assert!(
        receipt
            .parameters
            .covers(&Parameters::from_settings(&narrow_settings))
    );
    let replayed = receipt.replay_with_settings(&narrow_settings).unwrap();
    assert_eq!(replayed.outcome, Outcome::InsufficientEvidence);
    assert_eq!(replayed.coverage, CoverageState::Partial);
    assert_eq!(
        replayed.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(replayed.sampled_tickets, 2);
    assert!(!receipt.decided_under(&narrow_settings));
}

#[tokio::test]
async fn emergency_retrospective_approvals_jsm_live_and_matrix() {
    // 1. Live observe() fetches `labels`, passes timely emergency JSM approval alongside pre-impl,
    //    and explicitly distinguishes retrospective passes in assessment + CheckResult observations.
    let now = Utc::now();
    let fake = FakeJira::start().await;
    fake.expect_basic_auth(ACCOUNT_EMAIL, API_TOKEN);
    fake.serve_emergency_retrospective_approved(now);
    let (_dir, path) = token_file();
    let config = Config::fixture(
        "northwind",
        fake.origin.clone(),
        CLOUD_ID,
        path,
        Some(ACCOUNT_EMAIL),
        Some(SITE_URL),
    );
    let emg_settings = with_emergency_settings(default_settings(), Some("Emergency"), Some(3));
    let collected = observe(&config, &emg_settings, super::deadline()).await;
    let queries = fake.search_queries();
    assert!(
        queries[0]
            .get("fields")
            .is_some_and(|fields| fields.contains("labels")),
        "search query must request labels: {queries:?}"
    );
    let assessment = &collected.receipt.assessment;
    assert_eq!(assessment.outcome, Outcome::Passed);
    assert_eq!(assessment.coverage, CoverageState::Complete);
    assert_eq!(assessment.sampled_tickets, 2);
    assert_eq!(assessment.approved, 1);
    assert_eq!(assessment.retrospectively_approved, 1);
    assert_eq!(assessment.emergency_pending, 0);
    assert_eq!(
        assessment.tickets_retrospectively_approved,
        vec!["CHG-104".to_owned()]
    );
    assert_eq!(assessment.tickets[0].standing, TicketStanding::Approved);
    assert_eq!(assessment.tickets[0].emergency_label_matched, None);
    assert_eq!(assessment.tickets[0].retrospective_deadline, None);
    assert_eq!(
        assessment.tickets[1].standing,
        TicketStanding::RetrospectivelyApproved
    );
    assert_eq!(
        assessment.tickets[1].emergency_label_matched.as_deref(),
        Some("emergency")
    );
    assert!(assessment.tickets[1].retrospective_deadline.is_some());
    assert_eq!(collected.receipt.replay().unwrap(), *assessment);

    let result = rules::result(
        "northwind",
        config.cloud_id(),
        &config.target_name(),
        &collected.receipt.inputs,
        assessment,
        &emg_settings,
        collected.started_at,
    );
    assert_eq!(verify_portable("northwind", &result), Outcome::Passed);
    let retro_obs = result
        .observations()
        .iter()
        .find(|obs| obs.key == "retrospective-approvals")
        .expect("retrospective-approvals observation present");
    assert!(retro_obs.detail.contains("CHG-104"), "{}", retro_obs.detail);
    let ticket_obs = result
        .observations()
        .iter()
        .find(|obs| obs.key == "ticket-CHG-104-10004")
        .expect("CHG-104 observation present");
    assert!(ticket_obs.detail.contains("emergency label 'emergency'"));

    // Without emergency settings, the exact same receipt fails because CHG-104 was approved post-impl.
    let strict_replayed = collected
        .receipt
        .replay_with_settings(&default_settings())
        .unwrap();
    assert_eq!(strict_replayed.outcome, Outcome::Failed);
    assert_eq!(strict_replayed.approved_after_implementation, 1);
    assert_eq!(strict_replayed.retrospectively_approved, 0);

    // 2. Live observe() with pending emergency JSM ticket inside window -> InsufficientEvidence.
    let fake_pending = FakeJira::start().await;
    fake_pending.expect_basic_auth(ACCOUNT_EMAIL, API_TOKEN);
    fake_pending.serve_emergency_pending(now);
    let (_d2, p2) = token_file();
    let cfg_pending = Config::fixture(
        "northwind",
        fake_pending.origin.clone(),
        CLOUD_ID,
        p2,
        Some(ACCOUNT_EMAIL),
        Some(SITE_URL),
    );
    let col_pending = observe(&cfg_pending, &emg_settings, super::deadline()).await;
    assert_eq!(
        col_pending.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col_pending.receipt.assessment.coverage,
        CoverageState::Complete
    );
    assert_eq!(col_pending.receipt.assessment.emergency_pending, 1);
    assert_eq!(
        col_pending.receipt.assessment.tickets[0].standing,
        TicketStanding::EmergencyApprovalPending
    );
    assert_eq!(
        col_pending.receipt.replay().unwrap(),
        col_pending.receipt.assessment
    );

    // 3. Deterministic JSM boundary matrix: exact deadline, +1s late, pending/expired,
    //    self-approved vs superseded, declined vs superseded, multi-gate, and non-emergency.
    let impl_at = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
    let deadline = impl_at + ChronoDuration::days(3);
    let alice = rules::Actor {
        account_id: REQUESTER_ID.to_owned(),
        display_name: Some("Alice Chen".to_owned()),
    };
    let priya_apr = approver(APPROVER_ID, "Priya Shah", ApprovalDecision::Approved);
    let alice_apr = approver(REQUESTER_ID, "Alice Chen", ApprovalDecision::Approved);

    let eval_jsm = |observed_at: chrono::DateTime<Utc>,
                    labels: Vec<&str>,
                    records: Vec<ApprovalRecord>,
                    settings: &crate::test_settings::Settings| {
        let inputs = Inputs {
            observed_at,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            tickets: vec![ObservedTicket {
                issue_id: "592".to_owned(),
                key: "CHG-592".to_owned(),
                project_key: "CHG".to_owned(),
                project_type_key: Some("service_desk".to_owned()),
                issue_type: "Change".to_owned(),
                labels: labels.into_iter().map(str::to_owned).collect(),
                title: "Emergency JSM test".to_owned(),
                current_status: "Done".to_owned(),
                created_at: Some(impl_at - ChronoDuration::hours(2)),
                updated_at: Some(observed_at),
                requester: Some(alice.clone()),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![StatusTransition {
                        created_at: impl_at,
                        from_status: Some("In Progress".to_owned()),
                        to_status: Some("Done".to_owned()),
                        author: Some(alice.clone()),
                    }],
                },
                approvals: ApprovalFetch::Ok { records },
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            }],
        };
        let receipt = Receipt::new(inputs, settings);
        assert_eq!(receipt.replay().unwrap(), receipt.assessment);
        receipt
    };

    // Exact deadline boundary (`completed_at == deadline`) passes as RetrospectivelyApproved.
    let exact_r = eval_jsm(
        deadline + ChronoDuration::hours(1),
        vec!["emergency"],
        vec![ApprovalRecord {
            id: Some("a1".to_owned()),
            name: Some("CAB".to_owned()),
            final_decision: ApprovalDecision::Approved,
            created_at: Some(impl_at),
            completed_at: Some(deadline),
            approvers: vec![priya_apr.clone()],
        }],
        &emg_settings,
    );
    assert_eq!(exact_r.assessment.outcome, Outcome::Passed);
    assert_eq!(
        exact_r.assessment.tickets[0].standing,
        TicketStanding::RetrospectivelyApproved
    );
    assert_eq!(
        exact_r.assessment.tickets[0].retrospective_deadline,
        Some(deadline)
    );

    // One second past deadline (`completed_at == deadline + 1s`) fails ApprovedAfterImplementation.
    let late_r = eval_jsm(
        deadline + ChronoDuration::hours(1),
        vec!["emergency"],
        vec![ApprovalRecord {
            id: Some("a2".to_owned()),
            name: Some("CAB".to_owned()),
            final_decision: ApprovalDecision::Approved,
            created_at: Some(impl_at),
            completed_at: Some(deadline + ChronoDuration::seconds(1)),
            approvers: vec![priya_apr.clone()],
        }],
        &emg_settings,
    );
    assert_eq!(late_r.assessment.outcome, Outcome::Failed);
    assert_eq!(
        late_r.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );

    // Non-emergency ticket approved 1h after implementation still fails even with emergency settings.
    let non_emg = eval_jsm(
        impl_at + ChronoDuration::hours(2),
        vec!["standard"],
        vec![ApprovalRecord {
            id: Some("a3".to_owned()),
            name: Some("CAB".to_owned()),
            final_decision: ApprovalDecision::Approved,
            created_at: Some(impl_at),
            completed_at: Some(impl_at + ChronoDuration::hours(1)),
            approvers: vec![priya_apr.clone()],
        }],
        &emg_settings,
    );
    assert_eq!(non_emg.assessment.outcome, Outcome::Failed);
    assert_eq!(
        non_emg.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );

    // Empty JSM approval list on emergency ticket: pending inside deadline, Unapproved past deadline.
    let empty_in = eval_jsm(deadline, vec!["emergency"], Vec::new(), &emg_settings);
    assert_eq!(empty_in.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        empty_in.assessment.tickets[0].standing,
        TicketStanding::EmergencyApprovalPending
    );
    let empty_past = eval_jsm(
        deadline + ChronoDuration::seconds(1),
        vec!["emergency"],
        Vec::new(),
        &emg_settings,
    );
    assert_eq!(empty_past.assessment.outcome, Outcome::Failed);
    assert_eq!(
        empty_past.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );

    // Self-approved emergency ticket: pending inside deadline, SelfApproved past deadline,
    // and passes when independently approved before deadline.
    let self_only_rec = ApprovalRecord {
        id: Some("a4".to_owned()),
        name: Some("CAB".to_owned()),
        final_decision: ApprovalDecision::Approved,
        created_at: Some(impl_at),
        completed_at: Some(impl_at + ChronoDuration::minutes(30)),
        approvers: vec![alice_apr.clone()],
    };
    let self_in = eval_jsm(
        impl_at + ChronoDuration::hours(2),
        vec!["emergency"],
        vec![self_only_rec.clone()],
        &emg_settings,
    );
    assert_eq!(self_in.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        self_in.assessment.tickets[0].standing,
        TicketStanding::EmergencyApprovalPending
    );
    let self_past = eval_jsm(
        deadline + ChronoDuration::seconds(1),
        vec!["emergency"],
        vec![self_only_rec.clone()],
        &emg_settings,
    );
    assert_eq!(self_past.assessment.outcome, Outcome::Failed);
    assert_eq!(
        self_past.assessment.tickets[0].standing,
        TicketStanding::SelfApproved
    );
    let self_then_ind = eval_jsm(
        impl_at + ChronoDuration::hours(3),
        vec!["emergency"],
        vec![
            self_only_rec,
            ApprovalRecord {
                id: Some("a5".to_owned()),
                name: Some("CAB".to_owned()),
                final_decision: ApprovalDecision::Approved,
                created_at: Some(impl_at + ChronoDuration::hours(1)),
                completed_at: Some(impl_at + ChronoDuration::hours(2)),
                approvers: vec![priya_apr.clone()],
            },
        ],
        &emg_settings,
    );
    assert_eq!(self_then_ind.assessment.outcome, Outcome::Passed);
    assert_eq!(
        self_then_ind.assessment.tickets[0].standing,
        TicketStanding::RetrospectivelyApproved
    );

    // Declined gate superseded by timely independent approval passes; unsuperseded fails past deadline.
    let declined_rec = ApprovalRecord {
        id: Some("a6".to_owned()),
        name: Some("CAB".to_owned()),
        final_decision: ApprovalDecision::Declined,
        created_at: Some(impl_at),
        completed_at: Some(impl_at + ChronoDuration::hours(1)),
        approvers: vec![approver(
            APPROVER_ID,
            "Priya Shah",
            ApprovalDecision::Declined,
        )],
    };
    let declined_superseded = eval_jsm(
        impl_at + ChronoDuration::hours(4),
        vec!["emergency"],
        vec![
            declined_rec.clone(),
            ApprovalRecord {
                id: Some("a7".to_owned()),
                name: Some("CAB".to_owned()),
                final_decision: ApprovalDecision::Approved,
                created_at: Some(impl_at + ChronoDuration::hours(2)),
                completed_at: Some(impl_at + ChronoDuration::hours(3)),
                approvers: vec![priya_apr.clone()],
            },
        ],
        &emg_settings,
    );
    assert_eq!(declined_superseded.assessment.outcome, Outcome::Passed);
    assert_eq!(
        declined_superseded.assessment.tickets[0].standing,
        TicketStanding::RetrospectivelyApproved
    );
    let declined_expired = eval_jsm(
        deadline + ChronoDuration::hours(1),
        vec!["emergency"],
        vec![declined_rec],
        &emg_settings,
    );
    assert_eq!(declined_expired.assessment.outcome, Outcome::Failed);
    assert_eq!(
        declined_expired.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );

    // Multi-gate JSM emergency: Gate 1 pre-impl + Gate 2 retro -> RetrospectivelyApproved;
    // Gate 1 pre-impl + Gate 2 pending -> EmergencyApprovalPending inside window, Unapproved past.
    let gate1_pre = ApprovalRecord {
        id: Some("g1".to_owned()),
        name: Some("Engineering Lead".to_owned()),
        final_decision: ApprovalDecision::Approved,
        created_at: Some(impl_at - ChronoDuration::hours(2)),
        completed_at: Some(impl_at - ChronoDuration::hours(1)),
        approvers: vec![priya_apr.clone()],
    };
    let multi_pass = eval_jsm(
        impl_at + ChronoDuration::hours(4),
        vec!["emergency"],
        vec![
            gate1_pre.clone(),
            ApprovalRecord {
                id: Some("g2".to_owned()),
                name: Some("Security".to_owned()),
                final_decision: ApprovalDecision::Approved,
                created_at: Some(impl_at),
                completed_at: Some(impl_at + ChronoDuration::hours(2)),
                approvers: vec![priya_apr.clone()],
            },
        ],
        &emg_settings,
    );
    assert_eq!(multi_pass.assessment.outcome, Outcome::Passed);
    assert_eq!(
        multi_pass.assessment.tickets[0].standing,
        TicketStanding::RetrospectivelyApproved
    );
    let gate2_pending = ApprovalRecord {
        id: Some("g2p".to_owned()),
        name: Some("Security".to_owned()),
        final_decision: ApprovalDecision::Pending,
        created_at: Some(impl_at),
        completed_at: None,
        approvers: vec![approver(
            APPROVER_ID,
            "Priya Shah",
            ApprovalDecision::Pending,
        )],
    };
    let multi_pending = eval_jsm(
        impl_at + ChronoDuration::hours(4),
        vec!["emergency"],
        vec![gate1_pre.clone(), gate2_pending.clone()],
        &emg_settings,
    );
    assert_eq!(
        multi_pending.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        multi_pending.assessment.tickets[0].standing,
        TicketStanding::EmergencyApprovalPending
    );
    let multi_expired = eval_jsm(
        deadline + ChronoDuration::hours(1),
        vec!["emergency"],
        vec![gate1_pre, gate2_pending],
        &emg_settings,
    );
    assert_eq!(multi_expired.assessment.outcome, Outcome::Failed);
    assert_eq!(
        multi_expired.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );

    // Missing approver identity on emergency JSM record: ApproverIdentityMissing inside window,
    // fails closed to Unapproved once deadline passes.
    let missing_id = ApprovalRecord {
        id: Some("m1".to_owned()),
        name: Some("CAB".to_owned()),
        final_decision: ApprovalDecision::Approved,
        created_at: Some(impl_at),
        completed_at: Some(impl_at + ChronoDuration::hours(1)),
        approvers: Vec::new(),
    };
    let missing_in = eval_jsm(
        impl_at + ChronoDuration::hours(2),
        vec!["emergency"],
        vec![missing_id.clone()],
        &emg_settings,
    );
    assert_eq!(missing_in.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        missing_in.assessment.tickets[0].standing,
        TicketStanding::ApproverIdentityMissing
    );
    let missing_past = eval_jsm(
        deadline + ChronoDuration::hours(1),
        vec!["emergency"],
        vec![missing_id],
        &emg_settings,
    );
    assert_eq!(missing_past.assessment.outcome, Outcome::Failed);
    assert_eq!(
        missing_past.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
}

#[test]
fn emergency_retrospective_approvals_jira_software_half_settings_v1_compat_and_64kib() {
    let t1 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
    let deadline = t1 + ChronoDuration::days(2);
    let alice = rules::Actor {
        account_id: REQUESTER_ID.to_owned(),
        display_name: Some("Alice Chen".to_owned()),
    };
    let priya = rules::Actor {
        account_id: APPROVER_ID.to_owned(),
        display_name: Some("Priya Shah".to_owned()),
    };

    let sw_base = settings_with_approved(
        Some(vec!["ENG"]),
        Some(vec!["Change"]),
        Some(vec!["Approved"]),
        Some(vec!["Done"]),
        Some(30),
    );
    let sw_emg = with_emergency_settings(sw_base.clone(), Some("emergency"), Some(2));

    let eval_sw = |observed_at: chrono::DateTime<Utc>,
                   labels: Vec<&str>,
                   transitions: Vec<StatusTransition>,
                   settings: &crate::test_settings::Settings| {
        let inputs = Inputs {
            observed_at,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            tickets: vec![ObservedTicket {
                issue_id: "692".to_owned(),
                key: "ENG-692".to_owned(),
                project_key: "ENG".to_owned(),
                project_type_key: Some("software".to_owned()),
                issue_type: "Change".to_owned(),
                labels: labels.into_iter().map(str::to_owned).collect(),
                title: "Emergency Software deploy".to_owned(),
                current_status: "Done".to_owned(),
                created_at: Some(t1 - ChronoDuration::hours(2)),
                updated_at: Some(observed_at),
                requester: Some(alice.clone()),
                changelog: ChangelogFetch::Ok { transitions },
                approvals: ApprovalFetch::NotRequested,
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            }],
        };
        let receipt = Receipt::new(inputs, settings);
        assert_eq!(receipt.replay().unwrap(), receipt.assessment);
        receipt
    };

    // 1. Jira Software reopen-approve-close flow (`Done@T1 -> Approved@T2 -> Done@T3`) passes
    //    and reports RetrospectivelyApproved (cycle 0 retro + cycle 1 pre-impl).
    let reopen_retro = eval_sw(
        t1 + ChronoDuration::hours(5),
        vec!["EMERGENCY"],
        vec![
            StatusTransition {
                created_at: t1,
                from_status: Some("In Progress".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            },
            StatusTransition {
                created_at: t1 + ChronoDuration::hours(2),
                from_status: Some("Done".to_owned()),
                to_status: Some("Approved".to_owned()),
                author: Some(priya.clone()),
            },
            StatusTransition {
                created_at: t1 + ChronoDuration::hours(3),
                from_status: Some("Approved".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            },
        ],
        &sw_emg,
    );
    assert_eq!(reopen_retro.assessment.outcome, Outcome::Passed);
    assert_eq!(reopen_retro.assessment.retrospectively_approved, 1);
    assert_eq!(
        reopen_retro.assessment.tickets[0].standing,
        TicketStanding::RetrospectivelyApproved
    );
    assert_eq!(
        reopen_retro.assessment.tickets[0].retrospective_deadline,
        Some(deadline)
    );

    // Late retrospective workflow transition after deadline -> ApprovedAfterImplementation (Failed).
    let sw_late = eval_sw(
        deadline + ChronoDuration::hours(2),
        vec!["emergency"],
        vec![
            StatusTransition {
                created_at: t1,
                from_status: Some("In Progress".to_owned()),
                to_status: Some("Done".to_owned()),
                author: Some(alice.clone()),
            },
            StatusTransition {
                created_at: deadline + ChronoDuration::hours(1),
                from_status: Some("Done".to_owned()),
                to_status: Some("Approved".to_owned()),
                author: Some(priya.clone()),
            },
        ],
        &sw_emg,
    );
    assert_eq!(sw_late.assessment.outcome, Outcome::Failed);
    assert_eq!(
        sw_late.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );

    // Missing author on post-impl approval transition: ApproverIdentityMissing inside window,
    // Unapproved past deadline.
    let missing_author_transitions = vec![
        StatusTransition {
            created_at: t1,
            from_status: Some("In Progress".to_owned()),
            to_status: Some("Done".to_owned()),
            author: Some(alice.clone()),
        },
        StatusTransition {
            created_at: t1 + ChronoDuration::hours(1),
            from_status: Some("Done".to_owned()),
            to_status: Some("Approved".to_owned()),
            author: None,
        },
    ];
    let sw_missing_in = eval_sw(
        t1 + ChronoDuration::hours(3),
        vec!["emergency"],
        missing_author_transitions.clone(),
        &sw_emg,
    );
    assert_eq!(
        sw_missing_in.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        sw_missing_in.assessment.tickets[0].standing,
        TicketStanding::ApproverIdentityMissing
    );
    let sw_missing_past = eval_sw(
        deadline + ChronoDuration::hours(1),
        vec!["emergency"],
        missing_author_transitions,
        &sw_emg,
    );
    assert_eq!(sw_missing_past.assessment.outcome, Outcome::Failed);
    assert_eq!(
        sw_missing_past.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );

    // 2. Half-configured emergency settings emit SettingNotSet with ONLY the missing key.
    let label_only = with_emergency_settings(sw_base.clone(), Some("emergency"), None);
    let days_only = with_emergency_settings(sw_base.clone(), None, Some(2));
    let unapproved_transitions = vec![StatusTransition {
        created_at: t1,
        from_status: Some("In Progress".to_owned()),
        to_status: Some("Done".to_owned()),
        author: Some(alice.clone()),
    }];
    let pre_approved_transitions = vec![
        StatusTransition {
            created_at: t1 - ChronoDuration::hours(1),
            from_status: Some("In Review".to_owned()),
            to_status: Some("Approved".to_owned()),
            author: Some(priya.clone()),
        },
        StatusTransition {
            created_at: t1,
            from_status: Some("Approved".to_owned()),
            to_status: Some("Done".to_owned()),
            author: Some(alice.clone()),
        },
    ];

    // label set + days unset: emergency ticket -> SettingNotSet([retrospective_approval_days]),
    // non-emergency ticket -> Failed (Unapproved), pre-impl approved emergency -> Passed (Approved).
    let half_emg = eval_sw(
        t1 + ChronoDuration::hours(1),
        vec!["emergency"],
        unapproved_transitions.clone(),
        &label_only,
    );
    assert_eq!(half_emg.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        half_emg.assessment.missing_parameters,
        vec![RETROSPECTIVE_APPROVAL_DAYS.key.to_owned()]
    );
    assert_eq!(
        half_emg.assessment.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    let half_emg_res = rules::result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud",
        &half_emg.inputs,
        &half_emg.assessment,
        &label_only,
        t1,
    );
    assert_eq!(
        half_emg_res.blocking_settings(),
        &[RETROSPECTIVE_APPROVAL_DAYS.key.to_owned()]
    );
    assert_eq!(
        verify_portable("northwind", &half_emg_res),
        Outcome::InsufficientEvidence
    );

    let half_non_emg = eval_sw(
        t1 + ChronoDuration::hours(1),
        vec!["standard"],
        unapproved_transitions.clone(),
        &label_only,
    );
    assert_eq!(half_non_emg.assessment.outcome, Outcome::Failed);
    assert_eq!(
        half_non_emg.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );

    let half_pre_ok = eval_sw(
        t1 + ChronoDuration::hours(1),
        vec!["emergency"],
        pre_approved_transitions.clone(),
        &label_only,
    );
    assert_eq!(half_pre_ok.assessment.outcome, Outcome::Passed);
    assert_eq!(
        half_pre_ok.assessment.tickets[0].standing,
        TicketStanding::Approved
    );

    // days set + label unset: unapproved ticket -> SettingNotSet([emergency_label]);
    // pre-impl approved ticket still Passes.
    let half_days = eval_sw(
        t1 + ChronoDuration::hours(1),
        vec!["emergency"],
        unapproved_transitions,
        &days_only,
    );
    assert_eq!(half_days.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        half_days.assessment.missing_parameters,
        vec![EMERGENCY_LABEL.key.to_owned()]
    );
    let half_days_res = rules::result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud",
        &half_days.inputs,
        &half_days.assessment,
        &days_only,
        t1,
    );
    assert_eq!(
        half_days_res.blocking_settings(),
        &[EMERGENCY_LABEL.key.to_owned()]
    );
    assert_eq!(
        verify_portable("northwind", &half_days_res),
        Outcome::InsufficientEvidence
    );

    let half_days_pre_ok = eval_sw(
        t1 + ChronoDuration::hours(1),
        Vec::new(),
        pre_approved_transitions,
        &days_only,
    );
    assert_eq!(half_days_pre_ok.assessment.outcome, Outcome::Passed);

    // 3. Forged JudgedInputs tamper checks for @2 and @1 replay compatibility.
    assert_eq!(PARAMETERS.parameters.len(), 7);
    assert_eq!(PARAMETERS_V1.parameters.len(), 5);
    assert_eq!(CATALOG.versions.len(), 2);
    assert_eq!(CATALOG.versions[1].version, RULE_VERSION_V1);

    let forged_retro = JudgedInputs {
        judged: true,
        sampled_tickets: 1,
        retrospectively_approved: 1,
        jsm_approval_tickets: 1,
        ..JudgedInputs::default()
    };
    assert_eq!(
        (JUDGE.judge)(&portable::Judged {
            settings: default_settings(),
            judged: &serde_json::to_value(&forged_retro).unwrap(),
            finished_at: t1,
        }),
        None,
        "retrospectively_approved > 0 must be rejected when emergency settings are unset"
    );
    let forged_pending = JudgedInputs {
        judged: true,
        sampled_tickets: 1,
        emergency_pending: 1,
        jsm_approval_tickets: 1,
        ..JudgedInputs::default()
    };
    assert_eq!(
        (JUDGE.judge)(&portable::Judged {
            settings: default_settings(),
            judged: &serde_json::to_value(&forged_pending).unwrap(),
            finished_at: t1,
        }),
        None,
        "emergency_pending > 0 must be rejected when emergency settings are unset"
    );
    let forged_fail_without_label = JudgedInputs {
        judged: true,
        sampled_tickets: 1,
        unapproved: 1,
        workflow_transition_tickets: 1,
        ..JudgedInputs::default()
    };
    assert_eq!(
        (JUDGE.judge)(&portable::Judged {
            settings: days_only.clone(),
            judged: &serde_json::to_value(&forged_fail_without_label).unwrap(),
            finished_at: t1,
        }),
        None,
        "failures must be rejected when retrospective_approval_days is set without emergency_label"
    );

    // @1 judge replays historical 5-parameter bundles and rejects forged retrospective counts.
    let mut v1_settings = crate::test_settings::Settings::defaults(PARAMETERS_V1.parameters);
    v1_settings = v1_settings
        .with_for(
            PARAMETERS_V1.parameters,
            rules::PROJECT_KEYS.key,
            SettingValue::Names {
                names: vec!["CHG".to_owned()],
            },
        )
        .with_for(
            PARAMETERS_V1.parameters,
            rules::ISSUE_TYPES.key,
            SettingValue::Names {
                names: vec!["Change".to_owned()],
            },
        )
        .with_for(
            PARAMETERS_V1.parameters,
            rules::IMPLEMENTED_STATUSES.key,
            SettingValue::Names {
                names: vec!["Done".to_owned()],
            },
        )
        .with(rules::LOOKBACK_DAYS.key, SettingValue::Days { days: 30 });
    let v1_payload = json!({
        "judged": true,
        "sampledTickets": 1,
        "approved": 1,
        "selfApproved": 0,
        "unapproved": 0,
        "approvedAfterImplementation": 0,
        "undecided": 0,
        "jsmApprovalTickets": 1,
        "workflowTransitionTickets": 0,
    });
    assert_eq!(RULE_V1.version, RULE_VERSION_V1);
    assert_eq!(
        (JUDGE_V1.judge)(&portable::Judged {
            settings: v1_settings.clone(),
            judged: &v1_payload,
            finished_at: t1,
        }),
        Some(ContractOutcome::Passed)
    );
    assert_eq!(
        (JUDGE_V1.judge)(&portable::Judged {
            settings: v1_settings,
            judged: &serde_json::to_value(&forged_retro).unwrap(),
            finished_at: t1,
        }),
        None
    );

    // Stored @1 Receipt replays under unset emergency settings, but decided_under returns false
    // once emergency_label is configured (because @1 receipts did not fetch Jira labels).
    let mut v1_receipt = half_days_pre_ok.clone();
    v1_receipt.rule_version = RULE_VERSION_V1.to_owned();
    v1_receipt.parameters = Parameters::from_settings(&sw_base);
    assert!(v1_receipt.replay().is_ok());
    assert!(v1_receipt.decided_under(&sw_base));
    assert!(!v1_receipt.decided_under(&sw_emg));
    assert_eq!(
        v1_receipt.replay_with_settings(&sw_emg),
        Err(ReplayError::UnsupportedVersion)
    );

    // 4. 64 KiB binary-search priority retains RetrospectivelyApproved ahead of ordinary Approved.
    let mut large_tickets = Vec::with_capacity(260);
    for idx in 0..258 {
        large_tickets.push(ObservedTicket {
            issue_id: format!("ord-{idx}"),
            key: format!("ENG-{idx:04}"),
            project_key: "ENG".to_owned(),
            project_type_key: Some("software".to_owned()),
            issue_type: "Change".to_owned(),
            labels: Vec::new(),
            title: format!("Ordinary pre-approved ticket {idx} with long metadata title"),
            current_status: "Done".to_owned(),
            created_at: Some(t1 - ChronoDuration::hours(4)),
            updated_at: Some(t1),
            requester: Some(alice.clone()),
            changelog: ChangelogFetch::Ok {
                transitions: vec![
                    StatusTransition {
                        created_at: t1 - ChronoDuration::hours(1),
                        from_status: Some("Open".to_owned()),
                        to_status: Some("Approved".to_owned()),
                        author: Some(priya.clone()),
                    },
                    StatusTransition {
                        created_at: t1,
                        from_status: Some("Approved".to_owned()),
                        to_status: Some("Done".to_owned()),
                        author: Some(alice.clone()),
                    },
                ],
            },
            approvals: ApprovalFetch::NotRequested,
            remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
        });
    }
    for (idx, key) in [(900, "ENG-9901"), (901, "ENG-9902")] {
        large_tickets.push(ObservedTicket {
            issue_id: format!("emg-{idx}"),
            key: key.to_owned(),
            project_key: "ENG".to_owned(),
            project_type_key: Some("software".to_owned()),
            issue_type: "Change".to_owned(),
            labels: vec!["emergency".to_owned()],
            title: format!("Emergency retro ticket {key}"),
            current_status: "Approved".to_owned(),
            created_at: Some(t1 - ChronoDuration::hours(2)),
            updated_at: Some(t1 + ChronoDuration::hours(2)),
            requester: Some(alice.clone()),
            changelog: ChangelogFetch::Ok {
                transitions: vec![
                    StatusTransition {
                        created_at: t1,
                        from_status: Some("Open".to_owned()),
                        to_status: Some("Done".to_owned()),
                        author: Some(alice.clone()),
                    },
                    StatusTransition {
                        created_at: t1 + ChronoDuration::hours(1),
                        from_status: Some("Done".to_owned()),
                        to_status: Some("Approved".to_owned()),
                        author: Some(priya.clone()),
                    },
                ],
            },
            approvals: ApprovalFetch::NotRequested,
            remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
        });
    }
    let large_receipt = Receipt::new(
        Inputs {
            observed_at: t1 + ChronoDuration::hours(3),
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            tickets: large_tickets,
        },
        &sw_emg,
    );
    assert_eq!(large_receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(large_receipt.assessment.approved, 258);
    assert_eq!(large_receipt.assessment.retrospectively_approved, 2);
    let large_res = rules::result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud",
        &large_receipt.inputs,
        &large_receipt.assessment,
        &sw_emg,
        t1,
    );
    assert_eq!(verify_portable("northwind", &large_res), Outcome::Passed);
    assert!(
        large_res
            .observations()
            .iter()
            .any(|obs| obs.key == "ticket-ENG-9901-emg-900"),
        "retrospective ticket ENG-9901 must be retained ahead of ordinary approved tickets"
    );
    assert!(
        large_res
            .observations()
            .iter()
            .any(|obs| obs.key == "retrospective-approvals")
    );
}

#[tokio::test]
async fn access_request_and_change_filters_isolate_tickets_and_skip_remotelink() {
    let as_of = Utc::now();
    let created = as_of - ChronoDuration::hours(6);
    let approved_at = as_of - ChronoDuration::hours(4);
    let done_at = as_of - ChronoDuration::hours(2);

    let fake = FakeJira::start().await;
    fake.set_search(
        "",
        vec![Page::ok(search_page(
            vec![
                issue_json(
                    "20001",
                    "CHG-101",
                    "CHG",
                    "Change",
                    "Deploy payment config",
                    "Implemented",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    created,
                    done_at,
                ),
                issue_json(
                    "20002",
                    "IT-201",
                    "IT",
                    "Access Request",
                    "Grant production DB read role",
                    "Access Granted",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    created,
                    done_at,
                ),
            ],
            Some(true),
            None,
        ))],
    );
    fake.set_changelog(
        "CHG-101",
        0,
        vec![Page::ok(changelog_page(
            vec![status_change_entry(
                done_at,
                "Approved",
                "Implemented",
                Some(user_json(REQUESTER_ID, "Alice Chen")),
            )],
            0,
            1,
            Some(true),
        ))],
    );
    fake.set_approvals(
        "CHG-101",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "apr-chg-1",
                "CAB",
                "approved",
                Some(created),
                Some(approved_at),
                vec![approver_entry(APPROVER_ID, "Priya Shah", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );
    fake.set_remote_links(
        "CHG-101",
        vec![Page::ok(json!([remotelink_entry(
            "https://github.com/northwind/infra/pull/701",
            "PR #701"
        )]))],
    );

    fake.set_changelog(
        "IT-201",
        0,
        vec![Page::ok(changelog_page(
            vec![status_change_entry(
                done_at,
                "Approved",
                "Access Granted",
                Some(user_json(REQUESTER_ID, "Alice Chen")),
            )],
            0,
            1,
            Some(true),
        ))],
    );
    fake.set_approvals(
        "IT-201",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "apr-it-1",
                "Access Manager",
                "approved",
                Some(created),
                Some(approved_at),
                vec![approver_entry(APPROVER_ID, "Priya Shah", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );

    let (_dir, path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), CLOUD_ID, path, None, None);
    let settings = RuleSettings {
        change: settings_with(
            Some(vec!["CHG"]),
            Some(vec!["Change"]),
            Some(vec!["Implemented"]),
            Some(30),
        ),
        access: default_access_settings(),
    };

    let collected = observe_all(&config, &settings, super::deadline()).await;
    assert!(fake.only_get_requests());
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.assessment.sampled_tickets, 1);
    assert_eq!(collected.receipt.assessment.tickets[0].key, "CHG-101");
    assert_eq!(fake.hits("remotelink:CHG-101"), 1);
    assert_eq!(
        fake.hits("remotelink:IT-201"),
        0,
        "access-request check must not request /remotelink"
    );

    let access = collected
        .receipt
        .access_requests
        .as_ref()
        .expect("access sub-receipt recorded");
    assert_eq!(access.assessment.outcome, Outcome::Passed);
    assert_eq!(access.assessment.sampled_tickets, 1);
    assert_eq!(access.assessment.approved, 1);
    assert_eq!(access.assessment.tickets[0].key, "IT-201");
    assert_eq!(
        access.assessment.tickets[0].standing,
        TicketStanding::Approved
    );
    assert!(access.assessment.tickets[0].linked_pull_requests.is_empty());
    assert_eq!(
        collected.receipt.replay().unwrap(),
        collected.receipt.assessment
    );
    assert_eq!(access.replay().unwrap(), access.assessment);

    let access_res = rules::access_result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud",
        &access.inputs,
        &access.assessment,
        &collected.access_settings,
        collected.started_at,
    );
    assert_eq!(access_res.collection().rule.id, ACCESS_RULE.id);
    assert!(
        !access_res
            .collection()
            .run
            .requested_scope
            .iter()
            .any(|scope| scope == "remotelink")
    );
    assert_eq!(verify_portable("northwind", &access_res), Outcome::Passed);

    // Configuring ONLY access-request settings (change unset) still verifies connection health.
    let access_only = RuleSettings {
        change: unset_settings(),
        access: default_access_settings(),
    };
    let col_access_only = observe_all(&config, &access_only, super::deadline()).await;
    assert_eq!(col_access_only.health.state, HealthState::Verified);
    assert!(!col_access_only.receipt.inputs.queried);
    assert_eq!(
        col_access_only.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col_access_only.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    let only_access = col_access_only.receipt.access_requests.as_ref().unwrap();
    assert!(only_access.inputs.queried);
    assert_eq!(only_access.assessment.outcome, Outcome::Passed);
    assert!(col_access_only.receipt.replay().is_ok());
}

#[tokio::test]
async fn access_request_post_grant_approval_fails_even_with_emergency_label_and_replay_invariants()
{
    let as_of = Utc::now();
    let created = as_of - ChronoDuration::hours(6);
    let granted_at = as_of - ChronoDuration::hours(4);
    let late_approved_at = as_of - ChronoDuration::hours(2);

    // 1. Even with emergency_label + retrospective_approval_days enabled on change settings, a
    //    labeled access request approved after access was granted MUST fail as ApprovedAfterGrant.
    let fake = FakeJira::start().await;
    fake.set_search(
        "",
        vec![Page::ok(search_page(
            vec![with_issue_labels(
                issue_json(
                    "20010",
                    "IT-210",
                    "IT",
                    "Access Request",
                    "Emergency root SSH access",
                    "Access Granted",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    created,
                    granted_at,
                ),
                vec!["emergency"],
            )],
            Some(true),
            None,
        ))],
    );
    fake.set_changelog(
        "IT-210",
        0,
        vec![Page::ok(changelog_page(
            vec![status_change_entry(
                granted_at,
                "In Progress",
                "Access Granted",
                Some(user_json(REQUESTER_ID, "Alice Chen")),
            )],
            0,
            1,
            Some(true),
        ))],
    );
    fake.set_approvals(
        "IT-210",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "apr-it-210",
                "Access Manager",
                "approved",
                Some(granted_at),
                Some(late_approved_at),
                vec![approver_entry(APPROVER_ID, "Priya Shah", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );

    let (_dir, path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), CLOUD_ID, path, None, None);
    let settings = RuleSettings {
        change: with_emergency_settings(default_settings(), Some("emergency"), Some(7)),
        access: default_access_settings(),
    };
    let collected = observe_all(&config, &settings, super::deadline()).await;
    let access = collected.receipt.access_requests.as_ref().unwrap();
    assert_eq!(access.assessment.outcome, Outcome::Failed);
    assert_eq!(access.assessment.approved, 0);
    assert_eq!(access.assessment.retrospectively_approved, 0);
    assert_eq!(access.assessment.emergency_pending, 0);
    assert_eq!(access.assessment.approved_after_implementation, 0);
    assert_eq!(access.assessment.approved_after_grant, 1);
    assert_eq!(
        access.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterGrant
    );
    assert_eq!(access.assessment.tickets_without_approval, vec!["IT-210"]);
    let access_res = rules::access_result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud",
        &access.inputs,
        &access.assessment,
        &collected.access_settings,
        collected.started_at,
    );
    assert_eq!(verify_portable("northwind", &access_res), Outcome::Failed);

    // 2. Non-service_desk workflow transitions: unset approved_statuses -> SettingNotSet;
    //    overlapping approved_statuses/granted_statuses -> OverlappingSettings; valid workflow
    //    transition passes; reopen without fresh approval fails.
    let sw_ticket = ObservedTicket {
        issue_id: "30001".to_owned(),
        key: "SEC-301".to_owned(),
        project_key: "SEC".to_owned(),
        project_type_key: Some("software".to_owned()),
        issue_type: "Access Request".to_owned(),
        labels: Vec::new(),
        title: "Provision warehouse role".to_owned(),
        current_status: "Access Granted".to_owned(),
        created_at: Some(created),
        updated_at: Some(granted_at),
        requester: Some(rules::Actor {
            account_id: REQUESTER_ID.to_owned(),
            display_name: Some("Alice Chen".to_owned()),
        }),
        changelog: ChangelogFetch::Ok {
            transitions: vec![
                StatusTransition {
                    created_at: created + ChronoDuration::hours(1),
                    from_status: Some("Open".to_owned()),
                    to_status: Some("Approved".to_owned()),
                    author: Some(rules::Actor {
                        account_id: APPROVER_ID.to_owned(),
                        display_name: Some("Priya Shah".to_owned()),
                    }),
                },
                StatusTransition {
                    created_at: granted_at,
                    from_status: Some("Approved".to_owned()),
                    to_status: Some("Access Granted".to_owned()),
                    author: Some(rules::Actor {
                        account_id: REQUESTER_ID.to_owned(),
                        display_name: Some("Alice Chen".to_owned()),
                    }),
                },
            ],
        },
        approvals: ApprovalFetch::NotRequested,
        remote_links: RemoteLinksFetch::NotRequested,
    };
    let sw_inputs = Inputs {
        observed_at: as_of,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: vec![sw_ticket.clone()],
    };
    let sw_unset_approved = access_settings_with(
        Some(vec!["SEC"]),
        Some(vec!["Access Request"]),
        Some(vec!["Access Granted"]),
        Some(30),
    );
    let assess_missing = rules::assess_access(&sw_inputs, &sw_unset_approved);
    assert_eq!(assess_missing.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        assess_missing.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    assert_eq!(
        assess_missing.missing_parameters,
        vec![ACCESS_APPROVED_STATUSES.key]
    );

    let sw_overlap = access_settings_with_approved(
        Some(vec!["SEC"]),
        Some(vec!["Access Request"]),
        Some(vec!["Approved", "Access Granted"]),
        Some(vec!["Access Granted"]),
        Some(30),
    );
    let assess_overlap = rules::assess_access(&sw_inputs, &sw_overlap);
    assert_eq!(assess_overlap.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        assess_overlap.coverage_reasons,
        vec![CoverageReason::OverlappingSettings]
    );
    assert!(assess_overlap.missing_parameters.is_empty());
    let overlap_res = rules::access_result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud",
        &sw_inputs,
        &assess_overlap,
        &sw_overlap,
        created,
    );
    assert_eq!(
        overlap_res.overlapping_settings(),
        &[
            ACCESS_APPROVED_STATUSES.key.to_owned(),
            GRANTED_STATUSES.key.to_owned()
        ]
    );
    assert!(overlap_res.blocking_settings().is_empty());

    let sw_ok = access_settings_with_approved(
        Some(vec!["SEC"]),
        Some(vec!["Access Request"]),
        Some(vec!["Approved"]),
        Some(vec!["Access Granted"]),
        Some(30),
    );
    let sw_receipt = AccessRequestReceipt::new(sw_inputs, &sw_ok);
    assert_eq!(sw_receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(sw_receipt.replay().unwrap(), sw_receipt.assessment);

    // Reopen cycle without fresh approval fails.
    let mut reopened = sw_ticket;
    if let ChangelogFetch::Ok { transitions } = &mut reopened.changelog {
        transitions.push(StatusTransition {
            created_at: granted_at + ChronoDuration::minutes(30),
            from_status: Some("Access Granted".to_owned()),
            to_status: Some("Reopened".to_owned()),
            author: Some(rules::Actor {
                account_id: REQUESTER_ID.to_owned(),
                display_name: Some("Alice Chen".to_owned()),
            }),
        });
        transitions.push(StatusTransition {
            created_at: granted_at + ChronoDuration::hours(1),
            from_status: Some("Reopened".to_owned()),
            to_status: Some("Access Granted".to_owned()),
            author: Some(rules::Actor {
                account_id: REQUESTER_ID.to_owned(),
                display_name: Some("Alice Chen".to_owned()),
            }),
        });
    }
    let reopened_inputs = Inputs {
        observed_at: as_of,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: vec![reopened],
    };
    let reopened_assess = rules::assess_access(&reopened_inputs, &sw_ok);
    assert_eq!(reopened_assess.outcome, Outcome::Failed);
    assert_eq!(
        reopened_assess.tickets[0].standing,
        TicketStanding::Unapproved
    );

    // Zero granted access tickets stay InsufficientEvidence.
    let empty_inputs = Inputs {
        observed_at: as_of,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: Vec::new(),
    };
    assert_eq!(
        rules::assess_access(&empty_inputs, &sw_ok).outcome,
        Outcome::InsufficientEvidence
    );

    // 3. Historical pre-IAN-594 Receipt JSON (no accessRequests field) deserializes and replays.
    let legacy_receipt = Receipt::new(empty_inputs.clone(), &unset_settings());
    let mut legacy_json = serde_json::to_value(&legacy_receipt).unwrap();
    assert!(legacy_json.get("accessRequests").is_none());
    legacy_json
        .as_object_mut()
        .unwrap()
        .remove("accessRequests");
    let decoded_legacy: Receipt = serde_json::from_value(legacy_json).unwrap();
    assert!(decoded_legacy.access_requests.is_none());
    assert!(decoded_legacy.replay().is_ok());

    // Tampering with Receipt.access_requests fails Receipt::replay().
    let mut tampered = collected.receipt.clone();
    tampered
        .access_requests
        .as_mut()
        .unwrap()
        .assessment
        .outcome = Outcome::Passed;
    assert_eq!(tampered.replay(), Err(ReplayError::Diverged));

    // 4. AccessJudgedInputs rejects inconsistent sums & overflow, and AccessParameters::covers
    //    enforces project/type/granted_statuses/lookback_days coverage.
    let bad_access_judged = AccessJudgedInputs {
        judged: true,
        sampled_tickets: 1,
        approved: 1,
        self_approved: 1,
        unapproved: 0,
        approved_after_grant: 0,
        undecided: 0,
        jsm_approval_tickets: 1,
        workflow_transition_tickets: 0,
    };
    assert!(!bad_access_judged.consistent());
    assert_eq!(
        bad_access_judged.outcome(&AccessParameters::from_settings(&sw_ok)),
        None
    );
    let stored = AccessParameters::from_settings(&sw_ok);
    let narrower = AccessParameters::from_settings(&access_settings_with_approved(
        Some(vec!["SEC"]),
        Some(vec!["Access Request"]),
        Some(vec!["Approved"]),
        Some(vec!["Access Granted"]),
        Some(14),
    ));
    let wider_project = AccessParameters::from_settings(&access_settings_with_approved(
        Some(vec!["SEC", "IT"]),
        Some(vec!["Access Request"]),
        Some(vec!["Approved"]),
        Some(vec!["Access Granted"]),
        Some(30),
    ));
    let wider_granted = AccessParameters::from_settings(&access_settings_with_approved(
        Some(vec!["SEC"]),
        Some(vec!["Access Request"]),
        Some(vec!["Approved"]),
        Some(vec!["Access Granted", "Done"]),
        Some(30),
    ));
    let unset_access = AccessParameters::from_settings(&unset_access_settings());
    assert!(stored.covers(&narrower));
    assert!(!stored.covers(&wider_project));
    assert!(!stored.covers(&wider_granted));
    assert!(!stored.covers(&unset_access));
    assert_eq!(ACCESS_PARAMETERS.rule_id, ACCESS_RULE.id);
}

#[test]
fn v1_overlapping_settings_receipt_replay_accepts_legacy_setting_not_set_and_rejects_v2_overlap() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let empty_inputs = Inputs {
        observed_at,
        queried: false,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: Vec::new(),
    };

    // 1. Historical @1 receipt with overlapping statuses alone stored CoverageReason::SettingNotSet
    //    and empty missing_parameters -> replay() succeeds cleanly.
    let overlap_only_settings = settings_with_approved(
        Some(vec!["ENG"]),
        Some(vec!["Change"]),
        Some(vec!["Approved", "Done"]),
        Some(vec!["Done"]),
        Some(30),
    );
    let v1_overlap_only = Receipt {
        schema_version: SCHEMA_VERSION,
        rule_id: rules::RULE_ID.to_owned(),
        rule_version: RULE_VERSION_V1.to_owned(),
        collector_version: rules::COLLECTOR_VERSION.to_owned(),
        observed_at,
        parameters: Parameters::from_settings(&overlap_only_settings).normalized(),
        inputs: empty_inputs.clone(),
        assessment: rules::Assessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: CoverageState::Unknown,
            coverage_reasons: vec![CoverageReason::SettingNotSet],
            missing_parameters: Vec::new(),
            sampled_tickets: 0,
            approved: 0,
            retrospectively_approved: 0,
            self_approved: 0,
            unapproved: 0,
            approved_after_implementation: 0,
            approved_after_grant: 0,
            emergency_pending: 0,
            undecided: 0,
            issue_linking_disabled: false,
            tickets: Vec::new(),
            tickets_without_approval: Vec::new(),
            tickets_retrospectively_approved: Vec::new(),
        },
        access_requests: None,
    };
    assert_eq!(
        v1_overlap_only.replay().unwrap(),
        v1_overlap_only.assessment
    );

    // Tampered @1 receipt storing OverlappingSettings is rejected as Diverged.
    let mut tampered_v1 = v1_overlap_only.clone();
    tampered_v1.assessment.coverage_reasons = vec![CoverageReason::OverlappingSettings];
    assert_eq!(tampered_v1.replay(), Err(ReplayError::Diverged));

    // 2. Historical @1 receipt with BOTH missing parameters AND overlapping statuses stored
    //    only CoverageReason::SettingNotSet with the missing parameter keys -> replay() succeeds.
    let missing_and_overlap_settings = settings_with_approved(
        None,
        Some(vec!["Change"]),
        Some(vec!["Done"]),
        Some(vec!["Done"]),
        Some(30),
    );
    let v1_missing_and_overlap = Receipt {
        schema_version: SCHEMA_VERSION,
        rule_id: rules::RULE_ID.to_owned(),
        rule_version: RULE_VERSION_V1.to_owned(),
        collector_version: rules::COLLECTOR_VERSION.to_owned(),
        observed_at,
        parameters: Parameters::from_settings(&missing_and_overlap_settings).normalized(),
        inputs: empty_inputs.clone(),
        assessment: rules::Assessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: CoverageState::Unknown,
            coverage_reasons: vec![CoverageReason::SettingNotSet],
            missing_parameters: vec![rules::PROJECT_KEYS.key.to_owned()],
            sampled_tickets: 0,
            approved: 0,
            retrospectively_approved: 0,
            self_approved: 0,
            unapproved: 0,
            approved_after_implementation: 0,
            approved_after_grant: 0,
            emergency_pending: 0,
            undecided: 0,
            issue_linking_disabled: false,
            tickets: Vec::new(),
            tickets_without_approval: Vec::new(),
            tickets_retrospectively_approved: Vec::new(),
        },
        access_requests: None,
    };
    assert_eq!(
        v1_missing_and_overlap.replay().unwrap(),
        v1_missing_and_overlap.assessment
    );
    let v1_replayed_with = v1_overlap_only
        .replay_with_settings(&missing_and_overlap_settings)
        .unwrap();
    assert_eq!(
        v1_replayed_with.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    assert_eq!(
        v1_replayed_with.missing_parameters,
        vec![rules::PROJECT_KEYS.key.to_owned()]
    );

    // 3. @2 receipts continue to emit CoverageReason::OverlappingSettings (and reject legacy
    //    SettingNotSet-only overlap payloads).
    let v2_overlap = Receipt::new(empty_inputs.clone(), &overlap_only_settings);
    assert_eq!(
        v2_overlap.assessment.coverage_reasons,
        vec![CoverageReason::OverlappingSettings]
    );
    assert!(v2_overlap.assessment.missing_parameters.is_empty());
    assert_eq!(v2_overlap.replay().unwrap(), v2_overlap.assessment);
    let mut tampered_v2 = v2_overlap;
    tampered_v2.assessment.coverage_reasons = vec![CoverageReason::SettingNotSet];
    assert_eq!(tampered_v2.replay(), Err(ReplayError::Diverged));

    let v2_both = Receipt::new(empty_inputs, &missing_and_overlap_settings);
    assert!(
        v2_both
            .assessment
            .coverage_reasons
            .contains(&CoverageReason::OverlappingSettings)
    );
    assert!(
        v2_both
            .assessment
            .coverage_reasons
            .contains(&CoverageReason::SettingNotSet)
    );
    assert_eq!(v2_both.replay().unwrap(), v2_both.assessment);
}

#[test]
fn emergency_retrospective_days_exceeding_lookback_jsm_and_software_matrix() {
    let t0 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
    let alice = rules::Actor {
        account_id: REQUESTER_ID.to_owned(),
        display_name: Some("Alice Chen".to_owned()),
    };
    let priya = rules::Actor {
        account_id: APPROVER_ID.to_owned(),
        display_name: Some("Priya Shah".to_owned()),
    };
    let priya_apr = approver(APPROVER_ID, "Priya Shah", ApprovalDecision::Approved);
    let alice_apr = approver(REQUESTER_ID, "Alice Chen", ApprovalDecision::Approved);

    for (lookback_days, retro_days) in [(7u16, 7u16), (1u16, 3u16)] {
        let deadline = t0 + ChronoDuration::days(i64::from(retro_days));
        let jsm_settings = with_emergency_settings(
            settings_with(
                Some(vec!["CHG"]),
                Some(vec!["Change"]),
                Some(vec!["Done"]),
                Some(lookback_days),
            ),
            Some("emergency"),
            Some(retro_days),
        );
        let sw_settings = with_emergency_settings(
            settings_with_approved(
                Some(vec!["ENG"]),
                Some(vec!["Change"]),
                Some(vec!["Approved"]),
                Some(vec!["Done"]),
                Some(lookback_days),
            ),
            Some("emergency"),
            Some(retro_days),
        );

        let make_jsm_ticket =
            |id: &str,
             key: &str,
             labels: Vec<&str>,
             impl_at: chrono::DateTime<Utc>,
             records: Vec<ApprovalRecord>| ObservedTicket {
                issue_id: id.to_owned(),
                key: key.to_owned(),
                project_key: "CHG".to_owned(),
                project_type_key: Some("service_desk".to_owned()),
                issue_type: "Change".to_owned(),
                labels: labels.into_iter().map(str::to_owned).collect(),
                title: format!("Ticket {key}"),
                current_status: "Done".to_owned(),
                created_at: Some(impl_at - ChronoDuration::hours(2)),
                updated_at: Some(impl_at),
                requester: Some(alice.clone()),
                changelog: ChangelogFetch::Ok {
                    transitions: vec![StatusTransition {
                        created_at: impl_at,
                        from_status: Some("In Progress".to_owned()),
                        to_status: Some("Done".to_owned()),
                        author: Some(alice.clone()),
                    }],
                },
                approvals: ApprovalFetch::Ok { records },
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            };

        let make_sw_ticket =
            |id: &str,
             key: &str,
             labels: Vec<&str>,
             impl_at: chrono::DateTime<Utc>,
             extra_transitions: Vec<StatusTransition>| ObservedTicket {
                issue_id: id.to_owned(),
                key: key.to_owned(),
                project_key: "ENG".to_owned(),
                project_type_key: Some("software".to_owned()),
                issue_type: "Change".to_owned(),
                labels: labels.into_iter().map(str::to_owned).collect(),
                title: format!("Ticket {key}"),
                current_status: "Done".to_owned(),
                created_at: Some(impl_at - ChronoDuration::hours(2)),
                updated_at: Some(impl_at),
                requester: Some(alice.clone()),
                changelog: ChangelogFetch::Ok {
                    transitions: std::iter::once(StatusTransition {
                        created_at: impl_at,
                        from_status: Some("In Progress".to_owned()),
                        to_status: Some("Done".to_owned()),
                        author: Some(alice.clone()),
                    })
                    .chain(extra_transitions)
                    .collect(),
                },
                approvals: ApprovalFetch::NotRequested,
                remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
            };

        // 1. At obs == T0 + R: unapproved emergency ticket is still EmergencyApprovalPending.
        let jsm_at_deadline = Receipt::new(
            Inputs {
                observed_at: deadline,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![make_jsm_ticket(
                    "1",
                    "CHG-1",
                    vec!["emergency"],
                    t0,
                    Vec::new(),
                )],
            },
            &jsm_settings,
        );
        assert_eq!(
            jsm_at_deadline.assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            jsm_at_deadline.assessment.tickets[0].standing,
            TicketStanding::EmergencyApprovalPending
        );
        assert_eq!(
            jsm_at_deadline.replay().unwrap(),
            jsm_at_deadline.assessment
        );

        let sw_at_deadline = Receipt::new(
            Inputs {
                observed_at: deadline,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![make_sw_ticket(
                    "1",
                    "ENG-1",
                    vec!["emergency"],
                    t0,
                    Vec::new(),
                )],
            },
            &sw_settings,
        );
        assert_eq!(
            sw_at_deadline.assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            sw_at_deadline.assessment.tickets[0].standing,
            TicketStanding::EmergencyApprovalPending
        );
        assert_eq!(sw_at_deadline.replay().unwrap(), sw_at_deadline.assessment);

        // 2. At obs == T0 + R + 1s (so T0 < obs - L!): unapproved emergency ticket MUST stay
        //    sampled and FAIL alongside a passing standard ticket (never silently flip to Passed).
        let obs_expired = deadline + ChronoDuration::seconds(1);
        let jsm_expired = Receipt::new(
            Inputs {
                observed_at: obs_expired,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![
                    make_jsm_ticket("1", "CHG-1", vec!["emergency"], t0, Vec::new()),
                    make_jsm_ticket(
                        "2",
                        "CHG-2",
                        vec!["standard"],
                        obs_expired - ChronoDuration::hours(2),
                        vec![approval_rec(
                            "apr-pass",
                            Some("CAB"),
                            ApprovalDecision::Approved,
                            Some(obs_expired - ChronoDuration::hours(4)),
                            Some(obs_expired - ChronoDuration::hours(3)),
                            vec![priya_apr.clone()],
                        )],
                    ),
                ],
            },
            &jsm_settings,
        );
        assert_eq!(
            jsm_expired.assessment.outcome,
            Outcome::Failed,
            "JSM unapproved emergency ticket must fail at T0 + R + 1s for L={lookback_days}, R={retro_days}"
        );
        assert_eq!(jsm_expired.assessment.sampled_tickets, 2);
        assert_eq!(jsm_expired.assessment.unapproved, 1);
        assert_eq!(jsm_expired.assessment.approved, 1);
        assert_eq!(
            jsm_expired.assessment.tickets[0].standing,
            TicketStanding::Unapproved
        );
        assert_eq!(jsm_expired.replay().unwrap(), jsm_expired.assessment);

        let sw_expired = Receipt::new(
            Inputs {
                observed_at: obs_expired,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![
                    make_sw_ticket("1", "ENG-1", vec!["emergency"], t0, Vec::new()),
                    make_sw_ticket(
                        "2",
                        "ENG-2",
                        vec!["standard"],
                        obs_expired - ChronoDuration::hours(2),
                        vec![StatusTransition {
                            created_at: obs_expired - ChronoDuration::hours(3),
                            from_status: Some("In Review".to_owned()),
                            to_status: Some("Approved".to_owned()),
                            author: Some(priya.clone()),
                        }],
                    ),
                ],
            },
            &sw_settings,
        );
        assert_eq!(
            sw_expired.assessment.outcome,
            Outcome::Failed,
            "Software unapproved emergency ticket must fail at T0 + R + 1s for L={lookback_days}, R={retro_days}"
        );
        assert_eq!(sw_expired.assessment.sampled_tickets, 2);
        assert_eq!(sw_expired.assessment.unapproved, 1);
        assert_eq!(sw_expired.assessment.approved, 1);
        assert_eq!(
            sw_expired.assessment.tickets[0].standing,
            TicketStanding::Unapproved
        );
        assert_eq!(sw_expired.replay().unwrap(), sw_expired.assessment);

        // 3. Self-approved and late-approved emergency tickets in [obs - (L + R), obs - L) stay
        //    retained and fail; tickets strictly older than obs - (L + R) are excluded.
        let jsm_self_expired = Receipt::new(
            Inputs {
                observed_at: obs_expired,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![make_jsm_ticket(
                    "3",
                    "CHG-3",
                    vec!["emergency"],
                    t0,
                    vec![approval_rec(
                        "apr-self",
                        Some("CAB"),
                        ApprovalDecision::Approved,
                        Some(t0),
                        Some(t0 + ChronoDuration::hours(1)),
                        vec![alice_apr.clone()],
                    )],
                )],
            },
            &jsm_settings,
        );
        assert_eq!(jsm_self_expired.assessment.outcome, Outcome::Failed);
        assert_eq!(
            jsm_self_expired.assessment.tickets[0].standing,
            TicketStanding::SelfApproved
        );

        let jsm_late_expired = Receipt::new(
            Inputs {
                observed_at: obs_expired + ChronoDuration::seconds(1),
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![make_jsm_ticket(
                    "3b",
                    "CHG-3B",
                    vec!["emergency"],
                    t0,
                    vec![approval_rec(
                        "apr-late",
                        Some("CAB"),
                        ApprovalDecision::Approved,
                        Some(t0),
                        Some(deadline + ChronoDuration::seconds(1)),
                        vec![priya_apr.clone()],
                    )],
                )],
            },
            &jsm_settings,
        );
        assert_eq!(jsm_late_expired.assessment.outcome, Outcome::Failed);
        assert_eq!(
            jsm_late_expired.assessment.tickets[0].standing,
            TicketStanding::ApprovedAfterImplementation
        );

        let obs_beyond_l_plus_r =
            deadline + ChronoDuration::days(i64::from(lookback_days)) + ChronoDuration::seconds(1);
        let jsm_too_old = Receipt::new(
            Inputs {
                observed_at: obs_beyond_l_plus_r,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![make_jsm_ticket(
                    "4",
                    "CHG-4",
                    vec!["emergency"],
                    t0,
                    Vec::new(),
                )],
            },
            &jsm_settings,
        );
        assert_eq!(jsm_too_old.assessment.sampled_tickets, 0);
        assert_eq!(
            jsm_too_old.assessment.outcome,
            Outcome::InsufficientEvidence
        );

        // 4. Old pre-approved emergency ticket in [obs - (L + R), obs - L) with zero in-window
        //    tickets is DROPPED (must not inflate sampled_tickets or turn an empty window Passed).
        let standard_window_start = obs_expired - ChronoDuration::days(i64::from(lookback_days));
        let pre_window_impl = standard_window_start - ChronoDuration::hours(12);
        let jsm_old_pre_approved = Receipt::new(
            Inputs {
                observed_at: obs_expired,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![make_jsm_ticket(
                    "5",
                    "CHG-5",
                    vec!["emergency"],
                    pre_window_impl,
                    vec![approval_rec(
                        "apr-pre",
                        Some("CAB"),
                        ApprovalDecision::Approved,
                        Some(pre_window_impl - ChronoDuration::hours(2)),
                        Some(pre_window_impl - ChronoDuration::hours(1)),
                        vec![priya_apr.clone()],
                    )],
                )],
            },
            &jsm_settings,
        );
        assert_eq!(jsm_old_pre_approved.assessment.sampled_tickets, 0);
        assert_eq!(
            jsm_old_pre_approved.assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            jsm_old_pre_approved.replay().unwrap(),
            jsm_old_pre_approved.assessment
        );

        let sw_old_pre_approved = Receipt::new(
            Inputs {
                observed_at: obs_expired,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![make_sw_ticket(
                    "5",
                    "ENG-5",
                    vec!["emergency"],
                    pre_window_impl,
                    vec![StatusTransition {
                        created_at: pre_window_impl - ChronoDuration::hours(1),
                        from_status: Some("In Review".to_owned()),
                        to_status: Some("Approved".to_owned()),
                        author: Some(priya.clone()),
                    }],
                )],
            },
            &sw_settings,
        );
        assert_eq!(sw_old_pre_approved.assessment.sampled_tickets, 0);
        assert_eq!(
            sw_old_pre_approved.assessment.outcome,
            Outcome::InsufficientEvidence
        );

        // 5. Old emergency ticket retrospectively approved BEFORE standard_window_start is also
        //    dropped, whereas one retrospectively approved INSIDE standard_window_start stays
        //    retained and passes.
        let jsm_old_retro_before = Receipt::new(
            Inputs {
                observed_at: obs_expired,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![make_jsm_ticket(
                    "6",
                    "CHG-6",
                    vec!["emergency"],
                    pre_window_impl,
                    vec![approval_rec(
                        "apr-retro-old",
                        Some("CAB"),
                        ApprovalDecision::Approved,
                        Some(pre_window_impl),
                        Some(pre_window_impl + ChronoDuration::hours(2)),
                        vec![priya_apr.clone()],
                    )],
                )],
            },
            &jsm_settings,
        );
        assert_eq!(jsm_old_retro_before.assessment.sampled_tickets, 0);
        assert_eq!(
            jsm_old_retro_before.assessment.outcome,
            Outcome::InsufficientEvidence
        );

        let in_window_retro_at = standard_window_start + ChronoDuration::hours(1);
        let jsm_old_retro_in_window = Receipt::new(
            Inputs {
                observed_at: obs_expired,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![make_jsm_ticket(
                    "7",
                    "CHG-7",
                    vec!["emergency"],
                    pre_window_impl,
                    vec![approval_rec(
                        "apr-retro-in",
                        Some("CAB"),
                        ApprovalDecision::Approved,
                        Some(pre_window_impl),
                        Some(in_window_retro_at),
                        vec![priya_apr.clone()],
                    )],
                )],
            },
            &jsm_settings,
        );
        assert_eq!(jsm_old_retro_in_window.assessment.sampled_tickets, 1);
        assert_eq!(jsm_old_retro_in_window.assessment.outcome, Outcome::Passed);
        assert_eq!(
            jsm_old_retro_in_window.assessment.tickets[0].standing,
            TicketStanding::RetrospectivelyApproved
        );

        // 6. Non-emergency ticket implemented strictly before standard_window_start stays unsampled.
        let non_emg_out = Receipt::new(
            Inputs {
                observed_at: obs_expired,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![make_jsm_ticket(
                    "8",
                    "CHG-8",
                    vec!["standard"],
                    standard_window_start - ChronoDuration::seconds(1),
                    Vec::new(),
                )],
            },
            &jsm_settings,
        );
        assert_eq!(non_emg_out.assessment.sampled_tickets, 0);
        assert_eq!(
            non_emg_out.assessment.outcome,
            Outcome::InsufficientEvidence
        );
    }

    // 7. Parameters::covers enforces effective collection window and emergency_label parity.
    let base_7 = Parameters::from_settings(&settings_with(
        Some(vec!["CHG"]),
        Some(vec!["Change"]),
        Some(vec!["Done"]),
        Some(7),
    ));
    let base_14 = Parameters::from_settings(&settings_with(
        Some(vec!["CHG"]),
        Some(vec!["Change"]),
        Some(vec!["Done"]),
        Some(14),
    ));
    let emg_7_7 = Parameters::from_settings(&with_emergency_settings(
        settings_with(
            Some(vec!["CHG"]),
            Some(vec!["Change"]),
            Some(vec!["Done"]),
            Some(7),
        ),
        Some("emergency"),
        Some(7),
    ));
    let emg_sev1_7_7 = Parameters::from_settings(&with_emergency_settings(
        settings_with(
            Some(vec!["CHG"]),
            Some(vec!["Change"]),
            Some(vec!["Done"]),
            Some(7),
        ),
        Some("sev1"),
        Some(7),
    ));
    let emg_upper_7_5 = Parameters::from_settings(&with_emergency_settings(
        settings_with(
            Some(vec!["CHG"]),
            Some(vec!["Change"]),
            Some(vec!["Done"]),
            Some(7),
        ),
        Some("EMERGENCY"),
        Some(5),
    ));
    let base_10 = Parameters::from_settings(&settings_with(
        Some(vec!["CHG"]),
        Some(vec!["Change"]),
        Some(vec!["Done"]),
        Some(10),
    ));

    assert_eq!(base_7.effective_collection_days(), Some(7));
    assert_eq!(emg_7_7.effective_collection_days(), Some(14));
    assert!(!base_7.covers(&emg_7_7));
    assert!(base_14.covers(&emg_7_7));
    assert!(
        !emg_sev1_7_7.covers(&emg_7_7),
        "changing emergency_label must invalidate coverage when req_effective > stored_days"
    );
    assert!(emg_7_7.covers(&emg_upper_7_5));
    assert!(!emg_7_7.covers(&base_10));
}

#[tokio::test]
async fn emergency_retrospective_days_exceeding_lookback_live_observe_widens_jql_and_skips_old_non_emergency()
 {
    let now = Utc::now();
    let pass_impl = now - ChronoDuration::hours(2);
    let emg_impl = now - ChronoDuration::days(8);
    let old_non_emg_impl = now - ChronoDuration::days(10);

    let fake = FakeJira::start().await;
    fake.set_search(
        "",
        vec![Page::ok(search_page(
            vec![
                // Standard in-window passing ticket
                issue_json(
                    "901",
                    "CHG-901",
                    "CHG",
                    "Change",
                    "In-window approved ticket",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    pass_impl - ChronoDuration::hours(4),
                    pass_impl,
                ),
                // Expired unapproved emergency ticket in [now - 14d, now - 7d)
                with_issue_labels(
                    issue_json(
                        "902",
                        "CHG-902",
                        "CHG",
                        "Change",
                        "Expired emergency change",
                        "Done",
                        Some(user_json(REQUESTER_ID, "Alice Chen")),
                        Some(user_json(REQUESTER_ID, "Alice Chen")),
                        emg_impl - ChronoDuration::hours(2),
                        emg_impl,
                    ),
                    vec!["Emergency"],
                ),
                // Out-of-window non-emergency ticket whose updated_at < now - 8d: neither
                // /changelog nor /approval is configured on FakeJira (404 if requested!).
                issue_json(
                    "903",
                    "CHG-903",
                    "CHG",
                    "Change",
                    "Old non-emergency ticket",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    old_non_emg_impl - ChronoDuration::hours(2),
                    old_non_emg_impl,
                ),
                // Non-emergency ticket commented recently (updated_at = now - 1h) but implemented
                // 10 days ago: /changelog is read, /approval & /remotelink MUST NOT be called!
                issue_json(
                    "904",
                    "CHG-904",
                    "CHG",
                    "Change",
                    "Old non-emergency ticket with recent comment",
                    "Done",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    old_non_emg_impl - ChronoDuration::hours(2),
                    now - ChronoDuration::hours(1),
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
            vec![status_change_entry(
                pass_impl,
                "Approved",
                "Done",
                Some(user_json(REQUESTER_ID, "Alice Chen")),
            )],
            0,
            1,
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
                Some(pass_impl - ChronoDuration::hours(3)),
                Some(pass_impl - ChronoDuration::hours(1)),
                vec![approver_entry(APPROVER_ID, "Priya Shah", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );
    fake.set_remote_links("CHG-901", vec![Page::ok(json!([]))]);

    fake.set_changelog(
        "CHG-902",
        0,
        vec![Page::ok(changelog_page(
            vec![status_change_entry(
                emg_impl,
                "In Progress",
                "Done",
                Some(user_json(REQUESTER_ID, "Alice Chen")),
            )],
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
    fake.set_remote_links("CHG-902", vec![Page::ok(json!([]))]);

    fake.set_changelog(
        "CHG-904",
        0,
        vec![Page::ok(changelog_page(
            vec![status_change_entry(
                old_non_emg_impl,
                "In Progress",
                "Done",
                Some(user_json(REQUESTER_ID, "Alice Chen")),
            )],
            0,
            1,
            Some(true),
        ))],
    );

    let (_dir, path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), CLOUD_ID, path, None, None);
    let emg_settings = with_emergency_settings(
        settings_with(
            Some(vec!["CHG"]),
            Some(vec!["Change"]),
            Some(vec!["Done"]),
            Some(7),
        ),
        Some("emergency"),
        Some(7),
    );
    let collected = observe(&config, &emg_settings, super::deadline()).await;

    let queries = fake.search_queries();
    assert!(
        queries[0]
            .get("jql")
            .is_some_and(|jql| jql.contains("updated >= -15d")),
        "expected widened JQL updated >= -15d, got {queries:?}"
    );
    assert_eq!(fake.hits("changelog:CHG-903:0"), 0);
    assert_eq!(fake.hits("approval:CHG-903:0"), 0);
    assert_eq!(fake.hits("changelog:CHG-904:0"), 1);
    assert_eq!(fake.hits("approval:CHG-904:0"), 0);
    assert_eq!(fake.hits("remotelink:CHG-904"), 0);
    assert_eq!(fake.hits("approval:CHG-902:0"), 1);

    assert_eq!(collected.failure, None);
    assert_eq!(
        collected.health.state,
        HealthState::Verified,
        "out-of-window non-emergency tickets must not trigger 404 fetches or degrade health"
    );
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(collected.receipt.assessment.sampled_tickets, 2);
    assert_eq!(collected.receipt.assessment.approved, 1);
    assert_eq!(collected.receipt.assessment.unapproved, 1);
    assert_eq!(
        collected.receipt.assessment.tickets_without_approval,
        vec!["CHG-902".to_owned()]
    );
    assert_eq!(
        collected.receipt.replay().unwrap(),
        collected.receipt.assessment
    );
    let res = rules::result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud",
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &emg_settings,
        collected.started_at,
    );
    assert_eq!(verify_portable("northwind", &res), Outcome::Failed);
}

#[test]
fn reopened_emergency_superseded_cycle_fails_immediately_for_jsm_and_software() {
    let day0 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
    let day1 = day0 + ChronoDuration::days(1);
    let day2 = day0 + ChronoDuration::days(2);
    let day3 = day0 + ChronoDuration::days(3);
    let day4 = day0 + ChronoDuration::days(4);

    let alice = rules::Actor {
        account_id: REQUESTER_ID.to_owned(),
        display_name: Some("Alice Chen".to_owned()),
    };
    let priya = rules::Actor {
        account_id: APPROVER_ID.to_owned(),
        display_name: Some("Priya Shah".to_owned()),
    };
    let priya_apr = approver(APPROVER_ID, "Priya Shah", ApprovalDecision::Approved);
    let priya_dec = approver(APPROVER_ID, "Priya Shah", ApprovalDecision::Declined);

    let jsm_settings = with_emergency_settings(default_settings(), Some("emergency"), Some(7));
    let sw_settings = with_emergency_settings(
        settings_with_approved(
            Some(vec!["ENG"]),
            Some(vec!["Change"]),
            Some(vec!["Approved"]),
            Some(vec!["Done"]),
            Some(30),
        ),
        Some("emergency"),
        Some(7),
    );

    let reopen_transitions = vec![
        StatusTransition {
            created_at: day0,
            from_status: Some("In Progress".to_owned()),
            to_status: Some("Done".to_owned()),
            author: Some(alice.clone()),
        },
        StatusTransition {
            created_at: day1,
            from_status: Some("Done".to_owned()),
            to_status: Some("In Progress".to_owned()),
            author: Some(alice.clone()),
        },
        StatusTransition {
            created_at: day2,
            from_status: Some("In Progress".to_owned()),
            to_status: Some("Done".to_owned()),
            author: Some(alice.clone()),
        },
    ];

    let eval_jsm = |observed_at: chrono::DateTime<Utc>, records: Vec<ApprovalRecord>| {
        let receipt = Receipt::new(
            Inputs {
                observed_at,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![ObservedTicket {
                    issue_id: "301".to_owned(),
                    key: "CHG-301".to_owned(),
                    project_key: "CHG".to_owned(),
                    project_type_key: Some("service_desk".to_owned()),
                    issue_type: "Change".to_owned(),
                    labels: vec!["emergency".to_owned()],
                    title: "Reopened emergency JSM change".to_owned(),
                    current_status: "Done".to_owned(),
                    created_at: Some(day0 - ChronoDuration::hours(2)),
                    updated_at: Some(observed_at),
                    requester: Some(alice.clone()),
                    changelog: ChangelogFetch::Ok {
                        transitions: reopen_transitions.clone(),
                    },
                    approvals: ApprovalFetch::Ok { records },
                    remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
                }],
            },
            &jsm_settings,
        );
        assert_eq!(receipt.replay().unwrap(), receipt.assessment);
        receipt
    };

    // 1. JSM: Cycle 1 unapproved on Day 0, reopened Day 1, Cycle 2 re-implemented Day 2 and
    //    approved Day 3 -> fails immediately on Day 4 AND at degenerate boundary Day 2.
    let cycle2_approval = approval_rec(
        "apr-c2",
        Some("CAB"),
        ApprovalDecision::Approved,
        Some(day1 + ChronoDuration::hours(12)),
        Some(day3),
        vec![priya_apr.clone()],
    );
    let jsm_day4 = eval_jsm(day4, vec![cycle2_approval.clone()]);
    assert_eq!(jsm_day4.assessment.outcome, Outcome::Failed);
    assert_eq!(
        jsm_day4.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert!(
        jsm_day4.assessment.tickets[0]
            .reason
            .contains("re-implemented"),
        "expected re-implementation reason, got: {}",
        jsm_day4.assessment.tickets[0].reason
    );

    let jsm_day2_boundary = eval_jsm(day2, Vec::new());
    assert_eq!(jsm_day2_boundary.assessment.outcome, Outcome::Failed);
    assert_eq!(
        jsm_day2_boundary.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );

    // 2. JSM standalone late approval created Day 0, completed Day 3 (> next_impl=Day 2, <= Day 7):
    //    fails ApprovedAfterImplementation with re-implementation wording (latest_late branch).
    let jsm_late_standalone = eval_jsm(
        day4,
        vec![approval_rec(
            "apr-late-1",
            Some("CAB"),
            ApprovalDecision::Approved,
            Some(day0),
            Some(day3),
            vec![priya_apr.clone()],
        )],
    );
    assert_eq!(jsm_late_standalone.assessment.outcome, Outcome::Failed);
    assert_eq!(
        jsm_late_standalone.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );
    assert!(
        jsm_late_standalone.assessment.tickets[0]
            .reason
            .contains("re-implemented"),
        "expected re-implementation wording, got: {}",
        jsm_late_standalone.assessment.tickets[0].reason
    );
    assert!(
        !jsm_late_standalone.assessment.tickets[0]
            .reason
            .contains("only after the retrospective approval deadline"),
        "must not blame deadline when completed before deadline: {}",
        jsm_late_standalone.assessment.tickets[0].reason
    );

    // 3. JSM late approval created Day 0, completed Day 3 superseding an earlier declined record
    //    (late_supersedes_all_declines branch): fails ApprovedAfterImplementation with
    //    re-implementation wording.
    let jsm_late_over_decline = eval_jsm(
        day4,
        vec![
            approval_rec(
                "apr-dec-1",
                Some("CAB"),
                ApprovalDecision::Declined,
                Some(day0),
                Some(day0 + ChronoDuration::hours(6)),
                vec![priya_dec],
            ),
            approval_rec(
                "apr-late-2",
                Some("CAB"),
                ApprovalDecision::Approved,
                Some(day0),
                Some(day3),
                vec![priya_apr],
            ),
            cycle2_approval,
        ],
    );
    assert_eq!(jsm_late_over_decline.assessment.outcome, Outcome::Failed);
    assert_eq!(
        jsm_late_over_decline.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );
    assert!(
        jsm_late_over_decline.assessment.tickets[0]
            .reason
            .contains("re-implemented"),
        "expected re-implementation wording, got: {}",
        jsm_late_over_decline.assessment.tickets[0].reason
    );
    assert!(
        !jsm_late_over_decline.assessment.tickets[0]
            .reason
            .contains("only after the retrospective approval deadline"),
        "must not blame deadline when completed before deadline: {}",
        jsm_late_over_decline.assessment.tickets[0].reason
    );

    // 4. Jira Software workflow: Cycle 1 unapproved Day 0, reopened Day 1, Cycle 2 re-implemented
    //    Day 2, approved Day 3 -> fails immediately on Day 4 AND at degenerate boundary Day 2.
    let eval_sw = |observed_at: chrono::DateTime<Utc>, extra: Vec<StatusTransition>| {
        let mut transitions = reopen_transitions.clone();
        transitions.extend(extra);
        let receipt = Receipt::new(
            Inputs {
                observed_at,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![ObservedTicket {
                    issue_id: "302".to_owned(),
                    key: "ENG-302".to_owned(),
                    project_key: "ENG".to_owned(),
                    project_type_key: Some("software".to_owned()),
                    issue_type: "Change".to_owned(),
                    labels: vec!["emergency".to_owned()],
                    title: "Reopened emergency Software change".to_owned(),
                    current_status: "Done".to_owned(),
                    created_at: Some(day0 - ChronoDuration::hours(2)),
                    updated_at: Some(observed_at),
                    requester: Some(alice.clone()),
                    changelog: ChangelogFetch::Ok { transitions },
                    approvals: ApprovalFetch::NotRequested,
                    remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
                }],
            },
            &sw_settings,
        );
        assert_eq!(receipt.replay().unwrap(), receipt.assessment);
        receipt
    };

    let sw_day4 = eval_sw(
        day4,
        vec![StatusTransition {
            created_at: day3,
            from_status: Some("Done".to_owned()),
            to_status: Some("Approved".to_owned()),
            author: Some(priya),
        }],
    );
    assert_eq!(sw_day4.assessment.outcome, Outcome::Failed);
    assert_eq!(
        sw_day4.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert!(
        sw_day4.assessment.tickets[0]
            .reason
            .contains("re-implemented"),
        "expected re-implementation reason, got: {}",
        sw_day4.assessment.tickets[0].reason
    );

    let sw_day2_boundary = eval_sw(day2, Vec::new());
    assert_eq!(sw_day2_boundary.assessment.outcome, Outcome::Failed);
    assert_eq!(
        sw_day2_boundary.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
}

#[test]
fn emergency_retrospective_approvals_jira_software_boundary_and_standing_matrix() {
    let impl_at = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
    let deadline = impl_at + ChronoDuration::days(3);
    let alice = rules::Actor {
        account_id: REQUESTER_ID.to_owned(),
        display_name: Some("Alice Chen".to_owned()),
    };
    let priya = rules::Actor {
        account_id: APPROVER_ID.to_owned(),
        display_name: Some("Priya Shah".to_owned()),
    };
    let sw_emg = with_emergency_settings(
        settings_with_approved(
            Some(vec!["ENG"]),
            Some(vec!["Change"]),
            Some(vec!["Approved"]),
            Some(vec!["Done"]),
            Some(30),
        ),
        Some("emergency"),
        Some(3),
    );

    let eval_sw = |observed_at: chrono::DateTime<Utc>, transitions: Vec<StatusTransition>| {
        let receipt = Receipt::new(
            Inputs {
                observed_at,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                tickets: vec![ObservedTicket {
                    issue_id: "1101".to_owned(),
                    key: "ENG-1101".to_owned(),
                    project_key: "ENG".to_owned(),
                    project_type_key: Some("software".to_owned()),
                    issue_type: "Change".to_owned(),
                    labels: vec!["emergency".to_owned()],
                    title: "Software emergency matrix".to_owned(),
                    current_status: "Done".to_owned(),
                    created_at: Some(impl_at - ChronoDuration::hours(2)),
                    updated_at: Some(observed_at),
                    requester: Some(alice.clone()),
                    changelog: ChangelogFetch::Ok { transitions },
                    approvals: ApprovalFetch::NotRequested,
                    remote_links: RemoteLinksFetch::Ok { links: Vec::new() },
                }],
            },
            &sw_emg,
        );
        assert_eq!(receipt.replay().unwrap(), receipt.assessment);
        let res = rules::result(
            "northwind",
            CLOUD_ID,
            "Jira Cloud",
            &receipt.inputs,
            &receipt.assessment,
            &sw_emg,
            impl_at,
        );
        assert_eq!(
            verify_portable("northwind", &res),
            receipt.assessment.outcome
        );
        receipt
    };

    let impl_tx = StatusTransition {
        created_at: impl_at,
        from_status: Some("In Progress".to_owned()),
        to_status: Some("Done".to_owned()),
        author: Some(alice.clone()),
    };

    // 1. Exact boundary approval_at == deadline -> Passed / RetrospectivelyApproved.
    let exact = eval_sw(
        deadline + ChronoDuration::hours(1),
        vec![
            impl_tx.clone(),
            StatusTransition {
                created_at: deadline,
                from_status: Some("Done".to_owned()),
                to_status: Some("Approved".to_owned()),
                author: Some(priya.clone()),
            },
        ],
    );
    assert_eq!(exact.assessment.outcome, Outcome::Passed);
    assert_eq!(
        exact.assessment.tickets[0].standing,
        TicketStanding::RetrospectivelyApproved
    );

    // 2. Exact boundary approval_at == deadline + 1s -> Failed / ApprovedAfterImplementation.
    let one_sec_late = eval_sw(
        deadline + ChronoDuration::hours(1),
        vec![
            impl_tx.clone(),
            StatusTransition {
                created_at: deadline + ChronoDuration::seconds(1),
                from_status: Some("Done".to_owned()),
                to_status: Some("Approved".to_owned()),
                author: Some(priya),
            },
        ],
    );
    assert_eq!(one_sec_late.assessment.outcome, Outcome::Failed);
    assert_eq!(
        one_sec_late.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );

    // 3. Self-approved emergency ticket inside window -> InsufficientEvidence / EmergencyApprovalPending.
    let self_transitions = vec![
        impl_tx.clone(),
        StatusTransition {
            created_at: impl_at + ChronoDuration::hours(1),
            from_status: Some("Done".to_owned()),
            to_status: Some("Approved".to_owned()),
            author: Some(alice.clone()),
        },
    ];
    let self_in = eval_sw(deadline, self_transitions.clone());
    assert_eq!(self_in.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        self_in.assessment.tickets[0].standing,
        TicketStanding::EmergencyApprovalPending
    );

    // 4. Self-approved emergency ticket past deadline -> Failed / SelfApproved.
    let self_past = eval_sw(deadline + ChronoDuration::seconds(1), self_transitions);
    assert_eq!(self_past.assessment.outcome, Outcome::Failed);
    assert_eq!(
        self_past.assessment.tickets[0].standing,
        TicketStanding::SelfApproved
    );

    // 5. Unapproved emergency ticket inside window (observed_at == deadline) -> EmergencyApprovalPending.
    let unapproved_in = eval_sw(deadline, vec![impl_tx.clone()]);
    assert_eq!(
        unapproved_in.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        unapproved_in.assessment.tickets[0].standing,
        TicketStanding::EmergencyApprovalPending
    );

    // 6. Unapproved emergency ticket past deadline (observed_at == deadline + 1s) -> Failed / Unapproved.
    let unapproved_past = eval_sw(deadline + ChronoDuration::seconds(1), vec![impl_tx]);
    assert_eq!(unapproved_past.assessment.outcome, Outcome::Failed);
    assert_eq!(
        unapproved_past.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
}

#[test]
fn access_request_self_approved_jira_jsm_and_software() {
    let as_of = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let created = as_of - ChronoDuration::hours(6);
    let approved_at = as_of - ChronoDuration::hours(4);
    let granted_at = as_of - ChronoDuration::hours(2);
    let alice = rules::Actor {
        account_id: REQUESTER_ID.to_owned(),
        display_name: Some("Alice Chen".to_owned()),
    };

    // 1. JSM service_desk access request self-approved by requester -> Failed / SelfApproved.
    let jsm_settings = default_access_settings();
    let jsm_inputs = Inputs {
        observed_at: as_of,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: vec![ObservedTicket {
            issue_id: "1201".to_owned(),
            key: "IT-1201".to_owned(),
            project_key: "IT".to_owned(),
            project_type_key: Some("service_desk".to_owned()),
            issue_type: "Access Request".to_owned(),
            labels: Vec::new(),
            title: "Self-approved JSM access request".to_owned(),
            current_status: "Access Granted".to_owned(),
            created_at: Some(created),
            updated_at: Some(granted_at),
            requester: Some(alice.clone()),
            changelog: ChangelogFetch::Ok {
                transitions: vec![StatusTransition {
                    created_at: granted_at,
                    from_status: Some("Approved".to_owned()),
                    to_status: Some("Access Granted".to_owned()),
                    author: Some(alice.clone()),
                }],
            },
            approvals: ApprovalFetch::Ok {
                records: vec![approval_rec(
                    "apr-self-1",
                    Some("Access Manager"),
                    ApprovalDecision::Approved,
                    Some(created),
                    Some(approved_at),
                    vec![approver(
                        REQUESTER_ID,
                        "Alice Chen",
                        ApprovalDecision::Approved,
                    )],
                )],
            },
            remote_links: RemoteLinksFetch::NotRequested,
        }],
    };
    let (jsm_receipt, jsm_judged) = AccessRequestReceipt::build(jsm_inputs, &jsm_settings);
    assert_eq!(jsm_receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(jsm_receipt.assessment.self_approved, 1);
    assert_eq!(
        jsm_receipt.assessment.tickets[0].standing,
        TicketStanding::SelfApproved
    );
    assert_eq!(jsm_receipt.replay().unwrap(), jsm_receipt.assessment);
    assert_eq!(
        jsm_judged.outcome(&AccessParameters::from_settings(&jsm_settings)),
        Some(ContractOutcome::Failed)
    );
    let jsm_res = rules::access_result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud",
        &jsm_receipt.inputs,
        &jsm_receipt.assessment,
        &jsm_settings,
        created,
    );
    assert_eq!(verify_portable("northwind", &jsm_res), Outcome::Failed);

    // 2. Jira Software access request self-approved by requester -> Failed / SelfApproved.
    let sw_settings = access_settings_with_approved(
        Some(vec!["SEC"]),
        Some(vec!["Access Request"]),
        Some(vec!["Approved"]),
        Some(vec!["Access Granted"]),
        Some(30),
    );
    let sw_inputs = Inputs {
        observed_at: as_of,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: vec![ObservedTicket {
            issue_id: "1202".to_owned(),
            key: "SEC-1202".to_owned(),
            project_key: "SEC".to_owned(),
            project_type_key: Some("software".to_owned()),
            issue_type: "Access Request".to_owned(),
            labels: Vec::new(),
            title: "Self-approved Software access request".to_owned(),
            current_status: "Access Granted".to_owned(),
            created_at: Some(created),
            updated_at: Some(granted_at),
            requester: Some(alice.clone()),
            changelog: ChangelogFetch::Ok {
                transitions: vec![
                    StatusTransition {
                        created_at: approved_at,
                        from_status: Some("Open".to_owned()),
                        to_status: Some("Approved".to_owned()),
                        author: Some(alice.clone()),
                    },
                    StatusTransition {
                        created_at: granted_at,
                        from_status: Some("Approved".to_owned()),
                        to_status: Some("Access Granted".to_owned()),
                        author: Some(alice),
                    },
                ],
            },
            approvals: ApprovalFetch::NotRequested,
            remote_links: RemoteLinksFetch::NotRequested,
        }],
    };
    let (sw_receipt, sw_judged) = AccessRequestReceipt::build(sw_inputs, &sw_settings);
    assert_eq!(sw_receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(sw_receipt.assessment.self_approved, 1);
    assert_eq!(
        sw_receipt.assessment.tickets[0].standing,
        TicketStanding::SelfApproved
    );
    assert_eq!(sw_receipt.replay().unwrap(), sw_receipt.assessment);
    assert_eq!(
        sw_judged.outcome(&AccessParameters::from_settings(&sw_settings)),
        Some(ContractOutcome::Failed)
    );
    let sw_res = rules::access_result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud",
        &sw_receipt.inputs,
        &sw_receipt.assessment,
        &sw_settings,
        created,
    );
    assert_eq!(verify_portable("northwind", &sw_res), Outcome::Failed);
}

#[test]
fn access_request_jira_software_approved_after_grant_with_emergency_label() {
    let as_of = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let created = as_of - ChronoDuration::hours(6);
    let granted_at = as_of - ChronoDuration::hours(4);
    let late_approved_at = as_of - ChronoDuration::hours(2);
    let alice = rules::Actor {
        account_id: REQUESTER_ID.to_owned(),
        display_name: Some("Alice Chen".to_owned()),
    };
    let priya = rules::Actor {
        account_id: APPROVER_ID.to_owned(),
        display_name: Some("Priya Shah".to_owned()),
    };

    let sw_settings = access_settings_with_approved(
        Some(vec!["SEC"]),
        Some(vec!["Access Request"]),
        Some(vec!["Approved"]),
        Some(vec!["Access Granted"]),
        Some(30),
    );
    let inputs = Inputs {
        observed_at: as_of,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: vec![ObservedTicket {
            issue_id: "1203".to_owned(),
            key: "SEC-1203".to_owned(),
            project_key: "SEC".to_owned(),
            project_type_key: Some("software".to_owned()),
            issue_type: "Access Request".to_owned(),
            labels: vec!["emergency".to_owned()],
            title: "Emergency-labeled Software access request approved late".to_owned(),
            current_status: "Approved".to_owned(),
            created_at: Some(created),
            updated_at: Some(late_approved_at),
            requester: Some(alice.clone()),
            changelog: ChangelogFetch::Ok {
                transitions: vec![
                    StatusTransition {
                        created_at: granted_at,
                        from_status: Some("In Progress".to_owned()),
                        to_status: Some("Access Granted".to_owned()),
                        author: Some(alice),
                    },
                    StatusTransition {
                        created_at: late_approved_at,
                        from_status: Some("Access Granted".to_owned()),
                        to_status: Some("Approved".to_owned()),
                        author: Some(priya),
                    },
                ],
            },
            approvals: ApprovalFetch::NotRequested,
            remote_links: RemoteLinksFetch::NotRequested,
        }],
    };

    let receipt = AccessRequestReceipt::new(inputs, &sw_settings);
    assert_eq!(receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(receipt.assessment.approved, 0);
    assert_eq!(receipt.assessment.retrospectively_approved, 0);
    assert_eq!(receipt.assessment.emergency_pending, 0);
    assert_eq!(receipt.assessment.approved_after_grant, 1);
    assert_eq!(
        receipt.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterGrant
    );
    assert_eq!(receipt.assessment.tickets[0].emergency_label_matched, None);
    assert_eq!(receipt.assessment.tickets[0].retrospective_deadline, None);
    assert_eq!(receipt.replay().unwrap(), receipt.assessment);

    let res = rules::access_result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud",
        &receipt.inputs,
        &receipt.assessment,
        &sw_settings,
        created,
    );
    assert_eq!(verify_portable("northwind", &res), Outcome::Failed);
}

#[test]
fn receipt_build_with_access_single_pass_and_v2_change_only_copy() {
    let as_of = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let empty = Inputs {
        observed_at: as_of,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: Vec::new(),
    };
    let change_settings = default_settings();
    let access_settings = default_access_settings();
    let (receipt, judged, access_judged) =
        Receipt::build_with_access(empty.clone(), &change_settings, empty, &access_settings);
    let access = receipt.access_requests.as_ref().unwrap();
    let target = rules::CheckTarget {
        workspace: "northwind",
        target_id: CLOUD_ID,
        target_name: "Jira Cloud",
        started_at: as_of,
    };

    let change_single = rules::result_with_judged(
        target,
        &receipt.inputs,
        &receipt.assessment,
        &judged,
        &change_settings,
    );
    let change_wrapper = rules::result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud",
        &receipt.inputs,
        &receipt.assessment,
        &change_settings,
        as_of,
    );
    assert_eq!(
        serde_json::to_value(&change_single).unwrap(),
        serde_json::to_value(&change_wrapper).unwrap(),
    );

    let access_single = rules::access_result_with_judged(
        target,
        &access.inputs,
        &access.assessment,
        &access_judged,
        &access_settings,
    );
    let access_wrapper = rules::access_result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud",
        &access.inputs,
        &access.assessment,
        &access_settings,
        as_of,
    );
    assert_eq!(
        serde_json::to_value(&access_single).unwrap(),
        serde_json::to_value(&access_wrapper).unwrap(),
    );

    // @2 copy is change-only while RULE_ID and @1 identity stay preserved for continuity.
    assert_eq!(RULE.id, "jira.change-and-access-approvals");
    assert_eq!(RULE.check_prefix, "jira-change-and-access-approvals");
    assert_eq!(RULE.title, "Jira Cloud change approvals");
    assert!(!RULE.statement.contains("and access"));
    assert!(!RULE.statement.contains("or access"));
    assert!(!CATALOG.resource_scope.contains("and access"));
    assert_eq!(ISSUE_TYPES.label, "Change issue types");
    assert_eq!(
        RULE_V1.title,
        "Jira Cloud change and access request approvals"
    );
}

#[test]
fn response_too_large_on_remotelink_or_later_search_page_records_deployment_limit_reason() {
    let as_of = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let created = as_of - ChronoDuration::hours(6);
    let approved_at = as_of - ChronoDuration::hours(4);
    let impl_at = as_of - ChronoDuration::hours(2);
    let alice = rules::Actor {
        account_id: REQUESTER_ID.to_owned(),
        display_name: Some("Alice Chen".to_owned()),
    };
    let priya = rules::Actor {
        account_id: APPROVER_ID.to_owned(),
        display_name: Some("Priya Shah".to_owned()),
    };
    let settings = settings_with_approved(
        Some(vec!["CHG"]),
        Some(vec!["Change"]),
        Some(vec!["Approved"]),
        Some(vec!["Done"]),
        Some(30),
    );
    let base_ticket = |remote_links: RemoteLinksFetch| ObservedTicket {
        issue_id: "501".to_owned(),
        key: "CHG-501".to_owned(),
        project_key: "CHG".to_owned(),
        project_type_key: Some("software".to_owned()),
        issue_type: "Change".to_owned(),
        labels: Vec::new(),
        title: "Production change".to_owned(),
        current_status: "Done".to_owned(),
        created_at: Some(created),
        updated_at: Some(impl_at),
        requester: Some(alice.clone()),
        changelog: ChangelogFetch::Ok {
            transitions: vec![
                StatusTransition {
                    created_at: approved_at,
                    from_status: Some("Open".to_owned()),
                    to_status: Some("Approved".to_owned()),
                    author: Some(priya.clone()),
                },
                StatusTransition {
                    created_at: impl_at,
                    from_status: Some("Approved".to_owned()),
                    to_status: Some("Done".to_owned()),
                    author: Some(alice.clone()),
                },
            ],
        },
        approvals: ApprovalFetch::NotRequested,
        remote_links,
    };

    // 1. /remotelink ResponseTooLarge on an otherwise approved ticket emits the deployment-limit
    //    reason instead of printing `linked PRs: none.`.
    let rl_inputs = Inputs {
        observed_at: as_of,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        tickets: vec![base_ticket(RemoteLinksFetch::Error {
            error: SourceError::ResponseTooLarge,
        })],
    };
    let rl_receipt = Receipt::new(rl_inputs, &settings);
    let rl_res = rules::result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud",
        &rl_receipt.inputs,
        &rl_receipt.assessment,
        &settings,
        as_of,
    );
    assert_eq!(rl_res.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        rl_res.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(rl_res.observations().iter().any(|obs| {
        obs.detail
            .contains(open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON)
    }));
    let ticket_obs = rl_res
        .observations()
        .iter()
        .find(|obs| obs.key == "ticket-CHG-501-501")
        .unwrap();
    assert!(!ticket_obs.detail.contains("linked PRs: none."));
    assert!(
        ticket_obs
            .detail
            .contains(open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE)
    );

    // 2. Page 2+ search failure with ResponseTooLarge (sampled_tickets > 0) emits the
    //    deployment-limit reason in stored observations.
    let page2_inputs = Inputs {
        observed_at: as_of,
        queried: true,
        listing_error: Some(SourceError::ResponseTooLarge),
        missing_scopes: Vec::new(),
        tickets: vec![base_ticket(RemoteLinksFetch::Ok { links: Vec::new() })],
    };
    let page2_receipt = Receipt::new(page2_inputs, &settings);
    let page2_res = rules::result(
        "northwind",
        CLOUD_ID,
        "Jira Cloud",
        &page2_receipt.inputs,
        &page2_receipt.assessment,
        &settings,
        as_of,
    );
    assert_eq!(page2_res.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        page2_res.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(page2_res.observations().iter().any(|obs| {
        obs.detail
            .contains(open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_REASON)
    }));
}
