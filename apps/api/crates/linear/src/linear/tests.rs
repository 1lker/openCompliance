use std::{
    io::Write,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use open_compliance_google_workspace::portable::digest as sha256_hex;
use serde_json::json;

use super::{
    AuthMode, Config, Failure, SETTINGS,
    auth::ClientSecret,
    client::{
        ApiToken, PAGE_SIZE, QUERY_ISSUE_ATTACHMENTS, QUERY_ISSUE_DETAILS, QUERY_ISSUE_HISTORY,
        QUERY_ISSUE_LABELS, QUERY_ISSUES, TokenParseError, parse_linear_timestamp,
        parse_organization, parse_reset_header, sanitize_attachment_pr_url,
    },
    observe, observe_all, receipt_decides_under,
    rules::{
        self, ACCESS_APPROVED_STATES, ACCESS_JUDGE, ACCESS_PARAMETERS, ACCESS_RULE,
        APPROVED_STATES, AccessJudgedInputs, AccessParameters, AccessRequestReceipt, Actor,
        AttachmentsFetch, CATALOG, EMERGENCY_LABEL, GRANTED_STATES, HistoryFetch,
        IMPLEMENTED_STATES, Inputs, JUDGE, JUDGE_V1, JudgedInputs, ObservedTicket, Outcome,
        PARAMETERS, PARAMETERS_V1, Parameters, RETROSPECTIVE_APPROVAL_DAYS, RULE, RULE_V1,
        RULE_VERSION_V1, Receipt, ReplayError, RuleSettings, SourceError, StateTransition,
        TICKET_LABELS, TicketStanding, valid_team_key,
    },
    test_support::{
        APPROVER_ID, CLIENT_ID, CLIENT_SECRET, CREATOR_ID, FakeLinear, OAUTH_TOKEN, ORGANIZATION,
        Page, PageBody, access_settings_with, attachment_json, client_secret_file,
        client_secret_file_with, default_access_settings, default_settings, issue_details_data,
        issue_history_data, issue_json, issue_json_with_labels_page, issues_data, linear_ts,
        page_info_json, query_field_includes_archived, settings_with, state_transition_json,
        team_json, teams_data, token_file, token_file_with, unset_access_settings, unset_settings,
        user_json, with_archived_at, with_emergency_settings, with_updated_at,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CoverageReason, CoverageState, Outcome as ContractOutcome,
        health::HealthState,
        portable::{self, Judged},
    },
    test_settings::MAX_DAYS,
};

fn private_policy() -> AccessPolicy {
    AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap()
}

fn config_from(
    policy: &AccessPolicy,
    shared_oidc: bool,
    entries: &[(&str, &str)],
) -> std::io::Result<Option<Arc<Config>>> {
    Config::from_settings(policy, shared_oidc, |key| {
        entries
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, value)| (*value).to_owned())
    })
}

fn verify_portable(workspace: &str, result: &crate::connector_contract::CheckResult) -> Outcome {
    assert!(
        portable::fits(workspace, result),
        "portable check export exceeded 64 KiB"
    );
    let record = portable::export(workspace, result).unwrap();
    let bytes = serde_json::to_vec(&record).unwrap();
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
fn config_validation_enforces_modes_organization_and_token_file() {
    let policy = private_policy();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let mut approval = private_policy();
    approval.approval_example = true;

    // None set -> Ok(None).
    assert!(config_from(&policy, true, &[]).unwrap().is_none());

    // Refused in public demo, approval example, and without shared OIDC.
    assert!(
        config_from(
            &demo,
            true,
            &[("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind")]
        )
        .is_err()
    );
    assert!(
        config_from(
            &approval,
            true,
            &[("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind")]
        )
        .is_err()
    );
    assert!(
        config_from(
            &policy,
            false,
            &[("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind")]
        )
        .is_err()
    );

    // Reject demo workspace, invalid org slugs, and blank token file.
    assert!(
        config_from(
            &policy,
            true,
            &[
                ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "demo"),
                ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", ORGANIZATION),
                (
                    "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
                    "/run/secrets/linear-token"
                ),
            ]
        )
        .is_err()
    );
    for bad_org in ["", "-bad", "bad-", "bad_org", "bad/org", &"a".repeat(65)] {
        assert!(
            config_from(
                &policy,
                true,
                &[
                    ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", bad_org),
                    (
                        "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
                        "/run/secrets/linear-token"
                    ),
                ]
            )
            .is_err(),
            "expected org {bad_org:?} to be rejected"
        );
    }
    assert!(
        config_from(
            &policy,
            true,
            &[
                ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", ORGANIZATION),
                ("OPEN_COMPLIANCE_LINEAR_TOKEN_FILE", "   "),
            ]
        )
        .is_err()
    );

    // Valid config normalizes organization slug to lowercase and never leaks token path in Debug.
    let loaded = config_from(
        &policy,
        true,
        &[
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "  Northwind-Ops  "),
            (
                "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
                "/run/secrets/linear-secret-path",
            ),
        ],
    )
    .unwrap()
    .unwrap();
    assert_eq!(loaded.workspace(), "northwind");
    assert_eq!(loaded.organization(), "northwind-ops");
    assert_eq!(loaded.target_name(), "Linear (northwind-ops)");
    assert_eq!(loaded.auth_mode(), AuthMode::TokenFile);
    let debug = format!("{loaded:?}");
    assert!(!debug.contains("linear-secret-path"));
    assert_eq!(SETTINGS.len(), 5);
}

#[test]
fn parsers_reject_personal_api_keys_sanitize_pr_urls_and_validate_inputs() {
    // Reject lin_api_ Personal API Keys (both cases), blank, control chars, and > 8192 bytes.
    assert_eq!(
        ApiToken::parse_checked("lin_api_secretpersonalkey123"),
        Err(TokenParseError::PersonalApiKey)
    );
    assert_eq!(
        ApiToken::parse_checked("  LIN_API_UPPERCASE  "),
        Err(TokenParseError::PersonalApiKey)
    );
    assert!(ApiToken::parse("lin_api_secretpersonalkey123").is_none());
    assert_eq!(
        ApiToken::parse_checked("   "),
        Err(TokenParseError::Invalid)
    );
    assert_eq!(
        ApiToken::parse_checked("bad\ntoken"),
        Err(TokenParseError::Invalid)
    );
    assert_eq!(
        ApiToken::parse_checked(&"x".repeat(8193)),
        Err(TokenParseError::Invalid)
    );
    let ok = ApiToken::parse(OAUTH_TOKEN).expect("valid OAuth bearer token");
    assert_eq!(format!("{ok:?}"), "ApiToken(..)");

    // Organization slug validation.
    assert_eq!(
        parse_organization("  Northwind-1  ").as_deref(),
        Some("northwind-1")
    );
    assert!(parse_organization("-northwind").is_none());
    assert!(parse_organization("northwind-").is_none());
    assert!(parse_organization("northwind_ops").is_none());
    assert!(parse_organization(&"a".repeat(64)).is_some());
    assert!(parse_organization(&"a".repeat(65)).is_none());

    // Team key validation.
    assert!(valid_team_key("ENG"));
    assert!(valid_team_key("SEC_OPS-2"));
    assert!(!valid_team_key(""));
    assert!(!valid_team_key("ENG/OPS"));
    assert!(!valid_team_key(&"A".repeat(65)));

    // PR attachment URL sanitization.
    assert_eq!(
        sanitize_attachment_pr_url(
            "https://github.com/northwind/app/pull/42?token=leak#diff",
            Some("github")
        )
        .as_deref(),
        Some("https://github.com/northwind/app/pull/42")
    );
    assert_eq!(
        sanitize_attachment_pr_url(
            "https://gitlab.example.com/team/repo/-/merge_requests/9?private_token=abc",
            None
        )
        .as_deref(),
        Some("https://gitlab.example.com/team/repo/-/merge_requests/9")
    );
    assert_eq!(
        sanitize_attachment_pr_url(
            "https://bitbucket.org/org/repo/pull-requests/15",
            Some("Bitbucket")
        )
        .as_deref(),
        Some("https://bitbucket.org/org/repo/pull-requests/15")
    );
    assert_eq!(
        sanitize_attachment_pr_url(
            "https://dev.azure.com/org/proj/_git/repo/pullrequest/7",
            Some("azure_devops")
        )
        .as_deref(),
        Some("https://dev.azure.com/org/proj/_git/repo/pullrequest/7")
    );
    // Reject HTTP, userinfo, and unrelated non-PR URLs.
    assert!(
        sanitize_attachment_pr_url("http://github.com/northwind/app/pull/42", Some("github"))
            .is_none()
    );
    assert!(
        sanitize_attachment_pr_url(
            "https://user:pass@github.com/northwind/app/pull/42",
            Some("github")
        )
        .is_none()
    );
    assert!(
        sanitize_attachment_pr_url("https://docs.northwind.example/runbook", Some("zendesk"))
            .is_none()
    );

    // Timestamps & rate-limit reset headers.
    let now = parse_linear_timestamp("2026-12-09T01:00:00.000Z").unwrap();
    let future_ms = (now + ChronoDuration::seconds(5))
        .timestamp_millis()
        .to_string();
    assert_eq!(
        parse_reset_header(&future_ms, now),
        Some(Duration::from_secs(5))
    );
    let future_sec = (now + ChronoDuration::seconds(3)).timestamp().to_string();
    assert_eq!(
        parse_reset_header(&future_sec, now),
        Some(Duration::from_secs(3))
    );
    let past_ms = (now - ChronoDuration::seconds(2))
        .timestamp_millis()
        .to_string();
    assert!(parse_reset_header(&past_ms, now).is_none());
    assert_eq!(PAGE_SIZE, 50);
}

#[tokio::test]
async fn approved_fixture_passes_replays_offline_and_uses_read_only_metadata_queries() {
    let fake = FakeLinear::start().await;
    fake.serve_approved(Utc::now());
    let (_dir, token_path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, token_path);
    let settings = default_settings();

    let collected = observe(&config, &settings, super::deadline()).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.assessment.sampled_tickets, 1);
    assert_eq!(collected.receipt.assessment.approved, 1);
    assert_eq!(
        collected.receipt.assessment.tickets[0].standing,
        TicketStanding::Approved
    );
    assert_eq!(
        collected.receipt.assessment.tickets[0].linked_pull_requests[0].url,
        "https://github.com/northwind/platform/pull/88"
    );

    assert!(fake.only_read_only_metadata_queries());
    assert!(
        fake.queries()
            .iter()
            .all(|query| query.contains(&format!("first: {PAGE_SIZE}")))
    );
    assert_eq!(collected.receipt.replay().unwrap().outcome, Outcome::Passed);

    let result = rules::result(
        "northwind",
        config.organization(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(verify_portable("northwind", &result), Outcome::Passed);
}

#[tokio::test]
async fn self_approved_fixture_fails_before_and_after_implementation_and_replays_offline() {
    let fake = FakeLinear::start().await;
    fake.serve_self_approved(Utc::now());
    let (_dir, token_path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, token_path);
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
        vec!["ENG-102".to_owned()]
    );
    assert_eq!(collected.receipt.replay().unwrap().outcome, Outcome::Failed);

    let result = rules::result(
        "northwind",
        config.organization(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(verify_portable("northwind", &result), Outcome::Failed);

    // Post-implementation self-approval also classifies as SelfApproved (Fail).
    let now = Utc::now();
    let fake_post_self = FakeLinear::start().await;
    fake_post_self.serve_default_teams();
    fake_post_self.set_issues(
        "",
        vec![Page::data(issues_data(
            vec![issue_json(
                "iss-109",
                "ENG-109",
                "team-eng-1",
                "ENG",
                "Late self-approval",
                "Deployed",
                Some(user_json(CREATOR_ID, "Alice Chen")),
                now - ChronoDuration::hours(6),
                Some(now - ChronoDuration::hours(3)),
                vec!["change"],
            )],
            false,
            None,
        ))],
    );
    fake_post_self.set_issue_details(
        "iss-109",
        vec![Page::data(issue_details_data(
            "iss-109",
            vec![
                state_transition_json(
                    "h1",
                    now - ChronoDuration::hours(3),
                    Some("In Progress"),
                    Some("Deployed"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
                state_transition_json(
                    "h2",
                    now - ChronoDuration::hours(1),
                    Some("Deployed"),
                    Some("Approved"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
            ],
            false,
            None,
            Vec::new(),
            false,
            None,
        ))],
    );
    let (_d2, p2) = token_file();
    let cfg_post_self =
        Config::fixture("northwind", fake_post_self.origin.clone(), ORGANIZATION, p2);
    let col_post_self = observe(&cfg_post_self, &settings, super::deadline()).await;
    assert_eq!(col_post_self.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(
        col_post_self.receipt.assessment.tickets[0].standing,
        TicketStanding::SelfApproved
    );
}

#[tokio::test]
async fn unapproved_noop_transition_and_post_implementation_tickets_all_fail() {
    let settings = default_settings();

    // 1. Unapproved fixture (no transition into approved_states).
    let fake_unapproved = FakeLinear::start().await;
    fake_unapproved.serve_unapproved(Utc::now());
    let (_d1, p1) = token_file();
    let cfg1 = Config::fixture(
        "northwind",
        fake_unapproved.origin.clone(),
        ORGANIZATION,
        p1,
    );
    let col1 = observe(&cfg1, &settings, super::deadline()).await;
    assert_eq!(col1.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(col1.receipt.assessment.unapproved, 1);
    assert_eq!(
        col1.receipt.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(col1.receipt.replay().unwrap().outcome, Outcome::Failed);

    // 2. Post-implementation independent approval -> ApprovedAfterImplementation (Fail).
    let now = Utc::now();
    let fake_post = FakeLinear::start().await;
    fake_post.serve_default_teams();
    fake_post.set_issues(
        "",
        vec![Page::data(issues_data(
            vec![
                issue_json(
                    "iss-201",
                    "ENG-201",
                    "team-eng-1",
                    "ENG",
                    "Approved after deploy",
                    "Deployed",
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                    now - ChronoDuration::hours(6),
                    Some(now - ChronoDuration::hours(3)),
                    vec!["change"],
                ),
                // Also verify a no-op transition (Approved -> Approved) does NOT count as approval.
                issue_json(
                    "iss-202",
                    "ENG-202",
                    "team-eng-1",
                    "ENG",
                    "No-op state transition",
                    "Done",
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                    now - ChronoDuration::hours(6),
                    Some(now - ChronoDuration::hours(2)),
                    vec!["change"],
                ),
            ],
            false,
            None,
        ))],
    );
    fake_post.set_issue_details(
        "iss-201",
        vec![Page::data(issue_details_data(
            "iss-201",
            vec![
                state_transition_json(
                    "h1",
                    now - ChronoDuration::hours(3),
                    Some("In Progress"),
                    Some("Deployed"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
                state_transition_json(
                    "h2",
                    now - ChronoDuration::hours(1),
                    Some("Deployed"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
            ],
            false,
            None,
            Vec::new(),
            false,
            None,
        ))],
    );
    fake_post.set_issue_details(
        "iss-202",
        vec![Page::data(issue_details_data(
            "iss-202",
            vec![
                state_transition_json(
                    "h3",
                    now - ChronoDuration::hours(4),
                    Some("Approved"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
                state_transition_json(
                    "h4",
                    now - ChronoDuration::hours(2),
                    Some("In Progress"),
                    Some("Done"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
            ],
            false,
            None,
            Vec::new(),
            false,
            None,
        ))],
    );
    let (_d2, p2) = token_file();
    let cfg2 = Config::fixture("northwind", fake_post.origin.clone(), ORGANIZATION, p2);
    let col2 = observe(&cfg2, &settings, super::deadline()).await;
    assert_eq!(col2.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(col2.receipt.assessment.approved_after_implementation, 1);
    assert_eq!(col2.receipt.assessment.unapproved, 1);
    assert_eq!(
        col2.receipt.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );
    assert_eq!(
        col2.receipt.assessment.tickets[1].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(col2.receipt.replay().unwrap().outcome, Outcome::Failed);
}

#[tokio::test]
async fn error_classification_covers_auth_forbidden_ratelimit_graphql_org_and_teams() {
    let settings = default_settings();

    // 1. Unreadable listing (HTTP 503) -> InsufficientEvidence + SourceUnavailable.
    let fake_503 = FakeLinear::start().await;
    fake_503.serve_unreadable_listing();
    let (_d1, p1) = token_file();
    let cfg1 = Config::fixture("northwind", fake_503.origin.clone(), ORGANIZATION, p1);
    let col1 = observe(&cfg1, &settings, super::deadline()).await;
    assert_eq!(col1.failure, Some(Failure::Unavailable));
    assert_eq!(
        col1.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col1.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(col1.health.state, HealthState::Degraded);
    assert_eq!(col1.health.reason, Some(CoverageReason::SourceUnavailable));

    // 2. HTTP 401 -> Revoked + SourceUnavailable (NEVER MissingPermission!).
    let fake_401 = FakeLinear::start().await;
    fake_401.refuse_auth();
    let (_d2, p2) = token_file();
    let cfg2 = Config::fixture("northwind", fake_401.origin.clone(), ORGANIZATION, p2);
    let col2 = observe(&cfg2, &settings, super::deadline()).await;
    assert_eq!(col2.failure, Some(Failure::TokenRefused));
    assert_eq!(col2.health.state, HealthState::Revoked);
    assert_eq!(col2.health.reason, None);
    assert_eq!(
        col2.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert!(
        !col2
            .receipt
            .assessment
            .coverage_reasons
            .contains(&CoverageReason::MissingPermission)
    );

    // 3. GraphQL AUTHENTICATION_ERROR on HTTP 200 & HTTP 400 -> Revoked + SourceUnavailable.
    for status in [StatusCode::OK, StatusCode::BAD_REQUEST] {
        let fake_gql_auth = FakeLinear::start().await;
        fake_gql_auth.set_teams(
            "",
            vec![Page::graphql_error(
                status,
                "AUTHENTICATION_ERROR",
                "Invalid token",
            )],
        );
        let (_d, p) = token_file();
        let cfg = Config::fixture("northwind", fake_gql_auth.origin.clone(), ORGANIZATION, p);
        let col = observe(&cfg, &settings, super::deadline()).await;
        assert_eq!(col.failure, Some(Failure::TokenRefused));
        assert_eq!(col.health.state, HealthState::Revoked);
        assert_eq!(
            col.receipt.assessment.coverage_reasons,
            vec![CoverageReason::SourceUnavailable]
        );
    }

    // 4. HTTP 403 and GraphQL FORBIDDEN -> Degraded + MissingPermission + missing_scopes=["read"].
    for page in [
        Page::status(StatusCode::FORBIDDEN),
        Page::graphql_error(StatusCode::OK, "FORBIDDEN", "Missing read scope"),
    ] {
        let fake_403 = FakeLinear::start().await;
        fake_403.set_teams("", vec![page]);
        let (_d, p) = token_file();
        let cfg = Config::fixture("northwind", fake_403.origin.clone(), ORGANIZATION, p);
        let col = observe(&cfg, &settings, super::deadline()).await;
        assert_eq!(
            col.receipt.assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(col.health.state, HealthState::Degraded);
        assert_eq!(col.health.reason, Some(CoverageReason::MissingPermission));
        assert_eq!(col.receipt.inputs.missing_scopes, vec!["read".to_owned()]);
    }

    // 5. HTTP 429 & GraphQL RATELIMITED -> retry then RateLimit.
    for page in [
        Page::status(StatusCode::TOO_MANY_REQUESTS),
        Page::graphql_error(StatusCode::BAD_REQUEST, "RATELIMITED", "Too many requests"),
    ] {
        let fake_429 = FakeLinear::start().await;
        fake_429.set_teams("", vec![page]);
        let (_d, p) = token_file();
        let cfg = Config::fixture_with_backoff(
            "northwind",
            fake_429.origin.clone(),
            ORGANIZATION,
            p,
            Duration::from_millis(1),
        );
        let col = observe(&cfg, &settings, super::deadline()).await;
        assert_eq!(col.failure, Some(Failure::RateLimited));
        assert_eq!(col.health.state, HealthState::Degraded);
        assert_eq!(col.health.reason, Some(CoverageReason::RateLimit));
        assert_eq!(
            col.receipt.assessment.coverage_reasons,
            vec![CoverageReason::RateLimit]
        );
        assert!(fake_429.hits("teams:") > 1);
    }

    // 6. Unexpected GraphQL errors array (even alongside partial data!) -> fail closed.
    let fake_gql_err = FakeLinear::start().await;
    fake_gql_err.serve_default_teams();
    fake_gql_err.set_issues(
        "",
        vec![Page::ok(json!({
            "data": issues_data(Vec::new(), false, None),
            "errors": [{ "message": "Internal complexity limit exceeded" }]
        }))],
    );
    let (_d6, p6) = token_file();
    let cfg6 = Config::fixture("northwind", fake_gql_err.origin.clone(), ORGANIZATION, p6);
    let col6 = observe(&cfg6, &settings, super::deadline()).await;
    assert_eq!(
        col6.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col6.receipt.inputs.listing_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(col6.health.state, HealthState::Degraded);

    // 7. Organization urlKey mismatch -> Authentication / Revoked, zero issue queries!
    let fake_wrong_org = FakeLinear::start().await;
    fake_wrong_org.set_teams(
        "",
        vec![Page::data(teams_data(
            "other-company",
            vec![team_json("team-eng-1", "ENG", "Engineering")],
            false,
            None,
        ))],
    );
    let (_d7, p7) = token_file();
    let cfg7 = Config::fixture("northwind", fake_wrong_org.origin.clone(), ORGANIZATION, p7);
    let col7 = observe(&cfg7, &settings, super::deadline()).await;
    assert_eq!(col7.failure, Some(Failure::TokenRefused));
    assert_eq!(col7.health.state, HealthState::Revoked);
    assert!(col7.receipt.inputs.organization_mismatch);
    assert_eq!(
        col7.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(fake_wrong_org.hits("issues:"), 0);

    // 8. Missing / hidden private team -> ScopeDenied / MissingPermission, zero issue queries!
    let fake_private_team = FakeLinear::start().await;
    fake_private_team.set_teams(
        "",
        vec![Page::data(teams_data(
            ORGANIZATION,
            vec![team_json("team-eng-1", "ENG", "Engineering")],
            false,
            None,
        ))],
    );
    let two_teams = settings_with(
        Some(vec!["ENG", "SEC-PRIVATE"]),
        Some(vec!["change"]),
        Some(vec!["Approved"]),
        Some(vec!["Done"]),
        Some(30),
    );
    let (_d8, p8) = token_file();
    let cfg8 = Config::fixture(
        "northwind",
        fake_private_team.origin.clone(),
        ORGANIZATION,
        p8,
    );
    let col8 = observe(&cfg8, &two_teams, super::deadline()).await;
    assert_eq!(
        col8.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col8.receipt.assessment.coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    assert_eq!(
        col8.receipt.inputs.missing_teams,
        vec!["sec-private".to_owned()]
    );
    assert_eq!(col8.health.state, HealthState::Degraded);
    assert_eq!(col8.health.reason, Some(CoverageReason::MissingPermission));
    assert_eq!(fake_private_team.hits("issues:"), 0);

    // 9. Empty 200 listing (0 sampled tickets) -> InsufficientEvidence (NEVER Pass!).
    let fake_empty = FakeLinear::start().await;
    fake_empty.serve_default_teams();
    fake_empty.set_issues("", vec![Page::data(issues_data(Vec::new(), false, None))]);
    let (_d9, p9) = token_file();
    let cfg9 = Config::fixture("northwind", fake_empty.origin.clone(), ORGANIZATION, p9);
    let col9 = observe(&cfg9, &settings, super::deadline()).await;
    assert_eq!(
        col9.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(col9.receipt.assessment.sampled_tickets, 0);
    assert_eq!(col9.health.state, HealthState::Verified);
}

#[tokio::test]
async fn multi_page_teams_issues_labels_history_attachments_and_cursor_anomalies() {
    let now = Utc::now();
    let settings = settings_with(
        Some(vec!["ENG", "SEC"]),
        Some(vec!["change"]),
        Some(vec!["Approved"]),
        Some(vec!["Deployed"]),
        Some(30),
    );

    // 1. Happy multi-page pagination across teams, issues, labels, history, and attachments.
    let fake = FakeLinear::start().await;
    fake.set_teams(
        "",
        vec![Page::data(teams_data(
            ORGANIZATION,
            vec![team_json("team-eng-1", "ENG", "Engineering")],
            true,
            Some("team-c1"),
        ))],
    );
    fake.set_teams(
        "team-c1",
        vec![Page::data(teams_data(
            ORGANIZATION,
            vec![team_json("team-sec-2", "SEC", "Security")],
            false,
            None,
        ))],
    );
    fake.set_issues(
        "",
        vec![Page::data(issues_data(
            vec![issue_json_with_labels_page(
                "iss-p1",
                "ENG-301",
                "team-eng-1",
                "ENG",
                "Paginated labels and history",
                "Deployed",
                Some(user_json(CREATOR_ID, "Alice Chen")),
                now - ChronoDuration::hours(6),
                Some(now - ChronoDuration::hours(2)),
                vec!["platform"],
                true,
                Some("lbl-c1"),
            )],
            true,
            Some("iss-c1"),
        ))],
    );
    fake.set_issue_labels(
        "iss-p1",
        "lbl-c1",
        vec![Page::data(json!({
            "issue": {
                "id": "iss-p1",
                "labels": {
                    "nodes": [{ "name": "change" }],
                    "pageInfo": page_info_json(false, None),
                }
            }
        }))],
    );
    fake.set_issues(
        "iss-c1",
        vec![Page::data(issues_data(
            vec![issue_json(
                "iss-p2",
                "SEC-302",
                "team-sec-2",
                "SEC",
                "Second page issue",
                "Deployed",
                Some(user_json(CREATOR_ID, "Alice Chen")),
                now - ChronoDuration::hours(5),
                Some(now - ChronoDuration::hours(1)),
                vec!["change"],
            )],
            false,
            None,
        ))],
    );
    fake.set_issue_details(
        "iss-p1",
        vec![Page::data(issue_details_data(
            "iss-p1",
            vec![state_transition_json(
                "h1",
                now - ChronoDuration::hours(4),
                Some("In Review"),
                Some("Approved"),
                Some(user_json(APPROVER_ID, "Priya Shah")),
            )],
            true,
            Some("hist-c1"),
            vec![attachment_json(
                "a1",
                "https://github.com/northwind/a/pull/1?x=1",
                Some("PR 1"),
                Some("github"),
            )],
            true,
            Some("att-c1"),
        ))],
    );
    fake.set_issue_history(
        "iss-p1",
        "hist-c1",
        vec![Page::data(json!({
            "issue": {
                "id": "iss-p1",
                "history": {
                    "nodes": [state_transition_json(
                        "h2",
                        now - ChronoDuration::hours(2),
                        Some("Approved"),
                        Some("Deployed"),
                        Some(user_json(CREATOR_ID, "Alice Chen")),
                    )],
                    "pageInfo": page_info_json(false, None),
                }
            }
        }))],
    );
    fake.set_issue_attachments(
        "iss-p1",
        "att-c1",
        vec![Page::data(json!({
            "issue": {
                "id": "iss-p1",
                "attachments": {
                    "nodes": [attachment_json(
                        "a2",
                        "https://github.com/northwind/a/pull/2#top",
                        Some("PR 2"),
                        Some("github"),
                    )],
                    "pageInfo": page_info_json(false, None),
                }
            }
        }))],
    );
    fake.set_issue_details(
        "iss-p2",
        vec![Page::data(issue_details_data(
            "iss-p2",
            vec![
                state_transition_json(
                    "h3",
                    now - ChronoDuration::hours(3),
                    Some("In Review"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
                state_transition_json(
                    "h4",
                    now - ChronoDuration::hours(1),
                    Some("Approved"),
                    Some("Deployed"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
            ],
            false,
            None,
            Vec::new(),
            false,
            None,
        ))],
    );

    let (_d1, p1) = token_file();
    let cfg = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, p1);
    let col = observe(&cfg, &settings, super::deadline()).await;
    assert_eq!(col.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(col.receipt.assessment.sampled_tickets, 2);
    assert_eq!(col.receipt.assessment.approved, 2);
    assert_eq!(
        col.receipt.assessment.tickets[0].linked_pull_requests.len(),
        2
    );
    assert_eq!(col.receipt.replay().unwrap().outcome, Outcome::Passed);

    // 2. Cursor anomalies (missing cursor & repeated cursor cycle) fail closed -> PaginationGap.
    let fake_bad_cursor = FakeLinear::start().await;
    fake_bad_cursor.serve_default_teams();
    fake_bad_cursor.set_issues(
        "",
        vec![Page::data(issues_data(Vec::new(), true, Some("   ")))],
    );
    let (_d2, p2) = token_file();
    let cfg2 = Config::fixture(
        "northwind",
        fake_bad_cursor.origin.clone(),
        ORGANIZATION,
        p2,
    );
    let col2 = observe(&cfg2, &default_settings(), super::deadline()).await;
    assert_eq!(
        col2.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col2.receipt.assessment.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );

    let fake_cycle = FakeLinear::start().await;
    fake_cycle.serve_default_teams();
    fake_cycle.set_issues(
        "",
        vec![Page::data(issues_data(Vec::new(), true, Some("loop-cur")))],
    );
    fake_cycle.set_issues(
        "loop-cur",
        vec![Page::data(issues_data(Vec::new(), true, Some("loop-cur")))],
    );
    let (_d3, p3) = token_file();
    let cfg3 = Config::fixture("northwind", fake_cycle.origin.clone(), ORGANIZATION, p3);
    let col3 = observe(&cfg3, &default_settings(), super::deadline()).await;
    assert_eq!(
        col3.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col3.receipt.assessment.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );

    // 3. History continuation cursor anomaly fails closed to UnreadableHistory + PaginationGap.
    let fake_hist_gap = FakeLinear::start().await;
    fake_hist_gap.serve_default_teams();
    fake_hist_gap.set_issues(
        "",
        vec![Page::data(issues_data(
            vec![issue_json(
                "iss-gap",
                "ENG-400",
                "team-eng-1",
                "ENG",
                "Truncated history",
                "Deployed",
                Some(user_json(CREATOR_ID, "Alice Chen")),
                now - ChronoDuration::hours(6),
                Some(now - ChronoDuration::hours(2)),
                vec!["change"],
            )],
            false,
            None,
        ))],
    );
    fake_hist_gap.set_issue_details(
        "iss-gap",
        vec![Page::data(issue_details_data(
            "iss-gap",
            Vec::new(),
            true,
            None,
            Vec::new(),
            false,
            None,
        ))],
    );
    let (_d4, p4) = token_file();
    let cfg4 = Config::fixture("northwind", fake_hist_gap.origin.clone(), ORGANIZATION, p4);
    let col4 = observe(&cfg4, &default_settings(), super::deadline()).await;
    assert_eq!(
        col4.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col4.receipt.assessment.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );
    assert_eq!(
        col4.receipt.assessment.tickets[0].standing,
        TicketStanding::UnreadableHistory
    );
}

#[tokio::test]
async fn unset_overlapping_and_empty_confirmed_labels_settings_behave_accurately() {
    let fake = FakeLinear::start().await;
    fake.serve_approved(Utc::now());
    let (_dir, token_path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, token_path);

    // 1. All 5 settings unset -> InsufficientEvidence, SettingNotSet, zero network calls.
    let unset = unset_settings();
    let col_unset = observe(&config, &unset, super::deadline()).await;
    assert_eq!(
        col_unset.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col_unset.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    assert_eq!(col_unset.receipt.assessment.missing_parameters.len(), 5);
    assert_eq!(fake.queries().len(), 0);
    let unset_result = rules::result(
        "northwind",
        config.organization(),
        &config.target_name(),
        &col_unset.receipt.inputs,
        &col_unset.receipt.assessment,
        &unset,
        col_unset.started_at,
    );
    assert_eq!(unset_result.blocking_settings().len(), 5);
    assert!(unset_result.overlapping_settings().is_empty());
    assert_eq!(
        verify_portable("northwind", &unset_result),
        Outcome::InsufficientEvidence
    );

    // 2. Overlapping approved_states and implemented_states (case-insensitive) -> InsufficientEvidence,
    // OverlappingSettings (never SettingNotSet), zero network calls, and portable judge refuses Passing!
    let overlap_settings = settings_with(
        Some(vec!["ENG"]),
        Some(vec!["change"]),
        Some(vec!["Approved", "Done"]),
        Some(vec!["done", "Deployed"]),
        Some(30),
    );
    let col_overlap = observe(&config, &overlap_settings, super::deadline()).await;
    assert_eq!(
        col_overlap.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        col_overlap.receipt.assessment.coverage_reasons,
        vec![CoverageReason::OverlappingSettings]
    );
    assert!(col_overlap.receipt.assessment.missing_parameters.is_empty());
    assert_eq!(fake.queries().len(), 0);
    let overlap_result = rules::result(
        "northwind",
        config.organization(),
        &config.target_name(),
        &col_overlap.receipt.inputs,
        &col_overlap.receipt.assessment,
        &overlap_settings,
        col_overlap.started_at,
    );
    assert!(overlap_result.blocking_settings().is_empty());
    assert_eq!(
        overlap_result.overlapping_settings(),
        &[
            APPROVED_STATES.key.to_owned(),
            IMPLEMENTED_STATES.key.to_owned()
        ]
    );
    assert!(
        overlap_result
            .collection()
            .coverage
            .complete_for_connection()
    );
    assert_eq!(
        verify_portable("northwind", &overlap_result),
        Outcome::InsufficientEvidence
    );
    // Tampered JudgedInputs claiming Passed under overlapping settings must judge InsufficientEvidence.
    let forged = JudgedInputs {
        judged: true,
        sampled_tickets: 1,
        approved: 1,
        ..JudgedInputs::default()
    };
    let forged_value = serde_json::to_value(&forged).unwrap();
    let judged = Judged {
        settings: overlap_settings,
        judged: &forged_value,
        finished_at: Utc::now(),
    };
    assert_eq!(
        (JUDGE.judge)(&judged),
        Some(ContractOutcome::InsufficientEvidence)
    );

    // 2b. Simultaneous unset team_keys + overlapping approved/implemented states keeps
    //     `setting_not_set` / `blocking_settings` separate from `overlapping_settings`.
    let both_settings = settings_with(
        None,
        Some(vec!["change"]),
        Some(vec!["Approved", "Done"]),
        Some(vec!["done"]),
        Some(30),
    );
    let col_both = observe(&config, &both_settings, super::deadline()).await;
    assert_eq!(fake.queries().len(), 0);
    assert_eq!(
        col_both.receipt.assessment.coverage_reasons,
        vec![
            CoverageReason::SettingNotSet,
            CoverageReason::OverlappingSettings
        ]
    );
    assert_eq!(
        col_both.receipt.assessment.missing_parameters,
        vec![rules::TEAM_KEYS.key.to_owned()]
    );
    let both_result = rules::result(
        "northwind",
        config.organization(),
        &config.target_name(),
        &col_both.receipt.inputs,
        &col_both.receipt.assessment,
        &both_settings,
        col_both.started_at,
    );
    assert_eq!(
        both_result.blocking_settings(),
        &[rules::TEAM_KEYS.key.to_owned()]
    );
    assert_eq!(
        both_result.overlapping_settings(),
        &[
            APPROVED_STATES.key.to_owned(),
            IMPLEMENTED_STATES.key.to_owned()
        ]
    );
    assert_eq!(
        verify_portable("northwind", &both_result),
        Outcome::InsufficientEvidence
    );

    // 3. Confirmed empty ticket_labels: Some([]) includes all issues in named teams.
    let all_labels = settings_with(
        Some(vec!["ENG"]),
        Some(Vec::new()),
        Some(vec!["Approved"]),
        Some(vec!["Deployed"]),
        Some(30),
    );
    let col_all = observe(&config, &all_labels, super::deadline()).await;
    assert_eq!(col_all.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(col_all.receipt.assessment.sampled_tickets, 1);
}

#[test]
fn offline_replay_rejects_tampered_receipt_and_judged_counts_and_fits_large_runs() {
    let now = Utc::now();
    let settings = default_settings();

    let make_ticket = |idx: usize| ObservedTicket {
        issue_id: format!("iss-{idx}"),
        identifier: format!("ENG-{idx:04}"),
        team_key: "ENG".to_owned(),
        labels: vec!["change".to_owned()],
        title: format!("Change deployment ticket number {idx} with audit metadata"),
        current_state: "Deployed".to_owned(),
        created_at: Some(now - ChronoDuration::hours(6)),
        completed_at: Some(now - ChronoDuration::hours(2)),
        requester: Some(Actor {
            id: CREATOR_ID.to_owned(),
            name: Some("Alice Chen".to_owned()),
        }),
        history: HistoryFetch::Ok {
            transitions: vec![
                StateTransition {
                    created_at: now - ChronoDuration::hours(4),
                    from_state: Some("In Review".to_owned()),
                    to_state: Some("Approved".to_owned()),
                    actor: Some(Actor {
                        id: APPROVER_ID.to_owned(),
                        name: Some("Priya Shah".to_owned()),
                    }),
                },
                StateTransition {
                    created_at: now - ChronoDuration::hours(2),
                    from_state: Some("Approved".to_owned()),
                    to_state: Some("Deployed".to_owned()),
                    actor: Some(Actor {
                        id: CREATOR_ID.to_owned(),
                        name: Some("Alice Chen".to_owned()),
                    }),
                },
            ],
        },
        attachments: AttachmentsFetch::Ok { links: Vec::new() },
    };

    let receipt = Receipt::new(
        Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            missing_teams: Vec::new(),
            organization_mismatch: false,
            tickets: vec![make_ticket(1)],
        },
        &settings,
    );
    assert_eq!(receipt.replay().unwrap().outcome, Outcome::Passed);

    // Tampered outcome is rejected.
    let mut bad_outcome = receipt.clone();
    bad_outcome.assessment.outcome = Outcome::Failed;
    assert_eq!(bad_outcome.replay(), Err(ReplayError::Diverged));

    // Tampered schema version is rejected.
    let mut bad_version = receipt.clone();
    bad_version.schema_version = 99;
    assert_eq!(bad_version.replay(), Err(ReplayError::UnsupportedVersion));

    // Tampered JudgedInputs counts (sum mismatch, overflow, non-zero while unjudged) are rejected.
    let bad_sum = JudgedInputs {
        judged: true,
        sampled_tickets: 5,
        approved: 1,
        ..JudgedInputs::default()
    };
    assert!(!bad_sum.consistent());
    assert_eq!(
        (JUDGE.judge)(&Judged {
            settings: settings.clone(),
            judged: &serde_json::to_value(&bad_sum).unwrap(),
            finished_at: now,
        }),
        None
    );

    let overflow = JudgedInputs {
        judged: true,
        sampled_tickets: u32::MAX,
        approved: u32::MAX,
        unapproved: 1,
        ..JudgedInputs::default()
    };
    assert!(!overflow.consistent());

    let unjudged_nonzero = JudgedInputs {
        judged: false,
        sampled_tickets: 1,
        approved: 1,
        ..JudgedInputs::default()
    };
    assert!(!unjudged_nonzero.consistent());

    // Malformed / non-conforming settings rejected by judge.
    assert_eq!(
        (JUDGE.judge)(&Judged {
            settings: crate::test_settings::Settings::defaults(&[]),
            judged: &serde_json::to_value(JudgedInputs::default()).unwrap(),
            finished_at: now,
        }),
        None
    );

    // Large run (300 issues) fits within portable::MAX_BYTES (64 KiB) and replays offline cleanly.
    let large_inputs = Inputs {
        observed_at: now,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        missing_teams: Vec::new(),
        organization_mismatch: false,
        tickets: (0..300).map(make_ticket).collect(),
    };
    let large_receipt = Receipt::new(large_inputs, &settings);
    assert_eq!(large_receipt.assessment.sampled_tickets, 300);
    let large_result = rules::result(
        "northwind",
        ORGANIZATION,
        "Linear (northwind)",
        &large_receipt.inputs,
        &large_receipt.assessment,
        &settings,
        now - ChronoDuration::seconds(5),
    );
    assert_eq!(verify_portable("northwind", &large_result), Outcome::Passed);
    assert!(
        large_result
            .observations()
            .iter()
            .any(|obs| obs.key == "tickets-not-listed")
    );
}

#[tokio::test]
async fn secrets_never_appear_in_debug_receipts_check_records_or_logs() {
    #[derive(Clone, Default)]
    struct LogBuf(Arc<Mutex<Vec<u8>>>);
    impl Write for LogBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let logs = LogBuf::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let fake = FakeLinear::start().await;
    fake.serve_approved(Utc::now());
    let (_dir, token_path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, token_path);
    let collected = observe(&config, &default_settings(), super::deadline()).await;
    let result = rules::result(
        "northwind",
        config.organization(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );

    let bundle = portable::export("northwind", &result).unwrap();
    let record_json = serde_json::to_string(&bundle).unwrap();
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let config_debug = format!("{config:?}");

    // Also exercise passing AND failing OAuth client_credentials runs under the same tracing
    // subscriber so neither the client secret nor any minted bearer token leaks into logs, Debug,
    // receipts, or portable check records.
    let minted_sentinel = "lin-oauth-minted-log-sentinel";
    let fake_oauth_ok = FakeLinear::start().await;
    fake_oauth_ok.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake_oauth_ok.set_oauth_issued_tokens(vec![minted_sentinel]);
    fake_oauth_ok.serve_approved(Utc::now());
    let (_od1, op1) = client_secret_file();
    let oauth_config = Config::fixture_oauth(
        "northwind",
        fake_oauth_ok.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        op1,
    );
    let oauth_collected = observe(&oauth_config, &default_settings(), super::deadline()).await;
    assert_eq!(oauth_collected.receipt.assessment.outcome, Outcome::Passed);
    let oauth_result = rules::result(
        "northwind",
        oauth_config.organization(),
        &oauth_config.target_name(),
        &oauth_collected.receipt.inputs,
        &oauth_collected.receipt.assessment,
        &oauth_collected.settings,
        oauth_collected.started_at,
    );
    let oauth_bundle = portable::export("northwind", &oauth_result).unwrap();
    let oauth_record_json = serde_json::to_string(&oauth_bundle).unwrap();
    let oauth_receipt_json = serde_json::to_string(&oauth_collected.receipt).unwrap();
    let oauth_config_debug = format!("{oauth_config:?}");

    let fake_oauth_refused = FakeLinear::start().await;
    fake_oauth_refused.set_oauth_token_pages(vec![Page {
        status: StatusCode::BAD_REQUEST,
        body: PageBody::Json(json!({
            "error": "invalid_client",
            "error_description": "Invalid client credentials"
        })),
        headers: Vec::new(),
    }]);
    let (_od2, op2) = client_secret_file();
    let oauth_refused_cfg = Config::fixture_oauth(
        "northwind",
        fake_oauth_refused.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        op2,
    );
    let oauth_refused_col =
        observe(&oauth_refused_cfg, &default_settings(), super::deadline()).await;
    assert_eq!(oauth_refused_col.failure, Some(Failure::TokenRefused));
    let oauth_refused_receipt_json = serde_json::to_string(&oauth_refused_col.receipt).unwrap();

    let fake_oauth_401 = FakeLinear::start().await;
    fake_oauth_401.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake_oauth_401.set_oauth_issued_tokens(vec![
        "lin-oauth-minted-log-sentinel-1",
        "lin-oauth-minted-log-sentinel-2",
    ]);
    fake_oauth_401.serve_approved(Utc::now());
    fake_oauth_401.refuse_auth();
    let (_od3, op3) = client_secret_file();
    let oauth_401_cfg = Config::fixture_oauth(
        "northwind",
        fake_oauth_401.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        op3,
    );
    let oauth_401_col = observe(&oauth_401_cfg, &default_settings(), super::deadline()).await;
    assert_eq!(oauth_401_col.failure, Some(Failure::TokenRefused));
    let oauth_401_receipt_json = serde_json::to_string(&oauth_401_col.receipt).unwrap();

    let log_output = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();

    for haystack in [
        &record_json,
        &receipt_json,
        &config_debug,
        &oauth_record_json,
        &oauth_receipt_json,
        &oauth_config_debug,
        &oauth_refused_receipt_json,
        &oauth_401_receipt_json,
        &log_output,
    ] {
        assert!(!haystack.contains(OAUTH_TOKEN));
        assert!(!haystack.contains(CLIENT_SECRET));
        assert!(!haystack.contains(minted_sentinel));
        assert!(!haystack.contains("Bearer "));
        assert!(!haystack.contains("secret-query"));
    }
    assert_eq!(
        fake.observed_auth_headers()[0],
        format!("Bearer {OAUTH_TOKEN}")
    );
    assert_eq!(
        fake_oauth_ok.observed_auth_headers()[0],
        format!("Bearer {minted_sentinel}")
    );
}

#[tokio::test]
async fn personal_api_key_or_unreadable_token_file_marks_revoked_without_network_calls() {
    let fake = FakeLinear::start().await;
    fake.serve_approved(Utc::now());

    // 1. Personal API Key (`lin_api_...`) rejected locally before any HTTP call.
    let (_dir, pak_path) = token_file_with("lin_api_do_not_accept_rw_keys\n");
    let cfg_pak = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, pak_path);
    let col_pak = observe(&cfg_pak, &default_settings(), super::deadline()).await;
    assert_eq!(col_pak.failure, Some(Failure::TokenUnreadable));
    assert_eq!(col_pak.health.state, HealthState::Revoked);
    assert_eq!(
        col_pak.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(fake.queries().len(), 0);

    // 2. Missing file rejected locally before any HTTP call.
    let missing_path = std::env::temp_dir().join("open-compliance-nonexistent-linear-token");
    let cfg_missing = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, missing_path);
    let col_missing = observe(&cfg_missing, &default_settings(), super::deadline()).await;
    assert_eq!(col_missing.failure, Some(Failure::TokenUnreadable));
    assert_eq!(col_missing.health.state, HealthState::Revoked);
    assert_eq!(fake.queries().len(), 0);
}

#[test]
fn missing_requester_and_missing_approver_identity_stay_insufficient_evidence() {
    let now = Utc::now();
    let settings = default_settings();
    let inputs = Inputs {
        observed_at: now,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        missing_teams: Vec::new(),
        organization_mismatch: false,
        tickets: vec![
            ObservedTicket {
                issue_id: "iss-no-req".to_owned(),
                identifier: "ENG-501".to_owned(),
                team_key: "ENG".to_owned(),
                labels: vec!["change".to_owned()],
                title: "Missing creator".to_owned(),
                current_state: "Deployed".to_owned(),
                created_at: Some(now - ChronoDuration::hours(6)),
                completed_at: Some(now - ChronoDuration::hours(2)),
                requester: None,
                history: HistoryFetch::Ok {
                    transitions: vec![
                        StateTransition {
                            created_at: now - ChronoDuration::hours(4),
                            from_state: Some("In Review".to_owned()),
                            to_state: Some("Approved".to_owned()),
                            actor: Some(Actor {
                                id: APPROVER_ID.to_owned(),
                                name: Some("Priya Shah".to_owned()),
                            }),
                        },
                        StateTransition {
                            created_at: now - ChronoDuration::hours(2),
                            from_state: Some("Approved".to_owned()),
                            to_state: Some("Deployed".to_owned()),
                            actor: None,
                        },
                    ],
                },
                attachments: AttachmentsFetch::Ok { links: Vec::new() },
            },
            ObservedTicket {
                issue_id: "iss-no-actor".to_owned(),
                identifier: "ENG-502".to_owned(),
                team_key: "ENG".to_owned(),
                labels: vec!["change".to_owned()],
                title: "Missing approval actor".to_owned(),
                current_state: "Deployed".to_owned(),
                created_at: Some(now - ChronoDuration::hours(6)),
                completed_at: Some(now - ChronoDuration::hours(2)),
                requester: Some(Actor {
                    id: CREATOR_ID.to_owned(),
                    name: Some("Alice Chen".to_owned()),
                }),
                history: HistoryFetch::Ok {
                    transitions: vec![
                        StateTransition {
                            created_at: now - ChronoDuration::hours(4),
                            from_state: Some("In Review".to_owned()),
                            to_state: Some("Approved".to_owned()),
                            actor: None,
                        },
                        StateTransition {
                            created_at: now - ChronoDuration::hours(2),
                            from_state: Some("Approved".to_owned()),
                            to_state: Some("Deployed".to_owned()),
                            actor: Some(Actor {
                                id: CREATOR_ID.to_owned(),
                                name: Some("Alice Chen".to_owned()),
                            }),
                        },
                    ],
                },
                attachments: AttachmentsFetch::Ok { links: Vec::new() },
            },
        ],
    };

    let assessment = rules::assess(&inputs, &settings);
    assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(assessment.undecided, 2);
    assert_eq!(
        assessment.tickets[0].standing,
        TicketStanding::MissingRequester
    );
    assert_eq!(
        assessment.tickets[1].standing,
        TicketStanding::ApproverIdentityMissing
    );
    assert_eq!(PARAMETERS.parameters.len(), 7);
    assert_eq!(PARAMETERS_V1.parameters.len(), 5);
}

#[test]
fn created_in_implemented_state_blocks_retroactive_approval_bypass_and_evasion() {
    let now = Utc::now();
    let settings = default_settings();
    let alice = Actor {
        id: CREATOR_ID.to_owned(),
        name: Some("Alice Chen".to_owned()),
    };
    let priya = Actor {
        id: APPROVER_ID.to_owned(),
        name: Some("Priya Shah".to_owned()),
    };

    let eval_single = |ticket: ObservedTicket| {
        let inputs = Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            missing_teams: Vec::new(),
            organization_mismatch: false,
            tickets: vec![ticket],
        };
        rules::assess(&inputs, &settings)
    };

    // 1. Created directly in Done (T0), peer moves Done -> Approved (T1), creator moves
    // Approved -> Done (T2) -> MUST fail as ApprovedAfterImplementation, never Approved.
    let bypass = eval_single(ObservedTicket {
        issue_id: "iss-999".to_owned(),
        identifier: "ENG-999".to_owned(),
        team_key: "ENG".to_owned(),
        labels: vec!["change".to_owned()],
        title: "Created directly in Done then reopened for retroactive approval".to_owned(),
        current_state: "Done".to_owned(),
        created_at: Some(now - ChronoDuration::hours(6)),
        completed_at: Some(now - ChronoDuration::hours(2)),
        requester: Some(alice.clone()),
        history: HistoryFetch::Ok {
            transitions: vec![
                StateTransition {
                    created_at: now - ChronoDuration::hours(4),
                    from_state: Some("Done".to_owned()),
                    to_state: Some("Approved".to_owned()),
                    actor: Some(priya.clone()),
                },
                StateTransition {
                    created_at: now - ChronoDuration::hours(2),
                    from_state: Some("Approved".to_owned()),
                    to_state: Some("Done".to_owned()),
                    actor: Some(alice.clone()),
                },
            ],
        },
        attachments: AttachmentsFetch::Ok { links: Vec::new() },
    });
    assert_eq!(bypass.outcome, Outcome::Failed);
    assert_eq!(bypass.sampled_tickets, 1);
    assert_eq!(
        bypass.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );
    assert_eq!(
        bypass.tickets[0].implemented_at,
        Some(now - ChronoDuration::hours(6))
    );

    // 2. Created directly in Done (T0), moved Done -> Open (T1), left in Open -> MUST be sampled
    // and fail as Unapproved (cannot evade sampling).
    let evasion = eval_single(ObservedTicket {
        issue_id: "iss-998".to_owned(),
        identifier: "ENG-998".to_owned(),
        team_key: "ENG".to_owned(),
        labels: vec!["change".to_owned()],
        title: "Created in Done then moved back to Open".to_owned(),
        current_state: "Open".to_owned(),
        created_at: Some(now - ChronoDuration::hours(6)),
        completed_at: None,
        requester: Some(alice.clone()),
        history: HistoryFetch::Ok {
            transitions: vec![StateTransition {
                created_at: now - ChronoDuration::hours(4),
                from_state: Some("Done".to_owned()),
                to_state: Some("Open".to_owned()),
                actor: Some(alice.clone()),
            }],
        },
        attachments: AttachmentsFetch::Ok { links: Vec::new() },
    });
    assert_eq!(evasion.outcome, Outcome::Failed);
    assert_eq!(evasion.sampled_tickets, 1);
    assert_eq!(evasion.tickets[0].standing, TicketStanding::Unapproved);

    // 3. Created in Done with missing created_at and Done -> Open -> UnreadableHistory.
    let missing_created = eval_single(ObservedTicket {
        issue_id: "iss-997".to_owned(),
        identifier: "ENG-997".to_owned(),
        team_key: "ENG".to_owned(),
        labels: vec!["change".to_owned()],
        title: "Created in Done without createdAt".to_owned(),
        current_state: "Open".to_owned(),
        created_at: None,
        completed_at: None,
        requester: Some(alice.clone()),
        history: HistoryFetch::Ok {
            transitions: vec![StateTransition {
                created_at: now - ChronoDuration::hours(4),
                from_state: Some("Done".to_owned()),
                to_state: Some("Open".to_owned()),
                actor: Some(alice.clone()),
            }],
        },
        attachments: AttachmentsFetch::Ok { links: Vec::new() },
    });
    assert_eq!(missing_created.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        missing_created.tickets[0].standing,
        TicketStanding::UnreadableHistory
    );

    // 4. Created in Done with zero history -> Unapproved (Fail).
    let zero_history = eval_single(ObservedTicket {
        issue_id: "iss-995".to_owned(),
        identifier: "ENG-995".to_owned(),
        team_key: "ENG".to_owned(),
        labels: vec!["change".to_owned()],
        title: "Created in Done with empty history".to_owned(),
        current_state: "Done".to_owned(),
        created_at: Some(now - ChronoDuration::hours(6)),
        completed_at: Some(now - ChronoDuration::hours(6)),
        requester: Some(alice.clone()),
        history: HistoryFetch::Ok {
            transitions: Vec::new(),
        },
        attachments: AttachmentsFetch::Ok { links: Vec::new() },
    });
    assert_eq!(zero_history.outcome, Outcome::Failed);
    assert_eq!(zero_history.tickets[0].standing, TicketStanding::Unapproved);

    // 5. Same-timestamp Open -> Done and Done -> Deployed after pre-implementation approval must
    // NOT false-positive as created-in-Done.
    let same_ts = now - ChronoDuration::hours(2);
    let legit = eval_single(ObservedTicket {
        issue_id: "iss-994".to_owned(),
        identifier: "ENG-994".to_owned(),
        team_key: "ENG".to_owned(),
        labels: vec!["change".to_owned()],
        title: "Same-timestamp implemented transition".to_owned(),
        current_state: "Deployed".to_owned(),
        created_at: Some(now - ChronoDuration::hours(6)),
        completed_at: Some(same_ts),
        requester: Some(alice.clone()),
        history: HistoryFetch::Ok {
            transitions: vec![
                StateTransition {
                    created_at: now - ChronoDuration::hours(4),
                    from_state: Some("In Review".to_owned()),
                    to_state: Some("Approved".to_owned()),
                    actor: Some(priya),
                },
                StateTransition {
                    created_at: same_ts,
                    from_state: Some("Approved".to_owned()),
                    to_state: Some("Done".to_owned()),
                    actor: Some(alice.clone()),
                },
                StateTransition {
                    created_at: same_ts,
                    from_state: Some("Done".to_owned()),
                    to_state: Some("Deployed".to_owned()),
                    actor: Some(alice),
                },
            ],
        },
        attachments: AttachmentsFetch::Ok { links: Vec::new() },
    });
    assert_eq!(legit.outcome, Outcome::Passed);
    assert_eq!(legit.tickets[0].standing, TicketStanding::Approved);
}

#[tokio::test]
async fn graphql_errors_classified_before_data_deserialization_on_null_or_partial_data() {
    let settings = default_settings();

    // HTTP 200 with malformed/null data.issues.nodes=[null] + AUTHENTICATION_ERROR -> Revoked.
    let fake_auth = FakeLinear::start().await;
    fake_auth.serve_default_teams();
    fake_auth.set_issues(
        "",
        vec![Page::ok(json!({
            "data": { "issues": { "nodes": [null] } },
            "errors": [{
                "message": "Authentication required",
                "extensions": { "code": "AUTHENTICATION_ERROR" }
            }]
        }))],
    );
    let (_d1, p1) = token_file();
    let cfg1 = Config::fixture("northwind", fake_auth.origin.clone(), ORGANIZATION, p1);
    let col1 = observe(&cfg1, &settings, super::deadline()).await;
    assert_eq!(col1.failure, Some(Failure::TokenRefused));
    assert_eq!(col1.health.state, HealthState::Revoked);
    assert_eq!(
        col1.receipt.inputs.listing_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(
        col1.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );

    // HTTP 200 with data.issues.nodes=[null] + FORBIDDEN -> MissingPermission + ["read"].
    let fake_forb = FakeLinear::start().await;
    fake_forb.serve_default_teams();
    fake_forb.set_issues(
        "",
        vec![Page::ok(json!({
            "data": { "issues": { "nodes": [null] } },
            "errors": [{
                "message": "Forbidden",
                "extensions": { "code": "FORBIDDEN" }
            }]
        }))],
    );
    let (_d2, p2) = token_file();
    let cfg2 = Config::fixture("northwind", fake_forb.origin.clone(), ORGANIZATION, p2);
    let col2 = observe(&cfg2, &settings, super::deadline()).await;
    assert_eq!(col2.health.state, HealthState::Degraded);
    assert_eq!(col2.health.reason, Some(CoverageReason::MissingPermission));
    assert_eq!(
        col2.receipt.inputs.listing_error,
        Some(SourceError::ScopeDenied)
    );
    assert_eq!(col2.receipt.inputs.missing_scopes, vec!["read".to_owned()]);

    // HTTP 400 with data.issues.nodes=[null] + RATELIMITED -> retries and classifies RateLimit.
    let fake_rl = FakeLinear::start().await;
    fake_rl.serve_default_teams();
    fake_rl.set_issues(
        "",
        vec![Page {
            status: StatusCode::BAD_REQUEST,
            body: super::test_support::PageBody::Json(json!({
                "data": { "issues": { "nodes": [null] } },
                "errors": [{
                    "message": "Rate limit exceeded",
                    "extensions": { "code": "RATELIMITED" }
                }]
            })),
            headers: Vec::new(),
        }],
    );
    let (_d3, p3) = token_file();
    let cfg3 = Config::fixture_with_backoff(
        "northwind",
        fake_rl.origin.clone(),
        ORGANIZATION,
        p3,
        Duration::from_millis(1),
    );
    let col3 = observe(&cfg3, &settings, super::deadline()).await;
    assert_eq!(col3.failure, Some(Failure::RateLimited));
    assert_eq!(col3.health.reason, Some(CoverageReason::RateLimit));
    assert!(fake_rl.hits("issues:") > 1);
}

#[test]
fn out_of_scope_attachment_errors_do_not_poison_sampled_passing_run() {
    let now = Utc::now();
    let settings = default_settings();
    let alice = Actor {
        id: CREATOR_ID.to_owned(),
        name: Some("Alice Chen".to_owned()),
    };
    let priya = Actor {
        id: APPROVER_ID.to_owned(),
        name: Some("Priya Shah".to_owned()),
    };

    let approved_in_window = ObservedTicket {
        issue_id: "iss-ok".to_owned(),
        identifier: "ENG-101".to_owned(),
        team_key: "ENG".to_owned(),
        labels: vec!["change".to_owned()],
        title: "Approved change in window".to_owned(),
        current_state: "Deployed".to_owned(),
        created_at: Some(now - ChronoDuration::hours(6)),
        completed_at: Some(now - ChronoDuration::hours(2)),
        requester: Some(alice.clone()),
        history: HistoryFetch::Ok {
            transitions: vec![
                StateTransition {
                    created_at: now - ChronoDuration::hours(4),
                    from_state: Some("In Review".to_owned()),
                    to_state: Some("Approved".to_owned()),
                    actor: Some(priya.clone()),
                },
                StateTransition {
                    created_at: now - ChronoDuration::hours(2),
                    from_state: Some("Approved".to_owned()),
                    to_state: Some("Deployed".to_owned()),
                    actor: Some(alice.clone()),
                },
            ],
        },
        attachments: AttachmentsFetch::Ok { links: Vec::new() },
    };

    // Unimplemented In Progress issue whose attachments failed pagination.
    let unimplemented_att_err = ObservedTicket {
        issue_id: "iss-wip".to_owned(),
        identifier: "ENG-102".to_owned(),
        team_key: "ENG".to_owned(),
        labels: vec!["change".to_owned()],
        title: "In Progress issue with attachment error".to_owned(),
        current_state: "In Progress".to_owned(),
        created_at: Some(now - ChronoDuration::hours(5)),
        completed_at: None,
        requester: Some(alice.clone()),
        history: HistoryFetch::Ok {
            transitions: vec![StateTransition {
                created_at: now - ChronoDuration::hours(4),
                from_state: Some("Backlog".to_owned()),
                to_state: Some("In Progress".to_owned()),
                actor: Some(alice.clone()),
            }],
        },
        attachments: AttachmentsFetch::Error {
            error: SourceError::PaginationGap,
        },
    };

    // Implemented 45 days ago (outside 30-day lookback) with attachment error.
    let old_att_err = ObservedTicket {
        issue_id: "iss-old".to_owned(),
        identifier: "ENG-103".to_owned(),
        team_key: "ENG".to_owned(),
        labels: vec!["change".to_owned()],
        title: "Old out-of-window issue with attachment error".to_owned(),
        current_state: "Deployed".to_owned(),
        created_at: Some(now - ChronoDuration::days(46)),
        completed_at: Some(now - ChronoDuration::days(45)),
        requester: Some(alice.clone()),
        history: HistoryFetch::Ok {
            transitions: vec![StateTransition {
                created_at: now - ChronoDuration::days(45),
                from_state: Some("Approved".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            }],
        },
        attachments: AttachmentsFetch::Error {
            error: SourceError::Unavailable,
        },
    };

    let clean_assessment = rules::assess(
        &Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            missing_teams: Vec::new(),
            organization_mismatch: false,
            tickets: vec![
                approved_in_window.clone(),
                unimplemented_att_err,
                old_att_err,
            ],
        },
        &settings,
    );
    assert_eq!(clean_assessment.outcome, Outcome::Passed);
    assert_eq!(clean_assessment.coverage, CoverageState::Complete);
    assert!(clean_assessment.coverage_reasons.is_empty());
    assert_eq!(clean_assessment.sampled_tickets, 1);
    assert_eq!(clean_assessment.approved, 1);

    // By contrast, an IN-WINDOW implemented issue with attachment error still records Partial.
    let mut in_window_att_err = approved_in_window;
    in_window_att_err.attachments = AttachmentsFetch::Error {
        error: SourceError::PaginationGap,
    };
    let poisoned = rules::assess(
        &Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            missing_teams: Vec::new(),
            organization_mismatch: false,
            tickets: vec![in_window_att_err],
        },
        &settings,
    );
    assert_eq!(poisoned.outcome, Outcome::InsufficientEvidence);
    assert_eq!(poisoned.coverage, CoverageState::Partial);
    assert_eq!(
        poisoned.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );
}

#[tokio::test]
async fn null_labels_connection_in_issues_response_fails_closed() {
    let now = Utc::now();
    let settings = default_settings();

    // Page 1 returns one valid approved issue and one issue with "labels": null -> InvalidResponse.
    let fake_p1 = FakeLinear::start().await;
    fake_p1.serve_default_teams();
    let null_labels_issue = json!({
        "id": "iss-null-lbl",
        "identifier": "ENG-404",
        "title": "Unapproved issue with null labels",
        "url": format!("https://linear.app/{ORGANIZATION}/issue/ENG-404"),
        "createdAt": linear_ts(now - ChronoDuration::hours(6)),
        "completedAt": linear_ts(now - ChronoDuration::hours(2)),
        "team": { "id": "team-eng-1", "key": "ENG", "name": "Engineering" },
        "state": { "id": "state-Done", "name": "Done", "type": "completed" },
        "creator": user_json(CREATOR_ID, "Alice Chen"),
        "labels": null,
    });
    fake_p1.set_issues(
        "",
        vec![Page::data(issues_data(
            vec![
                issue_json(
                    "iss-101",
                    "ENG-101",
                    "team-eng-1",
                    "ENG",
                    "Approved change",
                    "Deployed",
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                    now - ChronoDuration::hours(6),
                    Some(now - ChronoDuration::hours(2)),
                    vec!["change"],
                ),
                null_labels_issue.clone(),
            ],
            false,
            None,
        ))],
    );
    fake_p1.set_issue_details(
        "iss-101",
        vec![Page::data(issue_details_data(
            "iss-101",
            vec![
                state_transition_json(
                    "h1",
                    now - ChronoDuration::hours(4),
                    Some("In Review"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
                state_transition_json(
                    "h2",
                    now - ChronoDuration::hours(2),
                    Some("Approved"),
                    Some("Deployed"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
            ],
            false,
            None,
            Vec::new(),
            false,
            None,
        ))],
    );

    let (_d1, p1) = token_file();
    let cfg1 = Config::fixture("northwind", fake_p1.origin.clone(), ORGANIZATION, p1);
    let col1 = observe(&cfg1, &settings, super::deadline()).await;
    assert_eq!(
        col1.receipt.inputs.listing_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        col1.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    // Page 2 returning "labels": null -> PaginationGap.
    let fake_p2 = FakeLinear::start().await;
    fake_p2.serve_default_teams();
    fake_p2.set_issues(
        "",
        vec![Page::data(issues_data(
            vec![issue_json(
                "iss-101",
                "ENG-101",
                "team-eng-1",
                "ENG",
                "Approved change",
                "Deployed",
                Some(user_json(CREATOR_ID, "Alice Chen")),
                now - ChronoDuration::hours(6),
                Some(now - ChronoDuration::hours(2)),
                vec!["change"],
            )],
            true,
            Some("c2"),
        ))],
    );
    fake_p2.set_issues(
        "c2",
        vec![Page::data(issues_data(
            vec![null_labels_issue],
            false,
            None,
        ))],
    );
    fake_p2.set_issue_details(
        "iss-101",
        vec![Page::data(issue_details_data(
            "iss-101",
            vec![
                state_transition_json(
                    "h1",
                    now - ChronoDuration::hours(4),
                    Some("In Review"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
                state_transition_json(
                    "h2",
                    now - ChronoDuration::hours(2),
                    Some("Approved"),
                    Some("Deployed"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
            ],
            false,
            None,
            Vec::new(),
            false,
            None,
        ))],
    );

    let (_d2, p2) = token_file();
    let cfg2 = Config::fixture("northwind", fake_p2.origin.clone(), ORGANIZATION, p2);
    let col2 = observe(&cfg2, &settings, super::deadline()).await;
    assert_eq!(
        col2.receipt.inputs.listing_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        col2.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
}

#[test]
fn receipt_decides_under_rejects_widened_scope_and_allows_narrowed_scope() {
    let now = Utc::now();
    let stored_settings = settings_with(
        Some(vec!["ENG"]),
        Some(vec!["change"]),
        Some(vec!["Approved"]),
        Some(vec!["Deployed"]),
        Some(30),
    );
    let inputs = Inputs {
        observed_at: now,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        missing_teams: Vec::new(),
        organization_mismatch: false,
        tickets: vec![ObservedTicket {
            issue_id: "iss-1".to_owned(),
            identifier: "ENG-1".to_owned(),
            team_key: "ENG".to_owned(),
            labels: vec!["change".to_owned()],
            title: "Approved change".to_owned(),
            current_state: "Deployed".to_owned(),
            created_at: Some(now - ChronoDuration::hours(6)),
            completed_at: Some(now - ChronoDuration::hours(2)),
            requester: Some(Actor {
                id: CREATOR_ID.to_owned(),
                name: Some("Alice Chen".to_owned()),
            }),
            history: HistoryFetch::Ok {
                transitions: vec![
                    StateTransition {
                        created_at: now - ChronoDuration::hours(4),
                        from_state: Some("In Review".to_owned()),
                        to_state: Some("Approved".to_owned()),
                        actor: Some(Actor {
                            id: APPROVER_ID.to_owned(),
                            name: Some("Priya Shah".to_owned()),
                        }),
                    },
                    StateTransition {
                        created_at: now - ChronoDuration::hours(2),
                        from_state: Some("Approved".to_owned()),
                        to_state: Some("Deployed".to_owned()),
                        actor: Some(Actor {
                            id: CREATOR_ID.to_owned(),
                            name: Some("Alice Chen".to_owned()),
                        }),
                    },
                ],
            },
            attachments: AttachmentsFetch::Ok { links: Vec::new() },
        }],
    };
    let receipt = Receipt::new(inputs.clone(), &stored_settings);
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);

    // Same settings -> covered.
    assert!(receipt_decides_under(&receipt, &stored_settings));

    // Widening team_keys -> NOT covered.
    let wider_teams = settings_with(
        Some(vec!["ENG", "SEC"]),
        Some(vec!["change"]),
        Some(vec!["Approved"]),
        Some(vec!["Deployed"]),
        Some(30),
    );
    assert!(!receipt_decides_under(&receipt, &wider_teams));

    // Widening ticket_labels to empty (all issues) -> NOT covered.
    let all_labels = settings_with(
        Some(vec!["ENG"]),
        Some(Vec::new()),
        Some(vec!["Approved"]),
        Some(vec!["Deployed"]),
        Some(30),
    );
    assert!(!receipt_decides_under(&receipt, &all_labels));

    // Adding a new label -> NOT covered.
    let wider_labels = settings_with(
        Some(vec!["ENG"]),
        Some(vec!["change", "access-request"]),
        Some(vec!["Approved"]),
        Some(vec!["Deployed"]),
        Some(30),
    );
    assert!(!receipt_decides_under(&receipt, &wider_labels));

    // Widening implemented_states -> NOT covered.
    let wider_states = settings_with(
        Some(vec!["ENG"]),
        Some(vec!["change"]),
        Some(vec!["Approved"]),
        Some(vec!["Deployed", "Done"]),
        Some(30),
    );
    assert!(!receipt_decides_under(&receipt, &wider_states));

    // Widening lookback_days -> NOT covered.
    let wider_window = settings_with(
        Some(vec!["ENG"]),
        Some(vec!["change"]),
        Some(vec!["Approved"]),
        Some(vec!["Deployed"]),
        Some(90),
    );
    assert!(!receipt_decides_under(&receipt, &wider_window));

    // Narrowing lookback_days while keeping sampled ticket in window -> covered.
    let narrower_window = settings_with(
        Some(vec!["ENG"]),
        Some(vec!["change"]),
        Some(vec!["Approved"]),
        Some(vec!["Deployed"]),
        Some(14),
    );
    assert!(receipt_decides_under(&receipt, &narrower_window));

    // Receipt collected with ticket_labels = [] covers narrowing to ["change"].
    let all_labels_receipt = Receipt::new(inputs, &all_labels);
    assert!(receipt_decides_under(&all_labels_receipt, &stored_settings));
}

#[test]
fn receipt_replay_rejects_tampered_collector_version_and_unnormalized_parameters() {
    let now = Utc::now();
    let settings = default_settings();
    let receipt = Receipt::new(
        Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            missing_teams: Vec::new(),
            organization_mismatch: false,
            tickets: Vec::new(),
        },
        &settings,
    );
    assert!(receipt.replay().is_ok());

    // Tampered collector_version -> UnsupportedVersion on both replay and replay_with_settings.
    let mut bad_collector = receipt.clone();
    bad_collector.collector_version = "tampered@99".to_owned();
    assert_eq!(bad_collector.replay(), Err(ReplayError::UnsupportedVersion));
    assert_eq!(
        bad_collector.replay_with_settings(&settings),
        Err(ReplayError::UnsupportedVersion)
    );

    // Unnormalized / duplicate / uppercase team_keys -> Diverged.
    let mut unnormalized_keys = receipt.clone();
    unnormalized_keys.parameters.team_keys = Some(vec!["  ENG  ".to_owned(), "eng".to_owned()]);
    assert_eq!(unnormalized_keys.replay(), Err(ReplayError::Diverged));

    // Out-of-bounds lookback_days (> MAX_DAYS) -> Diverged.
    let mut bad_days = receipt;
    bad_days.parameters.lookback_days = Some(99_999);
    assert_eq!(bad_days.replay(), Err(ReplayError::Diverged));
}

#[tokio::test]
async fn case_colliding_team_keys_preserve_all_team_ids_and_hyphenated_team_fallback_works() {
    let now = Utc::now();

    // 1. Two teams colliding on case-insensitive key ("ENG" and "eng") both appear in $teamIds.
    let fake_collide = FakeLinear::start().await;
    fake_collide.set_teams(
        "",
        vec![Page::data(teams_data(
            ORGANIZATION,
            vec![
                team_json("team-eng-upper", "ENG", "Engineering Upper"),
                team_json("team-eng-lower", "eng", "Engineering Lower"),
            ],
            false,
            None,
        ))],
    );
    fake_collide.set_issues("", vec![Page::data(issues_data(Vec::new(), false, None))]);
    let (_d1, p1) = token_file();
    let cfg1 = Config::fixture("northwind", fake_collide.origin.clone(), ORGANIZATION, p1);
    let _ = observe(&cfg1, &default_settings(), super::deadline()).await;
    let issues_vars = fake_collide
        .variables()
        .into_iter()
        .find(|vars| vars.get("teamIds").is_some())
        .expect("TicketingIssues call recorded");
    assert_eq!(
        issues_vars["teamIds"],
        json!(["team-eng-lower", "team-eng-upper"])
    );

    // 2. Null team object on hyphenated team key "SEC-OPS-101" falls back to "SEC-OPS".
    let fake_hyphen = FakeLinear::start().await;
    fake_hyphen.set_teams(
        "",
        vec![Page::data(teams_data(
            ORGANIZATION,
            vec![team_json("team-sec-ops", "SEC-OPS", "Security Operations")],
            false,
            None,
        ))],
    );
    let issue_without_team = json!({
        "id": "iss-sec-ops-101",
        "identifier": "SEC-OPS-101",
        "title": "Rotate HSM key",
        "url": format!("https://linear.app/{ORGANIZATION}/issue/SEC-OPS-101"),
        "createdAt": linear_ts(now - ChronoDuration::hours(6)),
        "completedAt": linear_ts(now - ChronoDuration::hours(2)),
        "team": null,
        "state": { "id": "st-Deployed", "name": "Deployed", "type": "completed" },
        "creator": user_json(CREATOR_ID, "Alice Chen"),
        "labels": {
            "nodes": [{ "name": "change" }],
            "pageInfo": page_info_json(false, None),
        }
    });
    fake_hyphen.set_issues(
        "",
        vec![Page::data(issues_data(
            vec![issue_without_team],
            false,
            None,
        ))],
    );
    fake_hyphen.set_issue_details(
        "iss-sec-ops-101",
        vec![Page::data(issue_details_data(
            "iss-sec-ops-101",
            vec![
                state_transition_json(
                    "h1",
                    now - ChronoDuration::hours(4),
                    Some("In Review"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
                state_transition_json(
                    "h2",
                    now - ChronoDuration::hours(2),
                    Some("Approved"),
                    Some("Deployed"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
            ],
            false,
            None,
            Vec::new(),
            false,
            None,
        ))],
    );
    let sec_ops_settings = settings_with(
        Some(vec!["SEC-OPS"]),
        Some(vec!["change"]),
        Some(vec!["Approved"]),
        Some(vec!["Deployed"]),
        Some(30),
    );
    let (_d2, p2) = token_file();
    let cfg2 = Config::fixture("northwind", fake_hyphen.origin.clone(), ORGANIZATION, p2);
    let col2 = observe(&cfg2, &sec_ops_settings, super::deadline()).await;
    assert_eq!(col2.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(col2.receipt.assessment.sampled_tickets, 1);
    assert_eq!(col2.receipt.assessment.tickets[0].team_key, "SEC-OPS");
}

#[tokio::test]
async fn unexhausted_rate_limit_bucket_reset_does_not_suppress_retry() {
    let now = Utc::now();
    let far_future_ms = (now + ChronoDuration::hours(1))
        .timestamp_millis()
        .to_string();
    let expired_ms = (now - ChronoDuration::seconds(1))
        .timestamp_millis()
        .to_string();

    let fake = FakeLinear::start().await;
    fake.serve_approved(now);
    // Override TicketingTeams: first attempt returns 429 where Requests is exhausted (past reset ->
    // short 1ms backoff) while Complexity still has remaining=5000 with a 1-hour reset.
    fake.set_teams(
        "",
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS)
                .header("x-ratelimit-requests-remaining", "0")
                .header("x-ratelimit-requests-reset", &expired_ms)
                .header("x-ratelimit-complexity-remaining", "5000")
                .header("x-ratelimit-complexity-reset", &far_future_ms),
            Page::data(teams_data(
                ORGANIZATION,
                vec![team_json("team-eng-1", "ENG", "Engineering")],
                false,
                None,
            )),
        ],
    );

    let (_dir, token_path) = token_file();
    let config = Config::fixture_with_backoff(
        "northwind",
        fake.origin.clone(),
        ORGANIZATION,
        token_path,
        Duration::from_millis(1),
    );
    let collected = observe(&config, &default_settings(), super::deadline()).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(fake.hits("teams:"), 2);
}

#[tokio::test]
async fn archived_implemented_issues_in_window_are_evaluated_and_all_queries_include_archived() {
    let now = Utc::now();
    let fake = FakeLinear::start().await;
    fake.serve_default_teams();

    let active_approved = issue_json(
        "iss-active",
        "ENG-101",
        "team-eng-1",
        "ENG",
        "Active approved change",
        "Deployed",
        Some(user_json(CREATOR_ID, "Alice Chen")),
        now - ChronoDuration::hours(6),
        Some(now - ChronoDuration::hours(2)),
        vec!["change"],
    );
    let archived_unapproved = with_archived_at(
        issue_json_with_labels_page(
            "iss-archived",
            "ENG-102",
            "team-eng-1",
            "ENG",
            "Archived unapproved change",
            "Done",
            Some(user_json(CREATOR_ID, "Alice Chen")),
            now - ChronoDuration::hours(5),
            Some(now - ChronoDuration::hours(1)),
            vec!["ops"],
            true,
            Some("lbl-c2"),
        ),
        now - ChronoDuration::minutes(30),
    );
    fake.set_issues(
        "",
        vec![Page::data(issues_data(
            vec![active_approved, archived_unapproved],
            false,
            None,
        ))],
    );
    fake.set_issue_labels(
        "iss-archived",
        "lbl-c2",
        vec![Page::data(json!({
            "issue": {
                "id": "iss-archived",
                "labels": {
                    "nodes": [with_archived_at(json!({ "name": "change" }), now - ChronoDuration::minutes(30))],
                    "pageInfo": page_info_json(false, None),
                }
            }
        }))],
    );
    fake.set_issue_details(
        "iss-active",
        vec![Page::data(issue_details_data(
            "iss-active",
            vec![
                state_transition_json(
                    "h1",
                    now - ChronoDuration::hours(4),
                    Some("In Review"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
                state_transition_json(
                    "h2",
                    now - ChronoDuration::hours(2),
                    Some("Approved"),
                    Some("Deployed"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
            ],
            false,
            None,
            Vec::new(),
            false,
            None,
        ))],
    );
    fake.set_issue_details(
        "iss-archived",
        vec![Page::data(issue_details_data(
            "iss-archived",
            Vec::new(),
            true,
            Some("hist-c2"),
            Vec::new(),
            true,
            Some("att-c2"),
        ))],
    );
    fake.set_issue_history(
        "iss-archived",
        "hist-c2",
        vec![Page::data(json!({
            "issue": {
                "id": "iss-archived",
                "history": {
                    "nodes": [with_archived_at(
                        state_transition_json(
                            "h3",
                            now - ChronoDuration::hours(1),
                            Some("In Progress"),
                            Some("Done"),
                            Some(user_json(CREATOR_ID, "Alice Chen")),
                        ),
                        now - ChronoDuration::minutes(30),
                    )],
                    "pageInfo": page_info_json(false, None),
                }
            }
        }))],
    );
    fake.set_issue_attachments(
        "iss-archived",
        "att-c2",
        vec![Page::data(json!({
            "issue": {
                "id": "iss-archived",
                "attachments": {
                    "nodes": [with_archived_at(
                        attachment_json(
                            "att-arch",
                            "https://github.com/northwind/platform/pull/99",
                            Some("PR #99"),
                            Some("github"),
                        ),
                        now - ChronoDuration::minutes(30),
                    )],
                    "pageInfo": page_info_json(false, None),
                }
            }
        }))],
    );

    let (_dir, token_path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, token_path);
    let collected = observe(&config, &default_settings(), super::deadline()).await;

    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(collected.receipt.assessment.sampled_tickets, 2);
    assert_eq!(collected.receipt.assessment.approved, 1);
    assert_eq!(collected.receipt.assessment.unapproved, 1);
    assert_eq!(
        collected.receipt.assessment.tickets_without_approval,
        vec!["ENG-102".to_owned()]
    );
    let archived_ticket = collected
        .receipt
        .assessment
        .tickets
        .iter()
        .find(|ticket| ticket.identifier == "ENG-102")
        .expect("archived issue must be sampled");
    assert_eq!(archived_ticket.standing, TicketStanding::Unapproved);
    assert_eq!(
        archived_ticket.linked_pull_requests[0].url,
        "https://github.com/northwind/platform/pull/99"
    );
    assert_eq!(collected.receipt.replay().unwrap().outcome, Outcome::Failed);

    // Verify all 5 GraphQL issue/sub-resource queries explicitly pass includeArchived: true.
    assert!(query_field_includes_archived(QUERY_ISSUES, "issues("));
    assert!(query_field_includes_archived(QUERY_ISSUES, "labels("));
    assert!(query_field_includes_archived(QUERY_ISSUE_LABELS, "labels("));
    assert!(query_field_includes_archived(
        QUERY_ISSUE_DETAILS,
        "history("
    ));
    assert!(query_field_includes_archived(
        QUERY_ISSUE_DETAILS,
        "attachments("
    ));
    assert!(query_field_includes_archived(
        QUERY_ISSUE_HISTORY,
        "history("
    ));
    assert!(query_field_includes_archived(
        QUERY_ISSUE_ATTACHMENTS,
        "attachments("
    ));
}

#[test]
fn reworked_approvals_judge_latest_pre_implementation_transition_and_immutable_ids() {
    let now = Utc::now();
    let settings = default_settings();
    let alice = Actor {
        id: CREATOR_ID.to_owned(),
        name: Some("Alice Chen".to_owned()),
    };
    let priya = Actor {
        id: APPROVER_ID.to_owned(),
        name: Some("Priya Shah".to_owned()),
    };
    let other_alice = Actor {
        id: "usr-alice-different-id".to_owned(),
        name: Some("Alice Chen".to_owned()),
    };

    let eval_transitions = |id: &str, transitions: Vec<StateTransition>| {
        let ticket = ObservedTicket {
            issue_id: format!("iss-{id}"),
            identifier: format!("ENG-{id}"),
            team_key: "ENG".to_owned(),
            labels: vec!["change".to_owned()],
            title: "Change issue".to_owned(),
            current_state: "Deployed".to_owned(),
            created_at: Some(now - ChronoDuration::hours(6)),
            completed_at: Some(now - ChronoDuration::hours(1)),
            requester: Some(alice.clone()),
            history: HistoryFetch::Ok { transitions },
            attachments: AttachmentsFetch::Ok { links: Vec::new() },
        };
        let receipt = Receipt::new(
            Inputs {
                observed_at: now,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                missing_teams: Vec::new(),
                organization_mismatch: false,
                tickets: vec![ticket],
            },
            &settings,
        );
        assert!(receipt.replay().is_ok());
        receipt.assessment
    };

    // 1. Independent approval -> rework -> self-approval -> Deployed => Failed (SelfApproved).
    let rework_self = eval_transitions(
        "501",
        vec![
            StateTransition {
                created_at: now - ChronoDuration::hours(5),
                from_state: Some("In Review".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
            StateTransition {
                created_at: now - ChronoDuration::hours(4),
                from_state: Some("Approved".to_owned()),
                to_state: Some("In Progress".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: now - ChronoDuration::hours(3),
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: now - ChronoDuration::hours(1),
                from_state: Some("Approved".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
    );
    assert_eq!(rework_self.outcome, Outcome::Failed);
    assert_eq!(
        rework_self.tickets[0].standing,
        TicketStanding::SelfApproved
    );
    assert_eq!(rework_self.tickets[0].approver, Some(alice.clone()));

    // 2. Self-approval -> rework -> later independent approval -> Deployed => Passed (Approved).
    let self_then_peer = eval_transitions(
        "502",
        vec![
            StateTransition {
                created_at: now - ChronoDuration::hours(5),
                from_state: Some("In Review".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: now - ChronoDuration::hours(4),
                from_state: Some("Approved".to_owned()),
                to_state: Some("In Progress".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: now - ChronoDuration::hours(3),
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
            StateTransition {
                created_at: now - ChronoDuration::hours(1),
                from_state: Some("Approved".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
    );
    assert_eq!(self_then_peer.outcome, Outcome::Passed);
    assert_eq!(self_then_peer.tickets[0].standing, TicketStanding::Approved);
    assert_eq!(self_then_peer.tickets[0].approver, Some(priya.clone()));

    // 3. Independent approval -> rework -> missing-actor approval -> Deployed => InsufficientEvidence.
    let rework_missing_actor = eval_transitions(
        "503",
        vec![
            StateTransition {
                created_at: now - ChronoDuration::hours(5),
                from_state: Some("In Review".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
            StateTransition {
                created_at: now - ChronoDuration::hours(4),
                from_state: Some("Approved".to_owned()),
                to_state: Some("In Progress".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: now - ChronoDuration::hours(3),
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: None,
            },
            StateTransition {
                created_at: now - ChronoDuration::hours(1),
                from_state: Some("Approved".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
    );
    assert_eq!(rework_missing_actor.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        rework_missing_actor.tickets[0].standing,
        TicketStanding::ApproverIdentityMissing
    );

    // 4. Same display name ("Alice Chen") with different user IDs => Passed (immutable ID SoD).
    let same_display_name = eval_transitions(
        "504",
        vec![
            StateTransition {
                created_at: now - ChronoDuration::hours(3),
                from_state: Some("In Review".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(other_alice.clone()),
            },
            StateTransition {
                created_at: now - ChronoDuration::hours(1),
                from_state: Some("Approved".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
    );
    assert_eq!(same_display_name.outcome, Outcome::Passed);
    assert_eq!(
        same_display_name.tickets[0].standing,
        TicketStanding::Approved
    );
    assert_eq!(same_display_name.tickets[0].approver, Some(other_alice));

    // 5. Same-timestamp ties at latest_at fail closed: SelfApproved > ApproverIdentityMissing > Approved.
    let tie_ts = now - ChronoDuration::hours(3);
    let tie_self = eval_transitions(
        "505",
        vec![
            StateTransition {
                created_at: tie_ts,
                from_state: Some("In Review".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
            StateTransition {
                created_at: tie_ts,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: now - ChronoDuration::hours(1),
                from_state: Some("Approved".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
    );
    assert_eq!(tie_self.outcome, Outcome::Failed);
    assert_eq!(tie_self.tickets[0].standing, TicketStanding::SelfApproved);

    let tie_missing = eval_transitions(
        "506",
        vec![
            StateTransition {
                created_at: tie_ts,
                from_state: Some("In Review".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya),
            },
            StateTransition {
                created_at: tie_ts,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: None,
            },
            StateTransition {
                created_at: now - ChronoDuration::hours(1),
                from_state: Some("Approved".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
    );
    assert_eq!(tie_missing.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        tie_missing.tickets[0].standing,
        TicketStanding::ApproverIdentityMissing
    );
}

#[test]
fn reopened_and_reimplemented_issues_in_window_require_fresh_post_reopen_approval() {
    let now = Utc::now();
    let settings = default_settings(); // lookback_days = 30
    let alice = Actor {
        id: CREATOR_ID.to_owned(),
        name: Some("Alice Chen".to_owned()),
    };
    let priya = Actor {
        id: APPROVER_ID.to_owned(),
        name: Some("Priya Shah".to_owned()),
    };

    let eval_ticket = |id: &str, created_at, transitions: Vec<StateTransition>| {
        let ticket = ObservedTicket {
            issue_id: format!("iss-reopen-{id}"),
            identifier: format!("ENG-{id}"),
            team_key: "ENG".to_owned(),
            labels: vec!["change".to_owned()],
            title: "Reopened issue".to_owned(),
            current_state: "Done".to_owned(),
            created_at: Some(created_at),
            completed_at: None,
            requester: Some(alice.clone()),
            history: HistoryFetch::Ok { transitions },
            attachments: AttachmentsFetch::Ok { links: Vec::new() },
        };
        let receipt = Receipt::new(
            Inputs {
                observed_at: now,
                queried: true,
                listing_error: None,
                missing_scopes: Vec::new(),
                missing_teams: Vec::new(),
                organization_mismatch: false,
                tickets: vec![ticket],
            },
            &settings,
        );
        assert!(receipt.replay().is_ok());
        receipt.assessment
    };

    let prior_created = now - ChronoDuration::days(75);
    let prior_approved = now - ChronoDuration::days(72);
    let prior_impl = now - ChronoDuration::days(69);
    let reopened = now - ChronoDuration::days(8);
    let fresh_approval = now - ChronoDuration::days(5);
    let reimpl = now - ChronoDuration::days(4);

    // 1. Stale pre-window approval rejected: approved & implemented before window, reopened and
    // re-implemented inside window with NO new approval -> Failed (Unapproved).
    let stale = eval_ticket(
        "601",
        prior_created,
        vec![
            StateTransition {
                created_at: prior_approved,
                from_state: Some("In Review".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
            StateTransition {
                created_at: prior_impl,
                from_state: Some("Approved".to_owned()),
                to_state: Some("Done".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: reopened,
                from_state: Some("Done".to_owned()),
                to_state: Some("In Progress".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: reimpl,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Done".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
    );
    assert_eq!(stale.outcome, Outcome::Failed);
    assert_eq!(stale.sampled_tickets, 1);
    assert_eq!(stale.tickets[0].standing, TicketStanding::Unapproved);
    assert_eq!(stale.tickets[0].implemented_at, Some(reimpl));

    // 2. Unapproved reopen fails: never approved, implemented before window, reopened & re-implemented.
    let unapproved_reopen = eval_ticket(
        "602",
        prior_created,
        vec![
            StateTransition {
                created_at: prior_impl,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Done".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: reopened,
                from_state: Some("Done".to_owned()),
                to_state: Some("In Progress".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: reimpl,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Done".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
    );
    assert_eq!(unapproved_reopen.outcome, Outcome::Failed);
    assert_eq!(
        unapproved_reopen.tickets[0].standing,
        TicketStanding::Unapproved
    );

    // 3. Self-approved reopen fails.
    let self_reopen = eval_ticket(
        "603",
        prior_created,
        vec![
            StateTransition {
                created_at: prior_approved,
                from_state: Some("In Review".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
            StateTransition {
                created_at: prior_impl,
                from_state: Some("Approved".to_owned()),
                to_state: Some("Done".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: reopened,
                from_state: Some("Done".to_owned()),
                to_state: Some("In Progress".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: fresh_approval,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: reimpl,
                from_state: Some("Approved".to_owned()),
                to_state: Some("Done".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
    );
    assert_eq!(self_reopen.outcome, Outcome::Failed);
    assert_eq!(
        self_reopen.tickets[0].standing,
        TicketStanding::SelfApproved
    );

    // 4. Fresh independent post-reopen approval passes.
    let fresh_pass = eval_ticket(
        "604",
        prior_created,
        vec![
            StateTransition {
                created_at: prior_approved,
                from_state: Some("In Review".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
            StateTransition {
                created_at: prior_impl,
                from_state: Some("Approved".to_owned()),
                to_state: Some("Done".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: reopened,
                from_state: Some("Done".to_owned()),
                to_state: Some("In Progress".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: fresh_approval,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
            StateTransition {
                created_at: reimpl,
                from_state: Some("Approved".to_owned()),
                to_state: Some("Done".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
    );
    assert_eq!(fresh_pass.outcome, Outcome::Passed);
    assert_eq!(fresh_pass.tickets[0].standing, TicketStanding::Approved);
    assert_eq!(fresh_pass.tickets[0].approval_at, Some(fresh_approval));

    // 5. Pre-window approval on FIRST implementation inside window is preserved (prior_impl_at == None).
    let pre_window_first_impl = eval_ticket(
        "605",
        now - ChronoDuration::days(32),
        vec![
            StateTransition {
                created_at: now - ChronoDuration::days(31),
                from_state: Some("In Review".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
            StateTransition {
                created_at: now - ChronoDuration::days(29),
                from_state: Some("Approved".to_owned()),
                to_state: Some("Done".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
    );
    assert_eq!(pre_window_first_impl.outcome, Outcome::Passed);
    assert_eq!(
        pre_window_first_impl.tickets[0].standing,
        TicketStanding::Approved
    );

    // 6. Future implementation entry is never masked by an earlier valid in-window entry.
    let future_ts = now + ChronoDuration::hours(2);
    let future_anomaly = eval_ticket(
        "606",
        now - ChronoDuration::days(10),
        vec![
            StateTransition {
                created_at: now - ChronoDuration::days(5),
                from_state: Some("In Review".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
            StateTransition {
                created_at: reimpl,
                from_state: Some("Approved".to_owned()),
                to_state: Some("Done".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: now - ChronoDuration::days(2),
                from_state: Some("Done".to_owned()),
                to_state: Some("In Progress".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: future_ts,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Done".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
    );
    assert_eq!(future_anomaly.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        future_anomaly.tickets[0].standing,
        TicketStanding::UnreadableHistory
    );
    assert_eq!(future_anomaly.tickets[0].implemented_at, Some(future_ts));
    assert!(
        future_anomaly
            .coverage_reasons
            .contains(&CoverageReason::SourceUnavailable)
    );

    // 7. Pre-window-only implemented issue (never re-entered implemented inside window) is excluded.
    let pre_window_only = eval_ticket(
        "607",
        prior_created,
        vec![
            StateTransition {
                created_at: prior_approved,
                from_state: Some("In Review".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya),
            },
            StateTransition {
                created_at: prior_impl,
                from_state: Some("Approved".to_owned()),
                to_state: Some("Done".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
    );
    assert_eq!(pre_window_only.sampled_tickets, 0);
    assert_eq!(pre_window_only.outcome, Outcome::InsufficientEvidence);
}

#[test]
fn blocking_keys_validates_any_name_started_in_done_to_deployed_and_plain_catalog_sentence() {
    // 1. Parameters::blocking_keys validates test_settings::any_name on labels and states.
    let valid_empty_labels = Parameters {
        team_keys: Some(vec!["eng".to_owned()]),
        ticket_labels: Some(Vec::new()),
        approved_states: Some(vec!["approved".to_owned()]),
        implemented_states: Some(vec!["done".to_owned()]),
        lookback_days: Some(30),
        emergency_label: None,
        retrospective_approval_days: None,
    };
    assert!(valid_empty_labels.blocking_keys().is_empty());

    let invalid_control_chars = Parameters {
        team_keys: Some(vec!["eng".to_owned()]),
        ticket_labels: Some(vec!["bad\nlabel".to_owned()]),
        approved_states: Some(vec!["bad\x07state".to_owned()]),
        implemented_states: Some(vec!["bad\timpl".to_owned()]),
        lookback_days: Some(30),
        emergency_label: None,
        retrospective_approval_days: None,
    };
    assert_eq!(
        invalid_control_chars.blocking_keys(),
        vec![
            TICKET_LABELS.key,
            APPROVED_STATES.key,
            IMPLEMENTED_STATES.key,
        ]
    );
    let blank_names = Parameters {
        team_keys: Some(vec!["eng".to_owned()]),
        ticket_labels: Some(vec!["   ".to_owned()]),
        approved_states: Some(vec!["  ".to_owned()]),
        implemented_states: Some(vec![String::new()]),
        lookback_days: Some(30),
        emergency_label: None,
        retrospective_approval_days: None,
    };
    assert_eq!(
        blank_names.blocking_keys(),
        vec![
            TICKET_LABELS.key,
            APPROVED_STATES.key,
            IMPLEMENTED_STATES.key,
        ]
    );

    // 2. Issue created directly in Done whose earliest transition is Done -> Deployed (both
    // implemented) uses created_at rather than the Done -> Deployed transition timestamp.
    let now = Utc::now();
    let created_at = now - ChronoDuration::hours(6);
    let deployed_at = now - ChronoDuration::hours(2);
    let alice = Actor {
        id: CREATOR_ID.to_owned(),
        name: Some("Alice Chen".to_owned()),
    };
    let done_to_deployed = rules::assess(
        &Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            missing_teams: Vec::new(),
            organization_mismatch: false,
            tickets: vec![ObservedTicket {
                issue_id: "iss-done-deployed".to_owned(),
                identifier: "ENG-701".to_owned(),
                team_key: "ENG".to_owned(),
                labels: vec!["change".to_owned()],
                title: "Created in Done then moved to Deployed".to_owned(),
                current_state: "Deployed".to_owned(),
                created_at: Some(created_at),
                completed_at: Some(deployed_at),
                requester: Some(alice.clone()),
                history: HistoryFetch::Ok {
                    transitions: vec![StateTransition {
                        created_at: deployed_at,
                        from_state: Some("Done".to_owned()),
                        to_state: Some("Deployed".to_owned()),
                        actor: Some(alice),
                    }],
                },
                attachments: AttachmentsFetch::Ok { links: Vec::new() },
            }],
        },
        &default_settings(),
    );
    assert_eq!(done_to_deployed.outcome, Outcome::Failed);
    assert_eq!(
        done_to_deployed.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(done_to_deployed.tickets[0].implemented_at, Some(created_at));

    // 3. Sentence 1 of CATALOG checks description is plain English without GraphQL tokens, and
    //    @2 change-only copy no longer labels the change rule "change and access".
    let first_sentence = CATALOG.versions[0]
        .checks
        .split(". ")
        .next()
        .expect("checks has first sentence");
    for token in [
        "urlKey",
        "(teams)",
        "(issues)",
        "IssueHistory",
        "(attachments)",
    ] {
        assert!(
            !first_sentence.contains(token),
            "first sentence must stay plain English without {token}: {first_sentence}"
        );
    }
    assert_eq!(RULE.title, "Linear change approvals");
    assert_eq!(RULE_V1.title, "Linear change and access request approvals");
    assert_eq!(TICKET_LABELS.label, "Change issue labels");
    assert!(CATALOG.resource_scope.contains("Implemented change issues"));
    assert!(!CATALOG.resource_scope.contains("access"));
}

#[test]
fn multi_reopen_inside_window_evaluates_every_cycle() {
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 16, 0, 0).unwrap();
    let t1_pre = Utc.with_ymd_and_hms(2026, 10, 1, 12, 0, 0).unwrap();
    let reopen1 = Utc.with_ymd_and_hms(2026, 11, 15, 10, 0, 0).unwrap();
    let t2 = Utc.with_ymd_and_hms(2026, 11, 16, 10, 0, 0).unwrap();
    let t3 = Utc.with_ymd_and_hms(2026, 11, 17, 10, 0, 0).unwrap();
    let reopen2 = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
    let t3_5 = Utc.with_ymd_and_hms(2026, 12, 4, 10, 0, 0).unwrap();
    let t4 = Utc.with_ymd_and_hms(2026, 12, 5, 10, 0, 0).unwrap();

    let alice = Actor {
        id: CREATOR_ID.to_owned(),
        name: Some("Alice Chen".to_owned()),
    };
    let priya = Actor {
        id: APPROVER_ID.to_owned(),
        name: Some("Priya Shah".to_owned()),
    };
    let bob = Actor {
        id: "usr-bob-0003".to_owned(),
        name: Some("Bob Lee".to_owned()),
    };
    let settings = default_settings();

    let eval_cycles = |id: &str,
                       include_t1: bool,
                       cycle1_approval: Option<Option<Actor>>,
                       cycle2_approval: Option<Option<Actor>>| {
        let mut transitions = Vec::new();
        if include_t1 {
            transitions.push(StateTransition {
                created_at: t1_pre,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Done".to_owned()),
                actor: Some(alice.clone()),
            });
            transitions.push(StateTransition {
                created_at: reopen1,
                from_state: Some("Done".to_owned()),
                to_state: Some("In Progress".to_owned()),
                actor: Some(alice.clone()),
            });
        }
        let t3_from = if cycle1_approval.is_some() {
            "Approved"
        } else {
            "In Progress"
        };
        if let Some(actor) = cycle1_approval {
            transitions.push(StateTransition {
                created_at: t2,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor,
            });
        }
        transitions.push(StateTransition {
            created_at: t3,
            from_state: Some(t3_from.to_owned()),
            to_state: Some("Done".to_owned()),
            actor: Some(alice.clone()),
        });
        transitions.push(StateTransition {
            created_at: reopen2,
            from_state: Some("Done".to_owned()),
            to_state: Some("In Progress".to_owned()),
            actor: Some(alice.clone()),
        });
        let t4_from = if cycle2_approval.is_some() {
            "Approved"
        } else {
            "In Progress"
        };
        if let Some(actor) = cycle2_approval {
            transitions.push(StateTransition {
                created_at: t3_5,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor,
            });
        }
        transitions.push(StateTransition {
            created_at: t4,
            from_state: Some(t4_from.to_owned()),
            to_state: Some("Done".to_owned()),
            actor: Some(alice.clone()),
        });

        let created_at = if include_t1 {
            t1_pre - ChronoDuration::hours(2)
        } else {
            t2 - ChronoDuration::days(1)
        };
        let inputs = Inputs {
            observed_at: now,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            missing_teams: Vec::new(),
            organization_mismatch: false,
            tickets: vec![ObservedTicket {
                issue_id: format!("iss-multi-{id}"),
                identifier: format!("ENG-{id}"),
                team_key: "ENG".to_owned(),
                labels: vec!["change".to_owned()],
                title: "Multi-reopen change issue".to_owned(),
                current_state: "Done".to_owned(),
                created_at: Some(created_at),
                completed_at: Some(t4),
                requester: Some(alice.clone()),
                history: HistoryFetch::Ok { transitions },
                attachments: AttachmentsFetch::Ok { links: Vec::new() },
            }],
        };
        let receipt = Receipt::new(inputs, &settings);
        let replayed = receipt
            .replay()
            .expect("receipt must replay deterministically");
        assert_eq!(replayed, receipt.assessment);
        let check = rules::result(
            "northwind",
            ORGANIZATION,
            ORGANIZATION,
            &receipt.inputs,
            &receipt.assessment,
            &settings,
            now - ChronoDuration::seconds(5),
        );
        assert_eq!(
            verify_portable("northwind", &check),
            receipt.assessment.outcome
        );
        receipt
    };

    for include_t1 in [false, true] {
        let tag = if include_t1 { "with-t1" } else { "no-t1" };

        // 1. Multi-reopen inside window -> self-approved second cycle MUST FAIL (SelfApproved).
        let self_reopen = eval_cycles(
            &format!("801-{tag}"),
            include_t1,
            Some(Some(priya.clone())),
            Some(Some(alice.clone())),
        );
        assert_eq!(self_reopen.assessment.outcome, Outcome::Failed);
        assert_eq!(
            self_reopen.assessment.tickets[0].standing,
            TicketStanding::SelfApproved
        );
        assert_eq!(self_reopen.assessment.tickets[0].implemented_at, Some(t4));
        assert_eq!(self_reopen.assessment.tickets[0].approval_at, Some(t3_5));
        assert_eq!(
            self_reopen.assessment.tickets[0].approver,
            Some(alice.clone())
        );

        // 2. Multi-reopen inside window -> unapproved second cycle MUST FAIL (Unapproved).
        let unapproved_reopen = eval_cycles(
            &format!("802-{tag}"),
            include_t1,
            Some(Some(priya.clone())),
            None,
        );
        assert_eq!(unapproved_reopen.assessment.outcome, Outcome::Failed);
        assert_eq!(
            unapproved_reopen.assessment.tickets[0].standing,
            TicketStanding::Unapproved
        );
        assert_eq!(
            unapproved_reopen.assessment.tickets[0].implemented_at,
            Some(t4)
        );
        assert_eq!(unapproved_reopen.assessment.tickets[0].approval_at, None);

        // 3. Multi-reopen inside window -> legitimate independent re-approval before second
        // implementation MUST PASS, reporting the latest cycle's timestamps and approver.
        let passed_reopen = eval_cycles(
            &format!("803-{tag}"),
            include_t1,
            Some(Some(priya.clone())),
            Some(Some(bob.clone())),
        );
        assert_eq!(passed_reopen.assessment.outcome, Outcome::Passed);
        assert_eq!(
            passed_reopen.assessment.tickets[0].standing,
            TicketStanding::Approved
        );
        assert_eq!(passed_reopen.assessment.tickets[0].implemented_at, Some(t4));
        assert_eq!(passed_reopen.assessment.tickets[0].approval_at, Some(t3_5));
        assert_eq!(
            passed_reopen.assessment.tickets[0].approver,
            Some(bob.clone())
        );
    }

    // 4. First-implementation anti-bypass: unapproved T3 -> retroactive independent approval at
    // T3.5 -> reopen and re-impl at T4 MUST STILL FAIL (ApprovedAfterImplementation).
    let anti_bypass = eval_cycles("804", false, None, Some(Some(priya.clone())));
    assert_eq!(anti_bypass.assessment.outcome, Outcome::Failed);
    assert_eq!(
        anti_bypass.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );
    assert_eq!(anti_bypass.assessment.tickets[0].implemented_at, Some(t3));
    assert_eq!(anti_bypass.assessment.tickets[0].approval_at, Some(t3_5));
    assert_eq!(anti_bypass.assessment.tickets[0].approver, Some(priya));

    // 5a. Unapproved Cycle 0 + missing-identity Cycle 1 MUST FAIL (Unapproved; Failed > Undecided).
    let unapproved_then_missing = eval_cycles("805", false, None, Some(None));
    assert_eq!(unapproved_then_missing.assessment.outcome, Outcome::Failed);
    assert_eq!(
        unapproved_then_missing.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(
        unapproved_then_missing.assessment.tickets[0].implemented_at,
        Some(t3)
    );

    // 5b. Missing-identity Cycle 0 + unapproved Cycle 1 MUST ALSO FAIL (Unapproved).
    let missing_then_unapproved = eval_cycles("806", false, Some(None), None);
    assert_eq!(missing_then_unapproved.assessment.outcome, Outcome::Failed);
    assert_eq!(
        missing_then_unapproved.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(
        missing_then_unapproved.assessment.tickets[0].implemented_at,
        Some(t4)
    );
}

#[test]
fn config_validation_supports_oauth_client_credentials_and_enforces_mutual_exclusivity() {
    let policy = private_policy();

    // Missing both credential modes is refused.
    assert!(
        config_from(
            &policy,
            true,
            &[
                ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", ORGANIZATION),
            ]
        )
        .is_err()
    );

    // Setting both TOKEN_FILE and CLIENT_ID/CLIENT_SECRET_FILE is refused.
    assert!(
        config_from(
            &policy,
            true,
            &[
                ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", ORGANIZATION),
                (
                    "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
                    "/run/secrets/linear-token"
                ),
                ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", CLIENT_ID),
                (
                    "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                    "/run/secrets/linear-client-secret"
                ),
            ]
        )
        .is_err()
    );

    // Partial or whitespace OAuth client credentials are refused.
    for entries in [
        vec![
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", ORGANIZATION),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", CLIENT_ID),
        ],
        vec![
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", ORGANIZATION),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                "/run/secrets/linear-client-secret",
            ),
        ],
        vec![
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", ORGANIZATION),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", "bad client id"),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                "/run/secrets/linear-client-secret",
            ),
        ],
        vec![
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", ORGANIZATION),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", CLIENT_ID),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE", "   "),
        ],
    ] {
        assert!(config_from(&policy, true, &entries).is_err());
    }

    // Valid OAuth client_credentials mode loads cleanly and redacts file paths in Debug.
    let loaded = config_from(
        &policy,
        true,
        &[
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "  Northwind-Ops "),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", CLIENT_ID),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                "/run/secrets/linear-secret-path-never-logged",
            ),
        ],
    )
    .unwrap()
    .unwrap();
    assert_eq!(loaded.auth_mode(), AuthMode::OauthApp);
    assert_eq!(
        AuthMode::TokenFile.credential_source_hint(),
        "OAuth 2.0 bearer token"
    );
    assert_eq!(
        AuthMode::OauthApp.credential_source_hint(),
        "OAuth 2.0 client credentials app"
    );
    for hint in [
        AuthMode::TokenFile.credential_source_hint(),
        AuthMode::OauthApp.credential_source_hint(),
    ] {
        assert!(!hint.to_ascii_lowercase().contains("file"));
        assert!(!hint.to_ascii_lowercase().contains("server"));
    }
    assert_eq!(loaded.credentials().client_id(), Some(CLIENT_ID));
    assert_eq!(loaded.organization(), "northwind-ops");
    let debug = format!("{loaded:?}");
    assert!(!debug.contains("linear-secret-path-never-logged"));
    let creds_debug = format!("{:?}", loaded.credentials());
    assert!(!creds_debug.contains("linear-secret-path-never-logged"));

    // ClientSecret::parse rejects blank, control chars, and > MAX_TOKEN_LENGTH, and redacts Debug.
    assert!(ClientSecret::parse("   ").is_none());
    assert!(ClientSecret::parse("bad\nsecret").is_none());
    assert!(ClientSecret::parse(&"s".repeat(8193)).is_none());
    let parsed = ClientSecret::parse(CLIENT_SECRET).expect("valid client secret");
    assert_eq!(format!("{parsed:?}"), "ClientSecret(..)");
}

#[tokio::test]
async fn oauth_app_consecutive_runs_survive_token_expiry_and_client_secret_rotation() {
    let fake = FakeLinear::start().await;
    fake.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake.set_oauth_issued_tokens(vec!["lin-app-tok-day1", "lin-app-tok-day31"]);
    fake.serve_approved(Utc::now());

    let (_dir, secret_path) = client_secret_file();
    let config = Config::fixture_oauth(
        "northwind",
        fake.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        secret_path.clone(),
    );
    let settings = default_settings();

    // Run 1 obtains a fresh app token (`lin-app-tok-day1`) and passes.
    let run1 = observe(&config, &settings, super::deadline()).await;
    assert_eq!(run1.failure, None);
    assert_eq!(run1.health.state, HealthState::Verified);
    assert_eq!(run1.receipt.assessment.outcome, Outcome::Passed);
    assert!(fake.only_read_only_metadata_queries());
    assert!(
        fake.observed_auth_headers()
            .iter()
            .all(|header| header == "Bearer lin-app-tok-day1")
    );

    // Simulate the 30-day app token expiring on Linear's side without touching any file on disk.
    fake.expire_current_token();

    // Run 2 automatically exchanges client_id + client_secret for a new token (`lin-app-tok-day31`)
    // and passes without manual rotation.
    let run2 = observe(&config, &settings, super::deadline()).await;
    assert_eq!(run2.failure, None);
    assert_eq!(run2.health.state, HealthState::Verified);
    assert_eq!(run2.receipt.assessment.outcome, Outcome::Passed);
    assert!(
        fake.observed_auth_headers()
            .iter()
            .any(|header| header == "Bearer lin-app-tok-day31")
    );

    // Every token exchange used x-www-form-urlencoded, grant_type=client_credentials, scope=read.
    let token_reqs = fake.oauth_token_requests();
    assert_eq!(token_reqs.len(), 2);
    for req in &token_reqs {
        assert_eq!(
            req.content_type.as_deref(),
            Some("application/x-www-form-urlencoded")
        );
        assert_eq!(req.grant_type.as_deref(), Some("client_credentials"));
        assert_eq!(req.scope.as_deref(), Some("read"));
        assert_eq!(req.client_id.as_deref(), Some(CLIENT_ID));
        assert_eq!(req.client_secret.as_deref(), Some(CLIENT_SECRET));
    }

    // Zero secret or bearer token material ever enters stored receipts or portable check records.
    let receipt_json = serde_json::to_string(&run2.receipt).unwrap();
    let check = rules::result(
        "northwind",
        ORGANIZATION,
        &config.target_name(),
        &run2.receipt.inputs,
        &run2.receipt.assessment,
        &settings,
        run2.started_at,
    );
    let check_json = serde_json::to_string(&check).unwrap();
    assert_eq!(verify_portable("northwind", &check), Outcome::Passed);
    for secret in [
        CLIENT_SECRET,
        "lin-app-tok-day1",
        "lin-app-tok-day31",
        "Bearer ",
    ] {
        assert!(!receipt_json.contains(secret));
        assert!(!check_json.contains(secret));
    }

    // Rotating the client secret file on disk is picked up on Run 3 with no restart.
    let rotated_secret = "linear-rotated-client-secret-9e8d7c6b";
    std::fs::write(&secret_path, format!("{rotated_secret}\n")).unwrap();
    fake.enable_oauth_client(CLIENT_ID, rotated_secret);
    fake.set_oauth_issued_tokens(vec!["lin-app-tok-rotated"]);
    let run3 = observe(&config, &settings, super::deadline()).await;
    assert_eq!(run3.failure, None);
    assert_eq!(run3.health.state, HealthState::Verified);
    assert_eq!(run3.receipt.assessment.outcome, Outcome::Passed);
}

#[tokio::test]
async fn oauth_app_accepts_pre_dec_2023_array_scope_and_rejects_missing_read_or_bad_token() {
    let settings = default_settings();

    // 1. Pre-Dec 1, 2023 Linear OAuth app returns `"scope": ["read"]` as a JSON array -> succeeds.
    let fake_array = FakeLinear::start().await;
    fake_array.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake_array.set_oauth_scope_as_array(true);
    fake_array.serve_approved(Utc::now());
    let (_d1, p1) = client_secret_file();
    let cfg1 = Config::fixture_oauth(
        "northwind",
        fake_array.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        p1,
    );
    let ok = observe(&cfg1, &settings, super::deadline()).await;
    assert_eq!(ok.failure, None);
    assert_eq!(ok.health.state, HealthState::Verified);
    assert_eq!(ok.receipt.assessment.outcome, Outcome::Passed);

    // 2. Token response omitting `read` scope (`"scope": "write"` or `"scope": []`) ->
    //    ScopeDenied -> Degraded (MissingPermission), failure=None, zero GraphQL calls.
    for bad_scope in [json!("write"), json!([])] {
        let fake_scope = FakeLinear::start().await;
        fake_scope.set_oauth_token_pages(vec![Page::ok(json!({
            "access_token": "lin-missing-read-token",
            "token_type": "Bearer",
            "expires_in": 2_591_999,
            "scope": bad_scope,
        }))]);
        let (_d, p) = client_secret_file();
        let cfg = Config::fixture_oauth(
            "northwind",
            fake_scope.origin.clone(),
            ORGANIZATION,
            CLIENT_ID,
            p,
        );
        let res = observe(&cfg, &settings, super::deadline()).await;
        assert_eq!(res.failure, None);
        assert!(res.receipt.inputs.queried);
        assert_eq!(
            res.receipt.inputs.listing_error,
            Some(SourceError::ScopeDenied)
        );
        assert_eq!(res.receipt.inputs.missing_scopes, vec!["read"]);
        assert_eq!(res.health.state, HealthState::Degraded);
        assert_eq!(res.health.reason, Some(CoverageReason::MissingPermission));
        assert_eq!(
            res.receipt.assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert!(fake_scope.queries().is_empty());
    }

    // 3. Non-Bearer `token_type` or `lin_api_` `access_token` -> Unavailable (Degraded), 0 GraphQL.
    for bad_body in [
        json!({
            "access_token": "lin-valid-looking-token",
            "token_type": "Basic",
            "expires_in": 2_591_999,
            "scope": "read",
        }),
        json!({
            "access_token": "lin_api_forged_personal_key",
            "token_type": "Bearer",
            "expires_in": 2_591_999,
            "scope": "read",
        }),
    ] {
        let fake_bad = FakeLinear::start().await;
        fake_bad.set_oauth_token_pages(vec![Page::ok(bad_body)]);
        let (_d, p) = client_secret_file();
        let cfg = Config::fixture_oauth(
            "northwind",
            fake_bad.origin.clone(),
            ORGANIZATION,
            CLIENT_ID,
            p,
        );
        let res = observe(&cfg, &settings, super::deadline()).await;
        assert_eq!(res.failure, Some(Failure::Unavailable));
        assert_eq!(res.health.state, HealthState::Degraded);
        assert_eq!(res.health.reason, Some(CoverageReason::SourceUnavailable));
        assert!(fake_bad.queries().is_empty());
    }
}

#[tokio::test]
async fn oauth_app_refreshes_once_on_mid_run_401_and_fails_closed_when_persistent() {
    let settings = default_settings();

    // 1. Mid-run HTTP 401 after list_accessible_teams -> refreshes once via POST /oauth/token ->
    //    Passed.
    let fake_401 = FakeLinear::start().await;
    fake_401.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake_401.set_oauth_issued_tokens(vec!["lin-tok-initial", "lin-tok-refreshed"]);
    fake_401.serve_approved(Utc::now());
    fake_401.expire_after_graphql_hits(1, false);
    let (_d1, p1) = client_secret_file();
    let cfg1 = Config::fixture_oauth(
        "northwind",
        fake_401.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        p1,
    );
    let res1 = observe(&cfg1, &settings, super::deadline()).await;
    assert_eq!(res1.failure, None);
    assert_eq!(res1.health.state, HealthState::Verified);
    assert_eq!(res1.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(fake_401.oauth_token_requests().len(), 2);
    assert!(
        fake_401
            .observed_auth_headers()
            .iter()
            .any(|h| h == "Bearer lin-tok-refreshed")
    );

    // 2. Mid-run HTTP 200 GraphQL AUTHENTICATION_ERROR after list_accessible_teams -> refreshes
    //    once -> Passed.
    let fake_gql = FakeLinear::start().await;
    fake_gql.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake_gql.set_oauth_issued_tokens(vec!["lin-tok-gql-1", "lin-tok-gql-2"]);
    fake_gql.serve_approved(Utc::now());
    fake_gql.expire_after_graphql_hits(1, true);
    let (_d2, p2) = client_secret_file();
    let cfg2 = Config::fixture_oauth(
        "northwind",
        fake_gql.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        p2,
    );
    let res2 = observe(&cfg2, &settings, super::deadline()).await;
    assert_eq!(res2.failure, None);
    assert_eq!(res2.health.state, HealthState::Verified);
    assert_eq!(res2.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(fake_gql.oauth_token_requests().len(), 2);

    // 3. Persistent 401 on GraphQL even after refresh -> refreshes at most once, fails closed to
    //    TokenRefused + Revoked (never MissingPermission).
    let fake_persist = FakeLinear::start().await;
    fake_persist.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake_persist.set_oauth_issued_tokens(vec!["lin-tok-p1", "lin-tok-p2"]);
    fake_persist.serve_approved(Utc::now());
    fake_persist.refuse_auth();
    let (_d3, p3) = client_secret_file();
    let cfg3 = Config::fixture_oauth(
        "northwind",
        fake_persist.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        p3,
    );
    let res3 = observe(&cfg3, &settings, super::deadline()).await;
    assert_eq!(res3.failure, Some(Failure::TokenRefused));
    assert_eq!(res3.health.state, HealthState::Revoked);
    assert_eq!(res3.health.reason, None);
    assert_eq!(
        res3.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        res3.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(fake_persist.oauth_token_requests().len(), 2);

    // 4. Persistent HTTP 200 GraphQL AUTHENTICATION_ERROR even after refresh -> refreshes at most
    //    once (2 total /oauth/token calls) and fails closed to TokenRefused + Revoked.
    let fake_gql_persist = FakeLinear::start().await;
    fake_gql_persist.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake_gql_persist.set_oauth_issued_tokens(vec!["lin-gql-p1", "lin-gql-p2", "lin-gql-p3"]);
    fake_gql_persist.serve_approved(Utc::now());
    fake_gql_persist.refuse_graphql_auth();
    let (_d4, p4) = client_secret_file();
    let cfg4 = Config::fixture_oauth(
        "northwind",
        fake_gql_persist.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        p4,
    );
    let res4 = observe(&cfg4, &settings, super::deadline()).await;
    assert_eq!(res4.failure, Some(Failure::TokenRefused));
    assert_eq!(res4.health.state, HealthState::Revoked);
    assert_eq!(res4.health.reason, None);
    assert_eq!(
        res4.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        res4.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(fake_gql_persist.oauth_token_requests().len(), 2);

    // 5. Second GraphQL AUTHENTICATION_ERROR on a later query in the same run (after an earlier
    //    query already consumed the single reactive refresh) -> must NOT call /oauth/token a
    //    third time and fails closed to TokenRefused + Revoked.
    let fake_gql_second = FakeLinear::start().await;
    fake_gql_second.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake_gql_second.set_oauth_issued_tokens(vec!["lin-gql-s1", "lin-gql-s2", "lin-gql-s3"]);
    fake_gql_second.serve_approved(Utc::now());
    fake_gql_second.expire_on_graphql_hits(vec![1, 2], true);
    let (_d5, p5) = client_secret_file();
    let cfg5 = Config::fixture_oauth(
        "northwind",
        fake_gql_second.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        p5,
    );
    let res5 = observe(&cfg5, &settings, super::deadline()).await;
    assert_eq!(res5.failure, Some(Failure::TokenRefused));
    assert_eq!(res5.health.state, HealthState::Revoked);
    assert_eq!(res5.health.reason, None);
    assert_eq!(
        res5.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        res5.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(fake_gql_second.oauth_token_requests().len(), 2);
}

#[tokio::test]
async fn oauth_app_classifies_unreadable_refused_grant_disabled_scope_rate_limit_and_unavailable() {
    let settings = default_settings();

    // 1. Missing, blank/whitespace-only, and malformed/control-char client secret files ->
    //    TokenUnreadable + Revoked + InsufficientEvidence with 0 HTTP calls.
    let missing_dir = tempfile::tempdir().unwrap();
    let missing_path = missing_dir.path().join("missing-secret");
    let (_d_blank, blank_path) = client_secret_file_with("   \n\t\n");
    let (_d_bad, bad_path) = client_secret_file_with("bad\nsecret");
    for secret_path in [missing_path, blank_path, bad_path] {
        let fake_unread = FakeLinear::start().await;
        fake_unread.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
        let cfg_unread = Config::fixture_oauth(
            "northwind",
            fake_unread.origin.clone(),
            ORGANIZATION,
            CLIENT_ID,
            secret_path,
        );
        let res_unread = observe(&cfg_unread, &settings, super::deadline()).await;
        assert_eq!(res_unread.failure, Some(Failure::TokenUnreadable));
        assert_eq!(res_unread.health.state, HealthState::Revoked);
        assert_eq!(res_unread.health.reason, None);
        assert_eq!(
            res_unread.receipt.assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert!(fake_unread.oauth_token_requests().is_empty());
        assert!(fake_unread.queries().is_empty());
    }

    // 2. Unset settings with readable client secret file -> 0 HTTP calls, Configured + SettingNotSet.
    let fake_unset = FakeLinear::start().await;
    fake_unset.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    let (_d_ok, p_ok) = client_secret_file();
    let cfg_unset = Config::fixture_oauth(
        "northwind",
        fake_unset.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        p_ok,
    );
    let res_unset = observe(&cfg_unset, &unset_settings(), super::deadline()).await;
    assert_eq!(res_unset.failure, None);
    assert_eq!(res_unset.health.state, HealthState::Configured);
    assert_eq!(
        res_unset.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    assert!(fake_unset.oauth_token_requests().is_empty());
    assert!(fake_unset.queries().is_empty());

    // 3. Linear's documented 400 error when client_credentials is not enabled on the OAuth2 app
    //    AND HTTP 401 invalid_client -> TokenRefused + Revoked (never MissingPermission).
    let grant_disabled_page = Page {
        status: StatusCode::BAD_REQUEST,
        body: PageBody::Json(json!({
            "error": "Error",
            "error_description": "Client does not support the client_credentials grant type"
        })),
        headers: Vec::new(),
    };
    for page in [grant_disabled_page, Page::status(StatusCode::UNAUTHORIZED)] {
        let fake_refused = FakeLinear::start().await;
        fake_refused.set_oauth_token_pages(vec![page]);
        let (_d, p) = client_secret_file();
        let cfg = Config::fixture_oauth(
            "northwind",
            fake_refused.origin.clone(),
            ORGANIZATION,
            CLIENT_ID,
            p,
        );
        let res = observe(&cfg, &settings, super::deadline()).await;
        assert_eq!(res.failure, Some(Failure::TokenRefused));
        assert_eq!(res.health.state, HealthState::Revoked);
        assert_eq!(res.health.reason, None);
        assert_eq!(
            res.receipt.assessment.coverage_reasons,
            vec![CoverageReason::SourceUnavailable]
        );
    }

    // 4. Token endpoint 400 invalid_scope and 403 scope error -> Degraded (MissingPermission),
    //    failure=None, missing_scopes=["read"].
    for page in [
        Page {
            status: StatusCode::BAD_REQUEST,
            body: PageBody::Json(json!({
                "error": "invalid_scope",
                "error_description": "Scope read is not permitted"
            })),
            headers: Vec::new(),
        },
        Page {
            status: StatusCode::FORBIDDEN,
            body: PageBody::Json(json!({
                "error": "access_denied",
                "error_description": "Missing required read scope"
            })),
            headers: Vec::new(),
        },
    ] {
        let fake_scope = FakeLinear::start().await;
        fake_scope.set_oauth_token_pages(vec![page]);
        let (_d, p) = client_secret_file();
        let cfg = Config::fixture_oauth(
            "northwind",
            fake_scope.origin.clone(),
            ORGANIZATION,
            CLIENT_ID,
            p,
        );
        let res = observe(&cfg, &settings, super::deadline()).await;
        assert_eq!(res.failure, None);
        assert_eq!(res.health.state, HealthState::Degraded);
        assert_eq!(res.health.reason, Some(CoverageReason::MissingPermission));
        assert_eq!(res.receipt.inputs.missing_scopes, vec!["read"]);
        assert_eq!(
            res.receipt.assessment.coverage_reasons,
            vec![CoverageReason::MissingPermission]
        );
    }

    // 5. Token endpoint 429 retries and succeeds; persistent 429 -> RateLimited; 503 -> Unavailable.
    let fake_429_ok = FakeLinear::start().await;
    fake_429_ok.serve_approved(Utc::now());
    fake_429_ok.set_oauth_token_pages(vec![
        Page::status(StatusCode::TOO_MANY_REQUESTS),
        Page::ok(json!({
            "access_token": "lin-tok-after-429",
            "token_type": "Bearer",
            "expires_in": 2_591_999,
            "scope": "read",
        })),
    ]);
    let (_d4, p4) = client_secret_file();
    let cfg4 = Config::fixture_oauth_with_backoff(
        "northwind",
        fake_429_ok.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        p4,
        Duration::from_millis(1),
    );
    let res4 = observe(&cfg4, &settings, super::deadline()).await;
    assert_eq!(res4.failure, None);
    assert_eq!(res4.health.state, HealthState::Verified);
    assert_eq!(res4.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(fake_429_ok.oauth_token_requests().len(), 2);

    let fake_429_fail = FakeLinear::start().await;
    fake_429_fail.set_oauth_token_pages(vec![Page::status(StatusCode::TOO_MANY_REQUESTS)]);
    let (_d5, p5) = client_secret_file();
    let cfg5 = Config::fixture_oauth_with_backoff(
        "northwind",
        fake_429_fail.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        p5,
        Duration::from_millis(1),
    );
    let res5 = observe(&cfg5, &settings, super::deadline()).await;
    assert_eq!(res5.failure, Some(Failure::RateLimited));
    assert_eq!(res5.health.state, HealthState::Degraded);
    assert_eq!(res5.health.reason, Some(CoverageReason::RateLimit));

    let fake_503 = FakeLinear::start().await;
    fake_503.set_oauth_token_pages(vec![Page::status(StatusCode::SERVICE_UNAVAILABLE)]);
    let (_d6, p6) = client_secret_file();
    let cfg6 = Config::fixture_oauth(
        "northwind",
        fake_503.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        p6,
    );
    let res6 = observe(&cfg6, &settings, super::deadline()).await;
    assert_eq!(res6.failure, Some(Failure::Unavailable));
    assert_eq!(res6.health.state, HealthState::Degraded);
    assert_eq!(res6.health.reason, Some(CoverageReason::SourceUnavailable));
}

#[tokio::test]
async fn emergency_retrospective_approvals_linear_live_matrix_half_settings_v1_compat_and_64kib() {
    // 1. Live observe() passes timely emergency retrospective approval alongside pre-impl,
    //    identifying retrospective passes in assessment + CheckResult observations.
    let now = Utc::now();
    let fake = FakeLinear::start().await;
    fake.serve_emergency_retrospective_approved(now);
    let (_dir, path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, path);
    let emg_settings = with_emergency_settings(default_settings(), Some("Emergency"), Some(3));
    let collected = observe(&config, &emg_settings, super::deadline()).await;
    let assessment = &collected.receipt.assessment;
    assert_eq!(assessment.outcome, Outcome::Passed);
    assert_eq!(assessment.coverage, CoverageState::Complete);
    assert_eq!(assessment.sampled_tickets, 2);
    assert_eq!(assessment.approved, 1);
    assert_eq!(assessment.retrospectively_approved, 1);
    assert_eq!(assessment.emergency_pending, 0);
    assert_eq!(
        assessment.tickets_retrospectively_approved,
        vec!["ENG-104".to_owned()]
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
        config.organization(),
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
    assert!(retro_obs.detail.contains("ENG-104"), "{}", retro_obs.detail);
    let issue_obs = result
        .observations()
        .iter()
        .find(|obs| obs.key == "ticket-ENG-104-iss-104")
        .expect("ENG-104 observation present");
    assert!(issue_obs.detail.contains("emergency label 'emergency'"));

    // Without emergency settings, the same receipt fails because ENG-104 was approved post-impl.
    let strict_replayed = collected
        .receipt
        .replay_with_settings(&default_settings())
        .unwrap();
    assert_eq!(strict_replayed.outcome, Outcome::Failed);
    assert_eq!(strict_replayed.approved_after_implementation, 1);
    assert_eq!(strict_replayed.retrospectively_approved, 0);

    // 2. Live observe() with pending emergency issue inside window -> InsufficientEvidence.
    let fake_pending = FakeLinear::start().await;
    fake_pending.serve_emergency_pending(now);
    let (_d2, p2) = token_file();
    let cfg_pending = Config::fixture("northwind", fake_pending.origin.clone(), ORGANIZATION, p2);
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

    // 3. Deterministic boundary + workflow matrix on Linear transitions.
    let t1 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
    let deadline = t1 + ChronoDuration::days(3);
    let alice = Actor {
        id: CREATOR_ID.to_owned(),
        name: Some("Alice Chen".to_owned()),
    };
    let priya = Actor {
        id: APPROVER_ID.to_owned(),
        name: Some("Priya Shah".to_owned()),
    };

    let eval_issue = |observed_at: chrono::DateTime<Utc>,
                      labels: Vec<&str>,
                      transitions: Vec<StateTransition>,
                      settings: &crate::test_settings::Settings| {
        let inputs = Inputs {
            observed_at,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            missing_teams: Vec::new(),
            organization_mismatch: false,
            tickets: vec![ObservedTicket {
                issue_id: "iss-592".to_owned(),
                identifier: "ENG-592".to_owned(),
                team_key: "ENG".to_owned(),
                labels: labels.into_iter().map(str::to_owned).collect(),
                title: "Emergency Linear hotfix".to_owned(),
                current_state: "Deployed".to_owned(),
                created_at: Some(t1 - ChronoDuration::hours(2)),
                completed_at: Some(t1),
                requester: Some(alice.clone()),
                history: HistoryFetch::Ok { transitions },
                attachments: AttachmentsFetch::Ok { links: Vec::new() },
            }],
        };
        let receipt = Receipt::new(inputs, settings);
        assert_eq!(receipt.replay().unwrap(), receipt.assessment);
        receipt
    };

    // Exact boundary (`approval_at == deadline`) passes as RetrospectivelyApproved.
    let exact_r = eval_issue(
        deadline + ChronoDuration::hours(1),
        vec!["change", "emergency"],
        vec![
            StateTransition {
                created_at: t1,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: deadline,
                from_state: Some("Deployed".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
        ],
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

    // One second past deadline (`approval_at == deadline + 1s`) fails ApprovedAfterImplementation.
    let late_r = eval_issue(
        deadline + ChronoDuration::hours(1),
        vec!["change", "emergency"],
        vec![
            StateTransition {
                created_at: t1,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: deadline + ChronoDuration::seconds(1),
                from_state: Some("Deployed".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
        ],
        &emg_settings,
    );
    assert_eq!(late_r.assessment.outcome, Outcome::Failed);
    assert_eq!(
        late_r.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );

    // Reopen-approve-close flow (`Deployed@T1 -> Approved@T2 -> Deployed@T3`) passes as
    // RetrospectivelyApproved, while an unapproved third cycle (`Deployed@T4`) fails closed!
    let reopen_retro = eval_issue(
        t1 + ChronoDuration::hours(5),
        vec!["change", "EMERGENCY"],
        vec![
            StateTransition {
                created_at: t1,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: t1 + ChronoDuration::hours(2),
                from_state: Some("Deployed".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
            StateTransition {
                created_at: t1 + ChronoDuration::hours(3),
                from_state: Some("Approved".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
        &emg_settings,
    );
    assert_eq!(reopen_retro.assessment.outcome, Outcome::Passed);
    assert_eq!(
        reopen_retro.assessment.tickets[0].standing,
        TicketStanding::RetrospectivelyApproved
    );

    let reopen_unapproved_later = eval_issue(
        t1 + ChronoDuration::days(10),
        vec!["change", "emergency"],
        vec![
            StateTransition {
                created_at: t1,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: t1 + ChronoDuration::hours(2),
                from_state: Some("Deployed".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
            StateTransition {
                created_at: t1 + ChronoDuration::hours(3),
                from_state: Some("Approved".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: t1 + ChronoDuration::days(5),
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
        &emg_settings,
    );
    assert_eq!(reopen_unapproved_later.assessment.outcome, Outcome::Failed);
    assert_eq!(
        reopen_unapproved_later.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );

    // Non-emergency issue approved after implementation still fails even with emergency settings.
    let non_emg = eval_issue(
        t1 + ChronoDuration::hours(3),
        vec!["change"],
        vec![
            StateTransition {
                created_at: t1,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                created_at: t1 + ChronoDuration::hours(1),
                from_state: Some("Deployed".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
        ],
        &emg_settings,
    );
    assert_eq!(non_emg.assessment.outcome, Outcome::Failed);
    assert_eq!(
        non_emg.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterImplementation
    );

    // Self-approved emergency issue: pending inside deadline, SelfApproved past deadline,
    // and passes when independently approved later within deadline.
    let self_transitions = vec![
        StateTransition {
            created_at: t1,
            from_state: Some("In Progress".to_owned()),
            to_state: Some("Deployed".to_owned()),
            actor: Some(alice.clone()),
        },
        StateTransition {
            created_at: t1 + ChronoDuration::hours(1),
            from_state: Some("Deployed".to_owned()),
            to_state: Some("Approved".to_owned()),
            actor: Some(alice.clone()),
        },
    ];
    let self_in = eval_issue(
        t1 + ChronoDuration::hours(2),
        vec!["change", "emergency"],
        self_transitions.clone(),
        &emg_settings,
    );
    assert_eq!(self_in.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        self_in.assessment.tickets[0].standing,
        TicketStanding::EmergencyApprovalPending
    );
    let self_past = eval_issue(
        deadline + ChronoDuration::seconds(1),
        vec!["change", "emergency"],
        self_transitions.clone(),
        &emg_settings,
    );
    assert_eq!(self_past.assessment.outcome, Outcome::Failed);
    assert_eq!(
        self_past.assessment.tickets[0].standing,
        TicketStanding::SelfApproved
    );
    let mut self_then_ind_transitions = self_transitions;
    self_then_ind_transitions.push(StateTransition {
        created_at: t1 + ChronoDuration::hours(2),
        from_state: Some("In Review".to_owned()),
        to_state: Some("Approved".to_owned()),
        actor: Some(priya.clone()),
    });
    let self_then_ind = eval_issue(
        t1 + ChronoDuration::hours(3),
        vec!["change", "emergency"],
        self_then_ind_transitions,
        &emg_settings,
    );
    assert_eq!(self_then_ind.assessment.outcome, Outcome::Passed);
    assert_eq!(
        self_then_ind.assessment.tickets[0].standing,
        TicketStanding::RetrospectivelyApproved
    );

    // Missing actor identity: ApproverIdentityMissing inside window, Unapproved past deadline.
    let missing_actor_transitions = vec![
        StateTransition {
            created_at: t1,
            from_state: Some("In Progress".to_owned()),
            to_state: Some("Deployed".to_owned()),
            actor: Some(alice.clone()),
        },
        StateTransition {
            created_at: t1 + ChronoDuration::hours(1),
            from_state: Some("Deployed".to_owned()),
            to_state: Some("Approved".to_owned()),
            actor: None,
        },
    ];
    let missing_in = eval_issue(
        t1 + ChronoDuration::hours(2),
        vec!["change", "emergency"],
        missing_actor_transitions.clone(),
        &emg_settings,
    );
    assert_eq!(missing_in.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        missing_in.assessment.tickets[0].standing,
        TicketStanding::ApproverIdentityMissing
    );
    let missing_past = eval_issue(
        deadline + ChronoDuration::seconds(1),
        vec!["change", "emergency"],
        missing_actor_transitions,
        &emg_settings,
    );
    assert_eq!(missing_past.assessment.outcome, Outcome::Failed);
    assert_eq!(
        missing_past.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );

    // 4. Half-configured emergency settings emit SettingNotSet with ONLY the missing key.
    let label_only = with_emergency_settings(default_settings(), Some("emergency"), None);
    let days_only = with_emergency_settings(default_settings(), None, Some(3));
    let unapproved_only = vec![StateTransition {
        created_at: t1,
        from_state: Some("In Progress".to_owned()),
        to_state: Some("Deployed".to_owned()),
        actor: Some(alice.clone()),
    }];
    let pre_approved_only = vec![
        StateTransition {
            created_at: t1 - ChronoDuration::hours(1),
            from_state: Some("In Review".to_owned()),
            to_state: Some("Approved".to_owned()),
            actor: Some(priya.clone()),
        },
        StateTransition {
            created_at: t1,
            from_state: Some("Approved".to_owned()),
            to_state: Some("Deployed".to_owned()),
            actor: Some(alice.clone()),
        },
    ];

    let half_emg = eval_issue(
        t1 + ChronoDuration::hours(1),
        vec!["change", "emergency"],
        unapproved_only.clone(),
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
        ORGANIZATION,
        "Linear",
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

    let half_non_emg = eval_issue(
        t1 + ChronoDuration::hours(1),
        vec!["change"],
        unapproved_only.clone(),
        &label_only,
    );
    assert_eq!(half_non_emg.assessment.outcome, Outcome::Failed);
    assert_eq!(
        half_non_emg.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );

    let half_days = eval_issue(
        t1 + ChronoDuration::hours(1),
        vec!["change", "emergency"],
        unapproved_only,
        &days_only,
    );
    assert_eq!(half_days.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        half_days.assessment.missing_parameters,
        vec![EMERGENCY_LABEL.key.to_owned()]
    );
    let half_days_res = rules::result(
        "northwind",
        ORGANIZATION,
        "Linear",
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

    let half_days_pre_ok = eval_issue(
        t1 + ChronoDuration::hours(1),
        vec!["change"],
        pre_approved_only,
        &days_only,
    );
    assert_eq!(half_days_pre_ok.assessment.outcome, Outcome::Passed);

    // 5. Forged JudgedInputs tamper rejection & @1 offline replay compatibility.
    assert_eq!(CATALOG.versions.len(), 2);
    assert_eq!(CATALOG.versions[1].version, RULE_VERSION_V1);

    let forged_retro = JudgedInputs {
        judged: true,
        sampled_tickets: 1,
        retrospectively_approved: 1,
        ..JudgedInputs::default()
    };
    assert_eq!(
        (JUDGE.judge)(&Judged {
            settings: default_settings(),
            judged: &serde_json::to_value(&forged_retro).unwrap(),
            finished_at: t1,
        }),
        None
    );
    let forged_fail_no_label = JudgedInputs {
        judged: true,
        sampled_tickets: 1,
        unapproved: 1,
        ..JudgedInputs::default()
    };
    assert_eq!(
        (JUDGE.judge)(&Judged {
            settings: days_only,
            judged: &serde_json::to_value(&forged_fail_no_label).unwrap(),
            finished_at: t1,
        }),
        None
    );

    let mut v1_settings = crate::test_settings::Settings::defaults(PARAMETERS_V1.parameters);
    v1_settings = v1_settings
        .with_for(
            PARAMETERS_V1.parameters,
            rules::TEAM_KEYS.key,
            crate::test_settings::Value::Names {
                names: vec!["ENG".to_owned()],
            },
        )
        .with_for(
            PARAMETERS_V1.parameters,
            TICKET_LABELS.key,
            crate::test_settings::Value::Names {
                names: vec!["change".to_owned()],
            },
        )
        .with_for(
            PARAMETERS_V1.parameters,
            APPROVED_STATES.key,
            crate::test_settings::Value::Names {
                names: vec!["Approved".to_owned()],
            },
        )
        .with_for(
            PARAMETERS_V1.parameters,
            IMPLEMENTED_STATES.key,
            crate::test_settings::Value::Names {
                names: vec!["Deployed".to_owned()],
            },
        )
        .with(
            rules::LOOKBACK_DAYS.key,
            crate::test_settings::Value::Days { days: 30 },
        );
    let v1_payload = json!({
        "judged": true,
        "sampledTickets": 1,
        "approved": 1,
        "selfApproved": 0,
        "unapproved": 0,
        "approvedAfterImplementation": 0,
        "undecided": 0,
    });
    assert_eq!(RULE_V1.version, RULE_VERSION_V1);
    assert_eq!(
        (JUDGE_V1.judge)(&Judged {
            settings: v1_settings.clone(),
            judged: &v1_payload,
            finished_at: t1,
        }),
        Some(ContractOutcome::Passed)
    );
    assert_eq!(
        (JUDGE_V1.judge)(&Judged {
            settings: v1_settings,
            judged: &serde_json::to_value(&forged_retro).unwrap(),
            finished_at: t1,
        }),
        None
    );

    // Stored @1 Linear Receipt (`lookback_days = 30`) replays under unset emergency settings,
    // but both `replay_with_settings` and `receipt_decides_under` reject any `@2` emergency
    // settings — even when `req_effective <= 30` — matching Jira identically.
    let mut v1_receipt = half_days_pre_ok.clone();
    v1_receipt.rule_version = RULE_VERSION_V1.to_owned();
    v1_receipt.parameters = Parameters::from_settings(&default_settings());
    assert!(v1_receipt.replay().is_ok());
    assert!(receipt_decides_under(&v1_receipt, &default_settings()));
    assert!(!receipt_decides_under(&v1_receipt, &emg_settings));
    let emg_within_30 = with_emergency_settings(
        settings_with(
            Some(vec!["ENG"]),
            Some(vec!["change", "access-request"]),
            Some(vec!["Approved"]),
            Some(vec!["Done", "Deployed"]),
            Some(27),
        ),
        Some("emergency"),
        Some(3),
    );
    assert!(!receipt_decides_under(&v1_receipt, &emg_within_30));
    assert_eq!(
        v1_receipt.replay_with_settings(&emg_within_30),
        Err(ReplayError::UnsupportedVersion)
    );

    // 6. 64 KiB binary-search priority retains RetrospectivelyApproved ahead of ordinary Approved.
    let mut large_tickets = Vec::with_capacity(260);
    for idx in 0..258 {
        large_tickets.push(ObservedTicket {
            issue_id: format!("ord-{idx}"),
            identifier: format!("ENG-{idx:04}"),
            team_key: "ENG".to_owned(),
            labels: vec!["change".to_owned()],
            title: format!("Ordinary pre-approved Linear issue {idx} with long metadata title"),
            current_state: "Deployed".to_owned(),
            created_at: Some(t1 - ChronoDuration::hours(4)),
            completed_at: Some(t1),
            requester: Some(alice.clone()),
            history: HistoryFetch::Ok {
                transitions: vec![
                    StateTransition {
                        created_at: t1 - ChronoDuration::hours(1),
                        from_state: Some("In Review".to_owned()),
                        to_state: Some("Approved".to_owned()),
                        actor: Some(priya.clone()),
                    },
                    StateTransition {
                        created_at: t1,
                        from_state: Some("Approved".to_owned()),
                        to_state: Some("Deployed".to_owned()),
                        actor: Some(alice.clone()),
                    },
                ],
            },
            attachments: AttachmentsFetch::Ok { links: Vec::new() },
        });
    }
    for (idx, identifier) in [(900, "ENG-9901"), (901, "ENG-9902")] {
        large_tickets.push(ObservedTicket {
            issue_id: format!("emg-{idx}"),
            identifier: identifier.to_owned(),
            team_key: "ENG".to_owned(),
            labels: vec!["change".to_owned(), "emergency".to_owned()],
            title: format!("Emergency retro Linear issue {identifier}"),
            current_state: "Approved".to_owned(),
            created_at: Some(t1 - ChronoDuration::hours(2)),
            completed_at: Some(t1),
            requester: Some(alice.clone()),
            history: HistoryFetch::Ok {
                transitions: vec![
                    StateTransition {
                        created_at: t1,
                        from_state: Some("In Progress".to_owned()),
                        to_state: Some("Deployed".to_owned()),
                        actor: Some(alice.clone()),
                    },
                    StateTransition {
                        created_at: t1 + ChronoDuration::hours(1),
                        from_state: Some("Deployed".to_owned()),
                        to_state: Some("Approved".to_owned()),
                        actor: Some(priya.clone()),
                    },
                ],
            },
            attachments: AttachmentsFetch::Ok { links: Vec::new() },
        });
    }
    let large_receipt = Receipt::new(
        Inputs {
            observed_at: t1 + ChronoDuration::hours(3),
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            missing_teams: Vec::new(),
            organization_mismatch: false,
            tickets: large_tickets,
        },
        &emg_settings,
    );
    assert_eq!(large_receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(large_receipt.assessment.approved, 258);
    assert_eq!(large_receipt.assessment.retrospectively_approved, 2);
    let large_res = rules::result(
        "northwind",
        ORGANIZATION,
        "Linear",
        &large_receipt.inputs,
        &large_receipt.assessment,
        &emg_settings,
        t1,
    );
    assert_eq!(verify_portable("northwind", &large_res), Outcome::Passed);
    assert!(
        large_res
            .observations()
            .iter()
            .any(|obs| obs.key == "ticket-ENG-9901-emg-900"),
        "retrospective issue ENG-9901 must be retained ahead of ordinary approved issues"
    );
    assert!(
        large_res
            .observations()
            .iter()
            .any(|obs| obs.key == "retrospective-approvals")
    );
}

#[tokio::test]
async fn access_request_and_change_filters_isolate_teams_and_skip_attachments() {
    let as_of = Utc::now();
    let created = as_of - ChronoDuration::hours(6);
    let approved_at = as_of - ChronoDuration::hours(4);
    let done_at = as_of - ChronoDuration::hours(2);

    let fake = FakeLinear::start().await;
    fake.set_teams(
        "",
        vec![Page::data(teams_data(
            ORGANIZATION,
            vec![
                team_json("team-eng-1", "ENG", "Engineering"),
                team_json("team-it-1", "IT", "IT Operations"),
            ],
            false,
            None,
        ))],
    );
    fake.set_issues(
        "",
        vec![Page::data(issues_data(
            vec![
                issue_json(
                    "iss-101",
                    "ENG-101",
                    "team-eng-1",
                    "ENG",
                    "Rotate signing key",
                    "Deployed",
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                    created,
                    Some(done_at),
                    vec!["change"],
                ),
                with_archived_at(
                    issue_json(
                        "iss-201",
                        "IT-201",
                        "team-it-1",
                        "IT",
                        "Grant production billing role",
                        "Access Granted",
                        Some(user_json(CREATOR_ID, "Alice Chen")),
                        created,
                        Some(done_at),
                        vec!["access-request"],
                    ),
                    done_at,
                ),
            ],
            false,
            None,
        ))],
    );
    fake.set_issue_details(
        "iss-101",
        vec![Page::data(issue_details_data(
            "iss-101",
            vec![
                state_transition_json(
                    "h-1",
                    approved_at,
                    Some("In Review"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
                state_transition_json(
                    "h-2",
                    done_at,
                    Some("Approved"),
                    Some("Deployed"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
            ],
            false,
            None,
            vec![attachment_json(
                "att-1",
                "https://github.com/northwind/platform/pull/91",
                Some("PR #91"),
                Some("github"),
            )],
            false,
            None,
        ))],
    );
    fake.set_issue_history(
        "iss-201",
        "",
        vec![Page::data(issue_history_data(
            "iss-201",
            vec![
                state_transition_json(
                    "h-201-1",
                    approved_at,
                    Some("In Review"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
                state_transition_json(
                    "h-201-2",
                    done_at,
                    Some("Approved"),
                    Some("Access Granted"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
            ],
            false,
            None,
        ))],
    );

    let (_dir, path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, path);
    let settings = RuleSettings {
        change: settings_with(
            Some(vec!["ENG"]),
            Some(vec!["change"]),
            Some(vec!["Approved"]),
            Some(vec!["Deployed"]),
            Some(30),
        ),
        access: default_access_settings(),
    };

    let collected = observe_all(&config, &settings, super::deadline()).await;
    assert!(fake.only_read_only_metadata_queries());
    assert_eq!(
        fake.hits("teams:"),
        1,
        "accessible teams must be listed once per run"
    );
    assert_eq!(fake.hits("details:iss-101"), 1);
    assert_eq!(
        fake.hits("details:iss-201"),
        0,
        "access-request check must not query issue attachments"
    );
    assert_eq!(fake.hits("history:iss-201:"), 1);

    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.assessment.sampled_tickets, 1);
    assert_eq!(
        collected.receipt.assessment.tickets[0].identifier,
        "ENG-101"
    );

    let access = collected
        .receipt
        .access_requests
        .as_ref()
        .expect("access sub-receipt recorded");
    assert_eq!(access.assessment.outcome, Outcome::Passed);
    assert_eq!(access.assessment.sampled_tickets, 1);
    assert_eq!(access.assessment.approved, 1);
    assert_eq!(access.assessment.tickets[0].identifier, "IT-201");
    assert_eq!(
        access.assessment.tickets[0].standing,
        TicketStanding::Approved
    );
    assert!(access.assessment.tickets[0].linked_pull_requests.is_empty());
    assert_eq!(
        access.inputs.tickets[0].attachments,
        AttachmentsFetch::NotRequested
    );
    assert_eq!(
        collected.receipt.replay().unwrap(),
        collected.receipt.assessment
    );
    assert_eq!(access.replay().unwrap(), access.assessment);

    let access_res = rules::access_result(
        "northwind",
        ORGANIZATION,
        "Linear",
        &access.inputs,
        &access.assessment,
        &collected.access_settings,
        collected.started_at,
    );
    assert_eq!(access_res.collection().rule.id, ACCESS_RULE.id);
    assert_eq!(
        access_res.collection().run.requested_scope,
        vec!["history", "issues", "organization", "teams"]
    );
    assert_eq!(verify_portable("northwind", &access_res), Outcome::Passed);
}

#[tokio::test]
async fn access_request_private_team_isolation_post_grant_failure_overlap_and_replay_invariants() {
    let as_of = Utc::now();
    let created = as_of - ChronoDuration::hours(6);
    let granted_at = as_of - ChronoDuration::hours(4);
    let late_approved_at = as_of - ChronoDuration::hours(2);

    // 1. Missing private team on access check does NOT prevent change check from passing.
    let fake = FakeLinear::start().await;
    fake.serve_approved(as_of);
    let (_dir, path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, path);
    let private_access = RuleSettings {
        change: default_settings(),
        access: access_settings_with(
            Some(vec!["SEC-PRIV"]),
            Some(vec!["access-request"]),
            Some(vec!["Approved"]),
            Some(vec!["Access Granted"]),
            Some(30),
        ),
    };
    let col_priv = observe_all(&config, &private_access, super::deadline()).await;
    assert_eq!(col_priv.receipt.assessment.outcome, Outcome::Passed);
    let access_priv = col_priv.receipt.access_requests.as_ref().unwrap();
    assert_eq!(access_priv.inputs.missing_teams, vec!["sec-priv"]);
    assert_eq!(
        access_priv.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        access_priv.assessment.coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    assert_eq!(col_priv.health.state, HealthState::Degraded);
    assert_eq!(
        col_priv.health.reason,
        Some(CoverageReason::MissingPermission)
    );

    // 2. Access-only configured keeps health Verified; emergency-labeled access request approved
    //    after Access Granted MUST fail as ApprovedAfterGrant even if change check has emergency
    //    retrospective approval enabled.
    let fake2 = FakeLinear::start().await;
    fake2.set_teams(
        "",
        vec![Page::data(teams_data(
            ORGANIZATION,
            vec![team_json("team-it-1", "IT", "IT")],
            false,
            None,
        ))],
    );
    fake2.set_issues(
        "",
        vec![Page::data(issues_data(
            vec![issue_json(
                "iss-210",
                "IT-210",
                "team-it-1",
                "IT",
                "Emergency prod admin grant",
                "Approved",
                Some(user_json(CREATOR_ID, "Alice Chen")),
                created,
                Some(granted_at),
                vec!["access-request", "emergency"],
            )],
            false,
            None,
        ))],
    );
    fake2.set_issue_history(
        "iss-210",
        "",
        vec![Page::data(issue_history_data(
            "iss-210",
            vec![
                state_transition_json(
                    "h-210-1",
                    granted_at,
                    Some("In Progress"),
                    Some("Access Granted"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
                state_transition_json(
                    "h-210-2",
                    late_approved_at,
                    Some("Access Granted"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
            ],
            false,
            None,
        ))],
    );
    let (_dir2, path2) = token_file();
    let config2 = Config::fixture("northwind", fake2.origin.clone(), ORGANIZATION, path2);
    let access_only_emg = RuleSettings {
        change: with_emergency_settings(unset_settings(), Some("emergency"), Some(7)),
        access: default_access_settings(),
    };
    let col_emg = observe_all(&config2, &access_only_emg, super::deadline()).await;
    assert_eq!(col_emg.health.state, HealthState::Verified);
    assert!(!col_emg.receipt.inputs.queried);
    let access_emg = col_emg.receipt.access_requests.as_ref().unwrap();
    assert!(access_emg.inputs.queried);
    assert_eq!(access_emg.assessment.outcome, Outcome::Failed);
    assert_eq!(access_emg.assessment.approved, 0);
    assert_eq!(access_emg.assessment.retrospectively_approved, 0);
    assert_eq!(access_emg.assessment.emergency_pending, 0);
    assert_eq!(access_emg.assessment.approved_after_implementation, 0);
    assert_eq!(access_emg.assessment.approved_after_grant, 1);
    assert_eq!(
        access_emg.assessment.tickets[0].standing,
        TicketStanding::ApprovedAfterGrant
    );
    assert_eq!(
        access_emg.assessment.tickets_without_approval,
        vec!["IT-210"]
    );
    let access_res = rules::access_result(
        "northwind",
        ORGANIZATION,
        "Linear",
        &access_emg.inputs,
        &access_emg.assessment,
        &col_emg.access_settings,
        col_emg.started_at,
    );
    assert_eq!(verify_portable("northwind", &access_res), Outcome::Failed);

    // 3. Overlapping approved_states and granted_states -> OverlappingSettings (not SettingNotSet).
    let overlap_settings = access_settings_with(
        Some(vec!["IT"]),
        Some(vec!["access-request"]),
        Some(vec!["Approved", "Access Granted"]),
        Some(vec!["Access Granted"]),
        Some(30),
    );
    let overlap_assess = rules::assess_access(&access_emg.inputs, &overlap_settings);
    assert_eq!(overlap_assess.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        overlap_assess.coverage_reasons,
        vec![CoverageReason::OverlappingSettings]
    );
    assert!(overlap_assess.missing_parameters.is_empty());
    let overlap_res = rules::access_result(
        "northwind",
        ORGANIZATION,
        "Linear",
        &access_emg.inputs,
        &overlap_assess,
        &overlap_settings,
        created,
    );
    assert_eq!(
        overlap_res.overlapping_settings(),
        &[
            ACCESS_APPROVED_STATES.key.to_owned(),
            GRANTED_STATES.key.to_owned()
        ]
    );
    assert!(overlap_res.blocking_settings().is_empty());

    // 4. Reopen without fresh pre-grant approval fails; historical pre-IAN-594 Receipt JSON
    //    deserializes & replays; tampering with Receipt.access_requests fails Receipt::replay().
    let reopened_inputs = Inputs {
        observed_at: as_of,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        missing_teams: Vec::new(),
        organization_mismatch: false,
        tickets: vec![ObservedTicket {
            issue_id: "iss-reopen".to_owned(),
            identifier: "IT-211".to_owned(),
            team_key: "IT".to_owned(),
            labels: vec!["access-request".to_owned()],
            title: "Reopened access request".to_owned(),
            current_state: "Access Granted".to_owned(),
            created_at: Some(created),
            completed_at: Some(granted_at + ChronoDuration::hours(1)),
            requester: Some(Actor {
                id: CREATOR_ID.to_owned(),
                name: Some("Alice Chen".to_owned()),
            }),
            history: HistoryFetch::Ok {
                transitions: vec![
                    StateTransition {
                        created_at: created + ChronoDuration::hours(1),
                        from_state: Some("In Review".to_owned()),
                        to_state: Some("Approved".to_owned()),
                        actor: Some(Actor {
                            id: APPROVER_ID.to_owned(),
                            name: Some("Priya Shah".to_owned()),
                        }),
                    },
                    StateTransition {
                        created_at: granted_at,
                        from_state: Some("Approved".to_owned()),
                        to_state: Some("Access Granted".to_owned()),
                        actor: Some(Actor {
                            id: CREATOR_ID.to_owned(),
                            name: Some("Alice Chen".to_owned()),
                        }),
                    },
                    StateTransition {
                        created_at: granted_at + ChronoDuration::minutes(30),
                        from_state: Some("Access Granted".to_owned()),
                        to_state: Some("In Progress".to_owned()),
                        actor: Some(Actor {
                            id: CREATOR_ID.to_owned(),
                            name: Some("Alice Chen".to_owned()),
                        }),
                    },
                    StateTransition {
                        created_at: granted_at + ChronoDuration::hours(1),
                        from_state: Some("In Progress".to_owned()),
                        to_state: Some("Access Granted".to_owned()),
                        actor: Some(Actor {
                            id: CREATOR_ID.to_owned(),
                            name: Some("Alice Chen".to_owned()),
                        }),
                    },
                ],
            },
            attachments: AttachmentsFetch::NotRequested,
        }],
    };
    let reopen_receipt = AccessRequestReceipt::new(reopened_inputs, &default_access_settings());
    assert_eq!(reopen_receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(
        reopen_receipt.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(reopen_receipt.replay().unwrap(), reopen_receipt.assessment);

    let legacy_receipt = Receipt::new(col_emg.receipt.inputs.clone(), &unset_settings());
    let mut legacy_json = serde_json::to_value(&legacy_receipt).unwrap();
    assert!(legacy_json.get("accessRequests").is_none());
    legacy_json
        .as_object_mut()
        .unwrap()
        .remove("accessRequests");
    let decoded_legacy: Receipt = serde_json::from_value(legacy_json).unwrap();
    assert!(decoded_legacy.access_requests.is_none());
    assert!(decoded_legacy.replay().is_ok());

    let mut tampered = col_emg.receipt.clone();
    tampered
        .access_requests
        .as_mut()
        .unwrap()
        .assessment
        .outcome = Outcome::Passed;
    assert_eq!(tampered.replay(), Err(ReplayError::Diverged));

    // 5. AccessJudgedInputs consistency & AccessParameters::covers invariants.
    let bad_access_judged = AccessJudgedInputs {
        judged: true,
        sampled_tickets: 1,
        approved: 1,
        self_approved: 1,
        unapproved: 0,
        approved_after_grant: 0,
        undecided: 0,
    };
    assert!(!bad_access_judged.consistent());
    assert_eq!(
        bad_access_judged.outcome(&AccessParameters::from_settings(&default_access_settings())),
        None
    );

    let stored = AccessParameters::from_settings(&default_access_settings());
    let narrower = AccessParameters::from_settings(&access_settings_with(
        Some(vec!["IT"]),
        Some(vec!["access-request"]),
        Some(vec!["Approved"]),
        Some(vec!["Access Granted"]),
        Some(14),
    ));
    let wider_team = AccessParameters::from_settings(&access_settings_with(
        Some(vec!["IT", "SEC"]),
        Some(vec!["access-request"]),
        Some(vec!["Approved"]),
        Some(vec!["Access Granted"]),
        Some(30),
    ));
    let wider_granted = AccessParameters::from_settings(&access_settings_with(
        Some(vec!["IT"]),
        Some(vec!["access-request"]),
        Some(vec!["Approved"]),
        Some(vec!["Access Granted", "Done"]),
        Some(30),
    ));
    let unset_access = AccessParameters::from_settings(&unset_access_settings());
    assert!(stored.covers(&narrower));
    assert!(!stored.covers(&wider_team));
    assert!(!stored.covers(&wider_granted));
    assert!(!stored.covers(&unset_access));
    assert_eq!(ACCESS_PARAMETERS.rule_id, ACCESS_RULE.id);
}

#[test]
fn v1_overlapping_settings_receipt_replay_linear() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let empty_inputs = Inputs {
        observed_at,
        queried: false,
        listing_error: None,
        missing_scopes: Vec::new(),
        missing_teams: Vec::new(),
        organization_mismatch: false,
        tickets: Vec::new(),
    };

    // 1. Historical @1 receipt with overlapping states alone (SettingNotSet, missing_parameters=[]).
    let overlap_only_settings = settings_with(
        Some(vec!["ENG"]),
        Some(vec!["change"]),
        Some(vec!["Approved", "Deployed"]),
        Some(vec!["Deployed"]),
        Some(30),
    );
    let overlap_only_params = Parameters::from_settings(&overlap_only_settings).normalized();
    let v1_overlap_only = Receipt {
        schema_version: rules::SCHEMA_VERSION,
        rule_id: rules::RULE_ID.to_owned(),
        rule_version: RULE_VERSION_V1.to_owned(),
        collector_version: rules::COLLECTOR_VERSION.to_owned(),
        observed_at,
        parameters: overlap_only_params,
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

    // 2. Historical @1 receipt with BOTH missing parameters AND overlapping states ->
    //    coverage_reasons=[SettingNotSet] only, missing_parameters populated.
    let overlap_and_missing_settings = settings_with(
        None,
        Some(vec!["change"]),
        Some(vec!["Approved", "Deployed"]),
        Some(vec!["Deployed"]),
        None,
    );
    let overlap_and_missing_params =
        Parameters::from_settings(&overlap_and_missing_settings).normalized();
    let v1_both = Receipt {
        schema_version: rules::SCHEMA_VERSION,
        rule_id: rules::RULE_ID.to_owned(),
        rule_version: RULE_VERSION_V1.to_owned(),
        collector_version: rules::COLLECTOR_VERSION.to_owned(),
        observed_at,
        parameters: overlap_and_missing_params,
        inputs: empty_inputs.clone(),
        assessment: rules::Assessment {
            outcome: Outcome::InsufficientEvidence,
            coverage: CoverageState::Unknown,
            coverage_reasons: vec![CoverageReason::SettingNotSet],
            missing_parameters: vec![
                rules::TEAM_KEYS.key.to_owned(),
                rules::LOOKBACK_DAYS.key.to_owned(),
            ],
            sampled_tickets: 0,
            approved: 0,
            retrospectively_approved: 0,
            self_approved: 0,
            unapproved: 0,
            approved_after_implementation: 0,
            approved_after_grant: 0,
            emergency_pending: 0,
            undecided: 0,
            tickets: Vec::new(),
            tickets_without_approval: Vec::new(),
            tickets_retrospectively_approved: Vec::new(),
        },
        access_requests: None,
    };
    assert_eq!(v1_both.replay().unwrap(), v1_both.assessment);

    // 3. Tampered @1 receipt storing OverlappingSettings is rejected as Diverged.
    let mut tampered_v1 = v1_overlap_only.clone();
    tampered_v1.assessment.coverage_reasons = vec![CoverageReason::OverlappingSettings];
    assert_eq!(tampered_v1.replay(), Err(ReplayError::Diverged));

    // 4. @1 replay_with_settings uses LegacySettingNotSet consistently.
    let replayed_v1_with_overlap = v1_overlap_only
        .replay_with_settings(&overlap_only_settings)
        .unwrap();
    assert_eq!(
        replayed_v1_with_overlap.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );

    // 5. @2 receipt with overlapping states continues to require OverlappingSettings.
    let v2_overlap = Receipt::new(empty_inputs, &overlap_only_settings);
    assert_eq!(
        v2_overlap.assessment.coverage_reasons,
        vec![CoverageReason::OverlappingSettings]
    );
    assert_eq!(v2_overlap.replay().unwrap(), v2_overlap.assessment);
    let mut tampered_v2 = v2_overlap;
    tampered_v2.assessment.coverage_reasons = vec![CoverageReason::SettingNotSet];
    assert_eq!(tampered_v2.replay(), Err(ReplayError::Diverged));
}

#[test]
fn emergency_retrospective_days_exceeding_lookback_linear() {
    let alice = Actor {
        id: CREATOR_ID.to_owned(),
        name: Some("Alice Chen".to_owned()),
    };
    let priya = Actor {
        id: APPROVER_ID.to_owned(),
        name: Some("Priya Shah".to_owned()),
    };
    let t0 = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();

    let mk_ticket = |issue_id: &str,
                     identifier: &str,
                     labels: Vec<&str>,
                     transitions: Vec<StateTransition>,
                     attachments: AttachmentsFetch| {
        ObservedTicket {
            issue_id: issue_id.to_owned(),
            identifier: identifier.to_owned(),
            team_key: "ENG".to_owned(),
            labels: labels.into_iter().map(str::to_owned).collect(),
            title: format!("Issue {identifier}"),
            current_state: "Deployed".to_owned(),
            created_at: Some(t0 - ChronoDuration::hours(2)),
            completed_at: Some(t0),
            requester: Some(alice.clone()),
            history: HistoryFetch::Ok { transitions },
            attachments,
        }
    };

    let mk_inputs = |observed_at, tickets| Inputs {
        observed_at,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        missing_teams: Vec::new(),
        organization_mismatch: false,
        tickets,
    };

    // Check both R == L (7, 7) and R > L (1, 3).
    for (lookback_days, retro_days) in [(7u16, 7u16), (1u16, 3u16)] {
        let settings = with_emergency_settings(
            settings_with(
                Some(vec!["ENG"]),
                Some(vec!["change"]),
                Some(vec!["Approved"]),
                Some(vec!["Deployed"]),
                Some(lookback_days),
            ),
            Some("emergency"),
            Some(retro_days),
        );
        let deadline = t0 + ChronoDuration::days(i64::from(retro_days));

        let unapproved_emg = mk_ticket(
            "iss-emg-exp",
            "ENG-EMG-EXP",
            vec!["change", "emergency"],
            vec![StateTransition {
                created_at: t0,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            }],
            AttachmentsFetch::Ok { links: Vec::new() },
        );

        // At obs == T0 + R: still EmergencyApprovalPending (InsufficientEvidence).
        let at_deadline =
            Receipt::new(mk_inputs(deadline, vec![unapproved_emg.clone()]), &settings);
        assert_eq!(
            at_deadline.assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(at_deadline.assessment.emergency_pending, 1);
        assert_eq!(
            at_deadline.assessment.tickets[0].standing,
            TicketStanding::EmergencyApprovalPending
        );

        // At obs == T0 + R + 1s alongside a passing standard ticket: MUST stay sampled and FAIL!
        let obs_past = deadline + ChronoDuration::seconds(1);
        let standard_passing = mk_ticket(
            "iss-std-ok",
            "ENG-STD-OK",
            vec!["change"],
            vec![
                StateTransition {
                    created_at: obs_past - ChronoDuration::hours(2),
                    from_state: Some("In Review".to_owned()),
                    to_state: Some("Approved".to_owned()),
                    actor: Some(priya.clone()),
                },
                StateTransition {
                    created_at: obs_past - ChronoDuration::hours(1),
                    from_state: Some("Approved".to_owned()),
                    to_state: Some("Deployed".to_owned()),
                    actor: Some(alice.clone()),
                },
            ],
            AttachmentsFetch::Ok { links: Vec::new() },
        );
        let past_deadline = Receipt::new(
            mk_inputs(obs_past, vec![unapproved_emg, standard_passing]),
            &settings,
        );
        assert_eq!(past_deadline.assessment.outcome, Outcome::Failed);
        assert_eq!(past_deadline.assessment.sampled_tickets, 2);
        assert_eq!(past_deadline.assessment.approved, 1);
        assert_eq!(past_deadline.assessment.unapproved, 1);
        assert_eq!(
            past_deadline.assessment.tickets_without_approval,
            vec!["ENG-EMG-EXP"]
        );
        assert_eq!(past_deadline.replay().unwrap(), past_deadline.assessment);

        // Failed emergency ticket (SelfApproved) inside [obs - (L + R), obs - L) stays retained
        // and FAILS, whereas strictly before obs - (L + R) it is excluded.
        let self_approved_emg = mk_ticket(
            "iss-emg-self",
            "ENG-EMG-SELF",
            vec!["change", "emergency"],
            vec![
                StateTransition {
                    created_at: t0,
                    from_state: Some("In Progress".to_owned()),
                    to_state: Some("Deployed".to_owned()),
                    actor: Some(alice.clone()),
                },
                StateTransition {
                    created_at: t0 + ChronoDuration::hours(1),
                    from_state: Some("Deployed".to_owned()),
                    to_state: Some("Approved".to_owned()),
                    actor: Some(alice.clone()),
                },
            ],
            AttachmentsFetch::Ok { links: Vec::new() },
        );
        let obs_in_extended = t0
            + ChronoDuration::days(i64::from(lookback_days) + i64::from(retro_days))
            - ChronoDuration::seconds(1);
        let retained_fail = Receipt::new(
            mk_inputs(obs_in_extended, vec![self_approved_emg.clone()]),
            &settings,
        );
        assert_eq!(retained_fail.assessment.outcome, Outcome::Failed);
        assert_eq!(retained_fail.assessment.self_approved, 1);

        let obs_past_extended = t0
            + ChronoDuration::days(i64::from(lookback_days) + i64::from(retro_days))
            + ChronoDuration::seconds(1);
        let dropped_old_fail = Receipt::new(
            mk_inputs(obs_past_extended, vec![self_approved_emg]),
            &settings,
        );
        assert_eq!(dropped_old_fail.assessment.sampled_tickets, 0);
        assert_eq!(
            dropped_old_fail.assessment.outcome,
            Outcome::InsufficientEvidence
        );
    }

    // Pre-approved and pre-window retrospectively approved emergency-labeled tickets in
    // [obs - (L + R), obs - L) with zero in-window tickets are dropped with ZERO side effects
    // (never inflate sampled_tickets, never turn empty window into Passed, never poison coverage).
    let settings_7_7 = with_emergency_settings(
        settings_with(
            Some(vec!["ENG"]),
            Some(vec!["change"]),
            Some(vec!["Approved"]),
            Some(vec!["Deployed"]),
            Some(7),
        ),
        Some("emergency"),
        Some(7),
    );
    let obs = t0 + ChronoDuration::days(8); // standard_window_start = t0 + 1d; extended = t0 - 6d
    let old_pre_approved_emg = mk_ticket(
        "iss-old-pre",
        "ENG-OLD-PRE",
        vec!["change", "emergency"],
        vec![
            StateTransition {
                created_at: t0 - ChronoDuration::hours(1),
                from_state: Some("In Review".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
            StateTransition {
                created_at: t0,
                from_state: Some("Approved".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
        ],
        AttachmentsFetch::Error {
            error: SourceError::Unavailable,
        },
    );
    let old_pre_window_retro_emg = mk_ticket(
        "iss-old-retro",
        "ENG-OLD-RETRO",
        vec!["change", "emergency"],
        vec![
            StateTransition {
                created_at: t0,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                // Approved at t0 + 12h < standard_window_start (t0 + 1d) -> already passed before window
                created_at: t0 + ChronoDuration::hours(12),
                from_state: Some("Deployed".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya.clone()),
            },
        ],
        AttachmentsFetch::Error {
            error: SourceError::Unavailable,
        },
    );
    // Non-emergency issue implemented at obs - L - 1s is also NOT sampled.
    let non_emg_outside = mk_ticket(
        "iss-non-emg-old",
        "ENG-NON-EMG-OLD",
        vec!["change"],
        vec![StateTransition {
            created_at: obs - ChronoDuration::days(7) - ChronoDuration::seconds(1),
            from_state: Some("In Progress".to_owned()),
            to_state: Some("Deployed".to_owned()),
            actor: Some(alice.clone()),
        }],
        AttachmentsFetch::Ok { links: Vec::new() },
    );
    let dropped_receipt = Receipt::new(
        mk_inputs(
            obs,
            vec![
                old_pre_approved_emg,
                old_pre_window_retro_emg,
                non_emg_outside,
            ],
        ),
        &settings_7_7,
    );
    assert_eq!(dropped_receipt.assessment.sampled_tickets, 0);
    assert_eq!(
        dropped_receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(dropped_receipt.assessment.coverage, CoverageState::Complete);
    assert!(dropped_receipt.assessment.coverage_reasons.is_empty());

    // Retrospectively approved inside [obs - L, obs] (`approval_at >= standard_window_start`) IS
    // retained!
    let in_window_retro_emg = mk_ticket(
        "iss-in-win-retro",
        "ENG-IN-WIN-RETRO",
        vec!["change", "emergency"],
        vec![
            StateTransition {
                created_at: t0,
                from_state: Some("In Progress".to_owned()),
                to_state: Some("Deployed".to_owned()),
                actor: Some(alice.clone()),
            },
            StateTransition {
                // Approved at t0 + 2d >= standard_window_start (t0 + 1d)
                created_at: t0 + ChronoDuration::days(2),
                from_state: Some("Deployed".to_owned()),
                to_state: Some("Approved".to_owned()),
                actor: Some(priya),
            },
        ],
        AttachmentsFetch::Ok { links: Vec::new() },
    );
    let in_win_receipt = Receipt::new(mk_inputs(obs, vec![in_window_retro_emg]), &settings_7_7);
    assert_eq!(in_win_receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(in_win_receipt.assessment.sampled_tickets, 1);
    assert_eq!(in_win_receipt.assessment.retrospectively_approved, 1);

    // Parameters::covers invariants for emergency lookback widening and emergency_label changes.
    let base = |days: u16| {
        settings_with(
            Some(vec!["ENG"]),
            Some(vec!["change"]),
            Some(vec!["Approved"]),
            Some(vec!["Deployed"]),
            Some(days),
        )
    };
    let sev1_7_7 = with_emergency_settings(base(7), Some("sev1"), Some(7));
    let emg_7_7 = with_emergency_settings(base(7), Some("emergency"), Some(7));
    let sev1_7_5 = with_emergency_settings(base(7), Some("SEV1"), Some(5));
    let stored_7 = Parameters::from_settings(&base(7));
    let stored_14 = Parameters::from_settings(&base(14));
    let stored_sev1_7_7 = Parameters::from_settings(&sev1_7_7);
    let req_emg_7_7 = Parameters::from_settings(&emg_7_7);
    let req_sev1_7_5 = Parameters::from_settings(&sev1_7_5);

    assert!(!stored_7.covers(&req_emg_7_7));
    assert!(!stored_sev1_7_7.covers(&req_emg_7_7));
    assert!(stored_14.covers(&req_emg_7_7));
    assert!(stored_sev1_7_7.covers(&req_sev1_7_5));
}

#[tokio::test]
async fn emergency_retrospective_days_exceeding_lookback_live_observe_linear() {
    assert!(
        QUERY_ISSUES.contains("updatedAt"),
        "QUERY_ISSUES must select updatedAt for widened non-emergency skip"
    );

    let as_of = Utc::now();
    let emg_impl = as_of - ChronoDuration::days(3) - ChronoDuration::hours(1);
    let old_non_emg_impl = as_of - ChronoDuration::days(3);
    let std_approved = as_of - ChronoDuration::hours(3);
    let std_impl = as_of - ChronoDuration::hours(2);

    let fake = FakeLinear::start().await;
    fake.serve_default_teams();
    fake.set_issues(
        "",
        vec![Page::data(issues_data(
            vec![
                // Expired unapproved emergency ticket in [now - 4d, now - 1d): MUST fetch details.
                issue_json(
                    "iss-801",
                    "ENG-801",
                    "team-eng-1",
                    "ENG",
                    "Expired emergency change",
                    "Deployed",
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                    emg_impl - ChronoDuration::hours(1),
                    Some(emg_impl),
                    vec!["change", "emergency"],
                ),
                // In-window passing standard change: MUST fetch details.
                issue_json(
                    "iss-802",
                    "ENG-802",
                    "team-eng-1",
                    "ENG",
                    "Passing standard change",
                    "Deployed",
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                    std_approved - ChronoDuration::hours(1),
                    Some(std_impl),
                    vec!["change"],
                ),
                // Out-of-window non-emergency issue (updatedAt < now - 1d - skew): no details page
                // is configured on FakeLinear (404 -> UnreadableHistory / Degraded if requested!).
                issue_json(
                    "iss-803",
                    "ENG-803",
                    "team-eng-1",
                    "ENG",
                    "Old non-emergency change",
                    "Deployed",
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                    old_non_emg_impl - ChronoDuration::hours(2),
                    Some(old_non_emg_impl),
                    vec!["change"],
                ),
                // Non-emergency issue implemented 3d ago but commented 1h ago (updatedAt inside the
                // standard cutoff): MUST fetch details, then be dropped by evaluation.
                with_updated_at(
                    issue_json(
                        "iss-804",
                        "ENG-804",
                        "team-eng-1",
                        "ENG",
                        "Old non-emergency change with recent comment",
                        "Deployed",
                        Some(user_json(CREATOR_ID, "Alice Chen")),
                        old_non_emg_impl - ChronoDuration::hours(2),
                        Some(old_non_emg_impl),
                        vec!["change"],
                    ),
                    as_of - ChronoDuration::hours(1),
                ),
            ],
            false,
            None,
        ))],
    );
    fake.set_issue_details(
        "iss-801",
        vec![Page::data(issue_details_data(
            "iss-801",
            vec![state_transition_json(
                "h-801",
                emg_impl,
                Some("In Progress"),
                Some("Deployed"),
                Some(user_json(CREATOR_ID, "Alice Chen")),
            )],
            false,
            None,
            Vec::new(),
            false,
            None,
        ))],
    );
    fake.set_issue_details(
        "iss-802",
        vec![Page::data(issue_details_data(
            "iss-802",
            vec![
                state_transition_json(
                    "h-802-1",
                    std_approved,
                    Some("In Review"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
                state_transition_json(
                    "h-802-2",
                    std_impl,
                    Some("Approved"),
                    Some("Deployed"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
            ],
            false,
            None,
            Vec::new(),
            false,
            None,
        ))],
    );
    fake.set_issue_details(
        "iss-804",
        vec![Page::data(issue_details_data(
            "iss-804",
            vec![
                state_transition_json(
                    "h-804-1",
                    old_non_emg_impl - ChronoDuration::hours(1),
                    Some("In Review"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
                state_transition_json(
                    "h-804-2",
                    old_non_emg_impl,
                    Some("Approved"),
                    Some("Deployed"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
            ],
            false,
            None,
            Vec::new(),
            false,
            None,
        ))],
    );

    let (_dir, path) = token_file();
    let config = Config::fixture("northwind", fake.origin.clone(), ORGANIZATION, path);
    let settings = with_emergency_settings(
        settings_with(
            Some(vec!["ENG"]),
            Some(vec!["change"]),
            Some(vec!["Approved"]),
            Some(vec!["Deployed"]),
            Some(1),
        ),
        Some("emergency"),
        Some(3),
    );
    let collected = observe(&config, &settings, super::deadline()).await;
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(collected.receipt.assessment.sampled_tickets, 2);
    assert_eq!(collected.receipt.assessment.approved, 1);
    assert_eq!(collected.receipt.assessment.unapproved, 1);
    assert_eq!(
        collected.receipt.assessment.tickets_without_approval,
        vec!["ENG-801"]
    );
    assert!(
        collected
            .receipt
            .inputs
            .tickets
            .iter()
            .all(|ticket| ticket.identifier != "ENG-803"),
        "out-of-window non-emergency issue must not bloat receipt inputs"
    );
    assert_eq!(
        collected.receipt.replay().unwrap(),
        collected.receipt.assessment
    );

    // Count TicketingIssueDetails fetches: iss-801, iss-802, iss-804 fetched; iss-803 skipped.
    assert_eq!(fake.hits("details:iss-801"), 1);
    assert_eq!(fake.hits("details:iss-802"), 1);
    assert_eq!(fake.hits("details:iss-803"), 0);
    assert_eq!(fake.hits("details:iss-804"), 1);
    let detail_fetches = fake
        .queries()
        .iter()
        .filter(|query| query.contains("query TicketingIssueDetails"))
        .count();
    assert_eq!(detail_fetches, 3);

    // Verify TicketingIssues query widened updatedAfter to L + R = 4 days (plus skew).
    let updated_after_raw = fake
        .variables()
        .into_iter()
        .find_map(|vars| {
            vars.get("updatedAfter")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .expect("TicketingIssues query recorded updatedAfter variable");
    let updated_after = parse_linear_timestamp(&updated_after_raw).expect("valid RFC3339");
    assert!(
        updated_after <= collected.started_at - ChronoDuration::days(4),
        "expected updatedAfter ({updated_after}) <= started_at - 4d ({})",
        collected.started_at - ChronoDuration::days(4)
    );
}

#[test]
fn reopened_emergency_superseded_cycle_fails_linear() {
    let alice = Actor {
        id: CREATOR_ID.to_owned(),
        name: Some("Alice Chen".to_owned()),
    };
    let priya = Actor {
        id: APPROVER_ID.to_owned(),
        name: Some("Priya Shah".to_owned()),
    };
    let day0 = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
    let day1 = day0 + ChronoDuration::days(1);
    let day2 = day0 + ChronoDuration::days(2);
    let day3 = day0 + ChronoDuration::days(3);
    let day4 = day0 + ChronoDuration::days(4);

    let settings = with_emergency_settings(
        settings_with(
            Some(vec!["ENG"]),
            Some(vec!["change"]),
            Some(vec!["Approved"]),
            Some(vec!["Deployed"]),
            Some(30),
        ),
        Some("emergency"),
        Some(7),
    );

    // Cycle 1 implemented unapproved on Day 0 (deadline Day 7), reopened Day 1,
    // Cycle 2 re-implemented Day 2 (next_impl = Day 2), Cycle 2 independently approved Day 3.
    let ticket_day4 = ObservedTicket {
        issue_id: "iss-reopen-emg".to_owned(),
        identifier: "ENG-901".to_owned(),
        team_key: "ENG".to_owned(),
        labels: vec!["change".to_owned(), "emergency".to_owned()],
        title: "Reopened emergency change".to_owned(),
        current_state: "Approved".to_owned(),
        created_at: Some(day0 - ChronoDuration::hours(2)),
        completed_at: Some(day2),
        requester: Some(alice.clone()),
        history: HistoryFetch::Ok {
            transitions: vec![
                StateTransition {
                    created_at: day0,
                    from_state: Some("In Progress".to_owned()),
                    to_state: Some("Deployed".to_owned()),
                    actor: Some(alice.clone()),
                },
                StateTransition {
                    created_at: day1,
                    from_state: Some("Deployed".to_owned()),
                    to_state: Some("In Progress".to_owned()),
                    actor: Some(alice.clone()),
                },
                StateTransition {
                    created_at: day2,
                    from_state: Some("In Progress".to_owned()),
                    to_state: Some("Deployed".to_owned()),
                    actor: Some(alice.clone()),
                },
                StateTransition {
                    created_at: day3,
                    from_state: Some("Deployed".to_owned()),
                    to_state: Some("Approved".to_owned()),
                    actor: Some(priya),
                },
            ],
        },
        attachments: AttachmentsFetch::Ok { links: Vec::new() },
    };

    // 1. Observed on Day 4 (`observed_at > next_impl`, `< deadline`): fails IMMEDIATELY.
    let receipt_day4 = Receipt::new(
        Inputs {
            observed_at: day4,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            missing_teams: Vec::new(),
            organization_mismatch: false,
            tickets: vec![ticket_day4],
        },
        &settings,
    );
    assert_eq!(receipt_day4.assessment.outcome, Outcome::Failed);
    assert_eq!(receipt_day4.assessment.emergency_pending, 0);
    assert_eq!(receipt_day4.assessment.unapproved, 1);
    assert_eq!(
        receipt_day4.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert!(
        receipt_day4.assessment.tickets[0]
            .reason
            .contains("re-implemented"),
        "expected reason to explain closure on re-implementation: {}",
        receipt_day4.assessment.tickets[0].reason
    );
    assert_eq!(receipt_day4.replay().unwrap(), receipt_day4.assessment);

    // 2. Observed on exact degenerate boundary Day 2 (`observed_at == next_impl < deadline`):
    //    superseded Cycle 1 STILL fails IMMEDIATELY (never EmergencyApprovalPending).
    let ticket_day2 = ObservedTicket {
        issue_id: "iss-reopen-emg-b".to_owned(),
        identifier: "ENG-902".to_owned(),
        team_key: "ENG".to_owned(),
        labels: vec!["change".to_owned(), "emergency".to_owned()],
        title: "Reopened emergency change at exact re-implementation boundary".to_owned(),
        current_state: "Deployed".to_owned(),
        created_at: Some(day0 - ChronoDuration::hours(2)),
        completed_at: Some(day2),
        requester: Some(alice.clone()),
        history: HistoryFetch::Ok {
            transitions: vec![
                StateTransition {
                    created_at: day0,
                    from_state: Some("In Progress".to_owned()),
                    to_state: Some("Deployed".to_owned()),
                    actor: Some(alice.clone()),
                },
                StateTransition {
                    created_at: day1,
                    from_state: Some("Deployed".to_owned()),
                    to_state: Some("In Progress".to_owned()),
                    actor: Some(alice.clone()),
                },
                StateTransition {
                    created_at: day2,
                    from_state: Some("In Progress".to_owned()),
                    to_state: Some("Deployed".to_owned()),
                    actor: Some(alice),
                },
            ],
        },
        attachments: AttachmentsFetch::Ok { links: Vec::new() },
    };
    let receipt_day2 = Receipt::new(
        Inputs {
            observed_at: day2,
            queried: true,
            listing_error: None,
            missing_scopes: Vec::new(),
            missing_teams: Vec::new(),
            organization_mismatch: false,
            tickets: vec![ticket_day2],
        },
        &settings,
    );
    assert_eq!(receipt_day2.assessment.outcome, Outcome::Failed);
    assert_eq!(receipt_day2.assessment.emergency_pending, 0);
    assert_eq!(receipt_day2.assessment.unapproved, 1);
    assert_eq!(
        receipt_day2.assessment.tickets[0].standing,
        TicketStanding::Unapproved
    );
    assert_eq!(receipt_day2.replay().unwrap(), receipt_day2.assessment);
}

#[tokio::test]
async fn oauth_app_proactively_renews_expired_token_mid_run_and_handles_zero_expires_in() {
    let settings = default_settings();

    // Part 1: expires_in = 1s with a 1100ms delay on the first GraphQL response triggers
    // proactive mid-run renewal BEFORE query #2 with ZERO HTTP 401 retries.
    let fake_proactive = FakeLinear::start().await;
    fake_proactive.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake_proactive.set_oauth_expires_in(1);
    fake_proactive.set_oauth_issued_tokens(vec!["lin-proactive-1", "lin-proactive-2"]);
    fake_proactive.set_graphql_first_response_delay(Duration::from_millis(1100));
    fake_proactive.serve_approved(Utc::now());
    let (_d1, p1) = client_secret_file();
    let cfg1 = Config::fixture_oauth(
        "northwind",
        fake_proactive.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        p1,
    );
    let res1 = observe(&cfg1, &settings, super::deadline()).await;
    assert_eq!(res1.failure, None);
    assert_eq!(res1.health.state, HealthState::Verified);
    assert_eq!(res1.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(fake_proactive.oauth_token_requests().len(), 2);
    assert_eq!(fake_proactive.queries().len(), 3);
    assert_eq!(
        fake_proactive.observed_auth_headers(),
        vec![
            "Bearer lin-proactive-1",
            "Bearer lin-proactive-2",
            "Bearer lin-proactive-2",
        ]
    );

    // Part 2: expires_in = 0 sets expires_at = None and never loops on multi-query runs.
    let fake_zero = FakeLinear::start().await;
    fake_zero.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake_zero.set_oauth_expires_in(0);
    fake_zero.set_oauth_issued_tokens(vec!["lin-zero-ttl-1", "lin-zero-ttl-2"]);
    fake_zero.serve_approved(Utc::now());
    let (_d2, p2) = client_secret_file();
    let cfg2 = Config::fixture_oauth(
        "northwind",
        fake_zero.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        p2,
    );
    let res2 = observe(&cfg2, &settings, super::deadline()).await;
    assert_eq!(res2.failure, None);
    assert_eq!(res2.health.state, HealthState::Verified);
    assert_eq!(res2.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(fake_zero.oauth_token_requests().len(), 1);
    assert_eq!(fake_zero.queries().len(), 3);
    assert_eq!(
        fake_zero.observed_auth_headers(),
        vec![
            "Bearer lin-zero-ttl-1",
            "Bearer lin-zero-ttl-1",
            "Bearer lin-zero-ttl-1",
        ]
    );
}

#[test]
fn access_request_self_approved_linear() {
    let as_of = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let created = as_of - ChronoDuration::hours(6);
    let self_approved_at = as_of - ChronoDuration::hours(4);
    let granted_at = as_of - ChronoDuration::hours(2);
    let alice = Actor {
        id: CREATOR_ID.to_owned(),
        name: Some("Alice Chen".to_owned()),
    };

    let inputs = Inputs {
        observed_at: as_of,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        missing_teams: Vec::new(),
        organization_mismatch: false,
        tickets: vec![ObservedTicket {
            issue_id: "iss-access-self".to_owned(),
            identifier: "IT-212".to_owned(),
            team_key: "IT".to_owned(),
            labels: vec!["access-request".to_owned()],
            title: "Self-approved prod database access".to_owned(),
            current_state: "Access Granted".to_owned(),
            created_at: Some(created),
            completed_at: Some(granted_at),
            requester: Some(alice.clone()),
            history: HistoryFetch::Ok {
                transitions: vec![
                    StateTransition {
                        created_at: self_approved_at,
                        from_state: Some("In Review".to_owned()),
                        to_state: Some("Approved".to_owned()),
                        actor: Some(alice.clone()),
                    },
                    StateTransition {
                        created_at: granted_at,
                        from_state: Some("Approved".to_owned()),
                        to_state: Some("Access Granted".to_owned()),
                        actor: Some(alice),
                    },
                ],
            },
            attachments: AttachmentsFetch::NotRequested,
        }],
    };

    let settings = default_access_settings();
    let receipt = AccessRequestReceipt::new(inputs, &settings);
    assert_eq!(receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(receipt.assessment.sampled_tickets, 1);
    assert_eq!(receipt.assessment.approved, 0);
    assert_eq!(receipt.assessment.self_approved, 1);
    assert_eq!(
        receipt.assessment.tickets[0].standing,
        TicketStanding::SelfApproved
    );
    assert_eq!(receipt.assessment.tickets_without_approval, vec!["IT-212"]);
    assert_eq!(receipt.replay().unwrap(), receipt.assessment);

    let access_judged = AccessJudgedInputs {
        judged: true,
        sampled_tickets: 1,
        approved: 0,
        self_approved: 1,
        unapproved: 0,
        approved_after_grant: 0,
        undecided: 0,
    };
    assert_eq!(
        access_judged.outcome(&AccessParameters::from_settings(&settings)),
        Some(ContractOutcome::Failed)
    );

    let access_res = rules::access_result(
        "northwind",
        ORGANIZATION,
        "Linear",
        &receipt.inputs,
        &receipt.assessment,
        &settings,
        created,
    );
    assert_eq!(verify_portable("northwind", &access_res), Outcome::Failed);
}

#[test]
fn v1_receipt_rejects_emergency_settings_in_replay_with_settings_and_decided_under_linear() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let implemented_at = observed_at - ChronoDuration::days(2);
    let approved_after = observed_at - ChronoDuration::days(1);
    let alice = Actor {
        id: CREATOR_ID.to_owned(),
        name: Some("Alice Chen".to_owned()),
    };
    let priya = Actor {
        id: APPROVER_ID.to_owned(),
        name: Some("Priya Shah".to_owned()),
    };

    // Stored @1 Failed receipt where an emergency-labeled issue was approved 1 day after deploy.
    // Under @2 emergency settings (L=14, R=7 => effective 21 <= 30) it would flip to Passed if @1
    // were mistakenly allowed to replay under @2 emergency parameters.
    let base_30 = settings_with(
        Some(vec!["ENG"]),
        Some(vec!["change"]),
        Some(vec!["Approved"]),
        Some(vec!["Deployed"]),
        Some(30),
    );
    let inputs = Inputs {
        observed_at,
        queried: true,
        listing_error: None,
        missing_scopes: Vec::new(),
        missing_teams: Vec::new(),
        organization_mismatch: false,
        tickets: vec![ObservedTicket {
            issue_id: "iss-v1-emg".to_owned(),
            identifier: "ENG-701".to_owned(),
            team_key: "ENG".to_owned(),
            labels: vec!["change".to_owned(), "emergency".to_owned()],
            title: "Emergency hotfix approved after deploy".to_owned(),
            current_state: "Deployed".to_owned(),
            created_at: Some(implemented_at - ChronoDuration::hours(2)),
            completed_at: Some(implemented_at),
            requester: Some(alice.clone()),
            history: HistoryFetch::Ok {
                transitions: vec![
                    StateTransition {
                        created_at: implemented_at,
                        from_state: Some("In Progress".to_owned()),
                        to_state: Some("Deployed".to_owned()),
                        actor: Some(alice),
                    },
                    StateTransition {
                        created_at: approved_after,
                        from_state: Some("Deployed".to_owned()),
                        to_state: Some("Approved".to_owned()),
                        actor: Some(priya),
                    },
                ],
            },
            attachments: AttachmentsFetch::Ok { links: Vec::new() },
        }],
    };

    let mut v1_failed = Receipt::new(inputs, &base_30);
    v1_failed.rule_version = RULE_VERSION_V1.to_owned();
    assert_eq!(v1_failed.assessment.outcome, Outcome::Failed);
    assert_eq!(v1_failed.replay().unwrap(), v1_failed.assessment);
    assert!(receipt_decides_under(&v1_failed, &base_30));

    let emg_within_30 = with_emergency_settings(
        settings_with(
            Some(vec!["ENG"]),
            Some(vec!["change"]),
            Some(vec!["Approved"]),
            Some(vec!["Deployed"]),
            Some(14),
        ),
        Some("emergency"),
        Some(7),
    );
    let retro_zero = with_emergency_settings(base_30.clone(), None, Some(0));
    let label_only = with_emergency_settings(base_30.clone(), Some("emergency"), None);

    // Scope covers emg_within_30 (14 + 7 <= 30), yet @1 must reject all emergency settings.
    assert!(
        v1_failed
            .parameters
            .covers(&Parameters::from_settings(&emg_within_30))
    );
    for emergency_settings in [&emg_within_30, &retro_zero, &label_only] {
        assert_eq!(
            v1_failed.replay_with_settings(emergency_settings),
            Err(ReplayError::UnsupportedVersion)
        );
        assert!(!receipt_decides_under(&v1_failed, emergency_settings));
    }
}

#[test]
fn linear_parameters_effective_collection_days_normalizes_lookback_and_label() {
    let zero_lookback = Parameters {
        team_keys: Some(vec!["ENG".to_owned()]),
        ticket_labels: Some(vec!["change".to_owned()]),
        approved_states: Some(vec!["Approved".to_owned()]),
        implemented_states: Some(vec!["Deployed".to_owned()]),
        lookback_days: Some(0),
        emergency_label: Some("emergency".to_owned()),
        retrospective_approval_days: Some(7),
    };
    assert_eq!(zero_lookback.effective_collection_days(), None);

    let over_max_lookback = Parameters {
        lookback_days: Some(u32::from(MAX_DAYS) + 1),
        ..zero_lookback.clone()
    };
    assert_eq!(over_max_lookback.effective_collection_days(), None);

    let valid_unnormalized = Parameters {
        lookback_days: Some(7),
        emergency_label: Some("  Emergency ".to_owned()),
        retrospective_approval_days: Some(14),
        ..zero_lookback.clone()
    };
    assert_eq!(valid_unnormalized.effective_collection_days(), Some(21));

    let blank_label = Parameters {
        lookback_days: Some(7),
        emergency_label: Some("   ".to_owned()),
        retrospective_approval_days: Some(14),
        ..zero_lookback
    };
    assert_eq!(blank_label.effective_collection_days(), Some(7));
}
