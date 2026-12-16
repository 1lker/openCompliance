use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use chrono::{DateTime, NaiveDate, Utc};
use serde_json::json;
use tracing_subscriber::layer::SubscriberExt;
use url::Url;

use super::{
    Config, Failure,
    client::{
        ClientSecret, OnePassword, TokenFailure, parse_region_origin, retry_after, valid_account_id,
    },
    observe, observe_with_mfa,
    rules::{
        APPROVED_UNMATCHED_ACCOUNTS, APPROVED_UNMATCHED_ACCOUNTS_PARAMETER, AUDIT_EVENTS_SCOPE,
        AuditEventsSummary, Inputs, JUDGE, JUDGE_V1, JudgedInputs, JudgedInputsV2,
        LEAVER_GRACE_DAYS, LEAVER_GRACE_DAYS_PARAMETER, MFA_JUDGE, MFA_PARAMETERS, MFA_RULE,
        MfaAccountStanding, MfaJudgedInputs, MfaParameters, Outcome, PARAMETER_INPUTS,
        PersonStanding, RULE, RULE_V1, RULE_VERSION, RULE_VERSION_V1, Receipt, RosterSnapshot,
        SSO_ENFORCED, SSO_ENFORCED_PARAMETER, SourceError, USERS_SCOPE, UnmatchedActiveKey,
        UnmatchedStanding, User, UserMfaEventState, VaultState, assess, assess_mfa, mfa_result,
        result, run_health,
    },
    test_support::{
        ACCESS_TOKEN, ACCOUNT_ID, AUDIT_EVENTS_PATH, CLIENT_ID, CLIENT_SECRET, FakeOnePassword,
        Page, USERS_FIRST_PAGE, complete_roster, events_page, hr_person, incomplete_roster,
        mfa_event, mfa_settings_with_sso, op_user, secret_file, secret_file_with,
        settings_with_approved, settings_with_grace, sign_in_event, unset_mfa_settings,
        unset_settings, users_page,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CoverageReason, CoverageState, Outcome as ContractOutcome, Provider,
        health::{HealthChange, HealthState},
        portable,
    },
    hr_roster::{self, Roster, Status as HrStatus},
    test_settings::{Control, Settings, Value as SettingValue},
};

fn lookup<'a>(entries: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        entries.iter().find_map(|(name, value)| {
            (*name == key && !value.is_empty()).then(|| (*value).to_owned())
        })
    }
}

fn fixed_time() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn day(value: &str) -> NaiveDate {
    value.parse().unwrap()
}

fn base_inputs(
    observed_at: DateTime<Utc>,
    users: Vec<User>,
    roster: Option<RosterSnapshot>,
) -> Inputs {
    Inputs {
        observed_at,
        window_from: observed_at - chrono::Duration::days(120),
        roster,
        hr_roster_conflicts: Vec::new(),
        token_scopes: Some(vec![USERS_SCOPE.to_owned(), AUDIT_EVENTS_SCOPE.to_owned()]),
        users,
        users_error: None,
        audit_events: AuditEventsSummary::default(),
        audit_events_error: None,
        missing_scopes: Vec::new(),
    }
}

fn simple_user(id: &str, email: &str, state: VaultState) -> User {
    User {
        id: id.to_owned(),
        email: email.to_owned(),
        display_name: Some(email.to_owned()),
        state,
        raw_state: None,
        create_time: None,
    }
}

#[test]
fn config_validates_regions_account_id_policy_and_redacts_secrets() {
    let policy = AccessPolicy::new("https://compliance.northwind.example", false, false).unwrap();
    let demo_policy = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();

    // Disabled when no settings are present.
    assert!(
        Config::from_settings(&policy, true, lookup(&[]))
            .unwrap()
            .is_none()
    );

    // Accepts all four official regional HTTPS origins.
    for (url, expected_label) in [
        ("https://api.1password.com", "1Password.com (US)"),
        ("https://api.1password.ca", "1Password.ca (CA)"),
        ("https://api.1password.eu", "1Password.eu (EU)"),
        (
            "https://api.ent.1password.com",
            "ent.1password.com (Enterprise)",
        ),
    ] {
        let (parsed, label) = parse_region_origin(url).expect(url);
        assert_eq!(label, expected_label);
        assert_eq!(parsed.origin().ascii_serialization(), url);
    }

    // Rejects unofficial, HTTP, path, query, fragment, port, userinfo URLs.
    for bad in [
        "http://api.1password.com",
        "https://api.1password.com:443",
        "https://api.1password.com/v1",
        "https://api.1password.com?foo=bar",
        "https://api.1password.com#frag",
        "https://user@api.1password.com",
        "https://evil.example",
    ] {
        assert!(parse_region_origin(bad).is_none(), "should reject {bad}");
    }

    // Account ID validation: 26 uppercase ASCII alphanumeric characters only.
    assert!(valid_account_id(ACCOUNT_ID));
    for bad in [
        "WX52YXL2MVEPBK43P3R4XMWKX",   // 25 chars
        "WX52YXL2MVEPBK43P3R4XMWKXIX", // 27 chars
        "wx52yxl2mvepbk43p3r4xmwkxi",  // lowercase
        "WX52YXL2MVEPBK43P3R4XMWKX-",  // punctuation
    ] {
        assert!(!valid_account_id(bad), "should reject {bad}");
    }

    let valid_entries = [
        ("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
            "https://api.1password.com",
        ),
        ("OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID", ACCOUNT_ID),
        ("OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID", CLIENT_ID),
        (
            "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE",
            "/run/secrets/op-secret",
        ),
    ];

    // Refuses public demo and missing shared OIDC.
    assert!(Config::from_settings(&demo_policy, true, lookup(&valid_entries)).is_err());
    assert!(Config::from_settings(&policy, false, lookup(&valid_entries)).is_err());

    // Refuses demo workspace.
    let mut demo_ws = valid_entries;
    demo_ws[0].1 = "demo";
    assert!(Config::from_settings(&policy, true, lookup(&demo_ws)).is_err());

    // Refuses ':' in client ID (RFC 7617 Basic auth user-id forbids ':').
    let mut colon_client = valid_entries;
    colon_client[3].1 = "client-id:pasted-secret";
    assert!(Config::from_settings(&policy, true, lookup(&colon_client)).is_err());

    // Valid configuration loads cleanly and Debug never prints secret path or secret contents.
    let config = Config::from_settings(&policy, true, lookup(&valid_entries))
        .unwrap()
        .unwrap();
    assert_eq!(config.workspace(), "northwind");
    assert_eq!(config.account_id(), ACCOUNT_ID);
    assert_eq!(config.base_url(), "https://api.1password.com");
    assert_eq!(config.target_name(), "1Password (1Password.com (US))");
    let config_debug = format!("{config:?}");
    assert!(!config_debug.contains("/run/secrets/op-secret"));

    let secret = ClientSecret::new("super-secret-value\n").unwrap();
    assert!(!format!("{secret:?}").contains("super-secret-value"));
    assert!(ClientSecret::new("  \n ").is_none());
    assert!(ClientSecret::new("line1\nline2").is_none());
}

#[tokio::test]
async fn oauth_uses_basic_auth_only_and_classifies_token_failures() {
    let fake = FakeOnePassword::start().await;
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture_with_backoff(
        "northwind",
        fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path,
        Duration::from_millis(1),
    );
    let now = fixed_time();
    fake.serve_enrolled_and_suspended(now);

    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            hr_person("p1", HrStatus::Active, Some("ana@northwind.example"), None),
            hr_person("p2", HrStatus::Active, Some("ben@northwind.example"), None),
            hr_person(
                "p3",
                HrStatus::Leaver,
                Some("cleo@northwind.example"),
                Some(day("2026-11-01")),
            ),
        ],
    );
    let settings = settings_with_grace(7);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let collected = observe(&config, Some(roster), &settings, deadline).await;

    assert!(collected.failure.is_none());
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.health.state, HealthState::Verified);

    let requests = fake.requests();
    let token_req = requests
        .iter()
        .find(|req| req.path == "/v1/oauth/token")
        .expect("token request recorded");
    assert!(token_req.has_basic_auth);
    assert_eq!(token_req.body, "grant_type=client_credentials");
    assert_eq!(token_req.user_agent.as_deref(), Some("Open Compliance"));

    // 400 unauthorized_client -> TokenFailure::Refused -> Revoked (never MissingPermission).
    fake.set_token_pages(vec![Page::json_status(
        StatusCode::BAD_REQUEST,
        json!({ "error": "unauthorized_client" }),
    )]);
    let refused = observe(&config, None, &settings, deadline).await;
    assert_eq!(refused.failure, Some(Failure::TokenRefused));
    assert_eq!(refused.health.state, HealthState::Revoked);
    assert_eq!(refused.health.reason, None);
    assert_eq!(
        refused.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    // 429 retry recovers on second attempt.
    fake.set_token_pages(vec![
        Page::json_status(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "error": "slow_down" }),
        )
        .header("Retry-After", "0"),
        Page::ok(json!({
            "access_token": ACCESS_TOKEN,
            "token_type": "Bearer",
            "expires_in": 900,
            "scope": "users.view audit-events.view"
        })),
    ]);
    let client = OnePassword::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let secret = ClientSecret::new(CLIENT_SECRET).unwrap();
    let token = client.token(CLIENT_ID, &secret, deadline).await.unwrap();
    assert_eq!(token.grants_scope(USERS_SCOPE), Some(true));
    assert_eq!(token.grants_scope(AUDIT_EVENTS_SCOPE), Some(true));
    assert!(!format!("{token:?}").contains(ACCESS_TOKEN));

    // Persistent 429 exhausts retries -> TokenFailure::RateLimited.
    fake.set_token_pages(vec![Page::json_status(
        StatusCode::TOO_MANY_REQUESTS,
        json!({ "error": "slow_down" }),
    )]);
    let err = client
        .token(CLIENT_ID, &secret, deadline)
        .await
        .unwrap_err();
    assert_eq!(err, TokenFailure::RateLimited);

    // 500 -> TokenFailure::Unavailable.
    fake.set_token_pages(vec![Page::raw(StatusCode::INTERNAL_SERVER_ERROR, "down")]);
    let err = client
        .token(CLIENT_ID, &secret, deadline)
        .await
        .unwrap_err();
    assert_eq!(err, TokenFailure::Unavailable);
}

#[tokio::test]
async fn pagination_dedup_cursor_loop_empty_users_scim_and_events_v3_quirks() {
    let fake = FakeOnePassword::start().await;
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture_with_backoff(
        "northwind",
        fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path,
        Duration::from_millis(1),
    );
    let now = fixed_time();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let settings = settings_with_grace(7);

    // Multi-page users (dedup last wins) + multi-page events (page 2 omits start_time/end_time)
    // + vault item secret exclusion + disjoint user_id vs email indexing + admin MFA target attribution.
    let vault_secret_sentinel = "VAULT_ITEM_CONCEALED_PASSWORD_DO_NOT_STORE_99182";
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(users_page(
            vec![
                op_user(
                    "U1",
                    "ana@northwind.example",
                    Some("Ana"),
                    Some("SUSPENDED"),
                ),
                op_user("U2", "ben@northwind.example", Some("Ben"), Some("ACTIVE")),
            ],
            Some("cursor-u-2"),
        ))],
    );
    fake.set(
        &format!("/v1/accounts/{ACCOUNT_ID}/users?page_token=cursor-u-2"),
        vec![Page::ok(users_page(
            vec![
                // Duplicate U1 updated to ACTIVE on page 2 -> last wins!
                op_user("U1", "ana@northwind.example", Some("Ana"), Some("ACTIVE")),
            ],
            Some("   "), // whitespace-only token stops pagination cleanly
        ))],
    );
    fake.set_first_events_pages(vec![Page::ok(events_page(
        vec![
            sign_in_event(
                "evt-1",
                now - chrono::Duration::hours(3),
                Some("U1"),
                Some("ana@northwind.example"),
                true,
                "success",
            ),
            // Duplicate event ID across pages must not double-count.
            sign_in_event(
                "evt-1",
                now - chrono::Duration::hours(3),
                Some("U1"),
                Some("ana@northwind.example"),
                true,
                "success",
            ),
            // Event without actor.id indexed ONLY by email (disjoint from by_user_id).
            sign_in_event(
                "evt-2",
                now - chrono::Duration::hours(1),
                None,
                Some("ANA@NORTHWIND.EXAMPLE"),
                true,
                "failure",
            ),
            // Vault item event with secret-like diff/content must be completely ignored!
            json!({
                "id": "evt-vault-secret",
                "create_time": now.to_rfc3339(),
                "category": "vault-item-usage",
                "action": "item.view",
                "actor": { "type": "user", "id": "U1", "email": "ana@northwind.example" },
                "vault_item": { "title": vault_secret_sentinel, "password": vault_secret_sentinel },
                "diff": { "concealed": vault_secret_sentinel },
                "outcome": { "result": "success" }
            }),
        ],
        Some("cursor-e-2"),
    ))]);
    fake.set(
        &format!("{AUDIT_EVENTS_PATH}?page_token=cursor-e-2"),
        vec![Page::ok(events_page(
            vec![
                // Admin U1 disables U2's MFA -> must attribute to target U2, NOT actor U1!
                mfa_event(
                    "evt-mfa-target",
                    now - chrono::Duration::hours(2),
                    "user.mfa.disable",
                    Some("U1"),
                    Some("U2"),
                    Some("ben@northwind.example"),
                ),
                // Account-level MFA disable event increments account_mfa_disabled_events.
                json!({
                    "id": "evt-acct-mfa-disable",
                    "create_time": now.to_rfc3339(),
                    "category": "mfa",
                    "action": "account.mfa.disable",
                    "actor": { "type": "user", "id": "U1", "email": "ana@northwind.example" },
                    "targets": [],
                    "outcome": { "result": "success" }
                }),
            ],
            None,
        ))],
    );

    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            hr_person("p1", HrStatus::Active, Some("ana@northwind.example"), None),
            hr_person("p2", HrStatus::Active, Some("ben@northwind.example"), None),
        ],
    );
    let collected = observe(&config, Some(roster.clone()), &settings, deadline).await;
    let assessment = &collected.receipt.assessment;
    assert_eq!(assessment.outcome, Outcome::Passed);
    assert_eq!(assessment.active_enrolled, 2);
    assert_eq!(assessment.events_scanned, 5); // evt-1 (deduped), evt-2, evt-vault-secret, evt-mfa-target, evt-acct-mfa-disable
    assert_eq!(assessment.sign_in_events_total, 2);
    assert_eq!(assessment.mfa_events_total, 2);
    assert_eq!(assessment.account_mfa_disabled_events, 1);

    let ana = assessment
        .people
        .iter()
        .find(|p| p.person_id == "p1")
        .unwrap();
    assert_eq!(ana.events.sign_in_count, 2); // 1 by_user_id + 1 by_email = 2 (no double-count!)
    assert_eq!(ana.events.mfa_sign_in_count, 1);
    assert_eq!(ana.events.failed_mfa_sign_in_count, 1);
    assert_eq!(ana.events.mfa_event_count, 0); // target was U2, not U1!

    let ben = assessment
        .people
        .iter()
        .find(|p| p.person_id == "p2")
        .unwrap();
    assert_eq!(ben.events.mfa_event_count, 1);
    assert_eq!(
        ben.events.last_mfa_event_action.as_deref(),
        Some("user.mfa.disable")
    );

    // Zero vault item secrets in receipt or CheckResult JSON.
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let check = result(
        "northwind",
        ACCOUNT_ID,
        &config.target_name(),
        &collected.receipt.inputs,
        assessment,
        &settings,
        collected.started_at,
    );
    let check_json = serde_json::to_string(&check).unwrap();
    assert!(!receipt_json.contains(vault_secret_sentinel));
    assert!(!check_json.contains(vault_secret_sentinel));

    // Empty `{}` users response -> InsufficientEvidence + Degraded(SourceUnavailable), never Passed.
    fake.set(USERS_FIRST_PAGE, vec![Page::ok(json!({}))]);
    let empty_users = observe(&config, Some(roster.clone()), &settings, deadline).await;
    assert_eq!(
        empty_users.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        empty_users.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(empty_users.health.state, HealthState::Degraded);
    assert_eq!(
        empty_users.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );
    // Empty users with no HR roster also degrades health so it cannot be masked as a missing roster.
    assert_eq!(
        run_health(&base_inputs(now, Vec::new(), None), None),
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        }
    );

    // SCIM automated provisioning unsupported (400 failed_precondition) -> ScimUnsupported,
    // AND audit_events() still runs independently!
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::BAD_REQUEST,
            json!({
                "code": "failed_precondition",
                "message": "Users API is not supported on accounts with SCIM automated provisioning"
            }),
        )],
    );
    let scim = observe(&config, Some(roster.clone()), &settings, deadline).await;
    assert_eq!(
        scim.receipt.inputs.users_error,
        Some(SourceError::ScimUnsupported)
    );
    assert_eq!(scim.receipt.inputs.audit_events_error, None); // ran independently!
    assert!(scim.receipt.assessment.scim_unsupported);
    assert_eq!(
        scim.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(scim.health.state, HealthState::Degraded);
    assert_eq!(scim.health.reason, Some(CoverageReason::SourceUnavailable));

    // Events API v3 empty-body 403 -> Authentication (Health Revoked, NOT ScopeDenied!).
    fake.serve_enrolled_and_suspended(now);
    fake.set_first_events_pages(vec![Page::empty(StatusCode::FORBIDDEN)]);
    let expired_events = observe(&config, Some(roster.clone()), &settings, deadline).await;
    assert_eq!(
        expired_events.receipt.inputs.audit_events_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(expired_events.health.state, HealthState::Revoked);
    assert_eq!(expired_events.health.reason, None);
    assert!(expired_events.receipt.inputs.missing_scopes.is_empty());

    // Missing users.view on 403 -> ScopeDenied, audit_events still runs!
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({ "code": "permission_denied", "message": "missing users.view scope" }),
        )],
    );
    fake.set_first_events_pages(vec![Page::ok(events_page(vec![], None))]);
    let no_users_scope = observe(&config, Some(roster.clone()), &settings, deadline).await;
    assert_eq!(
        no_users_scope.receipt.inputs.users_error,
        Some(SourceError::ScopeDenied)
    );
    assert_eq!(no_users_scope.receipt.inputs.audit_events_error, None);
    assert_eq!(no_users_scope.health.state, HealthState::Degraded);
    assert_eq!(
        no_users_scope.health.reason,
        Some(CoverageReason::MissingPermission)
    );

    // Cursor loop on page 2 -> PaginationGap.
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(users_page(
            vec![op_user("U1", "ana@northwind.example", None, Some("ACTIVE"))],
            Some("loop-cursor"),
        ))],
    );
    fake.set(
        &format!("/v1/accounts/{ACCOUNT_ID}/users?page_token=loop-cursor"),
        vec![Page::ok(users_page(
            vec![op_user("U2", "ben@northwind.example", None, Some("ACTIVE"))],
            Some("loop-cursor"),
        ))],
    );
    let looped = observe(&config, Some(roster.clone()), &settings, deadline).await;
    assert_eq!(
        looped.receipt.inputs.users_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(looped.health.state, HealthState::Degraded);
    assert_eq!(looped.health.reason, Some(CoverageReason::PaginationGap));

    // Page 2 HTTP 500 -> PaginationGap.
    fake.set(
        &format!("/v1/accounts/{ACCOUNT_ID}/users?page_token=loop-cursor"),
        vec![Page::raw(StatusCode::INTERNAL_SERVER_ERROR, "boom")],
    );
    let failed_p2 = observe(&config, Some(roster.clone()), &settings, deadline).await;
    assert_eq!(
        failed_p2.receipt.inputs.users_error,
        Some(SourceError::PaginationGap)
    );

    // Page 2 HTTP 401 keeps Authentication (never masked as PaginationGap) and stops early!
    fake.set(
        &format!("/v1/accounts/{ACCOUNT_ID}/users?page_token=loop-cursor"),
        vec![Page::json_status(
            StatusCode::UNAUTHORIZED,
            json!({ "code": "unauthenticated" }),
        )],
    );
    let auth_p2 = observe(&config, Some(roster), &settings, deadline).await;
    assert_eq!(
        auth_p2.receipt.inputs.users_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(
        auth_p2.receipt.inputs.audit_events_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(auth_p2.health.state, HealthState::Revoked);
}

#[test]
fn evaluation_truth_table_mixed_fail_grace_unmatched_and_replay() {
    let now = fixed_time(); // 2026-12-09
    let users = vec![
        simple_user("U1", "ana@northwind.example", VaultState::Active),
        simple_user("U2", "ben@northwind.example", VaultState::Suspended),
        simple_user("U3", "cleo@northwind.example", VaultState::Active),
        simple_user("U4", "extra@northwind.example", VaultState::Active),
        simple_user("U5", "newbie@northwind.example", VaultState::Active),
    ];

    // 1. Active without vault account (with >= 1 enrolled user) -> Failed.
    let roster_missing = RosterSnapshot::from_recorded(complete_roster(
        Provider::Rippling,
        now,
        vec![
            hr_person("p1", HrStatus::Active, Some("ana@northwind.example"), None),
            hr_person(
                "p-miss",
                HrStatus::Active,
                Some("dan@northwind.example"),
                None,
            ),
            hr_person(
                "p-new",
                HrStatus::NotStarted,
                Some("newbie@northwind.example"),
                None,
            ),
        ],
    ));
    let inputs = base_inputs(now, users.clone(), Some(roster_missing));
    let settings = settings_with_grace(7);
    let receipt = Receipt::new(inputs.clone(), &settings);
    assert_eq!(receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(receipt.assessment.active_enrolled, 1);
    assert_eq!(receipt.assessment.active_missing_or_suspended, 1);
    // NotStarted claims newbie@northwind.example; only extra@northwind.example, ben, cleo are unmatched.
    assert!(
        !receipt
            .assessment
            .unmatched_accounts
            .iter()
            .any(|a| a.email == "newbie@northwind.example")
    );
    assert!(
        receipt
            .assessment
            .unmatched_accounts
            .iter()
            .any(|a| a.email == "extra@northwind.example")
    );

    // 2. Active with SUSPENDED vault account -> Failed.
    let roster_suspended = RosterSnapshot::from_recorded(complete_roster(
        Provider::Rippling,
        now,
        vec![hr_person(
            "p2",
            HrStatus::Active,
            Some("ben@northwind.example"),
            None,
        )],
    ));
    let assessment_susp = assess(
        &base_inputs(now, users.clone(), Some(roster_suspended)),
        &settings,
    );
    assert_eq!(assessment_susp.outcome, Outcome::Failed);
    assert_eq!(
        assessment_susp.people[0].standing,
        PersonStanding::ActiveVaultSuspended
    );

    // 3. Leaver past grace period still ACTIVE -> Failed.
    let roster_leaver_past = RosterSnapshot::from_recorded(complete_roster(
        Provider::Rippling,
        now,
        vec![
            hr_person("p1", HrStatus::Active, Some("ana@northwind.example"), None),
            hr_person(
                "p3",
                HrStatus::Leaver,
                Some("cleo@northwind.example"),
                Some(day("2026-11-20")),
            ),
        ],
    ));
    let assessment_leaver = assess(
        &base_inputs(now, users.clone(), Some(roster_leaver_past.clone())),
        &settings,
    );
    assert_eq!(assessment_leaver.outcome, Outcome::Failed);
    assert_eq!(assessment_leaver.leavers_active_past_grace, 1);

    // 4. Unset leaver_grace_days with overdue active leaver (and no fail) -> InsufficientEvidence + SettingNotSet.
    let unset = unset_settings();
    let inputs_unset = base_inputs(now, users.clone(), Some(roster_leaver_past));
    let assessment_unset = assess(&inputs_unset, &unset);
    assert_eq!(assessment_unset.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        assessment_unset.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    assert_eq!(
        assessment_unset.missing_parameters,
        vec![
            LEAVER_GRACE_DAYS_PARAMETER.to_owned(),
            APPROVED_UNMATCHED_ACCOUNTS_PARAMETER.to_owned(),
        ]
    );
    let check_unset = result(
        "northwind",
        ACCOUNT_ID,
        "1Password (1Password.com (US))",
        &inputs_unset,
        &assessment_unset,
        &unset,
        now,
    );
    assert_eq!(
        check_unset.blocking_settings(),
        [LEAVER_GRACE_DAYS.key, APPROVED_UNMATCHED_ACCOUNTS.key]
    );
    let bundle_unset = portable::export("northwind", &check_unset).unwrap();
    let verified_unset = bundle_unset.replay_judged([RULE], &[JUDGE]).unwrap();
    assert_eq!(
        verified_unset.outcome,
        ContractOutcome::InsufficientEvidence
    );

    // 5. Mixed Fail + LeaverGraceNotSet MUST strip SettingNotSet, clear missing_parameters & blocking_settings!
    let roster_mixed = RosterSnapshot::from_recorded(complete_roster(
        Provider::Rippling,
        now,
        vec![
            hr_person(
                "p-miss",
                HrStatus::Active,
                Some("dan@northwind.example"),
                None,
            ),
            hr_person(
                "p3",
                HrStatus::Leaver,
                Some("cleo@northwind.example"),
                Some(day("2026-11-20")),
            ),
        ],
    ));
    let inputs_mixed = base_inputs(now, users.clone(), Some(roster_mixed));
    let assessment_mixed = assess(&inputs_mixed, &unset);
    assert_eq!(assessment_mixed.outcome, Outcome::Failed);
    assert_eq!(assessment_mixed.coverage, CoverageState::Complete);
    assert!(assessment_mixed.coverage_reasons.is_empty());
    assert!(assessment_mixed.missing_parameters.is_empty());
    let check_mixed = result(
        "northwind",
        ACCOUNT_ID,
        "1Password (1Password.com (US))",
        &inputs_mixed,
        &assessment_mixed,
        &unset,
        now,
    );
    assert!(check_mixed.blocking_settings().is_empty());
    let bundle_mixed = portable::export("northwind", &check_mixed).unwrap();
    let verified_mixed = bundle_mixed.replay_judged([RULE], &[JUDGE]).unwrap();
    assert_eq!(verified_mixed.outcome, ContractOutcome::Failed);

    // 6. Leaver-only within grace (0 active_enrolled, 0 leavers_satisfied) -> InsufficientEvidence!
    let roster_leaver_only_grace = RosterSnapshot::from_recorded(complete_roster(
        Provider::Rippling,
        now,
        vec![hr_person(
            "p3",
            HrStatus::Leaver,
            Some("cleo@northwind.example"),
            Some(day("2026-12-08")),
        )],
    ));
    let inputs_grace_only = base_inputs(now, users.clone(), Some(roster_leaver_only_grace));
    let assessment_grace_only = assess(&inputs_grace_only, &settings);
    assert_eq!(assessment_grace_only.outcome, Outcome::InsufficientEvidence);
    assert_eq!(assessment_grace_only.leavers_within_grace, 1);
    let check_grace_only = result(
        "northwind",
        ACCOUNT_ID,
        "1Password (1Password.com (US))",
        &inputs_grace_only,
        &assessment_grace_only,
        &settings,
        now,
    );
    let bundle_grace_only = portable::export("northwind", &check_grace_only).unwrap();
    let verified_grace_only = bundle_grace_only.replay_judged([RULE], &[JUDGE]).unwrap();
    assert_eq!(
        verified_grace_only.outcome,
        ContractOutcome::InsufficientEvidence
    );

    // 7. Ambiguous collision: 2 1Password users with same email are NOT mislabeled as unmatched.
    let collided_users = vec![
        simple_user("U1", "ana@northwind.example", VaultState::Active),
        simple_user("U1B", "ANA@northwind.example", VaultState::Active),
    ];
    let roster_ambig = RosterSnapshot::from_recorded(complete_roster(
        Provider::Rippling,
        now,
        vec![hr_person(
            "p1",
            HrStatus::Active,
            Some("ana@northwind.example"),
            None,
        )],
    ));
    let assessment_ambig = assess(
        &base_inputs(now, collided_users, Some(roster_ambig)),
        &settings,
    );
    assert_eq!(assessment_ambig.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        assessment_ambig.people[0].standing,
        PersonStanding::Ambiguous
    );
    assert!(assessment_ambig.unmatched_accounts.is_empty());

    // 8. Missing/incomplete HR roster leaves 1Password health Verified and outcomes InsufficientEvidence.
    let inputs_incomplete = base_inputs(
        now,
        users,
        Some(RosterSnapshot::from_recorded(incomplete_roster(
            Provider::Rippling,
            now,
        ))),
    );
    assert_eq!(
        assess(&inputs_incomplete, &settings).outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        run_health(&inputs_incomplete, None).state,
        HealthState::Verified
    );

    // 9. Calendar overflow safety on NaiveDate::MAX + grace days.
    let overflow_inputs = JudgedInputs {
        judged: true,
        active_enrolled: 1,
        active_missing_or_suspended: 0,
        leaver_satisfied: 0,
        leaver_within_grace_or_active: BTreeMap::from([(NaiveDate::MAX, 1)]),
        undecided: 0,
    };
    assert!(overflow_inputs.consistent());
    assert_eq!(
        overflow_inputs.outcome(
            &super::rules::Parameters {
                leaver_grace_days: Some(30),
                approved_unmatched_accounts: None,
            },
            now.date_naive()
        ),
        Some(ContractOutcome::Passed)
    );
}

#[test]
fn judged_inputs_rejects_tampering_and_overflow_and_large_export_fits_64kib() {
    // Tampered unjudged record with non-zero counts is rejected.
    let bad_unjudged = JudgedInputs {
        judged: false,
        active_enrolled: 1,
        ..JudgedInputs::default()
    };
    assert!(!bad_unjudged.consistent());

    // Zero count inside leaver_within_grace_or_active is rejected.
    let bad_zero_entry = JudgedInputs {
        judged: true,
        active_enrolled: 1,
        leaver_within_grace_or_active: BTreeMap::from([(day("2026-12-01"), 0)]),
        ..JudgedInputs::default()
    };
    assert!(!bad_zero_entry.consistent());

    // u32::MAX overflow sum is rejected.
    let bad_overflow = JudgedInputs {
        judged: true,
        active_enrolled: u32::MAX,
        leaver_satisfied: 1,
        ..JudgedInputs::default()
    };
    assert!(!bad_overflow.consistent());

    // Large fleet (500 people) binary-searches listed observations to stay <= 64 KiB and still replays.
    let now = fixed_time();
    let mut users = Vec::new();
    let mut people = Vec::new();
    for index in 0..500usize {
        let email = format!("person-{index:04}@northwind.example");
        users.push(simple_user(
            &format!("OPUSER{index:020}"),
            &email,
            VaultState::Active,
        ));
        people.push(hr_person(
            &format!("hr-{index:04}"),
            HrStatus::Active,
            Some(&email),
            None,
        ));
    }
    let inputs = base_inputs(
        now,
        users,
        Some(RosterSnapshot::from_recorded(complete_roster(
            Provider::Rippling,
            now,
            people,
        ))),
    );
    let settings = settings_with_grace(7);
    let assessment = assess(&inputs, &settings);
    assert_eq!(assessment.outcome, Outcome::Passed);
    let check = result(
        "northwind",
        ACCOUNT_ID,
        "1Password (1Password.com (US))",
        &inputs,
        &assessment,
        &settings,
        now,
    );
    assert!(portable::fits("northwind", &check));
    let bundle = portable::export("northwind", &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    assert!(bytes.len() <= portable::MAX_BYTES);
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.key == "unlisted-records")
    );
    let verified = bundle.replay_judged([RULE], &[JUDGE]).unwrap();
    assert_eq!(verified.outcome, ContractOutcome::Passed);

    // Ensure tampering the outcome in the exported bundle is rejected by replay_judged.
    let mut tampered = bundle;
    tampered.record["outcome"] = json!("failed");
    assert!(tampered.replay_judged([RULE], &[JUDGE]).is_err());
}

#[derive(Clone, Default)]
struct LogCapture(Arc<Mutex<Vec<String>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LogCapture {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut message = String::new();
        struct Visitor<'a>(&'a mut String);
        impl tracing::field::Visit for Visitor<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                let _ = write!(self.0, "{}={:?} ", field.name(), value);
            }
        }
        event.record(&mut Visitor(&mut message));
        self.0.lock().unwrap().push(message);
    }
}

#[tokio::test]
async fn secrets_and_bearer_tokens_never_appear_in_logs_receipts_or_checks() {
    let capture = LogCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let fake = FakeOnePassword::start().await;
    let (_dir, secret_path) = secret_file_with(&format!("{CLIENT_SECRET}\n"));
    let config = Config::fixture(
        "northwind",
        fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path,
    );
    let now = fixed_time();
    fake.serve_enrolled_and_suspended(now);

    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![hr_person(
            "p1",
            HrStatus::Active,
            Some("ana@northwind.example"),
            None,
        )],
    );
    let settings = settings_with_grace(7);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let collected = observe(&config, Some(roster), &settings, deadline).await;
    let check = result(
        "northwind",
        ACCOUNT_ID,
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &settings,
        collected.started_at,
    );

    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let check_json = serde_json::to_string(&check).unwrap();
    let logs = capture.0.lock().unwrap().join("\n");
    let config_debug = format!("{config:?}");

    // Also test failure path logging & receipts.
    fake.refuse_client();
    let refused = observe(&config, None, &settings, deadline).await;
    let refused_json = serde_json::to_string(&refused.receipt).unwrap();
    let logs_after = capture.0.lock().unwrap().join("\n");

    let token_dbg = {
        let client = OnePassword::new(Url::parse("https://api.1password.com").unwrap()).unwrap();
        format!("{client:?} {:?}", ClientSecret::new(CLIENT_SECRET).unwrap())
    };

    for secret in [CLIENT_SECRET, ACCESS_TOKEN] {
        for haystack in [
            &receipt_json,
            &check_json,
            &refused_json,
            &logs,
            &logs_after,
            &config_debug,
            &token_dbg,
        ] {
            assert!(
                !haystack.contains(secret),
                "secret {secret} leaked into output"
            );
        }
    }
}

async fn spawn_raw_http_server(responses: Vec<(String, bool)>) -> Url {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move {
        for (raw_response, stall) in responses {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                while let Ok(n) = stream.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&request[..pos]);
                        let content_len = headers
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if request.len() >= pos + 4 + content_len {
                            break;
                        }
                    }
                }
                let _ = stream.write_all(raw_response.as_bytes()).await;
                let _ = stream.flush().await;
                if stall {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            });
        }
    });
    origin
}

fn raw_http_ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn truncated_and_timed_out_403_bodies_never_fabricate_empty_bytes() {
    const TRUNCATED_403: &str = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{\"code\":";
    const TRUNCATED_400: &str = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{\"error\":";
    const EMPTY_403: &str =
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    let now = fixed_time();
    let window_from = now - chrono::Duration::days(120);
    let secret = ClientSecret::new(CLIENT_SECRET).unwrap();
    let token_body = json!({
        "access_token": ACCESS_TOKEN,
        "token_type": "Bearer",
        "expires_in": 900,
        "scope": "users.view audit-events.view",
    })
    .to_string();
    let users_p1 = users_page(
        vec![op_user(
            "U1",
            "ana@northwind.example",
            Some("Ana"),
            Some("ACTIVE"),
        )],
        Some("cursor-p2"),
    )
    .to_string();
    let events_p1 = events_page(
        vec![sign_in_event(
            "evt-1",
            now - chrono::Duration::hours(1),
            Some("U1"),
            Some("ana@northwind.example"),
            true,
            "success",
        )],
        Some("cursor-e2"),
    )
    .to_string();

    // 1. Truncated/dropped 403 bodies on page 1 -> Unavailable (NEVER Authentication or ScopeDenied),
    //    and on page 2 after a valid page 1 -> PaginationGap; genuine Content-Length: 0 403 on
    //    Events API v3 still maps to Authentication.
    let origin = spawn_raw_http_server(vec![
        (raw_http_ok(&token_body), false),
        (TRUNCATED_403.to_owned(), false),
        (TRUNCATED_403.to_owned(), false),
        (raw_http_ok(&users_p1), false),
        (TRUNCATED_403.to_owned(), false),
        (raw_http_ok(&events_p1), false),
        (TRUNCATED_403.to_owned(), false),
        (EMPTY_403.to_owned(), false),
        (TRUNCATED_400.to_owned(), false),
    ])
    .await;
    let client = OnePassword::new(origin).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let token = client.token(CLIENT_ID, &secret, deadline).await.unwrap();

    let users_trunc = client.users(ACCOUNT_ID, &token, deadline).await;
    assert_eq!(users_trunc.error, Some(SourceError::Unavailable));

    let events_trunc = client
        .audit_events(ACCOUNT_ID, &token, window_from, now, deadline)
        .await;
    assert_eq!(events_trunc.error, Some(SourceError::Unavailable));

    let users_p2_trunc = client.users(ACCOUNT_ID, &token, deadline).await;
    assert_eq!(users_p2_trunc.error, Some(SourceError::PaginationGap));

    let events_p2_trunc = client
        .audit_events(ACCOUNT_ID, &token, window_from, now, deadline)
        .await;
    assert_eq!(events_p2_trunc.error, Some(SourceError::PaginationGap));

    let events_empty = client
        .audit_events(ACCOUNT_ID, &token, window_from, now, deadline)
        .await;
    assert_eq!(events_empty.error, Some(SourceError::Authentication));

    let token_trunc = client.token(CLIENT_ID, &secret, deadline).await;
    assert_eq!(token_trunc.unwrap_err(), TokenFailure::Unavailable);

    // 2. Stalled 403 bodies past a short deadline -> Unavailable on page 1, PaginationGap on page 2.
    let stalled_origin = spawn_raw_http_server(vec![
        (TRUNCATED_403.to_owned(), true),
        (TRUNCATED_403.to_owned(), true),
        (raw_http_ok(&events_p1), false),
        (TRUNCATED_403.to_owned(), true),
    ])
    .await;
    let stalled_client = OnePassword::new(stalled_origin).unwrap();

    let short_deadline = tokio::time::Instant::now() + Duration::from_millis(150);
    let users_timeout = stalled_client
        .users(ACCOUNT_ID, &token, short_deadline)
        .await;
    assert_eq!(users_timeout.error, Some(SourceError::Unavailable));

    let short_deadline = tokio::time::Instant::now() + Duration::from_millis(150);
    let events_timeout = stalled_client
        .audit_events(ACCOUNT_ID, &token, window_from, now, short_deadline)
        .await;
    assert_eq!(events_timeout.error, Some(SourceError::Unavailable));

    let short_deadline = tokio::time::Instant::now() + Duration::from_millis(200);
    let events_p2_timeout = stalled_client
        .audit_events(ACCOUNT_ID, &token, window_from, now, short_deadline)
        .await;
    assert_eq!(events_p2_timeout.error, Some(SourceError::PaginationGap));
}

#[tokio::test]
async fn structured_json_error_bodies_classify_details_detail_and_numeric_code() {
    let fake = FakeOnePassword::start().await;
    let client = OnePassword::new(fake.origin.clone()).unwrap();
    let secret = ClientSecret::new(CLIENT_SECRET).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let token = client.token(CLIENT_ID, &secret, deadline).await.unwrap();
    let now = fixed_time();
    let window_from = now - chrono::Duration::days(120);

    // 403 with nested details[].reason = "account_uuid_mismatch" -> AccountMismatch (not ScopeDenied).
    let details_mismatch = json!({
        "code": "permission_denied",
        "message": "Forbidden",
        "details": [{ "reason": "account_uuid_mismatch" }],
    });
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            details_mismatch.clone(),
        )],
    );
    fake.set_first_events_pages(vec![Page::json_status(
        StatusCode::FORBIDDEN,
        details_mismatch,
    )]);
    assert_eq!(
        client.users(ACCOUNT_ID, &token, deadline).await.error,
        Some(SourceError::AccountMismatch)
    );
    assert_eq!(
        client
            .audit_events(ACCOUNT_ID, &token, window_from, now, deadline)
            .await
            .error,
        Some(SourceError::AccountMismatch)
    );

    // 403 RFC 9457 {"status": 403, "detail": "account_uuid_mismatch"} -> AccountMismatch.
    let rfc9457_mismatch = json!({ "status": 403, "detail": "account_uuid_mismatch" });
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            rfc9457_mismatch.clone(),
        )],
    );
    fake.set_first_events_pages(vec![Page::json_status(
        StatusCode::FORBIDDEN,
        rfc9457_mismatch,
    )]);
    assert_eq!(
        client.users(ACCOUNT_ID, &token, deadline).await.error,
        Some(SourceError::AccountMismatch)
    );
    assert_eq!(
        client
            .audit_events(ACCOUNT_ID, &token, window_from, now, deadline)
            .await
            .error,
        Some(SourceError::AccountMismatch)
    );

    // 403 with nested details[].reason = "scim_automated_provisioning" -> ScimUnsupported (not ScopeDenied).
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({
                "code": "permission_denied",
                "message": "Forbidden",
                "details": [{ "reason": "scim_automated_provisioning" }],
            }),
        )],
    );
    assert_eq!(
        client.users(ACCOUNT_ID, &token, deadline).await.error,
        Some(SourceError::ScimUnsupported)
    );

    // 400 RFC 9457 detail mentioning SCIM -> ScimUnsupported.
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::BAD_REQUEST,
            json!({ "status": 400, "detail": "SCIM automated provisioning not supported" }),
        )],
    );
    assert_eq!(
        client.users(ACCOUNT_ID, &token, deadline).await.error,
        Some(SourceError::ScimUnsupported)
    );

    // 400 with numeric code + failed_precondition in message -> ScimUnsupported.
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::BAD_REQUEST,
            json!({ "code": 400, "message": "failed_precondition" }),
        )],
    );
    assert_eq!(
        client.users(ACCOUNT_ID, &token, deadline).await.error,
        Some(SourceError::ScimUnsupported)
    );

    // 501 with numeric code + unimplemented -> ScimUnsupported.
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::NOT_IMPLEMENTED,
            json!({ "code": 501, "message": "unimplemented" }),
        )],
    );
    assert_eq!(
        client.users(ACCOUNT_ID, &token, deadline).await.error,
        Some(SourceError::ScimUnsupported)
    );

    // Generic 400 invalid_argument ("not supported", top-level or nested) -> InvalidResponse,
    // NOT ScimUnsupported; an invalid_argument explicitly mentioning SCIM stays ScimUnsupported.
    for payload in [
        json!({
            "code": "invalid_argument",
            "message": "query parameter X is not supported",
        }),
        json!({
            "error": {
                "code": "invalid_argument",
                "message": "query parameter X is not supported",
            },
        }),
    ] {
        fake.set(
            USERS_FIRST_PAGE,
            vec![Page::json_status(StatusCode::BAD_REQUEST, payload)],
        );
        assert_eq!(
            client.users(ACCOUNT_ID, &token, deadline).await.error,
            Some(SourceError::InvalidResponse)
        );
    }
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::BAD_REQUEST,
            json!({
                "code": "invalid_argument",
                "message": "SCIM automated provisioning is not supported",
            }),
        )],
    );
    assert_eq!(
        client.users(ACCOUNT_ID, &token, deadline).await.error,
        Some(SourceError::ScimUnsupported)
    );

    // Deeply nested JSON error payload never overflows the stack and falls back safely.
    let deep = format!(
        "{}\"account_uuid_mismatch\"{}",
        "[".repeat(200),
        "]".repeat(200)
    );
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::raw(StatusCode::FORBIDDEN, deep)],
    );
    assert_eq!(
        client.users(ACCOUNT_ID, &token, deadline).await.error,
        Some(SourceError::AccountMismatch)
    );
}

#[test]
fn midnight_grace_boundary_and_direct_receipt_replay_with_changed_settings() {
    let today = fixed_time(); // 2026-12-09T12:00:00Z
    let users = vec![
        simple_user("U1", "ana@northwind.example", VaultState::Active),
        simple_user("U2", "cleo@northwind.example", VaultState::Active),
    ];

    let inputs_for = |observed_at: DateTime<Utc>, end_date: NaiveDate| {
        base_inputs(
            observed_at,
            users.clone(),
            Some(RosterSnapshot::from_recorded(complete_roster(
                Provider::Rippling,
                observed_at,
                vec![
                    hr_person(
                        "p-ana",
                        HrStatus::Active,
                        Some("ana@northwind.example"),
                        None,
                    ),
                    hr_person(
                        "p-cleo",
                        HrStatus::Leaver,
                        Some("cleo@northwind.example"),
                        Some(end_date),
                    ),
                ],
            ))),
        )
    };

    // Exact boundary with grace = 7:
    // end_date + 7 == today (2026-12-02 + 7 == 2026-12-09) -> LeaverWithinGrace -> Passed.
    let on_boundary = assess(
        &inputs_for(today, day("2026-12-02")),
        &settings_with_grace(7),
    );
    assert_eq!(on_boundary.outcome, Outcome::Passed);
    assert_eq!(on_boundary.leavers_within_grace, 1);
    assert_eq!(on_boundary.leavers_active_past_grace, 0);
    assert_eq!(
        on_boundary
            .people
            .iter()
            .find(|p| p.person_id == "p-cleo")
            .unwrap()
            .standing,
        PersonStanding::LeaverWithinGrace
    );

    // end_date + 7 == today - 1 (2026-12-01 + 7 == 2026-12-08) -> LeaverActiveAfterGrace -> Failed.
    let past_boundary = assess(
        &inputs_for(today, day("2026-12-01")),
        &settings_with_grace(7),
    );
    assert_eq!(past_boundary.outcome, Outcome::Failed);
    assert_eq!(past_boundary.leavers_within_grace, 0);
    assert_eq!(past_boundary.leavers_active_past_grace, 1);
    assert_eq!(
        past_boundary
            .people
            .iter()
            .find(|p| p.person_id == "p-cleo")
            .unwrap()
            .standing,
        PersonStanding::LeaverActiveAfterGrace
    );

    // Exact boundary with grace = 0:
    // end_date == today -> LeaverWithinGrace -> Passed; end_date == today - 1 -> Failed.
    let grace_zero_today = assess(
        &inputs_for(today, day("2026-12-09")),
        &settings_with_grace(0),
    );
    assert_eq!(grace_zero_today.outcome, Outcome::Passed);
    assert_eq!(grace_zero_today.leavers_within_grace, 1);

    let grace_zero_yesterday = assess(
        &inputs_for(today, day("2026-12-08")),
        &settings_with_grace(0),
    );
    assert_eq!(grace_zero_yesterday.outcome, Outcome::Failed);
    assert_eq!(grace_zero_yesterday.leavers_active_past_grace, 1);

    // UTC midnight rollover: 23:59:59Z stays within grace, 00:00:00Z next day fails.
    let before_midnight = DateTime::parse_from_rfc3339("2026-12-08T23:59:59Z")
        .unwrap()
        .with_timezone(&Utc);
    let at_midnight = DateTime::parse_from_rfc3339("2026-12-09T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(
        assess(
            &inputs_for(before_midnight, day("2026-12-01")),
            &settings_with_grace(7)
        )
        .outcome,
        Outcome::Passed
    );
    assert_eq!(
        assess(
            &inputs_for(at_midnight, day("2026-12-01")),
            &settings_with_grace(7)
        )
        .outcome,
        Outcome::Failed
    );

    // Direct Receipt::replay(&changed_settings) flips outcome deterministically without network/DB.
    let receipt = Receipt::new(
        inputs_for(today, day("2026-12-02")),
        &settings_with_grace(7),
    );
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(receipt.replay_recorded(), Some(Outcome::Passed));
    assert_eq!(
        receipt.replay(&settings_with_grace(10)).outcome,
        Outcome::Passed
    );
    assert_eq!(
        receipt.replay(&settings_with_grace(6)).outcome,
        Outcome::Failed
    );
    assert_eq!(
        receipt.replay(&settings_with_grace(0)).outcome,
        Outcome::Failed
    );
    let replayed_unset = receipt.replay(&unset_settings());
    assert_eq!(replayed_unset.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        replayed_unset.missing_parameters,
        vec![LEAVER_GRACE_DAYS_PARAMETER.to_owned()]
    );
}

#[tokio::test]
async fn unexpected_200_envelopes_without_results_fail_as_invalid_response_or_pagination_gap() {
    let fake = FakeOnePassword::start().await;
    let client = OnePassword::new(fake.origin.clone()).unwrap();
    let secret = ClientSecret::new(CLIENT_SECRET).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let token = client.token(CLIENT_ID, &secret, deadline).await.unwrap();
    let now = fixed_time();
    let window_from = now - chrono::Duration::days(120);

    // Events API v3 always requires a `results` array: missing/null on page 1 -> InvalidResponse.
    for bad in [
        json!({}),
        json!({ "error": "service degraded" }),
        json!({ "next_page_token": "c2" }),
        json!({ "results": null }),
    ] {
        fake.set_first_events_pages(vec![Page::ok(bad.clone())]);
        let listing = client
            .audit_events(ACCOUNT_ID, &token, window_from, now, deadline)
            .await;
        assert_eq!(listing.error, Some(SourceError::InvalidResponse), "{bad}");
    }

    // Events API v3 page 2 missing `results` -> PaginationGap (preserving page 1 counts).
    let events_p1 = events_page(
        vec![sign_in_event(
            "evt-p1",
            now - chrono::Duration::hours(1),
            Some("U1"),
            Some("ana@northwind.example"),
            true,
            "success",
        )],
        Some("cursor-e2"),
    );
    fake.set_first_events_pages(vec![Page::ok(events_p1)]);
    for bad in [json!({}), json!({ "error": "service degraded" })] {
        fake.set(
            &format!("{AUDIT_EVENTS_PATH}?page_token=cursor-e2"),
            vec![Page::ok(bad.clone())],
        );
        let listing = client
            .audit_events(ACCOUNT_ID, &token, window_from, now, deadline)
            .await;
        assert_eq!(listing.error, Some(SourceError::PaginationGap), "{bad}");
        assert_eq!(listing.summary.events_scanned, 1);
    }

    // Users API v1 accepts exact `{}` and `{"results": []}` as valid empty pages.
    for empty in [json!({}), json!({ "results": [] })] {
        fake.set(USERS_FIRST_PAGE, vec![Page::ok(empty.clone())]);
        let listing = client.users(ACCOUNT_ID, &token, deadline).await;
        assert_eq!(listing.error, None, "{empty}");
        assert!(listing.items.is_empty(), "{empty}");
    }

    // Users API v1 rejects non-empty objects without a `results` array on page 1.
    for bad in [
        json!({ "error": "upstream timeout" }),
        json!({ "next_page_token": "c2" }),
        json!({ "results": null }),
    ] {
        fake.set(USERS_FIRST_PAGE, vec![Page::ok(bad.clone())]);
        let listing = client.users(ACCOUNT_ID, &token, deadline).await;
        assert_eq!(listing.error, Some(SourceError::InvalidResponse), "{bad}");
    }

    // Users API v1 page 2 unexpected envelope -> PaginationGap (preserving page 1 items).
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(users_page(
            vec![op_user(
                "U1",
                "ana@northwind.example",
                Some("Ana"),
                Some("ACTIVE"),
            )],
            Some("cursor-u2"),
        ))],
    );
    fake.set(
        &format!("/v1/accounts/{ACCOUNT_ID}/users?page_token=cursor-u2"),
        vec![Page::ok(json!({ "error": "upstream timeout" }))],
    );
    let listing = client.users(ACCOUNT_ID, &token, deadline).await;
    assert_eq!(listing.error, Some(SourceError::PaginationGap));
    assert_eq!(listing.items.len(), 1);
}

#[tokio::test]
async fn rate_limit_retries_exhaustion_retry_after_and_token_scope_precheck() {
    let now = fixed_time(); // Wed, 09 Dec 2026 12:00:00 GMT
    let window_from = now - chrono::Duration::days(120);
    let secret = ClientSecret::new(CLIENT_SECRET).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let settings = settings_with_grace(7);
    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![hr_person(
            "p1",
            HrStatus::Active,
            Some("ana@northwind.example"),
            None,
        )],
    );

    // Retry-After parsing: delay-seconds, IMF-fixdate, asctime, past date -> 0s, invalid -> None.
    assert_eq!(retry_after("120", now), Some(Duration::from_secs(120)));
    assert_eq!(retry_after(" 5 ", now), Some(Duration::from_secs(5)));
    assert_eq!(
        retry_after("Wed, 09 Dec 2026 12:02:00 GMT", now),
        Some(Duration::from_secs(120))
    );
    assert_eq!(
        retry_after("Wed Dec  9 12:01:30 2026", now),
        Some(Duration::from_secs(90))
    );
    assert_eq!(
        retry_after("Wed, 09 Dec 2026 11:59:00 GMT", now),
        Some(Duration::ZERO)
    );
    assert_eq!(retry_after("garbage", now), None);

    // Fresh FakeOnePassword per multi-response sequence so hit counters never skew page indexing.
    // 1. client.users() 429 retry recovery.
    let users_retry_fake = FakeOnePassword::start().await;
    users_retry_fake.set(
        USERS_FIRST_PAGE,
        vec![
            Page::json_status(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "code": "slow_down" }),
            )
            .header("Retry-After", "0"),
            Page::ok(users_page(
                vec![op_user(
                    "U1",
                    "ana@northwind.example",
                    Some("Ana"),
                    Some("ACTIVE"),
                )],
                None,
            )),
        ],
    );
    let client = OnePassword::new(users_retry_fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = client.token(CLIENT_ID, &secret, deadline).await.unwrap();
    let recovered_users = client.users(ACCOUNT_ID, &token, deadline).await;
    assert_eq!(recovered_users.error, None);
    assert_eq!(recovered_users.items.len(), 1);

    // 2. client.users() 429 exhaustion -> SourceError::RateLimited + observe() Degraded(RateLimit).
    let users_exhaust_fake = FakeOnePassword::start().await;
    users_exhaust_fake.set(
        USERS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "code": "slow_down" }),
        )],
    );
    users_exhaust_fake.set_first_events_pages(vec![Page::ok(events_page(vec![], None))]);
    let client = OnePassword::new(users_exhaust_fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = client.token(CLIENT_ID, &secret, deadline).await.unwrap();
    let exhausted_users = client.users(ACCOUNT_ID, &token, deadline).await;
    assert_eq!(exhausted_users.error, Some(SourceError::RateLimited));
    let (_dir1, secret_path1) = secret_file();
    let config = Config::fixture_with_backoff(
        "northwind",
        users_exhaust_fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path1,
        Duration::from_millis(1),
    );
    let obs_users = observe(&config, Some(roster.clone()), &settings, deadline).await;
    assert_eq!(
        obs_users.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        obs_users.receipt.assessment.coverage_reasons,
        vec![CoverageReason::RateLimit]
    );
    assert_eq!(
        obs_users.health,
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        }
    );

    // 3. client.audit_events() 429 retry recovery.
    let events_retry_fake = FakeOnePassword::start().await;
    events_retry_fake.set_first_events_pages(vec![
        Page::json_status(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "code": "slow_down" }),
        )
        .header("Retry-After", "0"),
        Page::ok(events_page(
            vec![sign_in_event(
                "evt-retry",
                now - chrono::Duration::hours(1),
                Some("U1"),
                Some("ana@northwind.example"),
                true,
                "success",
            )],
            None,
        )),
    ]);
    let client = OnePassword::new(events_retry_fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = client.token(CLIENT_ID, &secret, deadline).await.unwrap();
    let recovered_events = client
        .audit_events(ACCOUNT_ID, &token, window_from, now, deadline)
        .await;
    assert_eq!(recovered_events.error, None);
    assert_eq!(recovered_events.summary.events_scanned, 1);

    // 4. client.audit_events() 429 exhaustion -> RateLimited + observe() Degraded(RateLimit).
    let events_exhaust_fake = FakeOnePassword::start().await;
    events_exhaust_fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(users_page(
            vec![op_user(
                "U1",
                "ana@northwind.example",
                Some("Ana"),
                Some("ACTIVE"),
            )],
            None,
        ))],
    );
    events_exhaust_fake.set_first_events_pages(vec![Page::json_status(
        StatusCode::TOO_MANY_REQUESTS,
        json!({ "code": "slow_down" }),
    )]);
    let client = OnePassword::new(events_exhaust_fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = client.token(CLIENT_ID, &secret, deadline).await.unwrap();
    let exhausted_events = client
        .audit_events(ACCOUNT_ID, &token, window_from, now, deadline)
        .await;
    assert_eq!(exhausted_events.error, Some(SourceError::RateLimited));
    let (_dir2, secret_path2) = secret_file();
    let config = Config::fixture_with_backoff(
        "northwind",
        events_exhaust_fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path2,
        Duration::from_millis(1),
    );
    let obs_events = observe(&config, Some(roster), &settings, deadline).await;
    assert_eq!(
        obs_events.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        obs_events.receipt.assessment.coverage_reasons,
        vec![CoverageReason::RateLimit]
    );
    assert_eq!(
        obs_events.health,
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::RateLimit),
        }
    );

    // 5. Token scope pre-check short-circuits without hitting the denied endpoint.
    let no_users_scope_fake = FakeOnePassword::start().await;
    no_users_scope_fake.set_token_scope(Some(AUDIT_EVENTS_SCOPE));
    let client = OnePassword::new(no_users_scope_fake.origin.clone()).unwrap();
    let token = client.token(CLIENT_ID, &secret, deadline).await.unwrap();
    assert_eq!(token.grants_scope(USERS_SCOPE), Some(false));
    assert_eq!(
        client.users(ACCOUNT_ID, &token, deadline).await.error,
        Some(SourceError::ScopeDenied)
    );
    assert_eq!(
        no_users_scope_fake
            .requests()
            .iter()
            .filter(|req| req.path.ends_with("/users"))
            .count(),
        0
    );

    let no_events_scope_fake = FakeOnePassword::start().await;
    no_events_scope_fake.set_token_scope(Some(USERS_SCOPE));
    let client = OnePassword::new(no_events_scope_fake.origin.clone()).unwrap();
    let token = client.token(CLIENT_ID, &secret, deadline).await.unwrap();
    assert_eq!(token.grants_scope(AUDIT_EVENTS_SCOPE), Some(false));
    assert_eq!(
        client
            .audit_events(ACCOUNT_ID, &token, window_from, now, deadline)
            .await
            .error,
        Some(SourceError::ScopeDenied)
    );
    assert_eq!(
        no_events_scope_fake
            .requests()
            .iter()
            .filter(|req| req.path == AUDIT_EVENTS_PATH)
            .count(),
        0
    );

    // 6. Omitted token `scope` leaves grants_scope None and lets both HTTP calls proceed cleanly.
    let omitted_scope_fake = FakeOnePassword::start().await;
    omitted_scope_fake.set_token_scope(None);
    omitted_scope_fake.serve_enrolled_and_suspended(now);
    let client = OnePassword::new(omitted_scope_fake.origin.clone()).unwrap();
    let token = client.token(CLIENT_ID, &secret, deadline).await.unwrap();
    assert_eq!(token.grants_scope(USERS_SCOPE), None);
    assert_eq!(token.grants_scope(AUDIT_EVENTS_SCOPE), None);
    let users_ok = client.users(ACCOUNT_ID, &token, deadline).await;
    assert_eq!(users_ok.error, None);
    assert_eq!(users_ok.items.len(), 3);
    let events_ok = client
        .audit_events(ACCOUNT_ID, &token, window_from, now, deadline)
        .await;
    assert_eq!(events_ok.error, None);
    assert_eq!(events_ok.summary.events_scanned, 3);
}

#[test]
fn hr_matching_edge_cases() {
    let now = fixed_time();
    let settings = settings_with_grace(7);
    let active_user = |id: &str, email: &str| simple_user(id, email, VaultState::Active);

    // 1. NoWorkEmail: active with None and leaver with whitespace-only email -> undecided.
    let no_email_roster = RosterSnapshot::from_recorded(complete_roster(
        Provider::Rippling,
        now,
        vec![
            hr_person("p-active-none", HrStatus::Active, None, None),
            hr_person(
                "p-leaver-blank",
                HrStatus::Leaver,
                Some("  "),
                Some(day("2026-11-01")),
            ),
        ],
    ));
    let no_email = assess(
        &base_inputs(
            now,
            vec![active_user("U1", "other@northwind.example")],
            Some(no_email_roster),
        ),
        &settings,
    );
    assert_eq!(no_email.outcome, Outcome::InsufficientEvidence);
    // 2 HR people with no work email + 1 active unmatched 1Password account awaiting approval.
    assert_eq!(no_email.undecided, 3);
    assert_eq!(no_email.unmatched_waiting_approval, 1);
    assert!(
        no_email
            .people
            .iter()
            .all(|p| p.standing == PersonStanding::NoWorkEmail)
    );

    // 2. VaultStateUnknown: active and leaver matched to STATE_UNSPECIFIED -> undecided.
    let unknown_users = vec![
        User {
            id: "U-UNK-A".to_owned(),
            email: "active@northwind.example".to_owned(),
            display_name: Some("Active Unknown".to_owned()),
            state: VaultState::Unknown,
            raw_state: Some("STATE_UNSPECIFIED".to_owned()),
            create_time: None,
        },
        User {
            id: "U-UNK-L".to_owned(),
            email: "leaver@northwind.example".to_owned(),
            display_name: Some("Leaver Unknown".to_owned()),
            state: VaultState::Unknown,
            raw_state: Some("STATE_UNSPECIFIED".to_owned()),
            create_time: None,
        },
    ];
    let unknown_roster = RosterSnapshot::from_recorded(complete_roster(
        Provider::Rippling,
        now,
        vec![
            hr_person(
                "p-unk-a",
                HrStatus::Active,
                Some("active@northwind.example"),
                None,
            ),
            hr_person(
                "p-unk-l",
                HrStatus::Leaver,
                Some("leaver@northwind.example"),
                Some(day("2026-11-01")),
            ),
        ],
    ));
    let unknown = assess(
        &base_inputs(now, unknown_users, Some(unknown_roster)),
        &settings,
    );
    assert_eq!(unknown.outcome, Outcome::InsufficientEvidence);
    assert_eq!(unknown.undecided, 2);
    assert!(
        unknown
            .people
            .iter()
            .all(|p| p.standing == PersonStanding::VaultStateUnknown)
    );

    // 3. LeaverNoEndDate: active-vault leaver with no HR end_date -> undecided.
    let no_end_roster = RosterSnapshot::from_recorded(complete_roster(
        Provider::Rippling,
        now,
        vec![hr_person(
            "p-no-end",
            HrStatus::Leaver,
            Some("cleo@northwind.example"),
            None,
        )],
    ));
    let no_end = assess(
        &base_inputs(
            now,
            vec![active_user("U3", "cleo@northwind.example")],
            Some(no_end_roster),
        ),
        &settings,
    );
    assert_eq!(no_end.outcome, Outcome::InsufficientEvidence);
    assert_eq!(no_end.undecided, 1);
    assert_eq!(no_end.people[0].standing, PersonStanding::LeaverNoEndDate);

    // 4. LeaverNoAccount: leaver with work email matching zero 1Password users -> Passed.
    let absent_roster = RosterSnapshot::from_recorded(complete_roster(
        Provider::Rippling,
        now,
        vec![hr_person(
            "p-absent",
            HrStatus::Leaver,
            Some("gone@northwind.example"),
            Some(day("2026-11-01")),
        )],
    ));
    let absent_settings = settings_with_approved(Some(7), Some(&["other@northwind.example"]));
    let absent = assess(
        &base_inputs(
            now,
            vec![active_user("U1", "other@northwind.example")],
            Some(absent_roster),
        ),
        &absent_settings,
    );
    assert_eq!(absent.outcome, Outcome::Passed);
    assert_eq!(absent.leavers_satisfied, 1);
    assert_eq!(absent.unmatched_active_approved, 1);
    assert_eq!(absent.people[0].standing, PersonStanding::LeaverNoAccount);

    // 5. RosterStatusUnknown: HrStatus::Other -> undecided.
    let other_roster = RosterSnapshot::from_recorded(complete_roster(
        Provider::Rippling,
        now,
        vec![hr_person(
            "p-other",
            HrStatus::Other,
            Some("sabbatical@northwind.example"),
            None,
        )],
    ));
    let other = assess(
        &base_inputs(
            now,
            vec![active_user("U1", "sabbatical@northwind.example")],
            Some(other_roster),
        ),
        &settings,
    );
    assert_eq!(other.outcome, Outcome::InsufficientEvidence);
    assert_eq!(other.undecided, 1);
    assert_eq!(
        other.people[0].standing,
        PersonStanding::RosterStatusUnknown
    );

    // 6. Re-hire collision (hr_holders > 1): prior Leaver + re-hired Active sharing one work email
    //    matching 1 ACTIVE 1Password user -> both Ambiguous, user NOT listed as unmatched.
    let rehire_roster = RosterSnapshot::from_recorded(complete_roster(
        Provider::Rippling,
        now,
        vec![
            hr_person(
                "p-ana-old",
                HrStatus::Leaver,
                Some("ana@northwind.example"),
                Some(day("2025-06-01")),
            ),
            hr_person(
                "p-ana-new",
                HrStatus::Active,
                Some("ANA@northwind.example"),
                None,
            ),
        ],
    ));
    let rehire = assess(
        &base_inputs(
            now,
            vec![active_user("U1", "ana@northwind.example")],
            Some(rehire_roster),
        ),
        &settings,
    );
    assert_eq!(rehire.outcome, Outcome::InsufficientEvidence);
    assert_eq!(rehire.undecided, 2);
    assert!(
        rehire
            .people
            .iter()
            .all(|p| p.standing == PersonStanding::Ambiguous)
    );
    assert!(rehire.unmatched_accounts.is_empty());

    // 7. Empty HR roster (complete, 0 people) with non-empty 1Password users -> InsufficientEvidence
    //    and replays offline to InsufficientEvidence.
    let empty_roster =
        RosterSnapshot::from_recorded(complete_roster(Provider::Rippling, now, Vec::new()));
    let users = vec![
        active_user("U1", "ana@northwind.example"),
        active_user("U2", "ben@northwind.example"),
    ];
    let empty_inputs = base_inputs(now, users.clone(), Some(empty_roster));
    let empty_assessment = assess(&empty_inputs, &settings);
    assert_eq!(empty_assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(empty_assessment.active_people, 0);
    assert_eq!(empty_assessment.leavers_total, 0);
    assert_eq!(empty_assessment.unmatched_accounts_count, 2);
    assert_eq!(empty_assessment.unmatched_accounts.len(), users.len());
    let check = result(
        "northwind",
        ACCOUNT_ID,
        "1Password (1Password.com (US))",
        &empty_inputs,
        &empty_assessment,
        &settings,
        now,
    );
    let bundle = portable::export("northwind", &check).unwrap();
    let verified = bundle.replay_judged([RULE], &[JUDGE]).unwrap();
    assert_eq!(verified.outcome, ContractOutcome::InsufficientEvidence);
}

#[test]
fn multi_hr_composed_roster_attributes_sources_overrides_active_and_reports_conflicts() {
    let now = fixed_time();
    let settings = settings_with_approved(Some(14), Some(&[]));
    let clean_users = vec![
        simple_user("U-BHR", "bhr@northwind.example", VaultState::Active),
        simple_user(
            "U-DEEL",
            "deel-left@northwind.example",
            VaultState::Suspended,
        ),
        simple_user("U-CONV", "converted@northwind.example", VaultState::Active),
    ];
    let conflict_users = vec![
        simple_user("U-BHR", "bhr@northwind.example", VaultState::Active),
        simple_user("U-CONF", "conflict@northwind.example", VaultState::Active),
    ];
    let conflict_only_users = vec![simple_user(
        "U-CONF",
        "conflict@northwind.example",
        VaultState::Active,
    )];

    let evaluate_and_replay = |inputs: &Inputs| {
        let assessment = assess(inputs, &settings);
        let check = result(
            "northwind",
            ACCOUNT_ID,
            "1Password (1Password.com (US))",
            inputs,
            &assessment,
            &settings,
            now - chrono::Duration::seconds(5),
        );
        let verified = portable::export("northwind", &check)
            .unwrap()
            .replay_judged([RULE], &[JUDGE])
            .unwrap();
        let receipt = Receipt::new(inputs.clone(), &settings);
        assert_eq!(receipt.replay_recorded(), Some(assessment.outcome));
        assert_eq!(verified.outcome, assessment.outcome.contract());
        (assessment, check)
    };

    // 1. Two active HR sources (BambooHR + Deel): disjoint people + active-overrides-leaver
    //    combine with per-person source provenance -> Passed + offline replay.
    let composed_clean = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now - chrono::Duration::hours(1),
                complete: true,
                people: vec![
                    hr_person("b-1", HrStatus::Active, Some("bhr@northwind.example"), None),
                    hr_person(
                        "b-conv",
                        HrStatus::Active,
                        Some("converted@northwind.example"),
                        None,
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now - chrono::Duration::hours(2),
                complete: true,
                people: vec![
                    hr_person(
                        "d-left",
                        HrStatus::Leaver,
                        Some("deel-left@northwind.example"),
                        Some(day("2026-11-01")),
                    ),
                    hr_person(
                        "d-conv",
                        HrStatus::Leaver,
                        Some("converted@northwind.example"),
                        Some(day("2026-10-01")),
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let clean_inputs = base_inputs(
        now,
        clean_users.clone(),
        Some(RosterSnapshot::from_recorded(
            composed_clean.single().unwrap().clone(),
        )),
    );
    let (clean_assessment, clean_check) = evaluate_and_replay(&clean_inputs);
    assert_eq!(clean_assessment.outcome, Outcome::Passed);
    assert_eq!(
        clean_assessment.roster_source.as_deref(),
        Some("BambooHR and Deel")
    );
    assert_eq!(clean_assessment.active_people, 2);
    assert_eq!(clean_assessment.active_enrolled, 2);
    assert_eq!(clean_assessment.leavers_total, 1);
    assert_eq!(clean_assessment.leavers_satisfied, 1);
    let roster_obs = clean_check
        .observations()
        .iter()
        .find(|obs| obs.key == "roster")
        .unwrap();
    assert!(
        roster_obs.detail.contains("BambooHR and Deel"),
        "{roster_obs:?}"
    );
    let bhr_obs = clean_check
        .observations()
        .iter()
        .find(|obs| obs.key == "person-bamboohr:b-1")
        .unwrap();
    assert!(
        bhr_obs.source.contains("BambooHR") && !bhr_obs.source.contains("Deel"),
        "{bhr_obs:?}"
    );
    let deel_obs = clean_check
        .observations()
        .iter()
        .find(|obs| obs.key == "who-left-3-deel:d-left")
        .unwrap();
    assert!(
        deel_obs.source.contains("Deel") && !deel_obs.source.contains("BambooHR"),
        "{deel_obs:?}"
    );
    let conv_obs = clean_check
        .observations()
        .iter()
        .find(|obs| obs.key == "person-bamboohr:b-conv")
        .unwrap();
    assert!(
        conv_obs.source.contains("BambooHR and Deel"),
        "{conv_obs:?}"
    );
    assert_eq!(
        clean_assessment
            .people
            .iter()
            .find(|p| p.person_id == "bamboohr:b-conv")
            .unwrap()
            .standing,
        PersonStanding::ActiveEnrolled
    );

    // 2. Incomplete second HR source fails closed naming the incomplete HR source.
    let incomplete_multi = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now - chrono::Duration::hours(1),
                complete: true,
                people: vec![hr_person(
                    "b-1",
                    HrStatus::Active,
                    Some("bhr@northwind.example"),
                    None,
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            false,
            Roster {
                as_of: now - chrono::Duration::hours(2),
                complete: false,
                people: Vec::new(),
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let inc_inputs = base_inputs(
        now,
        clean_users,
        Some(RosterSnapshot::from_recorded(
            incomplete_multi.single().unwrap().clone(),
        )),
    );
    let (inc_assessment, inc_check) = evaluate_and_replay(&inc_inputs);
    assert_eq!(inc_assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        inc_assessment.roster_source.as_deref(),
        Some("BambooHR and Deel")
    );
    let gap_obs = inc_check
        .observations()
        .iter()
        .find(|obs| obs.key == "evidence-gap-roster")
        .unwrap();
    assert!(
        gap_obs.detail.contains("BambooHR and Deel") && gap_obs.detail.contains("Deel"),
        "{gap_obs:?}"
    );

    // 3. Conflicting person between sources alongside enrolled active people prevents false Pass ->
    //    InsufficientEvidence with `hr-roster-conflict-0` and offline replay parity (and excludes
    //    the conflicting HR email from unmatched accounts so confirmed-none does not falsely fail).
    let conflict_with_pass = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now - chrono::Duration::hours(1),
                complete: true,
                people: vec![
                    hr_person("b-1", HrStatus::Active, Some("bhr@northwind.example"), None),
                    hr_person(
                        "b-c",
                        HrStatus::Active,
                        Some("conflict@northwind.example"),
                        None,
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now - chrono::Duration::hours(2),
                complete: true,
                people: vec![hr_person(
                    "d-c",
                    HrStatus::NotStarted,
                    Some("conflict@northwind.example"),
                    None,
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let conf_inputs = base_inputs(
        now,
        conflict_users,
        Some(RosterSnapshot::from_recorded(
            conflict_with_pass.single().unwrap().clone(),
        )),
    );
    let (conf_assessment, conf_check) = evaluate_and_replay(&conf_inputs);
    assert_eq!(conf_assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(conf_assessment.undecided, 1);
    assert!(
        conf_assessment
            .unmatched_accounts
            .iter()
            .all(|account| account.email != "conflict@northwind.example"),
        "conflicting HR person must not be mislabeled as unmatched 1Password account"
    );
    let conflict_obs = conf_check
        .observations()
        .iter()
        .find(|obs| obs.key == "hr-roster-conflict-0")
        .expect("missing hr-roster-conflict-0");
    assert_eq!(conflict_obs.label, "Conflicting HR record");
    assert!(
        conflict_obs.detail.contains("conflict@northwind.example"),
        "{conflict_obs:?}"
    );

    // 4. Conflicting person alongside an unenrolled active person preserves Failed and replays.
    let conflict_with_fail = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now - chrono::Duration::hours(1),
                complete: true,
                people: vec![
                    hr_person(
                        "b-missing",
                        HrStatus::Active,
                        Some("missing@northwind.example"),
                        None,
                    ),
                    hr_person(
                        "b-c",
                        HrStatus::Active,
                        Some("conflict@northwind.example"),
                        None,
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now - chrono::Duration::hours(2),
                complete: true,
                people: vec![hr_person(
                    "d-c",
                    HrStatus::NotStarted,
                    Some("conflict@northwind.example"),
                    None,
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let fail_inputs = base_inputs(
        now,
        conflict_only_users.clone(),
        Some(RosterSnapshot::from_recorded(
            conflict_with_fail.single().unwrap().clone(),
        )),
    );
    let (fail_assessment, fail_check) = evaluate_and_replay(&fail_inputs);
    assert_eq!(fail_assessment.outcome, Outcome::Failed);
    assert_eq!(fail_assessment.active_missing_or_suspended, 1);
    assert!(fail_assessment.unmatched_accounts.is_empty());
    assert!(
        fail_check
            .observations()
            .iter()
            .any(|obs| obs.key == "hr-roster-conflict-0")
    );

    // 5. All-conflicting composed roster (`people.is_empty() && !conflicts.is_empty()`) reports
    //    HR conflicts with InsufficientEvidence rather than empty roster.
    let all_conflicting = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now - chrono::Duration::hours(1),
                complete: true,
                people: vec![hr_person(
                    "b-c",
                    HrStatus::Active,
                    Some("conflict@northwind.example"),
                    None,
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now - chrono::Duration::hours(2),
                complete: true,
                people: vec![hr_person(
                    "d-c",
                    HrStatus::NotStarted,
                    Some("conflict@northwind.example"),
                    None,
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let all_conf_inputs = base_inputs(
        now,
        conflict_only_users,
        Some(RosterSnapshot::from_recorded(
            all_conflicting.single().unwrap().clone(),
        )),
    );
    let (all_conf_assessment, all_conf_check) = evaluate_and_replay(&all_conf_inputs);
    assert_eq!(all_conf_assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(all_conf_assessment.undecided, 1);
    assert!(all_conf_assessment.unmatched_accounts.is_empty());
    let summary_obs = all_conf_check
        .observations()
        .iter()
        .find(|obs| obs.key == "summary")
        .unwrap();
    assert!(
        !summary_obs
            .detail
            .contains("zero active people and zero leavers"),
        "all-conflicting roster must not report empty roster: {summary_obs:?}"
    );
    assert!(
        all_conf_check
            .observations()
            .iter()
            .any(|obs| obs.key == "hr-roster-conflict-0")
    );
}

#[test]
fn unmatched_accounts_approval_validation_normalization_and_v2_replay() {
    // Both parameters of onepassword-enrolment-and-leavers@2 start unset.
    assert!(LEAVER_GRACE_DAYS.default.is_none());
    assert!(APPROVED_UNMATCHED_ACCOUNTS.default.is_none());
    assert_eq!(RULE.version, RULE_VERSION);
    assert_eq!(RULE_V1.version, RULE_VERSION_V1);

    // Parameter validation: accepts valid emails and 1Password user IDs; rejects display names,
    // whitespace, colons, invalid emails, and overlong IDs.
    for valid in [
        "bot@northwind.example",
        "BREAKGLASS@NORTHWIND.EXAMPLE",
        "OPUSER12345",
        "svc_user-01",
    ] {
        assert!(
            APPROVED_UNMATCHED_ACCOUNTS.accepts(&SettingValue::Names {
                names: vec![valid.to_owned()],
            }),
            "expected valid identifier: {valid}"
        );
    }
    let too_long_id = "a".repeat(65);
    for invalid in [
        "",
        "   ",
        "Service Bot",
        "bot:admin",
        "bad@",
        "@northwind.example",
        "bot@localhost",
        too_long_id.as_str(),
    ] {
        assert!(
            !APPROVED_UNMATCHED_ACCOUNTS.accepts(&SettingValue::Names {
                names: vec![invalid.to_owned()],
            }),
            "expected rejected identifier: {invalid}"
        );
    }

    let now = fixed_time(); // 2026-12-09
    let roster = RosterSnapshot::from_recorded(complete_roster(
        Provider::Rippling,
        now,
        vec![
            hr_person("p1", HrStatus::Active, Some("ana@northwind.example"), None),
            hr_person(
                "p2",
                HrStatus::Leaver,
                Some("cleo@northwind.example"),
                Some(day("2026-11-01")),
            ),
        ],
    ));

    // 1. Zero active unmatched accounts + suspended unmatched account -> passes even with
    //    approved_unmatched_accounts unset.
    let users_suspended_unmatched = vec![
        simple_user("U1", "ana@northwind.example", VaultState::Active),
        simple_user("U2", "cleo@northwind.example", VaultState::Suspended),
        simple_user("U9", "old-bot@northwind.example", VaultState::Suspended),
    ];
    let inputs_susp = base_inputs(now, users_suspended_unmatched, Some(roster.clone()));
    let assessment_susp = assess(&inputs_susp, &settings_with_grace(7));
    assert_eq!(assessment_susp.outcome, Outcome::Passed);
    assert_eq!(assessment_susp.unmatched_accounts_count, 1);
    assert_eq!(
        assessment_susp.unmatched_accounts[0].standing,
        UnmatchedStanding::Suspended
    );

    // 2. Active unmatched account with approved_unmatched_accounts UNSET -> InsufficientEvidence
    //    with SettingNotSet and blocking approved_unmatched_accounts.
    let users_with_unmatched = vec![
        simple_user("U1", "ana@northwind.example", VaultState::Active),
        simple_user("U2", "cleo@northwind.example", VaultState::Suspended),
        User {
            id: "UBOT99".to_owned(),
            email: "breakglass@northwind.example".to_owned(),
            display_name: Some("BreakglassBot".to_owned()),
            state: VaultState::Active,
            raw_state: None,
            create_time: None,
        },
    ];
    let inputs_unmatched = base_inputs(now, users_with_unmatched.clone(), Some(roster.clone()));
    let unset = settings_with_approved(Some(7), None);
    let assessment_unset = assess(&inputs_unmatched, &unset);
    assert_eq!(assessment_unset.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        assessment_unset.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    assert_eq!(
        assessment_unset.missing_parameters,
        vec![APPROVED_UNMATCHED_ACCOUNTS_PARAMETER.to_owned()]
    );
    assert_eq!(assessment_unset.unmatched_waiting_approval, 1);
    assert_eq!(
        assessment_unset.unmatched_accounts[0].standing,
        UnmatchedStanding::ApprovalNotSet
    );
    let check_unset = result(
        "northwind",
        ACCOUNT_ID,
        "1Password (1Password.com (US))",
        &inputs_unmatched,
        &assessment_unset,
        &unset,
        now,
    );
    assert_eq!(
        check_unset.blocking_settings(),
        [APPROVED_UNMATCHED_ACCOUNTS.key]
    );
    let bundle_unset = portable::export("northwind", &check_unset).unwrap();
    assert_eq!(
        bundle_unset
            .replay_judged([RULE], &[JUDGE])
            .unwrap()
            .outcome,
        ContractOutcome::InsufficientEvidence
    );

    // 3. Confirmed none (`State::None`) -> active unmatched account FAILS.
    let confirmed_none = settings_with_approved(Some(7), Some(&[]));
    let assessment_fail = assess(&inputs_unmatched, &confirmed_none);
    assert_eq!(assessment_fail.outcome, Outcome::Failed);
    assert_eq!(assessment_fail.unmatched_active_unapproved, 1);
    assert_eq!(assessment_fail.unmatched_active_approved, 0);
    assert!(assessment_fail.missing_parameters.is_empty());
    assert_eq!(
        assessment_fail.unmatched_accounts[0].standing,
        UnmatchedStanding::UnapprovedActive
    );
    let check_fail = result(
        "northwind",
        ACCOUNT_ID,
        "1Password (1Password.com (US))",
        &inputs_unmatched,
        &assessment_fail,
        &confirmed_none,
        now,
    );
    assert!(check_fail.blocking_settings().is_empty());
    let bundle_fail = portable::export("northwind", &check_fail).unwrap();
    assert_eq!(
        bundle_fail.replay_judged([RULE], &[JUDGE]).unwrap().outcome,
        ContractOutcome::Failed
    );

    // 4. Approved by normalized email (mixed case + whitespace) -> Passed.
    let approved_by_email =
        settings_with_approved(Some(7), Some(&["  BREAKGLASS@Northwind.Example  "]));
    let assessment_email_pass = assess(&inputs_unmatched, &approved_by_email);
    assert_eq!(assessment_email_pass.outcome, Outcome::Passed);
    assert_eq!(assessment_email_pass.unmatched_active_approved, 1);
    assert_eq!(assessment_email_pass.unmatched_active_unapproved, 0);
    assert_eq!(
        assessment_email_pass.unmatched_accounts[0].standing,
        UnmatchedStanding::Approved
    );
    let check_email_pass = result(
        "northwind",
        ACCOUNT_ID,
        "1Password (1Password.com (US))",
        &inputs_unmatched,
        &assessment_email_pass,
        &approved_by_email,
        now,
    );
    let bundle_email_pass = portable::export("northwind", &check_email_pass).unwrap();
    assert_eq!(
        bundle_email_pass
            .replay_judged([RULE], &[JUDGE])
            .unwrap()
            .outcome,
        ContractOutcome::Passed
    );

    // 5. Approved by normalized user ID (case-insensitive) -> Passed; single-token display_name
    //    passes identifier validation yet NEVER approves.
    let approved_by_id = settings_with_approved(Some(7), Some(&["ubot99"]));
    assert_eq!(
        assess(&inputs_unmatched, &approved_by_id).outcome,
        Outcome::Passed
    );
    let approved_by_display_name = settings_with_approved(Some(7), Some(&["BreakglassBot"]));
    assert_eq!(
        assess(&inputs_unmatched, &approved_by_display_name).outcome,
        Outcome::Failed
    );
    let wrong_list = settings_with_approved(Some(7), Some(&["other@northwind.example"]));
    assert_eq!(
        assess(&inputs_unmatched, &wrong_list).outcome,
        Outcome::Failed
    );

    // 6. Unknown-state unmatched account is always undecided (fail-closed) even when approved list
    //    is set.
    let users_unknown_unmatched = vec![
        simple_user("U1", "ana@northwind.example", VaultState::Active),
        simple_user("U2", "cleo@northwind.example", VaultState::Suspended),
        User {
            id: "UUNK".to_owned(),
            email: "mystery@northwind.example".to_owned(),
            display_name: None,
            state: VaultState::Unknown,
            raw_state: Some("RECOVERY_STARTED".to_owned()),
            create_time: None,
        },
    ];
    let assessment_unknown = assess(
        &base_inputs(now, users_unknown_unmatched, Some(roster.clone())),
        &confirmed_none,
    );
    assert_eq!(assessment_unknown.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        assessment_unknown.unmatched_accounts[0].standing,
        UnmatchedStanding::VaultStateUnknown
    );

    // 7. HR leaver past grace CANNOT bypass leaver suspension via approved_unmatched_accounts.
    let users_active_leaver = vec![
        simple_user("U1", "ana@northwind.example", VaultState::Active),
        simple_user("U2", "cleo@northwind.example", VaultState::Active),
    ];
    let inputs_active_leaver = base_inputs(now, users_active_leaver, Some(roster.clone()));
    let leaver_listed = settings_with_approved(Some(7), Some(&["cleo@northwind.example", "U2"]));
    let assessment_leaver = assess(&inputs_active_leaver, &leaver_listed);
    assert_eq!(assessment_leaver.outcome, Outcome::Failed);
    assert_eq!(assessment_leaver.leavers_active_past_grace, 1);
    assert!(assessment_leaver.unmatched_accounts.is_empty());

    // 8. Mixed failure (unapproved active unmatched + overdue active leaver with unset grace)
    //    strips SettingNotSet and fails cleanly.
    let users_mixed = vec![
        simple_user("U1", "ana@northwind.example", VaultState::Active),
        simple_user("U2", "cleo@northwind.example", VaultState::Active),
        simple_user("UBOT", "breakglass@northwind.example", VaultState::Active),
    ];
    let inputs_mixed = base_inputs(now, users_mixed, Some(roster));
    let mixed_settings = settings_with_approved(None, Some(&[]));
    let assessment_mixed = assess(&inputs_mixed, &mixed_settings);
    assert_eq!(assessment_mixed.outcome, Outcome::Failed);
    assert_eq!(assessment_mixed.coverage, CoverageState::Complete);
    assert!(assessment_mixed.coverage_reasons.is_empty());
    assert!(assessment_mixed.missing_parameters.is_empty());
    let check_mixed = result(
        "northwind",
        ACCOUNT_ID,
        "1Password (1Password.com (US))",
        &inputs_mixed,
        &assessment_mixed,
        &mixed_settings,
        now,
    );
    assert!(check_mixed.blocking_settings().is_empty());
    let bundle_mixed = portable::export("northwind", &check_mixed).unwrap();
    assert_eq!(
        bundle_mixed
            .replay_judged([RULE], &[JUDGE])
            .unwrap()
            .outcome,
        ContractOutcome::Failed
    );

    // 9. Offline Receipt::replay flips cleanly across unset -> none -> approved, AND legacy @1
    //    receipts (no approved_unmatched_accounts, no mfa_* fields, standing omitted) still
    //    deserialize and replay_recorded() to their @1 outcome!
    let receipt = Receipt::new(inputs_unmatched.clone(), &unset);
    assert_eq!(
        receipt.replay_recorded(),
        Some(Outcome::InsufficientEvidence)
    );
    assert_eq!(receipt.replay(&confirmed_none).outcome, Outcome::Failed);
    assert_eq!(receipt.replay(&approved_by_email).outcome, Outcome::Passed);

    let mut legacy_v1_json = serde_json::to_value(&receipt).unwrap();
    legacy_v1_json["ruleVersion"] = json!(RULE_VERSION_V1);
    legacy_v1_json["parameters"]
        .as_object_mut()
        .unwrap()
        .remove("approvedUnmatchedAccounts");
    for key in [
        "mfaRuleVersion",
        "mfaParameters",
        "mfaAssessment",
        "mfaCheckId",
    ] {
        legacy_v1_json.as_object_mut().unwrap().remove(key);
    }
    for key in [
        "unmatchedActiveApproved",
        "unmatchedActiveUnapproved",
        "unmatchedWaitingApproval",
    ] {
        legacy_v1_json["assessment"]
            .as_object_mut()
            .unwrap()
            .remove(key);
    }
    for account in legacy_v1_json["assessment"]["unmatchedAccounts"]
        .as_array_mut()
        .unwrap()
    {
        account.as_object_mut().unwrap().remove("standing");
        account.as_object_mut().unwrap().remove("reason");
    }
    for key in [
        "mfaStateByUserId",
        "mfaStateByEmail",
        "lastAccountMfaDisableAt",
        "accountMfaDisableWithoutTime",
        "unattributedUserMfaDisableEvents",
    ] {
        legacy_v1_json["inputs"]["auditEvents"]
            .as_object_mut()
            .unwrap()
            .remove(key);
    }
    let legacy_v1: Receipt = serde_json::from_value(legacy_v1_json).unwrap();
    assert_eq!(legacy_v1.replay_recorded(), Some(Outcome::Passed));
    assert!(legacy_v1.mfa_assessment.is_none());

    // Historical @1 portable bundle verifies via RULE_V1 + JUDGE_V1.
    let v1_settings = Settings::defaults(&[LEAVER_GRACE_DAYS])
        .with(LEAVER_GRACE_DAYS.key, SettingValue::Days { days: 7 });
    let v1_check = crate::connector_contract::CheckResult::new(
        crate::connector_contract::Collection {
            rule: RULE_V1,
            target: crate::connector_contract::Target {
                id: ACCOUNT_ID.to_owned(),
                name: "1Password (1Password.com (US))".to_owned(),
            },
            run: crate::connector_contract::CollectionRun {
                requested_scope: vec!["users".to_owned()],
                window_from: Some(now - chrono::Duration::days(120)),
                as_of: now,
                collector_version: super::COLLECTOR_VERSION,
                started_at: now,
                finished_at: now,
            },
            coverage: crate::connector_contract::Coverage::complete(),
        },
        ContractOutcome::Passed,
        Vec::new(),
        "historical v1 check".to_owned(),
    )
    .with_judged(
        serde_json::to_value(JudgedInputs {
            judged: true,
            active_enrolled: 1,
            leaver_satisfied: 1,
            ..JudgedInputs::default()
        })
        .unwrap(),
    )
    .with_settings(v1_settings);
    let v1_bundle = portable::export("northwind", &v1_check).unwrap();
    assert_eq!(
        v1_bundle
            .replay_judged([RULE_V1], &[JUDGE_V1])
            .unwrap()
            .outcome,
        ContractOutcome::Passed
    );
}

#[test]
fn judged_inputs_v2_compaction_tampering_and_overflow_safety() {
    // Reject non-normalized, unsorted, duplicate, overflow, and inconsistent omitted digest inputs.
    assert!(
        !JudgedInputsV2 {
            judged: true,
            active_enrolled: 1,
            unmatched_active: vec![UnmatchedActiveKey {
                user_id: "UPPER".to_owned(),
                email: "a@northwind.example".to_owned(),
            }],
            ..JudgedInputsV2::default()
        }
        .consistent()
    );

    assert!(
        !JudgedInputsV2 {
            judged: true,
            active_enrolled: 1,
            unmatched_active: vec![
                UnmatchedActiveKey {
                    user_id: "u2".to_owned(),
                    email: "b@northwind.example".to_owned(),
                },
                UnmatchedActiveKey {
                    user_id: "u1".to_owned(),
                    email: "a@northwind.example".to_owned(),
                },
            ],
            ..JudgedInputsV2::default()
        }
        .consistent()
    );

    assert!(
        !JudgedInputsV2 {
            judged: true,
            active_enrolled: 1,
            omitted_unmatched_unapproved: 1,
            omitted_settings_digest: None,
            ..JudgedInputsV2::default()
        }
        .consistent()
    );

    assert!(
        !JudgedInputsV2 {
            judged: true,
            active_enrolled: 1,
            omitted_unmatched_waiting: 1,
            omitted_unmatched_approved: 1,
            omitted_settings_digest: Some("a".repeat(64)),
            ..JudgedInputsV2::default()
        }
        .consistent()
    );

    assert!(
        !JudgedInputsV2 {
            judged: true,
            active_enrolled: u32::MAX,
            omitted_unmatched_unapproved: 1,
            omitted_settings_digest: Some("a".repeat(64)),
            ..JudgedInputsV2::default()
        }
        .consistent()
    );

    // Huge fleet of 1500 active unmatched accounts compacts JudgedInputsV2 to fit <= 64 KiB,
    // verifies cleanly offline, and rejects settings tampering!
    let now = fixed_time();
    let mut users = vec![simple_user(
        "U0",
        "ana@northwind.example",
        VaultState::Active,
    )];
    for index in 0..1500usize {
        users.push(simple_user(
            &format!("UNMATCHEDUSER{index:012}"),
            &format!("unmatched-service-account-{index:04}@northwind.example"),
            VaultState::Active,
        ));
    }
    let roster = RosterSnapshot::from_recorded(complete_roster(
        Provider::Rippling,
        now,
        vec![hr_person(
            "p0",
            HrStatus::Active,
            Some("ana@northwind.example"),
            None,
        )],
    ));
    let inputs = base_inputs(now, users, Some(roster));
    let confirmed_none = settings_with_approved(Some(7), Some(&[]));
    let assessment = assess(&inputs, &confirmed_none);
    assert_eq!(assessment.outcome, Outcome::Failed);
    assert_eq!(assessment.unmatched_active_unapproved, 1500);

    let check = result(
        "northwind",
        ACCOUNT_ID,
        "1Password (1Password.com (US))",
        &inputs,
        &assessment,
        &confirmed_none,
        now,
    );
    assert!(portable::fits("northwind", &check));
    let bundle = portable::export("northwind", &check).unwrap();
    let verified = bundle.replay_judged([RULE], &[JUDGE]).unwrap();
    assert_eq!(verified.outcome, ContractOutcome::Failed);

    let stored_judged: JudgedInputsV2 =
        serde_json::from_value(bundle.record["judged"].clone()).unwrap();
    assert!(stored_judged.omitted_unmatched_unapproved > 0);
    assert!(stored_judged.omitted_settings_digest.is_some());

    // Tampering with approved_unmatched_accounts breaks the settings digest guard on replay!
    let tampered_params = super::rules::Parameters {
        leaver_grace_days: Some(7),
        approved_unmatched_accounts: Some(vec!["bot@northwind.example".to_owned()]),
    };
    assert_eq!(
        stored_judged.outcome(&tampered_params, now.date_naive()),
        None
    );

    // An empty approval list (`Some(vec![])`) can approve zero accounts: reject tampered
    // `omitted_unmatched_approved > 0` even when the settings digest matches `"set:"`.
    let forged_approved = JudgedInputsV2 {
        judged: true,
        active_enrolled: 1,
        omitted_unmatched_approved: 1,
        omitted_settings_digest: stored_judged.omitted_settings_digest.clone(),
        ..JudgedInputsV2::default()
    };
    assert!(forged_approved.consistent());
    let empty_approved_params = super::rules::Parameters {
        leaver_grace_days: Some(7),
        approved_unmatched_accounts: Some(Vec::new()),
    };
    assert_eq!(
        forged_approved.outcome(&empty_approved_params, now.date_naive()),
        None
    );
}

#[tokio::test]
async fn mfa_not_disabled_rule_covers_disable_reenrol_account_wide_sso_unset_and_replay() {
    // Setting starts unset and declares Control::Boolean.
    assert!(SSO_ENFORCED.default.is_none());
    assert_eq!(PARAMETER_INPUTS.len(), 1);
    assert_eq!(PARAMETER_INPUTS[0].rule_id, MFA_RULE.id);
    assert_eq!(PARAMETER_INPUTS[0].key, SSO_ENFORCED.key);
    assert_eq!(PARAMETER_INPUTS[0].input.control, Control::Boolean);
    assert!(MFA_PARAMETERS.parameters.len() == 1);

    let now = fixed_time();
    let t_early = now - chrono::Duration::hours(6);
    let t_disable = now - chrono::Duration::hours(4);
    let t_later = now - chrono::Duration::hours(2);
    let t_latest = now - chrono::Duration::hours(1);

    // 1. Live client HTTP parsing test: user.mfa.disable followed by user.mfa.update (not create)
    //    and failed user.mfa.create STILL fails; strictly later successful user.mfa.create passes;
    //    failed user.mfa.disable is ignored; suspended user with disable does not fail; works
    //    without an HR roster!
    let fake = FakeOnePassword::start().await;
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(
        "northwind",
        fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path,
    );
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(users_page(
            vec![
                op_user("U1", "ana@northwind.example", Some("Ana"), Some("ACTIVE")),
                op_user("U2", "ben@northwind.example", Some("Ben"), Some("ACTIVE")),
                op_user(
                    "U3",
                    "cleo@northwind.example",
                    Some("Cleo"),
                    Some("SUSPENDED"),
                ),
                op_user("U4", "dan@northwind.example", Some("Dan"), Some("ACTIVE")),
            ],
            None,
        ))],
    );
    fake.set_first_events_pages(vec![Page::ok(events_page(
        vec![
            // U1: disabled at t_disable, then user.mfa.update at t_later (does NOT clear!),
            // then failed user.mfa.create at t_latest (does NOT clear!) -> MUST FAIL!
            mfa_event(
                "e-u1-dis",
                t_disable,
                "user.mfa.disable",
                Some("ADMIN"),
                Some("U1"),
                Some("ana@northwind.example"),
            ),
            mfa_event(
                "e-u1-upd",
                t_later,
                "user.mfa.update",
                Some("U1"),
                Some("U1"),
                Some("ana@northwind.example"),
            ),
            json!({
                "id": "e-u1-create-fail",
                "create_time": t_latest.to_rfc3339(),
                "category": "mfa",
                "action": "user.mfa.create",
                "actor": { "type": "user", "id": "U1", "email": "ana@northwind.example" },
                "targets": [{ "type": "user", "id": "U1", "user": { "email": "ana@northwind.example" } }],
                "outcome": { "result": "failure" }
            }),
            // U2: disabled by user_id at t_disable, re-enrolled by email-only at t_later -> CLEAN!
            mfa_event(
                "e-u2-dis",
                t_disable,
                "user.mfa.disable",
                Some("ADMIN"),
                Some("U2"),
                None,
            ),
            json!({
                "id": "e-u2-create-ok",
                "create_time": t_later.to_rfc3339(),
                "category": "mfa",
                "action": "user.mfa.create",
                "actor": { "type": "user", "email": "BEN@NORTHWIND.EXAMPLE" },
                "targets": [],
                "outcome": { "result": "success" }
            }),
            // U3 (SUSPENDED): disabled with no create -> ignored (inactive).
            mfa_event(
                "e-u3-dis",
                t_disable,
                "user.mfa.disable",
                Some("ADMIN"),
                Some("U3"),
                Some("cleo@northwind.example"),
            ),
            // U4: failed user.mfa.disable -> ignored (clean).
            json!({
                "id": "e-u4-dis-fail",
                "create_time": t_disable.to_rfc3339(),
                "category": "mfa",
                "action": "user.mfa.disable",
                "actor": { "type": "user", "id": "ADMIN" },
                "targets": [{ "type": "user", "id": "U4", "user": { "email": "dan@northwind.example" } }],
                "outcome": { "result": "denied" }
            }),
        ],
        None,
    ))]);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    // Unset sso_enforced -> InsufficientEvidence + SettingNotSet even though U1 had a disable.
    let collected_unset = observe_with_mfa(
        &config,
        None, // No HR roster needed!
        &unset_settings(),
        &unset_mfa_settings(),
        deadline,
    )
    .await;
    let mfa_unset = collected_unset.receipt.mfa_assessment.as_ref().unwrap();
    assert_eq!(mfa_unset.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        mfa_unset.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    assert_eq!(
        mfa_unset.missing_parameters,
        vec![SSO_ENFORCED_PARAMETER.to_owned()]
    );
    assert_eq!(mfa_unset.active_mfa_disabled, 1);
    assert_eq!(mfa_unset.active_reenrolled, 1);
    assert_eq!(mfa_unset.active_clean, 1);
    assert_eq!(mfa_unset.suspended_accounts, 1);
    let check_unset = mfa_result(
        "northwind",
        ACCOUNT_ID,
        &config.target_name(),
        &collected_unset.receipt.inputs,
        mfa_unset,
        &unset_mfa_settings(),
        collected_unset.started_at,
    );
    assert_eq!(check_unset.blocking_settings(), [SSO_ENFORCED.key]);
    let bundle_unset = portable::export("northwind", &check_unset).unwrap();
    assert_eq!(
        bundle_unset
            .replay_judged([MFA_RULE], &[MFA_JUDGE])
            .unwrap()
            .outcome,
        ContractOutcome::InsufficientEvidence
    );

    // sso_enforced = false -> U1 FAILS, U2 is Reenrolled, U3 is InactiveSuspended, U4 is Clean.
    let sso_false = mfa_settings_with_sso(false);
    let mfa_fail = collected_unset.receipt.replay_mfa(&sso_false);
    assert_eq!(mfa_fail.outcome, Outcome::Failed);
    assert_eq!(mfa_fail.active_mfa_disabled, 1);
    let u1 = mfa_fail
        .accounts
        .iter()
        .find(|a| a.user_id == "U1")
        .unwrap();
    let u2 = mfa_fail
        .accounts
        .iter()
        .find(|a| a.user_id == "U2")
        .unwrap();
    let u3 = mfa_fail
        .accounts
        .iter()
        .find(|a| a.user_id == "U3")
        .unwrap();
    let u4 = mfa_fail
        .accounts
        .iter()
        .find(|a| a.user_id == "U4")
        .unwrap();
    assert_eq!(u1.standing, MfaAccountStanding::MfaDisabled);
    assert_eq!(u2.standing, MfaAccountStanding::Reenrolled);
    assert_eq!(u3.standing, MfaAccountStanding::InactiveSuspended);
    assert_eq!(u4.standing, MfaAccountStanding::NoDisableEvent);
    let check_fail = mfa_result(
        "northwind",
        ACCOUNT_ID,
        &config.target_name(),
        &collected_unset.receipt.inputs,
        &mfa_fail,
        &sso_false,
        collected_unset.started_at,
    );
    let bundle_fail = portable::export("northwind", &check_fail).unwrap();
    assert_eq!(
        bundle_fail
            .replay_judged([MFA_RULE], &[MFA_JUDGE])
            .unwrap()
            .outcome,
        ContractOutcome::Failed
    );

    // sso_enforced = true -> NotApplicable with complete coverage (even with disable events!).
    let sso_true = mfa_settings_with_sso(true);
    let mfa_sso = collected_unset.receipt.replay_mfa(&sso_true);
    assert_eq!(mfa_sso.outcome, Outcome::NotApplicable);
    assert_eq!(mfa_sso.coverage, CoverageState::Complete);
    assert!(mfa_sso.coverage_reasons.is_empty());
    assert!(mfa_sso.missing_parameters.is_empty());
    let check_sso = mfa_result(
        "northwind",
        ACCOUNT_ID,
        &config.target_name(),
        &collected_unset.receipt.inputs,
        &mfa_sso,
        &sso_true,
        collected_unset.started_at,
    );
    let bundle_sso = portable::export("northwind", &check_sso).unwrap();
    assert_eq!(
        bundle_sso
            .replay_judged([MFA_RULE], &[MFA_JUDGE])
            .unwrap()
            .outcome,
        ContractOutcome::NotApplicable
    );

    // 2. Account-level account.mfa.disable fails active accounts without a strictly later
    //    user.mfa.create, and passes once every active account re-enrols.
    let mut acct_inputs = base_inputs(
        now,
        vec![
            simple_user("U1", "ana@northwind.example", VaultState::Active),
            simple_user("U2", "ben@northwind.example", VaultState::Active),
            simple_user("U3", "cleo@northwind.example", VaultState::Suspended),
        ],
        None,
    );
    acct_inputs.audit_events = AuditEventsSummary {
        events_scanned: 2,
        mfa_events_total: 2,
        account_mfa_disabled_events: 1,
        last_account_mfa_disable_at: Some(t_disable),
        mfa_state_by_user_id: BTreeMap::from([(
            "U1".to_owned(),
            UserMfaEventState {
                create_count: 1,
                last_create_at: Some(t_later),
                ..UserMfaEventState::default()
            },
        )]),
        ..AuditEventsSummary::default()
    };
    let acct_fail = assess_mfa(&acct_inputs, &sso_false);
    assert_eq!(acct_fail.outcome, Outcome::Failed);
    assert_eq!(acct_fail.active_reenrolled, 1);
    assert_eq!(acct_fail.active_mfa_disabled, 1);

    // Same-timestamp create (t_disable == t_disable) does NOT count as strictly later -> still Failed.
    acct_inputs.audit_events.mfa_state_by_user_id.insert(
        "U2".to_owned(),
        UserMfaEventState {
            create_count: 1,
            last_create_at: Some(t_disable),
            ..UserMfaEventState::default()
        },
    );
    assert_eq!(
        assess_mfa(&acct_inputs, &sso_false).outcome,
        Outcome::Failed
    );

    // Strictly later create for U2 -> Passed (suspended U3 is out of scope)!
    acct_inputs.audit_events.mfa_state_by_user_id.insert(
        "U2".to_owned(),
        UserMfaEventState {
            create_count: 1,
            last_create_at: Some(t_later),
            ..UserMfaEventState::default()
        },
    );
    let acct_pass = assess_mfa(&acct_inputs, &sso_false);
    assert_eq!(acct_pass.outcome, Outcome::Passed);
    assert_eq!(acct_pass.active_reenrolled, 2);
    assert_eq!(acct_pass.active_mfa_disabled, 0);
    let check_pass = mfa_result(
        "northwind",
        ACCOUNT_ID,
        &config.target_name(),
        &acct_inputs,
        &acct_pass,
        &sso_false,
        now,
    );
    let bundle_pass = portable::export("northwind", &check_pass).unwrap();
    assert_eq!(
        bundle_pass
            .replay_judged([MFA_RULE], &[MFA_JUDGE])
            .unwrap()
            .outcome,
        ContractOutcome::Passed
    );

    // 3. Earlier create before disable, missing timestamps, unknown state, all-suspended, and
    //    unattributed disable fail closed accurately.
    let mut earlier_inputs = base_inputs(
        now,
        vec![simple_user(
            "U1",
            "ana@northwind.example",
            VaultState::Active,
        )],
        None,
    );
    earlier_inputs.audit_events.mfa_state_by_user_id.insert(
        "U1".to_owned(),
        UserMfaEventState {
            disable_count: 1,
            last_disable_at: Some(t_disable),
            create_count: 1,
            last_create_at: Some(t_early),
            ..UserMfaEventState::default()
        },
    );
    assert_eq!(
        assess_mfa(&earlier_inputs, &sso_false).outcome,
        Outcome::Failed
    );

    // Missing disable timestamp with a create event -> TimestampAmbiguous -> InsufficientEvidence.
    let mut ambig_inputs = base_inputs(
        now,
        vec![simple_user(
            "U1",
            "ana@northwind.example",
            VaultState::Active,
        )],
        None,
    );
    ambig_inputs.audit_events.mfa_state_by_user_id.insert(
        "U1".to_owned(),
        UserMfaEventState {
            disable_count: 1,
            last_disable_at: None,
            disable_without_time: true,
            create_count: 1,
            last_create_at: Some(t_later),
            create_without_time: false,
        },
    );
    let ambig = assess_mfa(&ambig_inputs, &sso_false);
    assert_eq!(ambig.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        ambig.accounts[0].standing,
        MfaAccountStanding::TimestampAmbiguous
    );

    // Unknown vault state -> VaultStateUnknown -> InsufficientEvidence.
    let unknown_inputs = base_inputs(
        now,
        vec![
            simple_user("U1", "ana@northwind.example", VaultState::Active),
            User {
                id: "UUNK".to_owned(),
                email: "unk@northwind.example".to_owned(),
                display_name: None,
                state: VaultState::Unknown,
                raw_state: Some("RECOVERY_STARTED".to_owned()),
                create_time: None,
            },
        ],
        None,
    );
    let unk = assess_mfa(&unknown_inputs, &sso_false);
    assert_eq!(unk.outcome, Outcome::InsufficientEvidence);
    assert_eq!(unk.undecided, 1);

    // All-suspended users -> InsufficientEvidence when sso_enforced=false, NotApplicable when true.
    let all_susp = base_inputs(
        now,
        vec![simple_user(
            "U3",
            "cleo@northwind.example",
            VaultState::Suspended,
        )],
        None,
    );
    assert_eq!(
        assess_mfa(&all_susp, &sso_false).outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        assess_mfa(&all_susp, &sso_true).outcome,
        Outcome::NotApplicable
    );

    // Unattributed user.mfa.disable -> InsufficientEvidence when no active user already failed.
    let mut unattrib = base_inputs(
        now,
        vec![simple_user(
            "U1",
            "ana@northwind.example",
            VaultState::Active,
        )],
        None,
    );
    unattrib.audit_events.unattributed_user_mfa_disable_events = 1;
    assert_eq!(
        assess_mfa(&unattrib, &sso_false).outcome,
        Outcome::InsufficientEvidence
    );

    // Provider gap (ScimUnsupported) -> InsufficientEvidence with SourceUnavailable.
    let mut scim_inputs = base_inputs(now, Vec::new(), None);
    scim_inputs.users_error = Some(SourceError::ScimUnsupported);
    let scim = assess_mfa(&scim_inputs, &sso_false);
    assert_eq!(scim.outcome, Outcome::InsufficientEvidence);
    assert!(scim.scim_unsupported);
    assert_eq!(
        scim.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );

    // MfaJudgedInputs consistency & overflow checks.
    assert!(
        !MfaJudgedInputs {
            judged: false,
            active_clean: 1,
            ..MfaJudgedInputs::default()
        }
        .consistent()
    );
    assert!(
        !MfaJudgedInputs {
            judged: true,
            active_clean: u32::MAX,
            active_reenrolled: 1,
            ..MfaJudgedInputs::default()
        }
        .consistent()
    );
    assert_eq!(
        MfaJudgedInputs {
            judged: true,
            active_clean: 1,
            ..MfaJudgedInputs::default()
        }
        .outcome(&MfaParameters {
            sso_enforced: Some(true)
        }),
        Some(ContractOutcome::NotApplicable)
    );
}

#[tokio::test]
async fn mfa_lone_failed_or_denied_disable_attempt_passes() {
    let fake = FakeOnePassword::start().await;
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(
        "northwind",
        fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path,
    );
    let now = Utc::now();
    let t_disable = now - chrono::Duration::hours(2);
    let sso_false = mfa_settings_with_sso(false);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(users_page(
            vec![op_user(
                "U4",
                "dan@northwind.example",
                Some("Dan Lee"),
                Some("ACTIVE"),
            )],
            None,
        ))],
    );

    // A lone denied, failed, or timed-out user.mfa.disable leaves mfa_state_by_* empty while
    // incrementing mfa_events_total and recording last_mfa_event_action in by_user_id. It must
    // NEVER synthesize a disable state or fail onepassword-mfa-not-disabled@1.
    for failed_result in ["denied", "failure", "timeout"] {
        fake.set_first_events_pages(vec![Page::ok(events_page(
            vec![json!({
                "id": format!("evt-dis-{failed_result}"),
                "create_time": t_disable.to_rfc3339(),
                "category": "mfa",
                "action": "user.mfa.disable",
                "actor": { "type": "user", "id": "ADMIN" },
                "targets": [{ "type": "user", "id": "U4", "user": { "email": "dan@northwind.example" } }],
                "outcome": { "result": failed_result }
            })],
            None,
        ))]);
        let collected =
            observe_with_mfa(&config, None, &unset_settings(), &sso_false, deadline).await;
        assert_eq!(collected.receipt.inputs.audit_events.mfa_events_total, 1);
        assert!(
            collected
                .receipt
                .inputs
                .audit_events
                .mfa_state_by_user_id
                .is_empty()
        );
        assert!(
            collected
                .receipt
                .inputs
                .audit_events
                .mfa_state_by_email
                .is_empty()
        );
        let mfa = collected.receipt.mfa_assessment.as_ref().unwrap();
        assert_eq!(
            mfa.outcome,
            Outcome::Passed,
            "lone {failed_result} user.mfa.disable must not fail MFA check"
        );
        assert_eq!(mfa.active_clean, 1);
        assert_eq!(mfa.active_mfa_disabled, 0);
        assert_eq!(mfa.accounts[0].standing, MfaAccountStanding::NoDisableEvent);
        assert_eq!(mfa.accounts[0].mfa_disable_count, 0);

        let check = mfa_result(
            "northwind",
            ACCOUNT_ID,
            &config.target_name(),
            &collected.receipt.inputs,
            mfa,
            &sso_false,
            collected.started_at,
        );
        let bundle = portable::export("northwind", &check).unwrap();
        assert_eq!(
            bundle
                .replay_judged([MFA_RULE], &[MFA_JUDGE])
                .unwrap()
                .outcome,
            ContractOutcome::Passed
        );
    }

    // A lone denied account.mfa.disable also passes cleanly.
    fake.set_first_events_pages(vec![Page::ok(events_page(
        vec![json!({
            "id": "evt-acct-dis-denied",
            "create_time": t_disable.to_rfc3339(),
            "category": "mfa",
            "action": "account.mfa.disable",
            "actor": { "type": "user", "id": "ADMIN" },
            "targets": [],
            "outcome": { "result": "denied" }
        })],
        None,
    ))]);
    let collected_acct =
        observe_with_mfa(&config, None, &unset_settings(), &sso_false, deadline).await;
    let mfa_acct = collected_acct.receipt.mfa_assessment.as_ref().unwrap();
    assert_eq!(mfa_acct.outcome, Outcome::Passed);
    assert_eq!(mfa_acct.account_mfa_disabled_events, 0);
}

#[tokio::test]
async fn mfa_create_remediation_requires_explicit_success_outcome() {
    let fake = FakeOnePassword::start().await;
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(
        "northwind",
        fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path,
    );
    let now = Utc::now();
    let t_disable = now - chrono::Duration::hours(3);
    let t_create = now - chrono::Duration::hours(1);
    let sso_false = mfa_settings_with_sso(false);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(users_page(
            vec![op_user(
                "U1",
                "ana@northwind.example",
                Some("Ana Silva"),
                Some("ACTIVE"),
            )],
            None,
        ))],
    );

    // Non-success outcomes and omitted outcome fields on user.mfa.create must NOT remediate a
    // confirmed user.mfa.disable.
    let non_success_outcomes = [
        ("error", Some(json!({ "result": "error" }))),
        ("canceled", Some(json!({ "result": "canceled" }))),
        ("pending", Some(json!({ "result": "pending" }))),
        ("unknown", Some(json!({ "result": "unknown" }))),
        ("empty_object", Some(json!({}))),
        ("omitted_outcome", None),
    ];

    for (label, create_outcome) in non_success_outcomes {
        let mut create_event = json!({
            "id": format!("evt-create-{label}"),
            "create_time": t_create.to_rfc3339(),
            "category": "mfa",
            "action": "user.mfa.create",
            "actor": { "type": "user", "id": "U1", "email": "ana@northwind.example" },
            "targets": [{ "type": "user", "id": "U1", "user": { "email": "ana@northwind.example" } }],
        });
        if let Some(outcome) = create_outcome {
            create_event["outcome"] = outcome;
        }
        fake.set_first_events_pages(vec![Page::ok(events_page(
            vec![
                mfa_event(
                    "evt-dis-u1",
                    t_disable,
                    "user.mfa.disable",
                    Some("ADMIN"),
                    Some("U1"),
                    Some("ana@northwind.example"),
                ),
                create_event,
            ],
            None,
        ))]);
        let collected =
            observe_with_mfa(&config, None, &unset_settings(), &sso_false, deadline).await;
        let mfa = collected.receipt.mfa_assessment.as_ref().unwrap();
        assert_eq!(
            mfa.outcome,
            Outcome::Failed,
            "user.mfa.create with outcome {label} must not clear MFA disable"
        );
        assert_eq!(mfa.active_mfa_disabled, 1);
        assert_eq!(mfa.active_reenrolled, 0);
        assert_eq!(mfa.accounts[0].standing, MfaAccountStanding::MfaDisabled);
        assert_eq!(mfa.accounts[0].mfa_create_count, 0);
    }

    // Explicit case-insensitive "success" on user.mfa.create DOES remediate the disable.
    fake.set_first_events_pages(vec![Page::ok(events_page(
        vec![
            mfa_event(
                "evt-dis-u1",
                t_disable,
                "user.mfa.disable",
                Some("ADMIN"),
                Some("U1"),
                Some("ana@northwind.example"),
            ),
            json!({
                "id": "evt-create-success",
                "create_time": t_create.to_rfc3339(),
                "category": "mfa",
                "action": "user.mfa.create",
                "actor": { "type": "user", "id": "U1", "email": "ana@northwind.example" },
                "targets": [{ "type": "user", "id": "U1", "user": { "email": "ana@northwind.example" } }],
                "outcome": { "result": "  SUCCESS  " }
            }),
        ],
        None,
    ))]);
    let collected_ok =
        observe_with_mfa(&config, None, &unset_settings(), &sso_false, deadline).await;
    let mfa_ok = collected_ok.receipt.mfa_assessment.as_ref().unwrap();
    assert_eq!(mfa_ok.outcome, Outcome::Passed);
    assert_eq!(mfa_ok.active_reenrolled, 1);
    assert_eq!(mfa_ok.active_mfa_disabled, 0);
    assert_eq!(mfa_ok.accounts[0].standing, MfaAccountStanding::Reenrolled);
    assert_eq!(mfa_ok.accounts[0].mfa_create_count, 1);

    // Disable events remain fail-closed when outcome is omitted.
    fake.set_first_events_pages(vec![Page::ok(events_page(
        vec![json!({
            "id": "evt-dis-no-outcome",
            "create_time": t_disable.to_rfc3339(),
            "category": "mfa",
            "action": "user.mfa.disable",
            "actor": { "type": "user", "id": "ADMIN" },
            "targets": [{ "type": "user", "id": "U1", "user": { "email": "ana@northwind.example" } }]
        })],
        None,
    ))]);
    let collected_fc =
        observe_with_mfa(&config, None, &unset_settings(), &sso_false, deadline).await;
    assert_eq!(
        collected_fc
            .receipt
            .mfa_assessment
            .as_ref()
            .unwrap()
            .outcome,
        Outcome::Failed
    );
}

#[tokio::test]
async fn mfa_audit_events_errors_yield_insufficient_evidence_never_pass_or_na() {
    let fake = FakeOnePassword::start().await;
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture_with_backoff(
        "northwind",
        fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path,
        Duration::from_millis(1),
    );
    let now = Utc::now();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(users_page(
            vec![op_user(
                "U1",
                "ana@northwind.example",
                Some("Ana Silva"),
                Some("ACTIVE"),
            )],
            None,
        ))],
    );

    struct GapCase {
        label: &'static str,
        expected_err: SourceError,
        expected_reason: CoverageReason,
        first_pages: Vec<Page>,
        page2: Option<Page>,
    }

    let cases = [
        GapCase {
            label: "permission_denied",
            expected_err: SourceError::ScopeDenied,
            expected_reason: CoverageReason::MissingPermission,
            first_pages: vec![Page::json_status(
                StatusCode::FORBIDDEN,
                json!({ "code": "permission_denied", "message": "missing audit-events.view" }),
            )],
            page2: None,
        },
        GapCase {
            label: "authentication_empty_403",
            expected_err: SourceError::Authentication,
            expected_reason: CoverageReason::SourceUnavailable,
            first_pages: vec![Page::empty(StatusCode::FORBIDDEN)],
            page2: None,
        },
        GapCase {
            label: "authentication_401",
            expected_err: SourceError::Authentication,
            expected_reason: CoverageReason::SourceUnavailable,
            first_pages: vec![Page::json_status(
                StatusCode::UNAUTHORIZED,
                json!({ "code": "unauthenticated", "message": "token revoked" }),
            )],
            page2: None,
        },
        GapCase {
            label: "rate_limited_429",
            expected_err: SourceError::RateLimited,
            expected_reason: CoverageReason::RateLimit,
            first_pages: vec![Page::json_status(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "code": "slow_down" }),
            )],
            page2: None,
        },
        GapCase {
            label: "pagination_gap_page2",
            expected_err: SourceError::PaginationGap,
            expected_reason: CoverageReason::PaginationGap,
            first_pages: vec![Page::ok(events_page(
                vec![sign_in_event(
                    "evt-page1",
                    now - chrono::Duration::hours(1),
                    Some("U1"),
                    Some("ana@northwind.example"),
                    true,
                    "success",
                )],
                Some("cursor-mfa-gap"),
            ))],
            page2: Some(Page::json_status(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "code": "internal", "message": "page 2 failed" }),
            )),
        },
    ];

    for GapCase {
        label,
        expected_err,
        expected_reason,
        first_pages,
        page2,
    } in cases
    {
        fake.set_first_events_pages(first_pages);
        if let Some(p2) = page2 {
            fake.set(
                &format!("{AUDIT_EVENTS_PATH}?page_token=cursor-mfa-gap"),
                vec![p2],
            );
        }

        for sso_enforced in [false, true] {
            let mfa_settings = mfa_settings_with_sso(sso_enforced);
            let collected =
                observe_with_mfa(&config, None, &unset_settings(), &mfa_settings, deadline).await;
            assert_eq!(
                collected.receipt.inputs.audit_events_error,
                Some(expected_err),
                "case {label} sso={sso_enforced}"
            );
            let mfa = collected.receipt.mfa_assessment.as_ref().unwrap();
            assert_eq!(
                mfa.outcome,
                Outcome::InsufficientEvidence,
                "case {label} sso={sso_enforced} must never pass or report not_applicable"
            );
            assert_eq!(
                mfa.coverage_reasons,
                vec![expected_reason],
                "case {label} sso={sso_enforced}"
            );
            assert!(mfa.accounts.is_empty());

            let check = mfa_result(
                "northwind",
                ACCOUNT_ID,
                &config.target_name(),
                &collected.receipt.inputs,
                mfa,
                &mfa_settings,
                collected.started_at,
            );
            let bundle = portable::export("northwind", &check).unwrap();
            assert_eq!(
                bundle
                    .replay_judged([MFA_RULE], &[MFA_JUDGE])
                    .unwrap()
                    .outcome,
                ContractOutcome::InsufficientEvidence,
                "offline replay for {label} sso={sso_enforced}"
            );
        }
    }
}

#[tokio::test]
async fn users_listing_rejects_internal_whitespace_and_control_characters() {
    let fake = FakeOnePassword::start().await;
    let client = OnePassword::new(fake.origin.clone()).unwrap();
    let secret = ClientSecret::new(CLIENT_SECRET).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let token = client.token(CLIENT_ID, &secret, deadline).await.unwrap();

    for (label, id, email) in [
        ("id_internal_space", "USER 1", "ana@northwind.example"),
        ("id_control_char", "USER\n1", "ana@northwind.example"),
        ("email_internal_space", "U1", "ana silva@northwind.example"),
        ("email_control_char", "U1", "ana\t@northwind.example"),
    ] {
        fake.set(
            USERS_FIRST_PAGE,
            vec![Page::ok(users_page(
                vec![op_user(id, email, Some("Ana"), Some("ACTIVE"))],
                None,
            ))],
        );
        let listing = client.users(ACCOUNT_ID, &token, deadline).await;
        assert_eq!(
            listing.error,
            Some(SourceError::InvalidResponse),
            "users() must reject {label} to keep JudgedInputsV2 consistent"
        );
    }
}
