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
    observe,
    rules::{
        AUDIT_EVENTS_SCOPE, AuditEventsSummary, Inputs, JUDGE, JudgedInputs, LEAVER_GRACE_DAYS,
        LEAVER_GRACE_DAYS_PARAMETER, Outcome, PersonStanding, RULE, Receipt, RosterSnapshot,
        SourceError, USERS_SCOPE, User, VaultState, assess, result, run_health,
    },
    test_support::{
        ACCESS_TOKEN, ACCOUNT_ID, AUDIT_EVENTS_PATH, CLIENT_ID, CLIENT_SECRET, FakeOnePassword,
        Page, USERS_FIRST_PAGE, complete_roster, events_page, hr_person, incomplete_roster,
        mfa_event, op_user, secret_file, secret_file_with, settings_with_grace, sign_in_event,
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
        Duration::from_millis(5),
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
        .with_backoff_unit(Duration::from_millis(5));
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
        Duration::from_millis(5),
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
        vec![LEAVER_GRACE_DAYS_PARAMETER.to_owned()]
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
    assert_eq!(check_unset.blocking_settings(), [LEAVER_GRACE_DAYS.key]);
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
        .with_backoff_unit(Duration::from_millis(5));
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
        .with_backoff_unit(Duration::from_millis(5));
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
        Duration::from_millis(5),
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
        .with_backoff_unit(Duration::from_millis(5));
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
        .with_backoff_unit(Duration::from_millis(5));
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
        Duration::from_millis(5),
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
    assert_eq!(no_email.undecided, 2);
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
    let absent = assess(
        &base_inputs(
            now,
            vec![active_user("U1", "other@northwind.example")],
            Some(absent_roster),
        ),
        &settings,
    );
    assert_eq!(absent.outcome, Outcome::Passed);
    assert_eq!(absent.leavers_satisfied, 1);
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
    let settings = settings_with_grace(14);
    let users = vec![
        simple_user("U-BHR", "bhr@northwind.example", VaultState::Active),
        simple_user("U-DEEL", "deel-left@northwind.example", VaultState::Suspended),
        simple_user("U-CONV", "converted@northwind.example", VaultState::Active),
        simple_user("U-CONF", "conflict@northwind.example", VaultState::Active),
    ];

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
        users.clone(),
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
        .find(|obs| obs.key == "person-deel:d-left")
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
        users.clone(),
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
    //    InsufficientEvidence with `hr-roster-conflict-0` and offline replay parity.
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
        users.clone(),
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
        users.clone(),
        Some(RosterSnapshot::from_recorded(
            conflict_with_fail.single().unwrap().clone(),
        )),
    );
    let (fail_assessment, fail_check) = evaluate_and_replay(&fail_inputs);
    assert_eq!(fail_assessment.outcome, Outcome::Failed);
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
        users,
        Some(RosterSnapshot::from_recorded(
            all_conflicting.single().unwrap().clone(),
        )),
    );
    let (all_conf_assessment, all_conf_check) = evaluate_and_replay(&all_conf_inputs);
    assert_eq!(all_conf_assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(all_conf_assessment.undecided, 1);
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
