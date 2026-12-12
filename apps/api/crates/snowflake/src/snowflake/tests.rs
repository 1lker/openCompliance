use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, NaiveDate, Utc};
use serde_json::json;

use super::{
    Config, Failure, RuleSettings, observe_latest,
    rules::{LEAVER_GRACE_DAYS, MAX_ROSTER_AGE_DAYS, Outcome},
    test_support::{
        ACCOUNT, FakeSnowflake, ROLE, ScriptedResult, USER, WAREHOUSE, user_row,
        write_test_key_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::Provider,
    hr_roster::{Latest, Person, Recorded, Roster, Status},
    test_settings::{Settings, Value as SettingValue},
};

fn leaver_settings() -> RuleSettings {
    let leavers = Settings::defaults(super::rules::LEAVERS_PARAMETERS.parameters)
        .with(LEAVER_GRACE_DAYS.key, SettingValue::Days { days: 0 })
        .with(MAX_ROSTER_AGE_DAYS.key, SettingValue::Days { days: 7 });
    RuleSettings { leavers }
}

fn roster_with(email: &str, status: Status, end_date: Option<NaiveDate>) -> Latest {
    Latest::One(Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            sources: vec![],
            as_of: Utc::now() - ChronoDuration::hours(1),
            complete: true,
            conflicts: vec![],
            people: vec![Person {
                id: "person-1".to_owned(),
                status,
                source_status: "active".to_owned(),
                start_date: None,
                end_date,
                work_email: Some(email.to_owned()),
                manager_id: None,
                department: None,
                title: None,
                sources: vec![],
                country: None,
                candidate_id: None,
                screening: None,
            }],
        },
    })
}

#[tokio::test]
async fn end_to_end_mfa_on_off_leaver_and_unreadable_view_and_no_key_in_receipt_or_debug() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = write_test_key_file(&dir);
    let server = FakeSnowflake::start().await;
    let config = Config::with_origin_for_test(
        "ws-sf",
        ACCOUNT,
        USER,
        ROLE,
        WAREHOUSE,
        server.origin(),
        key_path,
    );

    // Never expose private key or path in Config Debug output.
    let dbg = format!("{config:?}");
    assert!(!dbg.contains("BEGIN PRIVATE KEY"));
    assert!(!dbg.contains("snowflake_key.p8"));

    let settings = leaver_settings();
    let deadline = super::deadline();
    let yesterday = (Utc::now() - ChronoDuration::days(5)).date_naive();

    // 1. MFA on + no leaver active.
    server.set_users(ScriptedResult::ok_table(
        &[
            "USER_ID",
            "NAME",
            "LOGIN_NAME",
            "DISPLAY_NAME",
            "EMAIL",
            "TYPE",
            "DISABLED",
            "DELETED_ON",
            "HAS_MFA",
            "EXT_AUTHN_DUO",
            "BYPASS_MFA_UNTIL",
            "HAS_PASSWORD",
            "LAST_SUCCESS_LOGIN",
        ],
        vec![user_row(
            "ALICE",
            Some("alice@example.com"),
            "PERSON",
            false,
            true,
            true,
            Some(Utc::now() - ChronoDuration::hours(2)),
        )],
    ));
    let collected_on = observe_latest(
        &config,
        roster_with("alice@example.com", Status::Active, None),
        &settings,
        deadline,
    )
    .await;
    assert_eq!(collected_on.failure, None);
    assert_eq!(collected_on.receipt.mfa_assessment.outcome, Outcome::Passed);
    assert_eq!(
        collected_on.receipt.leavers_assessment.outcome,
        Outcome::NotApplicable
    );
    let receipt_json = serde_json::to_string(&collected_on.receipt).unwrap();
    assert!(!receipt_json.contains("BEGIN PRIVATE KEY"));
    assert!(!receipt_json.contains("snowflake_key.p8"));

    // Only IS_DATABASE_ROLE_IN_SESSION and ACCOUNT_USAGE views queried; zero customer tables.
    let seen = server.statements_seen();
    assert_eq!(seen.len(), 4);
    assert!(seen.iter().all(|s| {
        s.contains("IS_DATABASE_ROLE_IN_SESSION") || s.contains("SNOWFLAKE.ACCOUNT_USAGE.")
    }));

    // 2. MFA off + enabled leaver -> both rules fail.
    server.set_users(ScriptedResult::ok_table(
        &[
            "USER_ID",
            "NAME",
            "LOGIN_NAME",
            "DISPLAY_NAME",
            "EMAIL",
            "TYPE",
            "DISABLED",
            "DELETED_ON",
            "HAS_MFA",
            "EXT_AUTHN_DUO",
            "BYPASS_MFA_UNTIL",
            "HAS_PASSWORD",
            "LAST_SUCCESS_LOGIN",
        ],
        vec![user_row(
            "LEAVER",
            Some("leaver@example.com"),
            "PERSON",
            false,
            false,
            true,
            Some(Utc::now() - ChronoDuration::days(1)),
        )],
    ));
    let collected_off = observe_latest(
        &config,
        roster_with("leaver@example.com", Status::Leaver, Some(yesterday)),
        &settings,
        deadline,
    )
    .await;
    assert_eq!(
        collected_off.receipt.mfa_assessment.outcome,
        Outcome::Failed
    );
    assert_eq!(
        collected_off.receipt.leavers_assessment.outcome,
        Outcome::Failed
    );
    assert_eq!(collected_off.receipt.replay_mfa().outcome, Outcome::Failed);
    assert_eq!(
        collected_off
            .receipt
            .replay_leavers(&settings.leavers)
            .outcome,
        Outcome::Failed
    );

    // 3. Unreadable view -> insufficient evidence.
    server.set_users(ScriptedResult::sql_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "090001",
        "42501",
        "Object 'SNOWFLAKE.ACCOUNT_USAGE.USERS' does not exist or not authorized",
    ));
    let collected_unreadable = observe_latest(
        &config,
        roster_with("leaver@example.com", Status::Leaver, Some(yesterday)),
        &settings,
        deadline,
    )
    .await;
    assert_eq!(
        collected_unreadable.receipt.mfa_assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected_unreadable.receipt.leavers_assessment.outcome,
        Outcome::InsufficientEvidence
    );

    // 4. Missing key file -> KeyUnreadable.
    let bad_config = Config::with_origin_for_test(
        "ws-sf",
        ACCOUNT,
        USER,
        ROLE,
        WAREHOUSE,
        server.origin(),
        dir.path().join("missing.p8"),
    );
    let collected_missing_key =
        observe_latest(&bad_config, Latest::None, &settings, deadline).await;
    assert_eq!(collected_missing_key.failure, Some(Failure::KeyUnreadable));
    assert_eq!(
        collected_missing_key.receipt.mfa_assessment.outcome,
        Outcome::InsufficientEvidence
    );

    // 5. Config::from_settings validates demo/OIDC gates and loads defaults cleanly.
    let policy = AccessPolicy::new("https://compliance.example.com", false, false).unwrap();
    let loaded = Config::from_settings(&policy, true, |key| match key {
        "OPEN_COMPLIANCE_SNOWFLAKE_WORKSPACE" => Some("ws-sf".to_owned()),
        "OPEN_COMPLIANCE_SNOWFLAKE_ACCOUNT" => Some("acme-prod".to_owned()),
        "OPEN_COMPLIANCE_SNOWFLAKE_USER" => Some("reader".to_owned()),
        "OPEN_COMPLIANCE_SNOWFLAKE_WAREHOUSE" => Some("compute_wh".to_owned()),
        "OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE" => Some("/run/secrets/sf.p8".to_owned()),
        _ => None,
    })
    .unwrap()
    .unwrap();
    assert_eq!(loaded.role(), "OPEN_COMPLIANCE_READER");
    assert_eq!(loaded.account(), "ACME-PROD");
    assert!(json!(loaded.account()).as_str().is_some());
}
