use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use chrono::{DateTime, NaiveDate, Utc};
use serde_json::json;
use tokio::time::Instant;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    ApiKeySeal, Config, Failure, Region,
    client::{
        API_ORIGIN_EU, API_ORIGIN_IN, API_ORIGIN_US, ApiKey, DEFAULT_PAGE_LIMIT, INSIGHTS_ORIGIN,
        JumpCloud, valid_jumpcloud_id,
    },
    rules::{
        self, ADMIN_MFA, Administrator, DIRECTORY_INSIGHTS_ENABLED, DIRECTORY_INSIGHTS_SCOPE,
        DirectoryInsightsPremium, DirectoryInsightsStatus, EXCLUDED_ACCOUNTS, Inputs, JUDGES,
        LEAVER_GRACE_DAYS, LEAVERS_PARAMETERS, LEAVERS_SUSPENDED, MfaEnrollment,
        ORGANIZATIONS_SCOPE, Organization, Outcome, PROVIDERS_SCOPE, RULES, Receipt,
        RecordedRoster, SourceError, SystemUser, USERS_MFA_CONFIGURED, USERS_MFA_PARAMETERS,
        USERS_SCOPE, UserMfa,
    },
    schedule,
    test_support::{
        FakeJumpCloud, ORG_ID, ORG_NAME, PROVIDER_ID, Reply, SYNTHETIC_API_KEY, write_key_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome as ContractOutcome, Provider,
        health::{HealthChange, HealthState},
        portable,
    },
    hr_roster::{Person, Roster, Status},
    server_secret::EncryptionSecret,
    test_settings::{Settings, Value},
};

const WORKSPACE: &str = "northwind";

fn private_policy() -> AccessPolicy {
    AccessPolicy::new("https://app.northwind.example", false, false).unwrap()
}

fn demo_policy() -> AccessPolicy {
    AccessPolicy::new("https://demo.northwind.example", true, true).unwrap()
}

fn fixed_time(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .unwrap()
        .with_timezone(&Utc)
}

fn day(year: i32, month: u32, day: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(year, month, day).unwrap()
}

fn active_user(
    id: &str,
    email: &str,
    mfa: Option<UserMfa>,
    totp_enabled: Option<bool>,
) -> SystemUser {
    SystemUser {
        id: id.to_owned(),
        username: Some(id.to_owned()),
        email: Some(email.to_owned()),
        state: Some("ACTIVATED".to_owned()),
        activated: true,
        suspended: false,
        mfa,
        totp_enabled,
        enable_user_portal_multifactor: Some(true),
        mfa_enrollment: Some(MfaEnrollment {
            totp_status: Some("ENROLLED".to_owned()),
            web_authn_status: None,
            push_status: None,
            sms_status: None,
            overall_status: Some("ENROLLED".to_owned()),
            jc_go_status: None,
        }),
    }
}

fn mfa_ok() -> Option<UserMfa> {
    Some(UserMfa {
        configured: Some(true),
        exclusion: Some(false),
        exclusion_until: None,
        exclusion_days: None,
    })
}

fn mfa_off() -> Option<UserMfa> {
    Some(UserMfa {
        configured: Some(false),
        exclusion: Some(false),
        exclusion_until: None,
        exclusion_days: None,
    })
}

fn mfa_excluded() -> Option<UserMfa> {
    Some(UserMfa {
        configured: Some(true),
        exclusion: Some(true),
        exclusion_until: Some("2027-01-01T00:00:00Z".to_owned()),
        exclusion_days: Some(30),
    })
}

fn person(id: &str, status: Status, email: Option<&str>, end_date: Option<NaiveDate>) -> Person {
    Person {
        id: id.to_owned(),
        status,
        source_status: match status {
            Status::Active => "ACTIVE".to_owned(),
            Status::NotStarted => "ACCEPTED".to_owned(),
            Status::Leaver => "TERMINATED".to_owned(),
            Status::Other => "OTHER".to_owned(),
        },
        start_date: Some(day(2025, 1, 10)),
        end_date,
        work_email: email.map(str::to_owned),
        manager_id: None,
        department: Some("Engineering".to_owned()),
        title: Some("Engineer".to_owned()),
    }
}

fn roster(complete: bool, people: Vec<Person>) -> RecordedRoster {
    RecordedRoster {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: fixed_time("2026-12-07T08:00:00Z"),
            complete,
            people,
        },
    }
}

fn passing_provider_inputs() -> Inputs {
    let observed_at = fixed_time("2026-12-07T10:00:00Z");
    let leavers_settings = Settings::defaults(LEAVERS_PARAMETERS.parameters)
        .with(LEAVER_GRACE_DAYS.key, Value::Days { days: 1 })
        .into_vec();
    Inputs {
        org_id: ORG_ID.to_owned(),
        org_name: ORG_NAME.to_owned(),
        provider_id: Some(PROVIDER_ID.to_owned()),
        started_at: fixed_time("2026-12-07T09:59:50Z"),
        observed_at,
        missing_scopes: Vec::new(),
        organization: Some(Organization {
            id: ORG_ID.to_owned(),
            display_name: ORG_NAME.to_owned(),
            require_admin_mfa: Some(true),
            directory_insights: Some(DirectoryInsightsStatus {
                enabled: Some(true),
            }),
            directory_insights_premium: Some(DirectoryInsightsPremium {
                enabled: Some(false),
                created_at: Some("2026-01-10T00:00:00Z".to_owned()),
                updated_at: Some("2026-06-01T00:00:00Z".to_owned()),
            }),
        }),
        organization_error: None,
        administrators: Some(vec![
            Administrator {
                id: "adm-priya".to_owned(),
                email: Some("priya@northwind.example".to_owned()),
                role_name: Some("Administrator".to_owned()),
                suspended: false,
                enable_multi_factor: Some(true),
            },
            Administrator {
                id: "adm-suspended".to_owned(),
                email: Some("old-admin@northwind.example".to_owned()),
                role_name: Some("Read Only".to_owned()),
                suspended: true,
                enable_multi_factor: Some(false),
            },
        ]),
        administrators_error: None,
        users: vec![
            active_user("usr-priya", "priya@northwind.example", mfa_ok(), Some(true)),
            active_user(
                "usr-marcus",
                "marcus@northwind.example",
                mfa_ok(),
                Some(false),
            ),
            SystemUser {
                id: "usr-leaver-suspended".to_owned(),
                username: Some("former".to_owned()),
                email: Some("former@northwind.example".to_owned()),
                state: Some("SUSPENDED".to_owned()),
                activated: true,
                suspended: true,
                mfa: mfa_off(),
                totp_enabled: Some(false),
                enable_user_portal_multifactor: Some(false),
                mfa_enrollment: None,
            },
        ],
        users_error: None,
        insights_event_count: Some(2),
        insights_error: None,
        hr_roster: Some(roster(
            true,
            vec![
                person(
                    "hr-priya",
                    Status::Active,
                    Some("priya@northwind.example"),
                    None,
                ),
                person(
                    "hr-former",
                    Status::Leaver,
                    Some("FORMER@northwind.example"),
                    Some(day(2026, 12, 1)),
                ),
                person(
                    "hr-removed",
                    Status::Leaver,
                    Some("removed@northwind.example"),
                    Some(day(2026, 11, 20)),
                ),
            ],
        )),
        users_mfa_settings: Settings::defaults(USERS_MFA_PARAMETERS.parameters).into_vec(),
        leavers_settings,
    }
}

fn record_json(result: &CheckResult) -> String {
    serde_json::to_string(&portable::export(WORKSPACE, result).unwrap().record).unwrap()
}

fn assert_offline_replay_matches(inputs: &Inputs) {
    let receipt = Receipt::new(WORKSPACE, inputs.clone());
    assert_eq!(
        receipt.replay(WORKSPACE).as_ref(),
        Some(&receipt.assessment),
        "Receipt::replay must match the recorded assessment offline"
    );

    let results = rules::evaluate_all(WORKSPACE, inputs);
    for result in &results {
        let bundle = portable::export(WORKSPACE, result).expect("export bundle");
        let verified = bundle
            .replay_judged(RULES, &JUDGES)
            .expect("portable::Bundle::replay_judged must verify");
        assert_eq!(verified.outcome, result.outcome());
        assert_eq!(verified.check_id, bundle.check_id);
    }
}

// ============================================================================
// Configuration, Region, API Key & Seal tests
// ============================================================================

#[test]
fn config_loading_enforces_private_oidc_encryption_and_valid_regions() {
    let empty: HashMap<&'static str, &'static str> = HashMap::new();
    fn lookup_of(map: &HashMap<&'static str, &'static str>) -> impl Fn(&str) -> Option<String> {
        let map = map.clone();
        move |key: &str| map.get(key).map(|v| (*v).to_owned())
    }
    let secret_ok = || Ok(Some(EncryptionSecret::from_bytes(&[7; 32])));
    let secret_none = || Ok(None);

    // No JumpCloud env vars -> disabled (None).
    assert!(
        Config::load_with(&private_policy(), true, &lookup_of(&empty), secret_ok)
            .unwrap()
            .is_none()
    );

    let valid = HashMap::from([
        ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", WORKSPACE),
        (
            "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
            "/run/secrets/jumpcloud-api-key",
        ),
    ]);

    // Refuses demo mode, non-OIDC mode, demo workspace, missing key file, missing encryption
    // secret, and unknown region.
    assert!(Config::load_with(&demo_policy(), true, &lookup_of(&valid), secret_ok).is_err());
    assert!(Config::load_with(&private_policy(), false, &lookup_of(&valid), secret_ok).is_err());
    assert!(Config::load_with(&private_policy(), true, &lookup_of(&valid), secret_none).is_err());

    let demo_ws = HashMap::from([
        ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", "demo"),
        (
            "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
            "/run/secrets/jumpcloud-api-key",
        ),
    ]);
    assert!(Config::load_with(&private_policy(), true, &lookup_of(&demo_ws), secret_ok).is_err());

    let missing_file = HashMap::from([("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", WORKSPACE)]);
    assert!(
        Config::load_with(
            &private_policy(),
            true,
            &lookup_of(&missing_file),
            secret_ok
        )
        .is_err()
    );

    let bad_region = HashMap::from([
        ("OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE", WORKSPACE),
        (
            "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
            "/run/secrets/jumpcloud-api-key",
        ),
        ("OPEN_COMPLIANCE_JUMPCLOUD_REGION", "ap"),
    ]);
    assert!(
        Config::load_with(&private_policy(), true, &lookup_of(&bad_region), secret_ok).is_err()
    );

    for (raw, expected, origin) in [
        (None, Region::Us, API_ORIGIN_US),
        (Some("us"), Region::Us, API_ORIGIN_US),
        (Some("EU"), Region::Eu, API_ORIGIN_EU),
        (Some("in"), Region::In, API_ORIGIN_IN),
    ] {
        let mut map = valid.clone();
        if let Some(region) = raw {
            map.insert("OPEN_COMPLIANCE_JUMPCLOUD_REGION", region);
        }
        let cfg = Config::load_with(&private_policy(), true, &lookup_of(&map), secret_ok)
            .unwrap()
            .unwrap();
        assert_eq!(cfg.workspace(), WORKSPACE);
        assert_eq!(cfg.region(), expected);
        assert_eq!(cfg.region().api_origin(), origin);
        assert_eq!(cfg.region().insights_origin(), INSIGHTS_ORIGIN);
        assert_eq!(cfg.api_key_file(), "/run/secrets/jumpcloud-api-key");
    }
}

#[test]
fn api_key_validation_redaction_and_aad_bound_sealing() {
    assert!(ApiKey::parse("").is_none());
    assert!(ApiKey::parse("   \n\t ").is_none());
    assert!(ApiKey::parse("key with spaces").is_none());
    assert!(ApiKey::parse("key\x00nul").is_none());
    assert!(!valid_jumpcloud_id(""));
    assert!(!valid_jumpcloud_id("../etc/passwd"));
    assert!(valid_jumpcloud_id(ORG_ID));

    let key = ApiKey::parse(&format!("  {SYNTHETIC_API_KEY}\n")).unwrap();
    let debug = format!("{key:?}");
    assert!(!debug.contains(SYNTHETIC_API_KEY));
    assert_eq!(debug, "ApiKey(..)");

    let seal = ApiKeySeal::new(&EncryptionSecret::from_bytes(&[3; 32]));
    assert_eq!(format!("{seal:?}"), "ApiKeySeal(..)");

    let ciphertext = seal.seal(WORKSPACE, ORG_ID, &key).unwrap();
    assert!(
        !String::from_utf8_lossy(&ciphertext).contains(SYNTHETIC_API_KEY),
        "sealed ciphertext must never hold the API key in plaintext"
    );
    assert_eq!(seal.open(WORKSPACE, ORG_ID, &ciphertext), Some(key));
    assert!(seal.open("other-workspace", ORG_ID, &ciphertext).is_none());
    assert!(seal.open(WORKSPACE, "other-org", &ciphertext).is_none());

    let mut tampered = ciphertext.clone();
    tampered[0] ^= 0xff;
    assert!(seal.open(WORKSPACE, ORG_ID, &tampered).is_none());
}

// ============================================================================
// HTTP client pagination, headers, retries & status classification
// ============================================================================

#[tokio::test]
async fn client_paginates_users_and_administrators_with_limit_ten_and_guards_gaps() {
    let fake = FakeJumpCloud::start().await;
    fake.require_org_header(ORG_ID);
    let client = JumpCloud::new(fake.origin.clone(), fake.origin.clone()).unwrap();
    let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);

    let make_user = |i: usize| {
        json!({
            "_id": format!("usr-{i:02}"),
            "username": format!("user{i}"),
            "email": format!("user{i}@northwind.example"),
            "activated": true,
            "suspended": false,
            "mfa": { "configured": true, "exclusion": false }
        })
    };
    let page1: Vec<_> = (0..DEFAULT_PAGE_LIMIT).map(make_user).collect();
    let page2: Vec<_> = (DEFAULT_PAGE_LIMIT..DEFAULT_PAGE_LIMIT + 3)
        .map(make_user)
        .collect();
    fake.set(
        "/api/systemusers?limit=10&skip=0",
        Reply::ok(json!({ "results": page1 })),
    );
    fake.set(
        "/api/systemusers?limit=10&skip=10",
        Reply::ok(json!({ "results": page2 })),
    );

    let listing = client.list_system_users(&key, Some(ORG_ID), deadline).await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.items.len(), 13);
    assert!(
        fake.seen_org_headers()
            .iter()
            .all(|hdr| hdr.as_deref() == Some(ORG_ID)),
        "MSP x-org-id header must be sent on every paginated request"
    );

    // Exact multiple of 10 terminates cleanly on empty second page.
    fake.set(
        "/api/systemusers?limit=10&skip=10",
        Reply::ok(json!({ "results": [] })),
    );
    let exact = client.list_system_users(&key, Some(ORG_ID), deadline).await;
    assert_eq!(exact.error, None);
    assert_eq!(exact.items.len(), DEFAULT_PAGE_LIMIT);

    // Server error on page 2 -> PaginationGap while keeping page-1 records.
    fake.set(
        "/api/systemusers?limit=10&skip=10",
        Reply::status(StatusCode::INTERNAL_SERVER_ERROR),
    );
    let gapped = client.list_system_users(&key, Some(ORG_ID), deadline).await;
    assert_eq!(gapped.error, Some(SourceError::PaginationGap));
    assert_eq!(gapped.items.len(), DEFAULT_PAGE_LIMIT);

    // Repeated full page (loop guard) -> PaginationGap.
    let repeated: Vec<_> = (0..DEFAULT_PAGE_LIMIT).map(make_user).collect();
    fake.set(
        "/api/systemusers?limit=10&skip=10",
        Reply::ok(json!({ "results": repeated })),
    );
    let looped = client.list_system_users(&key, Some(ORG_ID), deadline).await;
    assert_eq!(looped.error, Some(SourceError::PaginationGap));
    assert_eq!(looped.items.len(), DEFAULT_PAGE_LIMIT);

    // Provider administrators pagination across two pages.
    let make_admin = |i: usize| {
        json!({
            "id": format!("adm-{i:02}"),
            "email": format!("admin{i}@northwind.example"),
            "roleName": "Administrator",
            "suspended": false,
            "enableMultiFactor": true
        })
    };
    let ap1: Vec<_> = (0..DEFAULT_PAGE_LIMIT).map(make_admin).collect();
    let ap2: Vec<_> = (DEFAULT_PAGE_LIMIT..DEFAULT_PAGE_LIMIT + 2)
        .map(make_admin)
        .collect();
    fake.set(
        &format!("/api/v2/providers/{PROVIDER_ID}/administrators?limit=10&skip=0"),
        Reply::ok(json!({ "results": ap1 })),
    );
    fake.set(
        &format!("/api/v2/providers/{PROVIDER_ID}/administrators?limit=10&skip=10"),
        Reply::ok(json!({ "results": ap2 })),
    );
    let admins = client
        .list_provider_administrators(&key, PROVIDER_ID, Some(ORG_ID), deadline)
        .await;
    assert_eq!(admins.error, None);
    assert_eq!(admins.items.len(), 12);
}

#[tokio::test]
async fn client_classifies_401_402_403_and_429_distinctly() {
    let fake = FakeJumpCloud::start().await;
    let client = JumpCloud::new(fake.origin.clone(), fake.origin.clone()).unwrap();
    let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);

    // 402 on Directory Insights is PaymentRequired (not enabled for org), distinct from 401/403.
    fake.set(
        "/insights/directory/v1/events",
        Reply::status(StatusCode::PAYMENT_REQUIRED),
    );
    let probe_402 = client
        .probe_directory_insights(&key, None, Utc::now(), deadline)
        .await;
    assert_eq!(probe_402.event_count, None);
    assert_eq!(probe_402.error, Some(SourceError::PaymentRequired));

    // 403 on Directory Insights is ScopeDenied.
    fake.set(
        "/insights/directory/v1/events",
        Reply::status(StatusCode::FORBIDDEN),
    );
    let probe_403 = client
        .probe_directory_insights(&key, None, Utc::now(), deadline)
        .await;
    assert_eq!(probe_403.error, Some(SourceError::ScopeDenied));

    // 429 with Retry-After beyond deadline returns RateLimited without sleeping past deadline.
    fake.set(
        &format!("/api/organizations/{ORG_ID}"),
        Reply::status(StatusCode::TOO_MANY_REQUESTS).with_header("Retry-After", "9999"),
    );
    let err_429 = client
        .get_organization(&key, ORG_ID, None, deadline)
        .await
        .unwrap_err();
    assert_eq!(err_429, SourceError::RateLimited);

    // 401 on reset/invalid key returns Authentication (NEVER ScopeDenied).
    fake.reset_key();
    let err_401 = client
        .get_organization(&key, ORG_ID, None, deadline)
        .await
        .unwrap_err();
    assert_eq!(err_401, SourceError::Authentication);
}

// ============================================================================
// Rule 1: jumpcloud.admin-mfa
// ============================================================================

#[test]
fn admin_mfa_single_org_never_passes_on_flag_alone_and_requests_manual_screenshot() {
    let mut inputs = passing_provider_inputs();
    inputs.provider_id = None;
    inputs.administrators = None;
    let results = rules::evaluate_all(WORKSPACE, &inputs);
    let admin = &results[0];
    assert_eq!(admin.collection().rule.id, ADMIN_MFA.id);
    assert_eq!(
        admin.outcome(),
        ContractOutcome::InsufficientEvidence,
        "single-organisation tenant must NEVER pass on settings.requireAdminMFA alone"
    );
    assert_eq!(admin.collection().coverage.state(), CoverageState::Partial);
    let json = record_json(admin);
    assert!(
        json.contains("screenshot") && json.contains("Administrators"),
        "single-org insufficient evidence must explain the gap and ask for an Administrators screenshot: {json}"
    );
    assert_offline_replay_matches(&inputs);
}

#[test]
fn admin_mfa_flag_off_fails_for_single_org_and_provider_tenants() {
    // Single-org with requireAdminMFA: false -> Failed.
    let mut single_off = passing_provider_inputs();
    single_off.provider_id = None;
    single_off.administrators = None;
    single_off.organization.as_mut().unwrap().require_admin_mfa = Some(false);
    let res_single = &rules::evaluate_all(WORKSPACE, &single_off)[0];
    assert_eq!(res_single.outcome(), ContractOutcome::Failed);
    assert_offline_replay_matches(&single_off);

    // Provider tenant with requireAdminMFA: true + all active admins MFA on -> Passed.
    let passing = passing_provider_inputs();
    let res_pass = &rules::evaluate_all(WORKSPACE, &passing)[0];
    assert_eq!(res_pass.outcome(), ContractOutcome::Passed);
    assert_eq!(
        res_pass.collection().coverage.state(),
        CoverageState::Complete
    );
    assert_offline_replay_matches(&passing);

    // Provider tenant with one active admin missing MFA -> Failed.
    let mut admin_off = passing_provider_inputs();
    admin_off
        .administrators
        .as_mut()
        .unwrap()
        .push(Administrator {
            id: "adm-no-mfa".to_owned(),
            email: Some("bob@northwind.example".to_owned()),
            role_name: Some("Administrator".to_owned()),
            suspended: false,
            enable_multi_factor: Some(false),
        });
    let res_admin_off = &rules::evaluate_all(WORKSPACE, &admin_off)[0];
    assert_eq!(res_admin_off.outcome(), ContractOutcome::Failed);
    assert_offline_replay_matches(&admin_off);

    // Pagination gap after seeing an admin missing MFA still fails!
    admin_off.administrators_error = Some(SourceError::PaginationGap);
    let res_partial_fail = &rules::evaluate_all(WORKSPACE, &admin_off)[0];
    assert_eq!(res_partial_fail.outcome(), ContractOutcome::Failed);
    assert_eq!(
        res_partial_fail.collection().coverage.reasons(),
        &[CoverageReason::PaginationGap]
    );
    assert_offline_replay_matches(&admin_off);

    // Flag absent -> InsufficientEvidence.
    let mut flag_absent = passing_provider_inputs();
    flag_absent.organization.as_mut().unwrap().require_admin_mfa = None;
    let res_absent = &rules::evaluate_all(WORKSPACE, &flag_absent)[0];
    assert_eq!(res_absent.outcome(), ContractOutcome::InsufficientEvidence);
    let doc = record_json(res_absent);
    assert!(doc.contains("requireAdminMFA"));
    assert_offline_replay_matches(&flag_absent);

    // Missing providers.readonly -> InsufficientEvidence naming providers.readonly.
    let mut no_providers_scope = passing_provider_inputs();
    no_providers_scope.administrators = Some(Vec::new());
    no_providers_scope.administrators_error = Some(SourceError::ScopeDenied);
    let res_no_prov = &rules::evaluate_all(WORKSPACE, &no_providers_scope)[0];
    assert_eq!(res_no_prov.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        res_no_prov.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    let doc = record_json(res_no_prov);
    assert!(doc.contains(PROVIDERS_SCOPE));
    assert_offline_replay_matches(&no_providers_scope);

    // Missing organizations.readonly -> InsufficientEvidence naming organizations.readonly.
    let mut no_org_scope = passing_provider_inputs();
    no_org_scope.organization = None;
    no_org_scope.organization_error = Some(SourceError::ScopeDenied);
    let res_no_org = &rules::evaluate_all(WORKSPACE, &no_org_scope)[0];
    assert_eq!(res_no_org.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        res_no_org.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    let doc = record_json(res_no_org);
    assert!(doc.contains(ORGANIZATIONS_SCOPE));
    assert_offline_replay_matches(&no_org_scope);
}

// ============================================================================
// Rule 2: jumpcloud.users-mfa-configured
// ============================================================================

#[test]
fn users_mfa_checks_active_users_exclusions_service_accounts_missing_mfa_and_export_size() {
    // Baseline passing (includes a suspended user without MFA, ignored because inactive).
    let mut inputs = passing_provider_inputs();
    inputs.users.push(SystemUser {
        id: "usr-staged".to_owned(),
        username: Some("staged".to_owned()),
        email: Some("staged@northwind.example".to_owned()),
        state: Some("STAGED".to_owned()),
        activated: false,
        suspended: false,
        mfa: mfa_off(),
        totp_enabled: Some(false),
        enable_user_portal_multifactor: Some(false),
        mfa_enrollment: None,
    });
    let pass = &rules::evaluate_all(WORKSPACE, &inputs)[1];
    assert_eq!(pass.collection().rule.id, USERS_MFA_CONFIGURED.id);
    assert_eq!(pass.outcome(), ContractOutcome::Passed);
    assert_offline_replay_matches(&inputs);

    // Active user without MFA -> Failed.
    let mut no_mfa = passing_provider_inputs();
    no_mfa.users.push(active_user(
        "usr-nomfa",
        "nomfa@northwind.example",
        mfa_off(),
        Some(false),
    ));
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &no_mfa)[1].outcome(),
        ContractOutcome::Failed
    );
    assert_offline_replay_matches(&no_mfa);

    // Listing that user in operator-configured excluded_accounts -> Passed!
    no_mfa.users_mfa_settings = Settings::defaults(USERS_MFA_PARAMETERS.parameters)
        .with(
            EXCLUDED_ACCOUNTS.key,
            Value::Names {
                names: vec!["usr-nomfa".to_owned()],
            },
        )
        .into_vec();
    let excluded_pass = &rules::evaluate_all(WORKSPACE, &no_mfa)[1];
    assert_eq!(excluded_pass.outcome(), ContractOutcome::Passed);
    let doc = record_json(excluded_pass);
    assert!(doc.contains("mfaEnrollment"));
    assert_offline_replay_matches(&no_mfa);

    // Active user with mfa.exclusion: true -> Failed even if configured == true.
    let mut excluded_flag = passing_provider_inputs();
    excluded_flag.users.push(active_user(
        "usr-excl",
        "excl@northwind.example",
        mfa_excluded(),
        Some(true),
    ));
    let excl_res = &rules::evaluate_all(WORKSPACE, &excluded_flag)[1];
    assert_eq!(excl_res.outcome(), ContractOutcome::Failed);
    let doc = record_json(excl_res);
    assert!(doc.contains("mfa.exclusion true") && doc.contains("mfaEnrollment"));
    assert_offline_replay_matches(&excluded_flag);

    // Active user with mfa object absent -> InsufficientEvidence.
    let mut missing_mfa = passing_provider_inputs();
    missing_mfa.users.push(active_user(
        "usr-missing",
        "missing@northwind.example",
        None,
        None,
    ));
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &missing_mfa)[1].outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_offline_replay_matches(&missing_mfa);

    // Missing users.readonly (403) -> InsufficientEvidence naming users.readonly.
    let mut denied = passing_provider_inputs();
    denied.users.clear();
    denied.users_error = Some(SourceError::ScopeDenied);
    let denied_res = &rules::evaluate_all(WORKSPACE, &denied)[1];
    assert_eq!(denied_res.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        denied_res.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    let doc = record_json(denied_res);
    assert!(doc.contains(USERS_SCOPE));
    assert_offline_replay_matches(&denied);

    // Large failing population still fits in one 64 KiB portable export and replays cleanly.
    let mut large = passing_provider_inputs();
    for i in 0..500 {
        large.users.push(active_user(
            &format!("usr-bulk-{i:04}"),
            &format!("bulk{i:04}@northwind.example"),
            mfa_off(),
            Some(false),
        ));
    }
    let large_res = &rules::evaluate_all(WORKSPACE, &large)[1];
    assert_eq!(large_res.outcome(), ContractOutcome::Failed);
    assert!(portable::fits(WORKSPACE, large_res));
    let large_doc = record_json(large_res);
    assert!(large_doc.contains("users-not-listed"));
    assert_offline_replay_matches(&large);
}

// ============================================================================
// Rule 3: jumpcloud.leavers-suspended
// ============================================================================

#[test]
fn leavers_suspended_handles_roster_gaps_grace_days_matching_and_outcomes() {
    // Baseline passing (1 suspended leaver matched case-insensitively + 1 removed leaver).
    let passing = passing_provider_inputs();
    let pass_res = &rules::evaluate_all(WORKSPACE, &passing)[2];
    assert_eq!(pass_res.collection().rule.id, LEAVERS_SUSPENDED.id);
    assert_eq!(pass_res.outcome(), ContractOutcome::Passed);
    assert_offline_replay_matches(&passing);

    // No HR roster -> InsufficientEvidence stating why.
    let mut no_roster = passing_provider_inputs();
    no_roster.hr_roster = None;
    let no_roster_res = &rules::evaluate_all(WORKSPACE, &no_roster)[2];
    assert_eq!(
        no_roster_res.outcome(),
        ContractOutcome::InsufficientEvidence
    );
    let doc = record_json(no_roster_res);
    assert!(doc.contains("people roster"));
    assert_offline_replay_matches(&no_roster);

    // Incomplete HR roster -> InsufficientEvidence.
    let mut partial_roster = passing_provider_inputs();
    partial_roster.hr_roster = Some(roster(false, Vec::new()));
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &partial_roster)[2].outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_offline_replay_matches(&partial_roster);

    // Leaver still active after leave date + grace days -> Failed.
    let mut active_leaver = passing_provider_inputs();
    active_leaver.users.push(active_user(
        "usr-leaver-active",
        "stillhere@northwind.example",
        mfa_ok(),
        Some(true),
    ));
    active_leaver.hr_roster = Some(roster(
        true,
        vec![person(
            "hr-stillhere",
            Status::Leaver,
            Some("stillhere@northwind.example"),
            Some(day(2026, 12, 1)),
        )],
    ));
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &active_leaver)[2].outcome(),
        ContractOutcome::Failed
    );
    assert_offline_replay_matches(&active_leaver);

    // Same active leaver within grace days (left 2026-12-06, grace 1 day, run 2026-12-07 -> not due)
    // alone -> NotApplicable.
    active_leaver.hr_roster = Some(roster(
        true,
        vec![person(
            "hr-stillhere",
            Status::Leaver,
            Some("stillhere@northwind.example"),
            Some(day(2026, 12, 6)),
        )],
    ));
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &active_leaver)[2].outcome(),
        ContractOutcome::NotApplicable
    );
    assert_offline_replay_matches(&active_leaver);

    // Active leaver after end date with leaver_grace_days UNSET -> InsufficientEvidence naming
    // Leaver grace days.
    let mut unset_grace = passing_provider_inputs();
    unset_grace.leavers_settings = Settings::defaults(LEAVERS_PARAMETERS.parameters).into_vec();
    unset_grace.users.push(active_user(
        "usr-leaver-active",
        "stillhere@northwind.example",
        mfa_ok(),
        Some(true),
    ));
    unset_grace.hr_roster = Some(roster(
        true,
        vec![person(
            "hr-stillhere",
            Status::Leaver,
            Some("stillhere@northwind.example"),
            Some(day(2026, 12, 1)),
        )],
    ));
    let unset_res = &rules::evaluate_all(WORKSPACE, &unset_grace)[2];
    assert_eq!(unset_res.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        unset_res.collection().coverage.reasons(),
        &[CoverageReason::UnconfirmedRoster]
    );
    let doc = record_json(unset_res);
    assert!(doc.contains(LEAVER_GRACE_DAYS.label));
    assert_offline_replay_matches(&unset_grace);

    // Leaver missing work email -> InsufficientEvidence.
    let mut no_email = passing_provider_inputs();
    no_email.hr_roster = Some(roster(
        true,
        vec![person(
            "hr-noemail",
            Status::Leaver,
            None,
            Some(day(2026, 12, 1)),
        )],
    ));
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &no_email)[2].outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_offline_replay_matches(&no_email);

    // Ambiguous match (two JumpCloud users sharing the same email) -> InsufficientEvidence.
    let mut ambiguous = passing_provider_inputs();
    ambiguous.users.push(active_user(
        "usr-dup-1",
        "dup@northwind.example",
        mfa_ok(),
        Some(true),
    ));
    ambiguous.users.push(active_user(
        "usr-dup-2",
        "DUP@northwind.example",
        mfa_ok(),
        Some(true),
    ));
    ambiguous.hr_roster = Some(roster(
        true,
        vec![person(
            "hr-dup",
            Status::Leaver,
            Some("dup@northwind.example"),
            Some(day(2026, 12, 1)),
        )],
    ));
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &ambiguous)[2].outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_offline_replay_matches(&ambiguous);
}

// ============================================================================
// Rule 4: jumpcloud.directory-insights-enabled
// ============================================================================

#[test]
fn directory_insights_distinguishes_on_off_402_403_and_records_90_day_retention() {
    // On + probe ok -> Passed, records directoryInsightsPremium & 90-day retention & event count.
    let passing = passing_provider_inputs();
    let pass_res = &rules::evaluate_all(WORKSPACE, &passing)[3];
    assert_eq!(pass_res.collection().rule.id, DIRECTORY_INSIGHTS_ENABLED.id);
    assert_eq!(pass_res.outcome(), ContractOutcome::Passed);
    let doc = record_json(pass_res);
    assert!(doc.contains("directoryInsightsPremium"));
    assert!(doc.contains("90 days"));
    assert!(doc.contains("2 event(s)"));
    assert_offline_replay_matches(&passing);

    // Off + probe HTTP 402 -> Failed, OutOfLicence (NOT MissingPermission), scope not marked false.
    let mut off_402 = passing_provider_inputs();
    off_402.organization.as_mut().unwrap().directory_insights = Some(DirectoryInsightsStatus {
        enabled: Some(false),
    });
    off_402.insights_event_count = None;
    off_402.insights_error = Some(SourceError::PaymentRequired);
    let off_res = &rules::evaluate_all(WORKSPACE, &off_402)[3];
    assert_eq!(off_res.outcome(), ContractOutcome::Failed);
    assert_eq!(
        off_res.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    let grants = rules::scope_grants(&off_402);
    assert_eq!(
        grants
            .iter()
            .find(|(s, _)| *s == DIRECTORY_INSIGHTS_SCOPE)
            .unwrap()
            .1,
        None,
        "HTTP 402 must not mark directoryinsights.readonly as missing"
    );
    assert_offline_replay_matches(&off_402);

    // Absent directoryInsights object -> Failed.
    let mut absent = passing_provider_inputs();
    absent.organization.as_mut().unwrap().directory_insights = None;
    absent.insights_event_count = None;
    absent.insights_error = None;
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &absent)[3].outcome(),
        ContractOutcome::Failed
    );
    assert_offline_replay_matches(&absent);

    // Enabled true + probe HTTP 402 -> InsufficientEvidence with OutOfLicence.
    let mut on_402 = passing_provider_inputs();
    on_402.insights_event_count = None;
    on_402.insights_error = Some(SourceError::PaymentRequired);
    let on_402_res = &rules::evaluate_all(WORKSPACE, &on_402)[3];
    assert_eq!(on_402_res.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        on_402_res.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    assert_offline_replay_matches(&on_402);

    // Enabled true + probe HTTP 403 -> InsufficientEvidence naming directoryinsights.readonly.
    let mut on_403 = passing_provider_inputs();
    on_403.insights_event_count = None;
    on_403.insights_error = Some(SourceError::ScopeDenied);
    let on_403_res = &rules::evaluate_all(WORKSPACE, &on_403)[3];
    assert_eq!(on_403_res.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        on_403_res.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    let doc = record_json(on_403_res);
    assert!(doc.contains(DIRECTORY_INSIGHTS_SCOPE));
    assert_offline_replay_matches(&on_403);
}

// ============================================================================
// Offline replay tamper rejection & unknown receipt version
// ============================================================================

#[test]
fn offline_replay_rejects_unknown_receipt_version_and_tampered_judged_inputs() {
    let inputs = passing_provider_inputs();
    let mut receipt = Receipt::new(WORKSPACE, inputs.clone());
    receipt.receipt_version = "jumpcloud-receipt@999".to_owned();
    assert!(receipt.replay(WORKSPACE).is_none());

    // Tampered AdminMfaJudged count mismatch rejected by replay_judged.
    let admin_result = &rules::evaluate_all(WORKSPACE, &inputs)[0];
    let mut tampered = portable::export(WORKSPACE, admin_result).unwrap();
    tampered.record["judged"]["activeAdminsTotal"] = json!(99);
    // Even if check_id were recomputed, inconsistent judged counts fail replay.
    assert!(tampered.replay_judged(RULES, &JUDGES).is_err());

    // Tampered UsersMfaJudged with duplicate/invalid IDs rejected by judge directly.
    let judge_users = JUDGES
        .iter()
        .find(|j| j.rule_id == USERS_MFA_CONFIGURED.id)
        .unwrap();
    let bad_users = json!({
        "listed": 2,
        "configured": 1,
        "failing": ["bad id with spaces"],
        "missingMfa": []
    });
    assert!(
        (judge_users.judge)(&portable::Judged {
            settings: Settings::defaults(USERS_MFA_PARAMETERS.parameters),
            judged: &bad_users,
            finished_at: inputs.observed_at,
        })
        .is_none()
    );

    // Tampered LeaverInputs with zero count in stillActive map rejected.
    let judge_leavers = JUDGES
        .iter()
        .find(|j| j.rule_id == LEAVERS_SUSPENDED.id)
        .unwrap();
    let bad_leavers = json!({
        "passed": 0,
        "undecided": 0,
        "stillActive": { "2026-12-01": 0 }
    });
    assert!(
        (judge_leavers.judge)(&portable::Judged {
            settings: Settings::defaults(LEAVERS_PARAMETERS.parameters),
            judged: &bad_leavers,
            finished_at: inputs.observed_at,
        })
        .is_none()
    );

    // Tampered DirectoryInsightsJudged where probeStatus is ok without probeEventCount rejected.
    let judge_di = JUDGES
        .iter()
        .find(|j| j.rule_id == DIRECTORY_INSIGHTS_ENABLED.id)
        .unwrap();
    let bad_di = json!({
        "orgReadable": true,
        "enabled": true,
        "probeStatus": "ok",
        "probeEventCount": null
    });
    assert!(
        (judge_di.judge)(&portable::Judged {
            settings: Settings::default(),
            judged: &bad_di,
            finished_at: inputs.observed_at,
        })
        .is_none()
    );
}

// ============================================================================
// End-to-end observe() + HTTP 401 reset key + zero API key in logs/receipts
// ============================================================================

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(self.0.clone())
    }
}

#[tokio::test]
async fn observe_handles_reset_key_401_and_never_leaks_api_key_to_logs_or_receipts() {
    let fake = FakeJumpCloud::start().await;
    let (_dir, key_file) = write_key_file(SYNTHETIC_API_KEY);
    let config = Config::fixture(
        WORKSPACE,
        fake.origin.clone(),
        fake.origin.clone(),
        key_file,
    );
    let api_key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);

    let logs = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // 1. Passing provider tenant observation.
    let observed = schedule::observe(
        &config,
        ORG_ID,
        ORG_NAME,
        true,
        Some(PROVIDER_ID),
        Some(api_key.clone()),
        Some(roster(
            true,
            vec![person(
                "hr-gone",
                Status::Leaver,
                Some("gone@northwind.example"),
                Some(day(2026, 12, 1)),
            )],
        )),
        Settings::defaults(USERS_MFA_PARAMETERS.parameters),
        Settings::defaults(LEAVERS_PARAMETERS.parameters)
            .with(LEAVER_GRACE_DAYS.key, Value::Days { days: 1 }),
        deadline,
    )
    .await;
    assert_eq!(observed.failure, None);
    assert_eq!(
        observed.health,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    );
    let receipt = Receipt::new(WORKSPACE, observed.inputs.clone());
    assert_eq!(
        receipt.assessment.outcomes(),
        [
            (ADMIN_MFA.id, Outcome::Passed),
            (USERS_MFA_CONFIGURED.id, Outcome::Passed),
            (LEAVERS_SUSPENDED.id, Outcome::Passed),
            (DIRECTORY_INSIGHTS_ENABLED.id, Outcome::Passed),
        ]
    );
    assert_offline_replay_matches(&observed.inputs);

    // 2. Reset API key -> HTTP 401 -> KeyRefused, HealthState::Revoked (reason: None),
    //    NO MissingPermission, all scopes None.
    fake.reset_key();
    let refused = schedule::observe(
        &config,
        ORG_ID,
        ORG_NAME,
        true,
        Some(PROVIDER_ID),
        Some(api_key),
        None,
        Settings::defaults(USERS_MFA_PARAMETERS.parameters),
        Settings::defaults(LEAVERS_PARAMETERS.parameters),
        deadline,
    )
    .await;
    assert_eq!(refused.failure, Some(Failure::KeyRefused));
    assert_eq!(
        refused.health,
        HealthChange {
            state: HealthState::Revoked,
            reason: None,
        }
    );
    assert!(refused.inputs.missing_scopes.is_empty());
    assert!(
        rules::scope_grants(&refused.inputs)
            .into_iter()
            .all(|(_, granted)| granted.is_none()),
        "HTTP 401 must leave every scope unknown (None), never false"
    );
    for result in rules::evaluate_all(WORKSPACE, &refused.inputs) {
        assert_eq!(result.outcome(), ContractOutcome::InsufficientEvidence);
        assert!(
            !result
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission),
            "HTTP 401 must NEVER be classified as MissingPermission"
        );
    }
    assert_offline_replay_matches(&refused.inputs);

    // Mid-run HTTP 401 (key reset after get_organization succeeded) still records Revoked.
    let mut mid_run_401 = passing_provider_inputs();
    mid_run_401.users_error = Some(SourceError::Authentication);
    assert_eq!(
        schedule::run_health(&mid_run_401, None),
        HealthChange {
            state: HealthState::Revoked,
            reason: None,
        }
    );

    // 3. Assert API key appears NOWHERE in logs, receipts, check records or Debug outputs.
    let receipt_json = serde_json::to_string(&receipt).unwrap();
    let refused_receipt = Receipt::new(WORKSPACE, refused.inputs.clone());
    let refused_json = serde_json::to_string(&refused_receipt).unwrap();
    let log_text = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    let config_debug = format!("{config:?}");
    let client_debug = format!("{:?}", config.jumpcloud());

    for (label, text) in [
        ("passing receipt", receipt_json.as_str()),
        ("refused receipt", refused_json.as_str()),
        ("tracing logs", log_text.as_str()),
        ("Config Debug", config_debug.as_str()),
        ("JumpCloud Debug", client_debug.as_str()),
    ] {
        assert!(
            !text.contains(SYNTHETIC_API_KEY),
            "synthetic API key leaked into {label}"
        );
    }
}
