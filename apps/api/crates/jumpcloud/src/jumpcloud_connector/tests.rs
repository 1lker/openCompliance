use std::{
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
        ApiKey, DISK_ENCRYPTION_SORT, JumpCloud, MAX_PAGE_LIMIT, SYSTEM_INSIGHTS_PAGE_LIMIT,
        valid_jumpcloud_id,
    },
    rules::{
        self, ADMIN_MFA, Administrator, BitlockerVolume, DIRECTORY_INSIGHTS_ENABLED,
        DISK_ENCRYPTION, DISK_ENCRYPTION_PARAMETERS, DirectoryInsightsPremium,
        DirectoryInsightsStatus, DiskEncryptionVolume, Inputs, JUDGES, LEAVER_GRACE_DAYS,
        LEAVERS_PARAMETERS, LEAVERS_SUSPENDED, MAX_DAYS_SINCE_LAST_CHECKIN, ManagedSystem,
        MfaEnrollment, ORGANIZATIONS_SCOPE, Organization, Outcome, PROVIDERS_SCOPE, RULES, Receipt,
        RecordedRoster, SourceError, SystemFde, SystemUser, USERS_MFA_CONFIGURED,
        USERS_MFA_PARAMETERS, UserMfa,
    },
    schedule,
    test_support::{
        FakeJumpCloud, ORG_ID, ORG_NAME, PROVIDER_ID, Reply, SYNTHETIC_API_KEY, SYS_LINUX_ID,
        SYS_LINUX_SERIAL, SYS_MAC_ID, SYS_MAC_SERIAL, SYS_WIN_ID, SYS_WIN_SERIAL, write_key_file,
    },
};
use crate::{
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
        activated: Some(true),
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
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    }
}

fn roster(complete: bool, people: Vec<Person>) -> RecordedRoster {
    RecordedRoster {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: fixed_time("2026-12-07T08:00:00Z"),
            complete,
            people,
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    }
}

fn managed_system(
    id: &str,
    os: Option<&str>,
    serial: Option<&str>,
    active: Option<bool>,
    last_contact: Option<DateTime<Utc>>,
    fde: Option<SystemFde>,
) -> ManagedSystem {
    ManagedSystem {
        id: id.to_owned(),
        hostname: Some(format!("{id}.northwind.example")),
        display_name: Some(format!("Device {id}")),
        serial_number: serial.map(str::to_owned),
        os: os.map(str::to_owned),
        os_version: Some("1.0".to_owned()),
        active,
        last_contact,
        fde,
    }
}

fn de_volume(
    system_id: &str,
    name: &str,
    uuid: &str,
    encrypted: Option<i64>,
    status: Option<&str>,
) -> DiskEncryptionVolume {
    DiskEncryptionVolume {
        system_id: system_id.to_owned(),
        encrypted,
        encryption_status: status.map(str::to_owned),
        name: Some(name.to_owned()),
        volume_type: Some("APFS Encryption".to_owned()),
        uuid: Some(uuid.to_owned()),
        collection_time: Some("2026-12-07T09:30:00Z".to_owned()),
    }
}

fn bitlocker_volume(
    system_id: &str,
    drive_letter: Option<&str>,
    protection_status: Option<i64>,
    conversion_status: Option<i64>,
) -> BitlockerVolume {
    BitlockerVolume {
        system_id: system_id.to_owned(),
        device_id: Some(format!("dev-{system_id}")),
        persistent_volume_id: Some(format!(
            "vol-{system_id}-{}",
            drive_letter.unwrap_or("none")
        )),
        drive_letter: drive_letter.map(str::to_owned),
        protection_status,
        conversion_status,
        percentage_encrypted: Some(100),
        encryption_method: Some("XTS_AES_256".to_owned()),
        collection_time: Some("2026-12-07T09:30:00Z".to_owned()),
    }
}

fn passing_provider_inputs() -> Inputs {
    let observed_at = fixed_time("2026-12-07T10:00:00Z");
    let recent_contact = fixed_time("2026-12-07T09:00:00Z");
    let leavers_settings = Settings::defaults(LEAVERS_PARAMETERS.parameters)
        .with(LEAVER_GRACE_DAYS.key, Value::Days { days: 1 })
        .into_vec();
    let disk_encryption_settings = Settings::defaults(DISK_ENCRYPTION_PARAMETERS.parameters)
        .with(MAX_DAYS_SINCE_LAST_CHECKIN.key, Value::Days { days: 7 })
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
                activated: Some(true),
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
        hr_roster_conflicts: Vec::new(),
        users_mfa_settings: Settings::defaults(USERS_MFA_PARAMETERS.parameters).into_vec(),
        leavers_settings,
        systems: vec![
            managed_system(
                SYS_MAC_ID,
                Some("Mac OS X"),
                Some(SYS_MAC_SERIAL),
                Some(true),
                Some(recent_contact),
                Some(SystemFde {
                    active: Some(true),
                    key_present: Some(true),
                }),
            ),
            managed_system(
                SYS_WIN_ID,
                Some("Windows"),
                Some(SYS_WIN_SERIAL),
                Some(true),
                Some(recent_contact),
                Some(SystemFde {
                    active: Some(true),
                    key_present: Some(true),
                }),
            ),
            managed_system(
                SYS_LINUX_ID,
                Some("Ubuntu"),
                Some(SYS_LINUX_SERIAL),
                Some(true),
                Some(recent_contact),
                None,
            ),
        ],
        systems_error: None,
        disk_encryption_volumes: vec![
            de_volume(
                SYS_MAC_ID,
                "/dev/disk3s5",
                "uuid-mac-data-001",
                Some(1),
                Some("encrypted"),
            ),
            de_volume(
                SYS_LINUX_ID,
                "/dev/mapper/root",
                "uuid-linux-root-003",
                Some(1),
                Some("encrypted"),
            ),
        ],
        disk_encryption_error: None,
        bitlocker_volumes: vec![bitlocker_volume(SYS_WIN_ID, Some("C:"), Some(1), Some(1))],
        bitlocker_error: None,
        disk_encryption_settings,
        protections: Vec::new(),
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
fn api_key_validation_redaction_and_aad_bound_sealing() {
    assert!(ApiKey::parse("").is_none());
    assert!(ApiKey::parse("   \n\t ").is_none());
    assert!(ApiKey::parse("key with spaces").is_none());
    assert!(ApiKey::parse("key\x00nul").is_none());
    assert!(!valid_jumpcloud_id(""));
    assert!(!valid_jumpcloud_id("../etc/passwd"));
    assert!(!valid_jumpcloud_id(" 5f1a2b3c4d5e6f7a8b9c0d1e"));
    assert!(!valid_jumpcloud_id("5f1a2b3c4d5e6f7a8b9c0d1e "));
    assert!(!valid_jumpcloud_id(" 5f1a2b3c4d5e6f7a8b9c0d1e\n"));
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
async fn client_refuses_3xx_redirects_without_forwarding_api_key_off_origin() {
    let fake = FakeJumpCloud::start().await;
    let trap = FakeJumpCloud::start().await;
    let client = JumpCloud::new(fake.origin.clone(), fake.insights_origin.clone()).unwrap();
    let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);

    // 302 redirect on Console API GET must be refused; x-api-key must NEVER reach trap origin.
    fake.set(
        &format!("/api/organizations/{ORG_ID}"),
        Reply::redirect(
            StatusCode::FOUND,
            &format!("{}api/organizations/{ORG_ID}", trap.origin),
        ),
    );
    let org_err = client
        .get_organization(&key, ORG_ID, None, deadline)
        .await
        .unwrap_err();
    assert_eq!(org_err, SourceError::Unavailable);
    assert!(
        trap.hits().is_empty() && trap.seen_api_keys().is_empty(),
        "3xx redirect on Console API must never forward x-api-key off-origin"
    );

    // 307 redirect on Directory Insights POST must also be refused without hitting trap origin.
    fake.set(
        "/insights/directory/v1/events/count",
        Reply::redirect(
            StatusCode::TEMPORARY_REDIRECT,
            &format!("{}insights/directory/v1/events/count", trap.insights_origin),
        ),
    );
    let probe = client
        .probe_directory_insights(&key, None, Utc::now(), deadline)
        .await;
    assert_eq!(probe.event_count, None);
    assert_eq!(probe.error, Some(SourceError::Unavailable));
    assert!(
        trap.hits().is_empty() && trap.seen_api_keys().is_empty(),
        "3xx redirect on Directory Insights must never forward x-api-key off-origin"
    );
}

#[tokio::test]
async fn fake_jumpcloud_validates_method_insights_body_split_origins_and_429_recovery() {
    let fake = FakeJumpCloud::start().await;
    fake.require_org_header(ORG_ID);
    let client = JumpCloud::new(fake.origin.clone(), fake.insights_origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);

    // 1. Transient 429 recovery on both Console API GET and Directory Insights POST via separate listeners.
    fake.set_sequence(
        &format!("/api/organizations/{ORG_ID}"),
        vec![
            Reply::status(StatusCode::TOO_MANY_REQUESTS).with_header("Retry-After", "0"),
            Reply::ok(json!({
                "_id": ORG_ID,
                "displayName": ORG_NAME,
                "settings": { "requireAdminMFA": true }
            })),
        ],
    );
    fake.set_sequence(
        "/insights/directory/v1/events/count",
        vec![
            Reply::status(StatusCode::TOO_MANY_REQUESTS).with_header("Retry-After", "0"),
            Reply::ok(json!({ "count": 5 })),
        ],
    );

    let org = client
        .get_organization(&key, ORG_ID, Some(ORG_ID), deadline)
        .await
        .expect("GET must recover after 429");
    assert_eq!(org.id, ORG_ID);

    let as_of = fixed_time("2026-12-07T10:00:00Z");
    let probe = client
        .probe_directory_insights(&key, Some(ORG_ID), as_of, deadline)
        .await;
    assert_eq!(probe.error, None);
    assert_eq!(probe.event_count, Some(5));

    // Separate listeners: Console API hit origin only, Directory Insights hit insights_origin only.
    assert!(
        fake.api_hits()
            .iter()
            .all(|hit| !hit.starts_with("/insights/")),
        "api_origin must never receive Directory Insights requests"
    );
    assert!(
        fake.insights_hits()
            .iter()
            .all(|hit| hit == "/insights/directory/v1/events/count"),
        "insights_origin must receive Directory Insights count probes only"
    );
    assert_eq!(fake.insights_hits().len(), 2);

    // Verify exact EventServiceTimeQuery JSON body sent to POST /insights/directory/v1/events/count.
    let bodies = fake.seen_insights_bodies();
    assert_eq!(bodies.len(), 2);
    assert_eq!(
        bodies[0],
        json!({
            "service": ["all"],
            "start_time": (as_of - chrono::Duration::days(90)).to_rfc3339(),
            "end_time": as_of.to_rfc3339()
        })
    );

    // 2. Direct probes against FakeJumpCloud prove wrong method, bad body, cross-origin routing,
    //    and x-org-id on provider admins are rejected.
    let raw = reqwest::Client::new();
    let wrong_method_insights = raw
        .get(
            fake.insights_origin
                .join("insights/directory/v1/events/count")
                .unwrap(),
        )
        .header("x-api-key", SYNTHETIC_API_KEY)
        .header("x-org-id", ORG_ID)
        .send()
        .await
        .unwrap();
    assert_eq!(
        wrong_method_insights.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );

    let wrong_method_api = raw
        .post(
            fake.origin
                .join(&format!("api/organizations/{ORG_ID}"))
                .unwrap(),
        )
        .header("x-api-key", SYNTHETIC_API_KEY)
        .header("x-org-id", ORG_ID)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_method_api.status(), StatusCode::METHOD_NOT_ALLOWED);

    let bad_insights_body = raw
        .post(
            fake.insights_origin
                .join("insights/directory/v1/events/count")
                .unwrap(),
        )
        .header("x-api-key", SYNTHETIC_API_KEY)
        .header("x-org-id", ORG_ID)
        .json(&json!({
            "service": ["all"],
            "start_time": "2026-09-08T10:00:00Z",
            "end_time": "2026-12-07T10:00:00Z",
            "limit": 1000
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_insights_body.status(), StatusCode::BAD_REQUEST);

    let cross_origin_insights = raw
        .post(
            fake.origin
                .join("insights/directory/v1/events/count")
                .unwrap(),
        )
        .header("x-api-key", SYNTHETIC_API_KEY)
        .header("x-org-id", ORG_ID)
        .json(&json!({
            "service": ["all"],
            "start_time": "2026-09-08T10:00:00Z",
            "end_time": "2026-12-07T10:00:00Z"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_origin_insights.status(), StatusCode::NOT_FOUND);

    let org_header_on_provider = raw
        .get(
            fake.origin
                .join(&format!(
                    "api/v2/providers/{PROVIDER_ID}/administrators?limit={MAX_PAGE_LIMIT}&skip=0&sort=id"
                ))
                .unwrap(),
        )
        .header("x-api-key", SYNTHETIC_API_KEY)
        .header("x-org-id", ORG_ID)
        .send()
        .await
        .unwrap();
    assert_eq!(org_header_on_provider.status(), StatusCode::FORBIDDEN);

    // 3. A user deleted while the pages are read lowers the total and moves another one, never
    //    read, onto the first page.
    let users: Vec<_> = (0..MAX_PAGE_LIMIT)
        .map(|n| json!({ "_id": format!("usr-{n}") }))
        .collect();
    for (skip, results, total) in [
        (0, users, MAX_PAGE_LIMIT + 1),
        (MAX_PAGE_LIMIT, vec![], MAX_PAGE_LIMIT),
    ] {
        fake.set(
            &format!("/api/systemusers?limit={MAX_PAGE_LIMIT}&skip={skip}&sort=_id"),
            Reply::ok(json!({ "totalCount": total, "results": results })),
        );
    }
    let listing = client.list_system_users(&key, Some(ORG_ID), deadline).await;
    assert_eq!(listing.items.len(), MAX_PAGE_LIMIT);
    assert_eq!(listing.error, Some(SourceError::PaginationGap));

    // 4. The volume tables state no total: a volume that moved onto the first page is found by a
    //    second look. It is judged, and the list still counts as incomplete.
    let volume = |n: usize| json!({ "system_id": format!("sys-{n}"), "name": "/", "uuid": "u" });
    let full: Vec<_> = (0..SYSTEM_INSIGHTS_PAGE_LIMIT).map(volume).collect();
    let moved: Vec<_> = (1..=SYSTEM_INSIGHTS_PAGE_LIMIT).map(volume).collect();
    let path = |skip: usize| {
        format!(
            "/api/v2/systeminsights/disk_encryption?limit={SYSTEM_INSIGHTS_PAGE_LIMIT}&skip={skip}&sort={DISK_ENCRYPTION_SORT}"
        )
    };
    fake.set_sequence(
        &path(0),
        vec![Reply::ok(json!(full)), Reply::ok(json!(moved))],
    );
    fake.set(&path(SYSTEM_INSIGHTS_PAGE_LIMIT), Reply::ok(json!([])));
    let listing = client
        .list_system_insights_disk_encryption(&key, Some(ORG_ID), deadline)
        .await;
    assert_eq!(listing.items.len(), SYSTEM_INSIGHTS_PAGE_LIMIT + 1);
    assert_eq!(listing.error, Some(SourceError::PaginationGap));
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

    // Provider tenant with requireAdminMFA: false -> Failed even when all active admins have MFA on.
    let mut provider_off = passing_provider_inputs();
    provider_off
        .organization
        .as_mut()
        .unwrap()
        .require_admin_mfa = Some(false);
    let res_provider_off = &rules::evaluate_all(WORKSPACE, &provider_off)[0];
    assert_eq!(res_provider_off.outcome(), ContractOutcome::Failed);
    assert_eq!(
        res_provider_off.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(res_provider_off.failing_resources().is_empty());
    assert_offline_replay_matches(&provider_off);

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
    assert_eq!(res_admin_off.failing_resources().len(), 1);
    assert_eq!(
        res_admin_off.failing_resources()[0].id,
        "administrator/adm-no-mfa"
    );
    assert_offline_replay_matches(&admin_off);

    // Accounts and systems are matched by provider ID, including HR matches, and shown by name.
    let mut failed = admin_off.clone();
    failed.users[0].mfa = mfa_off();
    failed.users[1].enable_user_portal_multifactor = Some(false);
    failed.users[2].suspended = false;
    failed.users[2].activated = Some(false);
    failed.systems[0].fde.as_mut().unwrap().key_present = Some(false);
    let results = rules::evaluate_all(WORKSPACE, &failed);
    let users = results[1].failing_resources();
    assert_eq!(users.len(), 2);
    assert_eq!(users[0].id, "user/usr-marcus");
    assert_eq!(users[0].name, "marcus@northwind.example");
    assert_eq!(users[1].id, "user/usr-priya");
    assert_eq!(
        results[2].failing_resources()[0].id,
        "user/usr-leaver-suspended"
    );
    assert_eq!(
        results[4].failing_resources()[0].id,
        format!("system/{SYS_MAC_ID}")
    );
    assert_offline_replay_matches(&failed);

    failed.organization.as_mut().unwrap().require_admin_mfa = Some(false);
    failed.users[0].enable_user_portal_multifactor = None;
    failed.systems[1].serial_number = None;
    let mixed = rules::evaluate_all(WORKSPACE, &failed);
    for index in [0, 1, 4] {
        assert_eq!(mixed[index].outcome(), ContractOutcome::Failed);
        assert!(mixed[index].failing_resources().is_empty());
    }

    // A user record without `activated` is not an inactive user: the check cannot pass over it.
    let mut unstated = passing_provider_inputs();
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &unstated)[1].outcome(),
        ContractOutcome::Passed
    );
    unstated.users[1].activated = None;
    unstated.users[1].mfa = mfa_off();
    let undecided = &rules::evaluate_all(WORKSPACE, &unstated)[1];
    assert_eq!(undecided.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        undecided.collection().coverage.reasons(),
        &[CoverageReason::NotStated]
    );
    assert_offline_replay_matches(&unstated);

    // Pagination gap after seeing an admin missing MFA still fails!
    admin_off.administrators_error = Some(SourceError::PaginationGap);
    let res_partial_fail = &rules::evaluate_all(WORKSPACE, &admin_off)[0];
    assert_eq!(res_partial_fail.outcome(), ContractOutcome::Failed);
    assert_eq!(
        res_partial_fail.collection().coverage.reasons(),
        &[CoverageReason::PaginationGap]
    );
    assert!(res_partial_fail.failing_resources().is_empty());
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

// ============================================================================
// Rule 3: jumpcloud.leavers-suspended
// ============================================================================

// ============================================================================
// Rule 4: jumpcloud.directory-insights-enabled
// ============================================================================

// ============================================================================
// Offline replay tamper rejection & unknown receipt version
// ============================================================================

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
        fake.insights_origin.clone(),
        key_file,
    )
    .of(WORKSPACE, Region::Us);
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
        Settings::defaults(DISK_ENCRYPTION_PARAMETERS.parameters)
            .with(MAX_DAYS_SINCE_LAST_CHECKIN.key, Value::Days { days: 7 }),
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
    assert!(
        fake.hits().iter().all(|hit| !hit.contains("fdekey")),
        "JumpCloud collector must NEVER request /fdekey recovery keys: {:?}",
        fake.hits()
    );
    // The register shows the firewall and antivirus System Insights states, and nothing it does not:
    // no antivirus on a Mac, no verdict where Windows does not watch it, never a screen lock.
    let postures = rules::device_postures(&observed.inputs);
    let stated = |id: &str| {
        let device = postures
            .iter()
            .find(|posture| posture.device_id == id)
            .unwrap();
        (device.screen_lock, device.firewall, device.antivirus)
    };
    assert_eq!(stated(SYS_MAC_ID), (None, Some(false), None));
    // Two rows of one computer disagree: the stricter one decides.
    assert_eq!(stated(SYS_WIN_ID), (None, Some(false), None));
    assert_eq!(stated(SYS_LINUX_ID), (None, None, None));
    let mut collected_long_ago = observed.inputs.clone();
    for row in &mut collected_long_ago.protections {
        row.collection_time = Some("2020-01-01T00:00:00Z".to_owned());
    }
    assert!(
        rules::device_postures(&collected_long_ago)
            .iter()
            .all(|device| device.firewall.is_none())
    );
    assert!(
        rules::device_postures(&collected_long_ago)
            .iter()
            .any(|device| device.device_id == SYS_WIN_ID
                && device.outdated == [crate::device_roster::Setting::Firewall])
    );

    let receipt = Receipt::new(WORKSPACE, observed.inputs.clone());
    assert_eq!(
        receipt.assessment.outcomes(),
        vec![
            (ADMIN_MFA.id, Outcome::Passed),
            (USERS_MFA_CONFIGURED.id, Outcome::Passed),
            (LEAVERS_SUSPENDED.id, Outcome::Passed),
            (DIRECTORY_INSIGHTS_ENABLED.id, Outcome::Passed),
            (DISK_ENCRYPTION.id, Outcome::Passed),
        ]
    );
    assert_offline_replay_matches(&observed.inputs);

    // Someone who left and matches no user stays undecided while an active user has no email
    // address, and so does a computer whose last contact is dated in the future.
    let outcome_of = |inputs: &Inputs, rule_id: &str| {
        Receipt::new(WORKSPACE, inputs.clone())
            .assessment
            .outcomes()
            .into_iter()
            .find(|(id, _)| *id == rule_id)
            .unwrap()
            .1
    };
    let mut unclear = observed.inputs.clone();
    unclear.users[0].email = None;
    unclear.users[0].suspended = true;
    assert_eq!(
        outcome_of(&unclear, LEAVERS_SUSPENDED.id),
        Outcome::Passed,
        "a suspended user without an email address leaves nothing open"
    );
    unclear.users[0].suspended = false;
    for system in &mut unclear.systems {
        system.last_contact = Some(unclear.observed_at + chrono::Duration::hours(1));
    }
    for rule in [LEAVERS_SUSPENDED, DISK_ENCRYPTION] {
        assert_eq!(outcome_of(&unclear, rule.id), Outcome::InsufficientEvidence);
    }
    assert_offline_replay_matches(&unclear);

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
        Settings::defaults(DISK_ENCRYPTION_PARAMETERS.parameters),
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

// ============================================================================
// Run completeness and organisation displayName column bound
// ============================================================================

// ============================================================================
// Behaviour tests for F-01, F-24, F-25, F-26, F-27, F-28
// ============================================================================

// ============================================================================
// Rule 5: jumpcloud.disk-encryption (IAN-562) & shared device_rosters
// ============================================================================
